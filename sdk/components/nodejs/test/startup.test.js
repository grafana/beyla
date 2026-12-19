"use strict";

const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");

const dist = "/__otel_sdk_auto_instrumentation__/dist";
const sdk = path.join(dist, "agents/node.js");
const injector = path.join(dist, "injector/libotelinject.so");
const agent = "@opentelemetry/auto-instrumentations-node/register";
const skip = !fs.existsSync(injector) || !fs.existsSync(sdk)
  ? "requires the mounted injector and Node.js SDK (see sdk/components/nodejs/README.md)"
  : false;

// Keep the allocation live through the request. Report readiness separately
// so a crash during the request doesn't discard the heap measurements.
function createApp(t, existingAgent = false) {
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), "beyla-startup-"));
  t.after(() => fs.rmSync(cwd, { recursive: true, force: true }));
  if (existingAgent) {
    fs.symlinkSync(path.join(sdk, "node_modules"), path.join(cwd, "node_modules"));
  }
  const original = require.resolve(agent, { paths: [sdk] });
  fs.writeFileSync(path.join(cwd, "app.cjs"), `
    const http = require("node:http");
    const v8 = require("node:v8");
    globalThis.retained = new Array(1024 * 1024).fill(1.5);
    const server = http.createServer((req, res) => res.end("ok"));
    server.listen(0, "127.0.0.1", () => {
      const heap = v8.getHeapStatistics();
      console.log(JSON.stringify({
        limit: heap.heap_size_limit,
        used: heap.used_heap_size,
        wrapper: !!require.cache["${sdk}/register.js"],
        beylaAgent: !!require.cache["${sdk}/otel-register.js"],
        originalAgent: !!require.cache["${original}"],
        preloadCount: globalThis.preloadCount || 0,
      }));
      http.get({ host: "127.0.0.1", port: server.address().port }, res => {
        let body = "";
        res.on("data", chunk => body += chunk);
        res.on("end", () => {
          console.log(JSON.stringify({ response: res.statusCode + " " + body }));
          server.close();
        });
      });
    });
  `);
  return cwd;
}

function start(t, cwd, {
  injected = true, options = "", args = [], existingAgent = false, preloadCount = 0,
} = {}) {
  const env = {
    NODE_OPTIONS: options,
    OTEL_LOG_LEVEL: "error",
    OTEL_NODE_RESOURCE_DETECTORS: "env,process,host",
    OTEL_TRACES_EXPORTER: "none",
    OTEL_METRICS_EXPORTER: "none",
    OTEL_LOGS_EXPORTER: "none",
  };
  if (injected) {
    env.LD_PRELOAD = injector;
    env.OTEL_INJECTOR_CONFIG_FILE = path.join(path.dirname(injector), "otelinject.conf");
  }
  const { error, status, signal, stdout, stderr } = spawnSync(
    process.execPath, [...args, "app.cjs"],
    { cwd, env, encoding: "utf8", timeout: 30000, killSignal: "SIGKILL" },
  );
  assert.ifError(error);
  const oom = stderr.match(/FATAL ERROR: .*heap out of memory.*/i);
  const result = {};
  for (const line of stdout.trim().split("\n")) {
    if (line) Object.assign(result, JSON.parse(line));
  }
  // Only the Node.js agent is built. Omit missing-file notices for other runtimes.
  const messages = stderr.split("\n").filter(line =>
    !line.startsWith("[otel-injector]") || !line.includes("error.FileNotFound"),
  );
  t.diagnostic(JSON.stringify({
    injected, options, args, ...result, status, signal,
    stderr: oom ? oom[0] : messages.join("\n").trim(),
  }));
  assert.doesNotMatch(stderr, /initialization failed|error (?:registering|initializing)/i);
  if (oom) {
    assert.equal(signal, "SIGABRT");
    return false;
  }
  assert.equal(status, 0, stderr);
  assert.equal(result.response, "200 ok");
  assert.equal(result.wrapper, injected);
  assert.equal(result.originalAgent, existingAgent);
  assert.equal(result.beylaAgent, injected && !existingAgent);
  assert.equal(result.preloadCount, preloadCount);
  return true;
}

test("paired Node.js starts under heap pressure", { skip }, t => {
  const cwd = createApp(t);
  const packages = path.join(sdk, "node_modules/@opentelemetry");
  t.diagnostic(`Node ${process.version} ${process.platform}/${process.arch}, ` +
    `auto-instrumentations-node ${require(packages + "/auto-instrumentations-node/package.json").version}, ` +
    `sdk-node ${require(packages + "/sdk-node/package.json").version}`);
  assert.ok(start(t, cwd), "injected positive control failed");

  function pair(mib) {
    const options = "--max-old-space-size=" + mib;
    const baseline = start(t, cwd, { injected: false, options });
    const injected = start(t, cwd, { options });
    return { mib, baseline, injected };
  }

  // Recheck both sides of the first failure. Only count failures within
  // pairs where the same app successfully started without injection.
  let previous;
  for (const mib of [96, 64, 48, 40, 32, 24, 16, 8]) {
    const first = pair(mib);
    if (!first.baseline || !first.injected) {
      for (const trial of [previous, first].filter(Boolean)) {
        const runs = [trial, pair(trial.mib), pair(trial.mib)];
        const regressions = runs.filter(run => run.baseline && !run.injected).length;
        t.diagnostic(`${trial.mib} MiB: ${regressions}/3 injected-only OOMs, reproducible regression: ${regressions >= 2}`);
      }
      break;
    }
    previous = first;
  }
});

test("existing OpenTelemetry preloads suppress Beyla registration", { skip }, t => {
  const cwd = createApp(t, true);
  assert.ok(start(t, cwd, { options: "--require " + agent, existingAgent: true }));
  assert.ok(start(t, cwd, { args: ["--require", agent], existingAgent: true }));
});

test("unrelated preload runs once alongside Beyla", { skip }, t => {
  const cwd = createApp(t);
  fs.writeFileSync(path.join(cwd, "preload.cjs"), "globalThis.preloadCount = (globalThis.preloadCount || 0) + 1;");
  assert.ok(start(t, cwd, { options: "--require ./preload.cjs", preloadCount: 1 }));
});
