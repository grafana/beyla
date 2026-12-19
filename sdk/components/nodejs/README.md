# Node.js distribution development

## Node.js startup experiment

Run from the repository root. Without the mounted artifacts the tests skip.

```sh
make -C sdk injector nodejs SDK_ARCH=amd64 && docker run --rm --platform linux/amd64 --ulimit core=0 -v "$PWD/sdk/build/beyla-sdk/amd64/dist:/__otel_sdk_auto_instrumentation__/dist:ro" -v "$PWD/sdk/components/nodejs/test:/tests:ro" node:26 node --test /tests/startup.test.js
```

Only injected children receive the webhook's library and config. Each child
retains an array of 1,048,576 doubles, reports V8 heap statistics in bytes at
readiness and serves one loopback request. Trace, metric and log exporters
are disabled. The upstream resource detectors are limited to `env,process,host`
to avoid cloud metadata requests.

### Heap pressure

On Linux amd64 under emulation, Node.js 26.15.0 ran with injector 0.12.1,
operator 0.165.0, `@opentelemetry/auto-instrumentations-node` 0.83.1 and
`@opentelemetry/sdk-node` 0.301.2. The uncapped injected control loaded
both `register.js` and `otel-register.js`, returned `200 ok` and exited 0.

Each pair used the same `--max-old-space-size` in `NODE_OPTIONS`. The test
repeated the first failing setting and the preceding setting twice. The
table shows successful starts and heap used at readiness, rounded to
0.1 MiB. All successful starts returned `200 ok` and exited 0.

| Old space (MiB) | V8 heap limit (MiB) | Baseline starts | Baseline used (MiB) | Injected starts | Injected used (MiB) |
| --- | --- | --- | --- | --- | --- |
| 96 | 192 | 1/1 | 20.9 | 1/1 | 36.2 |
| 64 | 160 | 1/1 | 20.9 | 1/1 | 36.2 |
| 48 | 144 | 1/1 | 20.9 | 1/1 | 36.2 |
| 40 | 136 | 1/1 | 20.9 | 1/1 | 34.4 |
| 32 | 128 | 3/3 | 20.9 | 3/3 | 34.4 |
| 24 | 120 (baseline only) | 3/3 | 12.7 | 0/3 | No readiness report |

At 24 MiB all three injected children aborted before readiness with
`SIGABRT` and `JavaScript heap out of memory`. The experiment reports a
regression when at least two of three pairs have an injected OOM and a
successful baseline. OOMs are observations so CI requires no fixed heap size.

The repeated failure warrants a narrow guard for workloads with a known
tight old-space budget. Skip Node.js injection before loading the agent
when the workload explicitly sets a cap known to fail, here
`--max-old-space-size=24`. This run cannot establish a universal cutoff
or justify changing the application's heap settings.

### Existing instrumentation

The [Kubernetes scanner](../../../pkg/webhook/lang/nodejs.go) already excludes the
canonical `--require @opentelemetry/auto-instrumentations-node/register`
in `NODE_OPTIONS` and CLI arguments. Forcing injection with the built
`node_modules` linked into a separate app exercises the wrapper's fallback
when discovery is bypassed.

Both runs (one per preload form) loaded the original agent and Beyla's
wrapper, and neither loaded Beyla's `otel-register.js`. An unrelated
preload ran once alongside both Beyla modules in a third run. All three
returned `200 ok` and exited 0. These cases need no additional guard.
