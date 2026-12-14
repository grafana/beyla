# SDK distribution

This directory builds the OpenTelemetry injector and the Java, .NET, Python,
Node.js and Ruby instrumentation agents that Beyla distributes, and assembles
the Kubernetes instrumentation image from them. `sdk/Makefile` is
self-contained.

## Prerequisites

- GNU Make, `curl` and `unzip`. The injector, Java and .NET agents are
  downloaded.
- Docker with BuildKit for Python, Node.js, Ruby and the image. `build
  --output type=local,dest=...`, `--build-context` and `--load` must be
  supported. Podman has not been verified.
- For an `SDK_ARCH` other than the host's, the Python, Node.js and Ruby builds
  run target-architecture code and need emulation, for example QEMU with
  `binfmt_misc`. Downloads and image assembly do not.

## Usage

Build individual SDKs:

```sh
make -C sdk java
make -C sdk python
make -C sdk injector dotnet nodejs ruby
```

Build every SDK and assemble the Kubernetes image:

```sh
make -C sdk build-image
```

This runs the two steps below in order, also with `make -j`. They can be run
separately:

```sh
make -C sdk all     # build every SDK
make -C sdk image   # assemble the image from the built artifacts
```

The `image` target requires prebuilt SDK artifacts and does not rebuild them.
`sdk/Dockerfile` copies each required artifact explicitly, so the image build
fails if one is missing, however it is invoked.

Remove all build output:

```sh
make -C sdk clean
```

| Target | Output (below `build/beyla-sdk/<arch>/dist`) | Built with |
| ------ | ---------------------------------- | ---------- |
| `injector` | `injector/` | curl |
| `java` | `agents/jvm/` | curl |
| `dotnet` | `agents/dotnet/{glibc,musl}` | curl, unzip |
| `python`, `python-glibc`, `python-musl` | `agents/python/{glibc,musl}` | `python/Dockerfile` |
| `nodejs` | `agents/node.js/` | `node.js/Dockerfile` |
| `ruby`, `ruby-glibc`, `ruby-musl` | `agents/ruby/{glibc,musl}` | `ruby/Dockerfile` |

Variables:

- `SDK_ARCH`: `amd64` or `arm64`, the host architecture by default.
- `OCI_BIN`: container engine, `docker` by default.
- `BUILD_DIR`: directory that holds the build output, `build` by default. The
  SDK writes only to its own `beyla-sdk` subdirectory, which is all `make clean`
  removes. A custom path should be outside `sdk/`, the Docker build context; the
  default is excluded by `sdk/.dockerignore`.
- `IMAGE`: tag of the image, which `make image` loads into the local engine.

## Artifact contract

`sdk/build/beyla-sdk/<arch>/dist` mirrors the `/dist` tree of the instrumentation image,
laid out as in the table above.

- Each component owns one subtree and replaces it wholesale when rebuilt, so
  nothing from a previous build survives and other components are untouched.
- Components are built in a scratch directory and moved into place on success.
  A subtree is removed before it is rebuilt, so a failed rebuild leaves it
  missing, not stale or partial.
- Components do not depend on each other, so `make -j` can build independent
  component targets in parallel within one invocation. `image` and `clean`
  must not run concurrently with artifact builds. Concurrent invocations that
  write to the same `BUILD_DIR` and `SDK_ARCH` are not supported either.
- Every invocation rebuilds what it is asked for; nothing is tracked as up to
  date.

Versions are pinned in `opentelemetry-injector/version.txt`, `java/version.txt`,
`ruby/upstream-revision.txt` and, for .NET, Python and Node.js,
`opentelemetry-operator/version.txt`.

`make image` passes the artifact directory to `sdk/Dockerfile` as the
`artifacts` named build context. The image keeps the previous contents, entry point and
`copy-to-volume.sh` behaviour.

## Node.js startup experiment

Run from the repository root. Without the mounted artifacts the tests skip.

```sh
make -C sdk injector nodejs SDK_ARCH=amd64 && docker run --rm --platform linux/amd64 --ulimit core=0 -v "$PWD/sdk/build/beyla-sdk/amd64/dist:/__otel_sdk_auto_instrumentation__/dist:ro" -v "$PWD/sdk/node.js/test:/tests:ro" node:26 node --test /tests/startup.test.js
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

The [Kubernetes scanner](../pkg/webhook/lang/nodejs.go) already excludes the
canonical `--require @opentelemetry/auto-instrumentations-node/register`
in `NODE_OPTIONS` and CLI arguments. Forcing injection with the built
`node_modules` linked into a separate app exercises the wrapper's fallback
when discovery is bypassed.

Both runs (one per preload form) loaded the original agent and Beyla's
wrapper, and neither loaded Beyla's `otel-register.js`. An unrelated
preload ran once alongside both Beyla modules in a third run. All three
returned `200 ok` and exited 0. These cases need no additional guard.
