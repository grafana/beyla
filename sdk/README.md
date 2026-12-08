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
