<img src="docs/sources/assets/logo.png" height=226 alt="Grafana Beyla logo">

# Grafana Beyla

Open source zero-code automatic instrumentation with eBPF and OpenTelemetry.

[![status badge](https://github.com/grafana/beyla/actions/workflows/publish_gar_release.yml/badge.svg)](https://github.com/grafana/beyla/actions/workflows/publish_gar_release.yml)
[![License](https://img.shields.io/github/license/grafana/beyla)](https://github.com/grafana/beyla/blob/main/LICENSE)

## Important Update for current and future Beyla contributors

Beyla has been [donated](https://github.com/open-telemetry/community/issues/2406) to the CNCF OpenTelemetry Project, under the project name
[OpenTelemetry eBPF Instrumentation](https://github.com/open-telemetry/opentelemetry-ebpf-instrumentation) or **OBI** for short. We are in
the process of vendoring most of the code that exists in the Beyla source repository from upstream. If you are working on a PR, unless it's
related to documentation, please make the PR to the [upstream repository](https://github.com/open-telemetry/opentelemetry-ebpf-instrumentation). All Beyla current maintainers work full time on the upstream repository.

We expect that the process of migrating all development to the upstream repository to finish shortly. Some parts of the upstream codebase will
likely be imported as a git submodule.

## Introduction

Beyla is a vendor agnostic, eBPF-based, OpenTelemetry/Prometheus application auto-instrumentation tool, which lets you easily get started with Application Observability.
eBPF is used to automatically inspect application executables and the OS networking layer, allowing us to capture essential application observability events
for HTTP/S and gRPC services. From these captured eBPF events, we produce OpenTelemetry web transaction trace spans and Rate-Errors-Duration (RED) metrics.
As with most eBPF tools, all data capture and instrumentation occurs without any modifications to your application code or configuration.

## Community

To engage with the Beyla community and to chat with us on our community Slack channel,
please invite yourself to the Grafana Slack, visit <https://slack.grafana.com/> and join the #beyla channel.

We also run a monthly Beyla community call, on the second Wednesday of the month at **4pm UTC**. You can
find all of the details about our community call on the [Grafana Community Calendar](https://calendar.google.com/calendar/u/0/embed?src=grafana.com_n57lluqpn4h4edroeje6199o00@group.calendar.google.com).

## Getting Started

To try out Beyla, you need to run a network service for Beyla to instrument.
Beyla supports a wide range of programming languages (Go, Java, .NET, NodeJS, Python, Ruby, Rust, etc.),
so if you already have an example service you can use it.
If you don't have an example, you can download and run `example-http-service.go` from the `examples/` directory:

```bash
curl -OL https://raw.githubusercontent.com/grafana/beyla/main/examples/example-http-service/example-http-service.go
go run ./example-http-service.go
```

Next, generate some traffic. The following command will trigger a GET request to <http://localhost:8080> every two seconds.

```bash
watch curl -s http://localhost:8080
```

Now that we have an example running, we are ready to download and run Beyla.

First, download and unpack the latest release from the [GitHub releases page](https://github.com/grafana/beyla/releases).
The release should contain the `./beyla` executable.

Beyla supports multiple ways to find the service to be instrumented (by network port, executable name, process ID),
and multiple exposition formats (Prometheus, OpenTelemetry metrics, Distributed Traces for Go, Single Span traces for
other languages).

For getting started, we'll tell Beyla to instrument the service running on port 8080 (our example service) and expose metrics in Prometheus format on port 9400.

```bash
export BEYLA_PROMETHEUS_PORT=9400
export BEYLA_OPEN_PORT=8080
sudo -E ./beyla
```

Now, you should see metrics on [http://localhost:9400/metrics](http://localhost:9400/metrics).

See [Documentation](https://grafana.com/docs/beyla/) and the [tutorials](https://grafana.com/docs/beyla/latest/tutorial/) for more info.

## Requirements

- Linux with Kernel 5.8 or higher with [BTF](https://www.kernel.org/doc/html/latest/bpf/btf.html)
  enabled, or Linux distributions running RedHat Enterprise Linux 4.18 kernels build 348 and above as they have the required kernel backports. These include CentOS, AlmaLinux, and Oracle Linux. BTF became enabled by default on most Linux distributions with kernel 5.14 or higher.
  You can check if your kernel has BTF enabled by verifying if `/sys/kernel/btf/vmlinux` exists on your system.
  If you need to recompile your kernel to enable BTF, the configuration option `CONFIG_DEBUG_INFO_BTF=y` must be
  set.
- eBPF enabled on the host.
- For instrumenting Go programs, they must have been compiled with at least Go 1.17. We currently
  support Go applications built with a major **Go version no earlier than 3 versions** behind the current
  stable major release.
- Some level of elevated permissions to execute the instrumenter:
  - On host systems, running Beyla requires `sudo`.
  - For Kubernetes we have detailed configuration example on how to run with minimum
    required capabilities in the [examples/k8s/unprivileged.yaml](./examples/k8s/unprivileged.yaml) file.
  - For docker compose, you need to setup Beyla as `privileged` container or grant the `SYS_ADMIN` capability.

| Available Instrumentations                    | Supported  |
|-----------------------------------------------|------------|
| HTTP/HTTPS/HTTP2                              | ✅         |
| gRPC                                          | ✅         |
| SQL                                           | ✅         |
| Redis                                         | ✅         |
| Kafka                                         | ✅         |
| MongoDB                                       | ✅         |

The Go instrumentation is limited to certain specific libraries.

| Available Go Instrumentations                       | Supported  |
|-----------------------------------------------------|------------|
| Standard Go `net/http`                              | ✅         |
| [Gorilla Mux](https://github.com/gorilla/mux)       | ✅         |
| [Gin](https://gin-gonic.com/)                       | ✅         |
| [gRPC-Go](https://github.com/grpc/grpc-go)          | ✅         |
| [Go x/net/http2](https://golang.org/x/net/http2)    | ✅         |
| [Go-Redis v9](https://github.com/redis/go-redis)            | ✅         |
| [Sarama Kafka](https://github.com/IBM/sarama)               | ✅         |
| [kafka-Go](https://github.com/segmentio/kafka-go)   | ✅         |

HTTPS instrumentation is limited to Go programs and libraries/languages using libssl3.

## Kubernetes

You can just trigger the Kubernetes descriptors in the `deployments/` folder.

1. Provide your Grafana credentials. Use the following [K8s Secret template](deployments/01-grafana-credentials.template.yml)
   to introduce the endpoints, usernames and API keys for Mimir and Tempo:

   ```bash
   cp deployments/01-grafana-credentials.template.yml 01-grafana-credentials.yml
   # EDIT the fields
   vim 01-grafana-credentials.yml
   kubectl apply -f 01-grafana-credentials.yml
   ```

2. Deploy the Grafana Agent:

   ```bash
   kubectl apply -f deployments/02-grafana-agent.yml
   ```

3. Deploy a demo app with the auto-instrumenter as a sidecar. You can use the blog example in the
   [deployments/03-instrumented-app.yml](./deployments/03-instrumented-app.yml) file.

   ```bash
   kubectl apply -f ./deployments/03-instrumented-app.yml
   kubectl port-forward service/goblog 8443:8443
   ```

You should be able to query traces and metrics in your Grafana board.

## Building Beyla from scratch

### Development environment requirements

#### Minimum requirements

- Go 1.27
- GNU make

Docker is used by the legacy/default containerized targets such as `make docker-generate`, `make vendor-obi`, and `make build`. Native targets use locally available tools instead.

#### Optional requirements

- clang, LLVM utilities including `llvm-strip`, and clang-tidy (see the native tool profile below)
- For the full native build: a C compiler, JDK, and Gradle

#### Common `Makefile` targets

Beyla's `Makefile` provides several specific-purpose build targets. The most common ones are:

- `prereqs` - install the build pre-requisites
- `docker-generate` - regenerates the eBPF binaries (_preferred method_)
- `generate` - regenerates the eBPF binaries [^1]
- `compile` - compiles the `beyla` binary (but does not automatically regenerates the eBPF binaries)
- `dev` - native generation followed by coverage-enabled compilation (`generate` + `compile-for-coverage`); does not build/embed the Java agent
- `build-native` - native OBI generation/vendor, Java-agent build, and Beyla compilation (without the full verification flow)
- `build-verified-native` - verified native build, including the repository's verification checks
- `lint` - lint using native tools on `PATH`
- `fmt` - format using native tools on `PATH`
- `lint-native` - lint using native tools on `PATH`
- `lint-docker` - use the Docker-backed lint toolchain
- `test` - runs unit tests
- `integration-test` - runs integration tests - may require `sudo`
- `clang-format` - formats C (eBPF) source code[^1]
- `vendor-obi` - Downloads all the Opentelemetry-eBPF-Instrumentation (OBI) dependencies in a submodule, builds the BPF targets, and vendors it.
- `vendor-obi-native` - same as `vendor-obi`, but builds the BPF targets with the local llvm/clang instead of Docker[^1]

[^1]: Requires llvm/clang

Tools are looked up in `PATH` and can be overridden through `make` variables, for example
`make generate CLANG=/opt/llvm/bin/clang` or `make clang-format CLANG_FORMAT=clang-format-22`.
`make generate FORCE=1` and `make docker-generate FORCE=1` regenerate all the eBPF binaries.

#### Quickstart

```bash
git clone https://github.com/grafana/beyla.git
cd beyla/
mise trust
mise install --locked
mise run build
```

`mise run build` runs the full verified native flow. `make build-native` is a faster native build that generates and vendors OBI, builds the Java agent, and compiles Beyla without the full verification flow. The same tools can be installed independently and placed on `PATH` if you do not use Mise. `make dev` remains a coverage-enabled development target (native generation plus Go compilation); it does not build/embed the Java agent and is not the full fresh-checkout build. Run `make install-hooks` only if you want to install the optional `clang-format` pre-commit hook; it does not replace an existing hook. After a successful compilation, binaries can be found in the `bin/` subdirectory.

#### Using Mise (optional)

[Mise](https://mise.jdx.dev) provides optional pinned tools and task wrappers. The profile pins native build/lint tools, JDK, Gradle, and related utilities; `mise.lock` records resolved versions and checksums. From a fresh checkout, review and trust the project configuration, then install its locked tools and inspect the available tasks (`mise run` task names replace the former `//` namespaces):

```bash
mise trust
mise install --locked
mise tasks
```

Available task wrappers provide concise entry points for the verified native build and lint, plus grouped Make tasks:

```bash
mise run build
mise run lint
mise run lint:fix
mise run generate:force
mise run java:build
mise run java:spotless-check
mise run oats:test:kafka
```

`mise tasks` lists the available tasks. Task wrappers are optional convenience aliases; direct Make targets remain independently usable. The Mise `build`, `verify`, and `test:shard` wrappers invoke host `python3`, so those tasks require Python 3; plain Make targets do not. `mise run build` and `mise run verify` keep the existing verified native sequence, using `hk` to lint changed files. On Intel Macs without a compatible `hk` release, those Mise tasks automatically fall back to the full native Make lint checks. `mise run lint` also checks changed files with `hk`; `mise run fmt` aliases `mise run lint:fix`, which applies available fixes without staging changes. `mise run clang:tidy` runs the `hk` lint step only on changed BPF files. These local Mise checks do not change the full-repository Make checks or CI. For standalone full-repository lint and BPF analysis, use `make lint` and `make clang-tidy`. Direct Make checks use native tools from `PATH`; `make lint-docker` is the explicit Docker-backed lint fallback. Native generation needs clang and LLVM utilities including `llvm-strip`; the full native build additionally needs a suitable C compiler, JDK, and Gradle for Java-agent native components. The Docker-backed `make build`, `make vendor-obi`, and explicit `make docker-generate` paths remain available independently of Mise. Normal CI uses locked Mise provisioning for its native build and full-repository lint path, with a separate smoke check for native building without Mise or Docker.

If you already have a compatible system Clang and want Mise builds to use it instead of downloading Mise's managed `clang`, set `MISE_DISABLE_TOOLS=clang` before `mise install --locked` and subsequent Mise task runs, and set `CLANG=/path/to/clang` for build/generation commands. This disables only Mise's managed `clang`; other configured LLVM tools are unaffected, and native generation still needs compatible LLVM utilities such as `llvm-strip` on `PATH`.

Locked provisioning pins tool versions and verifies downloaded artifacts, but installation may still need network access to source dependencies and approved download mirrors; it is not an offline build guarantee. Native builds on different distributions are not promised to produce byte-for-byte identical output.

#### Updating Renovate's dependency inventory

If the Renovate inventory check is stale, download the `renovate-deps-<CI attempt>` artifact from that check and apply its `renovate-deps.patch` with `git apply renovate-deps.patch`. This avoids installing Mise or Flint locally. After the trusted `/generate-reno-deps` handler has landed in `main`, contributors with write access can instead add the exact top-level PR comment `/generate-reno-deps` on an open PR in this repository; the bot commits only the inventory generated from that PR's current CI run and artifact. Fork PRs must use the patch workflow. Any new push needs a fresh matching CI run and artifact.

#### Managing code dependencies to opentelemetry-ebpf-instrumentation

Beyla vendors part of the code from the [opentelemetry-ebpf-instrumentation](https://github.com/open-telemetry/opentelemetry-ebpf-instrumentation)
(OBI) project.

The code is incorporated as a Git submodule, named `obi-src`, in the `.obi-src` folder in the Beyla code base.
The contents of the `.obi-src` are used to build the BPF dependencies, and in a second step they are vendored
in the `vendor/` directory.

Usually, you just need to run `make vendor-obi` to get the submodule data, compile BPF targets, and vendor them locally.
`make vendor-obi` compiles the BPF targets in the `obi-generator` container image, so it requires Docker. To compile
them with your local llvm/clang instead, for example on macOS or without Docker, run `make vendor-obi-native`.

`.obi-src` folder is pinned to a concrete version of the OBI Git history. If you did changes in the upstream
[opentelemetry-ebpf-instrumentation](https://github.com/open-telemetry/opentelemetry-ebpf-instrumentation)
repository, and want to update `.obi-src` to the latest contents, you'll need to run, from Beyla's project folder:

```bash
git submodule update --checkout --remote 
git add .
```

(`git add .` is really important, otherwise when you try to recompile the code, the `obi-src` submodule might be
reverted to its original status).

#### Developing with a local, development branch of opentelemetry-ebpf-instrumentation

Temporarily go to `go.mod` and change the first `replace` directive by your local OBI folder. For example:

```diff
-replace go.opentelemetry.io/obi => ./.obi-src
+replace go.opentelemetry.io/obi => ../opentelemetry-ebpf-instrumentation
```

Build the docker image with `make dev-image-build`.

⚠️ Before pushing your changes to our GitHub repo, don't forget to revert the `replace` directive in `go.mod`!

#### Formatting and linting code

Beyla uses linters to enforce our coding style and best practices:

- `golangci-lint` for Go code
- `clang-format` for formatting C code
- `clang-tidy` for static analysis of the C code
- `shellcheck` and `shfmt` for shell scripts
- `actionlint` for GitHub Actions workflows
- `hadolint` for Dockerfiles
- `rumdl` for Markdown
- `taplo` for TOML

Go, shell, configuration, workflow, Dockerfile, and Markdown checks, along with BPF clang-tidy, are run on pull requests. You can invoke the checks and formatters manually:

- `make lint` invokes all the linters except `clang-tidy`
- `make lint-shell`, `make lint-actions`, `make lint-dockerfiles`, `make lint-markdown` and `make lint-toml` invoke the individual non-Go linters
- `make fmt` formats Go, shell, Markdown and TOML files
- `make clang-tidy` invokes `clang-tidy` on the C/eBPF code
- `make docker-clang-tidy` invokes `clang-tidy` inside the generator image

`make lint` and its individual Make lint targets use native tools from `PATH` by default. Use `make lint-docker` for the Docker-backed lint toolchain. Tool variables can also select explicit binaries, for example `make lint-shell SHELLCHECK=shellcheck`.

The `pre-commit` git hook installed by `make install-hooks` invokes `clang-format`. You can also run it directly by using the `Makefile` `clang-format` target.

#### Running VM tests

In addition to the `test` and `integration-test` `Makefile` targets, Beyla also runs select tests on QEMU virtual machines in order to be able to test different kernel versions. These tests are also part of our GitHub workflow, but it is also possible to run them manually using the following command:

```bash
sudo make -C internal/testgenerated/vm KERNEL_VER=...
```

where `KERNEL_VER` is one of the supported kernel versions located in `internal/testgenerated/vm/kernels`. For example, to run tests against kernel version 5.15.152, simply do:

```bash
sudo make -C internal/testgenerated/vm KERNEL_VER=5.15.152
```

## Credits

Part of the code is taken from: <https://github.com/open-telemetry/opentelemetry-go-instrumentation>
