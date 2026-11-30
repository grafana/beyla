---
title: Beyla global configuration properties
menuTitle: Global properties
description: Configure global configuration properties that apply to Beyla core.
weight: 200
keywords:
  - Beyla
  - eBPF
aliases:
  - /docs/grafana-cloud/monitor-applications/beyla/configure/options/
---

<!-- vale Grafana.Paragraphs = NO -->

# Beyla global configuration properties

Beyla can be configured via environment variables or via a YAML configuration file passed either with the `-config` command-line argument or the `BEYLA_CONFIG_PATH` environment variable.
Environment variables have priority over the properties in the configuration file.
For example, in the following command line, the `BEYLA_LOG_LEVEL` option overrides any `log_level` settings inside config.yaml:

**Config argument:**

```sh
BEYLA_LOG_LEVEL=debug beyla -config /path/to/config.yaml
```

**Config environment variable:**

```sh
BEYLA_LOG_LEVEL=debug BEYLA_CONFIG_PATH=/path/to/config.yaml beyla
```

Refer to the [example YAML configuration file](../example/) for a configuration file template.

## Multiple configuration files

You can split the configuration into several files. Repeat the `-config` argument, or set `BEYLA_CONFIG_PATH` to a list of files separated by `:`.
Beyla loads the files from left to right, and each file overrides the properties that it defines in the previous files.
The files in `BEYLA_CONFIG_PATH` have priority over the files in `-config` arguments, and environment variables have priority over the Beyla files.

For example, in the following command line, `overrides.yaml` overrides `base.yaml`, and `local.yaml` overrides both:

```sh
BEYLA_CONFIG_PATH=/path/to/local.yaml beyla -config /path/to/base.yaml -config /path/to/overrides.yaml
```

A property overrides the previous files when the file defines it, even if its value is the default value.
Beyla merges YAML maps key by key, and replaces any other value, such as a list, as a whole.

You can mix Beyla configuration files with [OpenTelemetry eBPF Instrumentation (OBI) configuration v2](https://opentelemetry.io/docs/zero-code/obi/configure/config-v2/) files, with the following restrictions:

- The Beyla V1 configuration files must come before the OBI v2 files.
- As in OBI, environment variables don't override the OBI v2 files. They override the Beyla files, so an OBI v2 file still overrides the properties that it defines. To read an environment variable from an OBI v2 file, reference it explicitly, for example `${MY_VARIABLE}`.
- OBI v2 files can't configure the Beyla-only properties, such as `grafana`, `topology` or `injector`. Those properties keep the values from the Beyla files and the environment variables.
- Beyla converts the Beyla files to OBI configuration v2 before applying the OBI v2 files, the same way as the `beyla config migrate` command. The properties that OBI configuration v2 can't represent keep the values from the Beyla files.

When the discovery or the trace sampling settings change in any configuration file, Beyla reloads all the files and applies the changes without a restart.

Beyla consists of a pipeline of components that generate, transform, and export traces from HTTP and GRPC applications.
In the YAML configuration, each component has its own first-level section.

Optionally, Beyla also provides network-level metrics, refer to the [network metrics documentation](../../network/) for more information.

The following sections explain the global configuration properties that apply to the entire Beyla configuration.

For example:

```yaml
trace_printer: json
shutdown_timeout: 30s
channel_buffer_len: 33
```

| YAML<p>environment variable</p>                   | Description                                                                                                                                | Type    | Default    |
| ------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------ | ------- | ---------- |
| _(No YAML)_<p>`BEYLA_AUTO_TARGET_EXE`</p>         | Selects the process to instrument by [Glob](<https://en.wikipedia.org/wiki/Glob_(programming)>) matching against the full executable path. | string  | unset      |
| `open_port`<p>`BEYLA_OPEN_PORT`</p>               | Selects a process to instrument by open ports. Accepts comma-separated lists of ports and port ranges.                                     | string  | unset      |
| `shutdown_timeout`<p>`BEYLA_SHUTDOWN_TIMEOUT`</p> | Sets the timeout for a graceful shutdown                                                                                                   | string  | "10s"      |
| `log_level`<p>`BEYLA_LOG_LEVEL`</p>               | Sets process logger verbosity. Valid values: `DEBUG`, `INFO`, `WARN`, `ERROR`.                                                             | string  | `INFO`     |
| `log_format`<p>`BEYLA_LOG_FORMAT`</p>             | Sets process logger format. Valid values: `text`, `json`.                                                                                  | string  | `text`     |
| `trace_printer`<p>`BEYLA_TRACE_PRINTER`</p>       | Prints instrumented traces to the standard output in a specified format, refer to [trace printer formats](#trace-printer-formats).         | string  | `disabled` |
| `enforce_sys_caps`<p>`BEYLA_ENFORCE_SYS_CAPS`</p> | Controls how Beyla handles missing system capabilities at startup.                                                                         | boolean | `false`    |
| _(No YAML)_<p>`BEYLA_AUTO_TARGET_LANGUAGE`</p>    | Selects the executable to instrument matching a Glob of chosen languages.                                                                  | string  | unset      |

## Executable name matching

This property accepts a [glob](<https://en.wikipedia.org/wiki/Glob_(programming)>) matched against the full executable command line, including the directory where the executable resides on the file system.
Beyla selects one process, or multiple processes with similar characteristics.
For more detailed process selection and grouping, refer to the [service discovery documentation](../service-discovery/).

When you instrument by executable name, choose a non-ambiguous name that matches one executable on the target system.
For example, if you set `BEYLA_AUTO_TARGET_EXE=*/server` and have two processes that match the Glob, Beyla selects both.
Instead use the full application path for exact matches, for example `BEYLA_AUTO_TARGET_EXE=/opt/app/server` or `BEYLA_AUTO_TARGET_EXE=/server`.

If you set both `BEYLA_AUTO_TARGET_EXE` and `BEYLA_OPEN_PORT` properties, Beyla selects only executables
matching both selection criteria.

## Open port matching

This property accepts a comma-separated list of ports or port ranges. If an executable matches any of the ports Beyla selects it. For example:

```bash
BEYLA_OPEN_PORT=80,443,8000-8999
```

In this example, Beyla selects any executable that opens port `80`, `443`, or any port between `8000` and `8999`.
It can select one process or multiple processes with similar characteristics.
For more detailed process selection and grouping, follow the instructions in the [service discovery documentation](../service-discovery/).

If an executable opens multiple ports, specifying one of those ports is enough for Beyla to instrument all HTTP/S and GRPC requests on all application ports.
Currently, there's no way to limit instrumentation to requests on a specific port.

If the specified port range is wide, for example `1-65535`, Beyla tries to execute all processes that own one of the ports in that range.

If you set both `BEYLA_AUTO_TARGET_EXE` and `BEYLA_OPEN_PORT` properties, Beyla selects only executables
matching both selection criteria.

## Service name and namespace

These configuration options are deprecated.

Defining these properties is equivalent to adding a `name` entry to the [`discovery.instrument` YAML section](../service-discovery/).
When a single instance of Beyla instruments multiple processes, they share the same service name even if they differ.
To give multiple services different names, see how to [override the service name and namespace](../service-discovery/) in the service discovery documentation.

## Trace printer formats

This option prints any instrumented trace on the standard output using one of the following formats:

- **`disabled`**: Disables the printer
- **`text`**: Prints a concise line of text
- **`json`**: Prints a compact JSON object
- **`json_indent`**: Prints an indented JSON object

## System capabilities

If you set `enforce_sys_caps` to true and the required system capabilities are missing, Beyla aborts startup and logs the missing capabilities.
If you set this option to `false`, Beyla only logs the missing capabilities.

## eBPF options

YAML section: `ebpf`

| YAML<p>environment variable</p> | Description | Type | Default |
| --- | --- | --- | --- |
| `stats_wakeup_data_bytes`<p>`BEYLA_STATS_WAKEUP_DATA_BYTES`</p> | Sets the minimum number of bytes that must be available in the statistics eBPF ring buffer before waking the user-space consumer. | integer | `4096` |

Set `stats_wakeup_data_bytes` to `0` to wake up user space for every submitted statistics event. Higher values reduce user-space wake-up overhead under heavy traffic, but can increase metric delivery latency. Keep the value well below the amount of ring-buffer capacity available during a flush interval to reduce the risk of dropped events.

```yaml
ebpf:
  stats_wakeup_data_bytes: 8192
```

### BPF filesystem and profile correlation

Beyla pins some of its eBPF maps under an `otel` directory inside the BPF filesystem, by default `/sys/fs/bpf/otel`. The pinned maps are what lets other eBPF tools read Beyla's view of the instrumented processes, and they're what the OpenTelemetry eBPF Profiler reads to correlate CPU profiles with the traces Beyla produces.

| YAML<p>environment variable</p> | Description | Type | Default |
| --- | --- | --- | --- |
| `bpf_fs_path`<p>`BEYLA_BPF_FS_PATH`</p> | Directory where the BPF filesystem is mounted, under which Beyla creates its `otel` directory. | string | `/sys/fs/bpf/` |

The BPF filesystem has to be mounted before Beyla starts. When it isn't, Beyla keeps running with the pinning disabled and logs:

```text
creating OTEL namespace in bpffs failed (is bpffs mounted?)
OBI will still work, but features depending on pinned maps (e.g., log enricher, profile correlation) will be disabled
```

On a host, mount it once with:

```shell
mount -t bpf bpffs /sys/fs/bpf
```

On the profiler side, the OpenTelemetry eBPF Profiler reads these maps through its own collector configuration: `obi_process_ctx` enables the process context sharing, and `bpf_fs_root` points at the BPF filesystem. See the [profiler collector config](https://pkg.go.dev/go.opentelemetry.io/ebpf-profiler/collector/config#Config). Its `bpf_fs_root` has to match Beyla's `bpf_fs_path`, otherwise each side pins and reads in a different place.

In Kubernetes, the directory has to be a `hostPath` volume shared by the Beyla container and by any tool reading the pinned maps, so that both see the same filesystem:

```yaml
volumes:
  - name: bpffs
    hostPath:
      path: /sys/fs/bpf
      type: Directory
volumeMounts:
  - name: bpffs
    mountPath: /sys/fs/bpf
    mountPropagation: HostToContainer
```

## Health checks

YAML section: `health_check`

Beyla can expose the `/healthz` endpoint over TCP or a Unix socket. The endpoint reports that the Beyla process is reachable and its scheduler is running.

| YAML<p>environment variable</p> | Description | Type | Default |
| --- | --- | --- | --- |
| `port`<p>`BEYLA_HEALTH_CHECK_PORT`</p> | Sets the TCP port for the health endpoint. Valid values are `0` through `65535`. A value of `0` disables the TCP endpoint. | integer | `0` |
| `listen_address`<p>`BEYLA_HEALTH_CHECK_LISTEN_ADDRESS`</p> | Sets the IP address for the TCP health endpoint. Use `0.0.0.0` or `::` only when external probes require access. | string | `127.0.0.1` |
| `unix_socket_path`<p>`BEYLA_HEALTH_CHECK_UNIX_SOCKET_PATH`</p> | Sets the Unix socket for the health endpoint. Use a filesystem path or, on Linux, an abstract socket name beginning with `@`. | string | unset |

If you configure `unix_socket_path`, Beyla uses the Unix socket and ignores the TCP `port` and `listen_address` settings.

To expose the health endpoint on TCP port `8080` using the default loopback address:

```yaml
health_check:
  port: 8080
```

To expose the health endpoint on a filesystem Unix socket:

```yaml
health_check:
  unix_socket_path: /var/run/beyla-health.sock
```
