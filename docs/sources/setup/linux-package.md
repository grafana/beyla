---
title: Install Beyla on Linux with the DEB package
menuTitle: Linux package
description: Choose an install mode for the Beyla DEB package on Linux, start Grafana Alloy before your applications, and restart running services so they receive SDK injection.
weight: 150
keywords:
  - Beyla
  - eBPF
  - Linux
  - Alloy
  - DEB
  - SDK injection
---

# Install Beyla on Linux with the DEB package

The Beyla DEB package configures [Grafana Alloy][alloy] on a Linux host to collect application telemetry with Beyla, host metrics, and profiles, and to send them to Grafana Cloud.
It doesn't install a separate Beyla binary or service: Beyla runs inside Alloy, and Alloy runs as `root` so it can use eBPF.

This page is the reference for the package's install modes and for the order in which Alloy and your applications must start.

{{< admonition type="note" >}}
The DEB package is experimental.
It's validated on Ubuntu 24.04 on `amd64`, and other Debian-based distributions aren't validated yet.
Use a disposable host, and select only controlled test services for SDK injection.
Don't enroll production services.
{{< /admonition >}}

To run the Beyla binary on a host without Alloy, refer to [Run Beyla on a Linux host][standalone].

## Before you begin

Before you install the package, make sure you have the following:

- An Ubuntu 24.04 host on `amd64`, with a kernel that meets the [Beyla requirements and limitations][requirements]
- Root access with `sudo`
- An APT source that provides Grafana Alloy 1.21.0 or later; the package doesn't configure one
- A fresh Alloy installation: the package refuses to take over an Alloy installation with a customized `/etc/alloy/config.alloy`, custom settings in `/etc/default/alloy`, or existing Alloy service drop-ins
- Your Grafana Cloud OTLP, Prometheus remote-write, and profiles endpoints, with a tenant or instance ID and a token for each
- In `sdk` mode, the applications you want to instrument running as systemd services, for example `demo.service`

## Install modes

The package asks for an install mode during setup.
You choose it once: changing the mode after installation isn't supported.

| | `beyla-only` | `sdk` |
| --- | --- | --- |
| What it collects | Beyla eBPF metrics and traces for the ports you list, host metrics, and profiles | OpenTelemetry SDK traces and metrics from the services you select, plus Beyla metrics, host metrics, and profiles |
| Where traces come from | Beyla | The injected SDKs; Beyla doesn't export spans in this mode, to avoid duplicates |
| What changes on the host | Only the Alloy service configuration | The Alloy service configuration, plus a drop-in for each selected service that sets `LD_PRELOAD` and the SDK settings |
| Applications that need a restart | None | Every selected service that's already running |
| Default | Yes | No |

### `beyla-only` mode

Choose `beyla-only` to instrument applications with eBPF only, without changing them.
Beyla instruments the services that listen on the ports you enter, including services that were already running when Alloy started.

### `sdk` mode

Choose `sdk` to opt selected systemd services into OpenTelemetry SDK auto-instrumentation.
The package writes a drop-in, `/etc/systemd/system/<unit>.d/90-beyla.conf`, for each service unit you name.
The drop-in sets `LD_PRELOAD` to the injector library, which loads the SDK for the service's language (Java, .NET, Node.js, Python, or Ruby) when the service starts.
The SDK sends traces and metrics to an OTLP receiver that Alloy runs on the loopback interface, `127.0.0.1:14318`.

Only the services you name receive SDK injection.
Installing the SDK files doesn't change any other service, and the package doesn't use the host-wide `/etc/ld.so.preload`.

## Startup order

Follow this order whenever you install the package, reboot, or restart services:

1. **Start Alloy first.**
   The package starts Alloy, or restarts it if it's already running, when it finishes its setup.
   In `sdk` mode, Alloy must be running before an instrumented application starts, because the application's SDK exports to the local Alloy OTLP receiver.
   An application that starts before Alloy has nowhere to send its telemetry, and the data it produces in the meantime can be lost.
1. **Then start or restart your applications.**
   In `sdk` mode, an application that's already running doesn't receive SDK injection: the injector is only loaded when a process starts.
   The package doesn't restart application services, so restart each selected service yourself after the package setup finishes:

   ```sh
   sudo systemctl restart <SERVICE>
   ```

   Replace _`<SERVICE>`_ with the name of a service unit you selected, for example `demo.service`.

   In `beyla-only` mode, you don't need to restart your applications.

The package doesn't add a systemd ordering dependency between Alloy and your services.
To make sure Alloy also starts first when the host boots, add your own drop-in to each selected service:

```sh
sudo systemctl edit <SERVICE>
```

Then add the following lines and save the file:

```ini
[Unit]
Wants=alloy.service
After=alloy.service
```

Use your own drop-in, created by `systemctl edit`, rather than editing the package's `90-beyla.conf` file.
The package removes its drop-ins on removal only if they still match the files it generated.

## Install the package

1. Download `beyla_<VERSION>_amd64.deb` from the [Beyla releases page][releases].
1. Install the package:

   ```sh
   sudo apt install ./beyla_<VERSION>_amd64.deb
   ```

   Replace _`<VERSION>`_ with the release version, for example `3.44.0`.

1. Answer the setup questions:

   | Question | Value |
   | --- | --- |
   | Instrumentation mode | `beyla-only` or `sdk`; refer to [Install modes](#install-modes) |
   | Fleet Management | Off by default; when on, the remote configuration URL and an instance ID |
   | OTLP, metrics, and profiles | The Grafana Cloud endpoint, tenant or instance ID, and token for each |
   | SDK services | In `sdk` mode only: comma-separated service units, for example `demo.service` |
   | Application ports | Comma-separated ports of the services Beyla instruments, for example `8080,8081`; ranges are accepted |

   The package stores the tokens in root-owned files with mode `0600`.
   To install without prompts, provide the answers to `debconf` from a protected file instead of passing tokens on the command line.

1. Wait for the setup to finish. It starts or restarts Alloy.
1. In `sdk` mode, restart each selected service, as described in [Startup order](#startup-order).

## Change the install mode

The package keeps the mode you chose at installation, and refuses a different one when you reconfigure it.
To switch modes, purge the package, which also removes its configuration and credentials, and then install it again:

```sh
sudo apt purge beyla
sudo apt install ./beyla_<VERSION>_amd64.deb
```

If you changed one of the package's drop-ins, the package keeps it and its configuration in place, and a new installation can refuse them.
Remove or restore the changed drop-in before you reinstall.

[alloy]: https://grafana.com/docs/alloy/latest/
[standalone]: ../standalone/
[requirements]: ../../requirements-and-security/requirements/
[releases]: https://github.com/grafana/beyla/releases
