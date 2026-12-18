---
title: Configure Beyla service discovery
menuTitle: Service discovery
description: Configure how the Beyla service discovery component searches for processes to instrument.
weight: 400
keywords:
  - Beyla
  - eBPF
---

# Configure Beyla service discovery

The `BEYLA_AUTO_TARGET_EXE` and `BEYLA_OPEN_PORT` are environment variables that make it easier to configure Beyla to instrument a single service or a group of related services.

In some scenarios, Beyla instruments many services. For example, as a [Kubernetes DaemonSet](../../setup/kubernetes/) that instruments all the services in a node. The `discovery` YAML section lets you specify more granular selection criteria for the services Beyla can instrument.

| YAML<p>environment variable</p>                                                                                 | Description                                                                                                                                                                                                                                                                                                | Type            | Default                                                                                                                                                            |
| --------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------      |
| `instrument`                                                                                                    | Specify different selection criteria for different services, and override their reported name or namespace. Refer to the [discovery services](#discovery-services) section for details. .                                                                                                                  | list of objects | (unset)                                                                                                                                                            |
| `instrument_all_local`<p>`BEYLA_DISCOVERY_INSTRUMENT_ALL_LOCAL`</p>                                                | Discover socket-using applications with the local eligibility policy. Refer to [instrument all local services](#instrument-all-local-services).                                                                                                                                                     | boolean         | false                                                                                                                                                              |
| `survey`                                                                                                        | specifying different selection criteria for Beyla survey mode. Refer to the [survey mode](#survey-mode) section for details.                                                                                                                                                                               | List of objects | (unset)                                                                                                                                                            |
| `exclude_instrument`                                                                                            | Specify selection criteria for excluding services from being instrumented. Useful for avoiding instrumentation of services typically found in observability environments. Refer to the [exclude services from instrumentation](#exclude-services-from-instrumentation) section for details. .              | list of objects | (unset)                                                                                                                                                            |
| `default_exclude_instrument`                                                                                    | Disables instrumentation of Beyla itself, Grafana Alloy, and the OpenTelemetry Collector. Set to empty to allow Beyla to instrument itself and these other components. Refer to the [default exclude services from instrumentation](#default-exclude-services-from-instrumentation) section for details. . | list of objects | Path: `{*beyla,*alloy,*prometheus-config-reloader,*ebpf-instrument,*obi,*otelcol,*otelcol-contrib,*otelcol-contrib[!/]*}` and certain Kubernetes system namespaces |
| `skip_go_specific_tracers`<p>`BEYLA_SKIP_GO_SPECIFIC_TRACERS`</p>                                               | Disables the detection of Go specifics when the **ebpf** tracer inspects executables to be instrumented. The tracer falls back to using generic instrumentation, which is generally less efficient. Refer to the [skip go specific tracers](#skip-go-specific-tracers) section for details. .              | boolean         | false                                                                                                                                                              |
| `exclude_otel_instrumented_services`<p>`BEYLA_EXCLUDE_OTEL_INSTRUMENTED_SERVICES`</p>                           | Disables Beyla instrumentation of services already instrumented with OpenTelemetry. Refer to the [exclude instrumented services](#exclude-otel-instrumented-services) section for details.                                                                                                                 | boolean         | true                                                                                                                                                               |
| `exclude_otel_instrumented_services_span_metrics`<p>`BEYLA_EXCLUDE_OTEL_INSTRUMENTED_SERVICES_SPAN_METRICS`</p> | Disables Beyla span metric/service graph metric generation of services already instrumented with OpenTelemetry. Refer to the [exclude instrumented services](#exclude-otel-instrumented-services) section for details.                                                                                     | boolean         | false                                                                                                                                                              |

## Instrument all local services (Experimental)

Enable `instrument_all_local` to discover and instrument services without configuring individual service selectors:

```yaml
discovery:
  instrument_all_local: true
```

A process becomes eligible when socket activity is observed, including sockets already open when Beyla starts. Non-root processes qualify through socket activity; root processes (real UID 0) require a listener on a port below 1024. After admitted, a process remains eligible until it exits, even if its sockets close.

Unix socket connections also qualify non-root processes.

This mode uses the same default system-process exclusions as survey mode and honors configured discovery exclusions. It is mutually exclusive with `discovery.instrument`, `discovery.services`, and executable, language, port, or PID instrumentation selectors.

The mode selects applications for traces and application metrics using the configured exporters and features. Network metrics and TCP stats retain their existing configuration. Survey reporting is independent: configure `discovery.survey` explicitly to emit `survey_info`.

Worker instrumentation follows the existing OBI behavior. Short-lived processes can exit before discovery and instrumentation complete.

## Discovery services

You can override the service name, namespace, and other configurations per service type.

| YAML                   | Description                                                                                                                              | Type                     | Default                  |
| ---------------------- | ---------------------------------------------------------------------------------------------------------------------------------------- | ------------------------ | ------------------------ |
| `name`                 | Defines a name for the matching instrumented service. Refer to [name](#name).                                                            | string                   | (see description)        |
| `namespace`            | Defines a namespace for the matching instrumented service. Refer to [namespace](#namespace).                                             | string                   | (empty or K8s namespace) |
| `service_name`         | Selects a Linux process by its resolved OpenTelemetry `service.name`. Refer to [service identity](#service-identity-on-linux).           | string (glob)            | (unset)                  |
| `service_namespace`    | Selects a Linux process by its resolved OpenTelemetry `service.namespace`. Refer to [service identity](#service-identity-on-linux).      | string (glob)            | (unset)                  |
| `open_ports`           | Selects the process to instrument by the port it has open (listens to). Refer to [open ports](#open-ports).                              | string                   | (unset)                  |
| `exe_path`             | Selects the processes to instrument by their executable name path. Refer to [executable path](#executable-path).                         | string (glob)            | (unset)                  |
| `containers_only`      | Selects processes to instrument which are running in an OCI container. Refer to [containers only](#containers-only).                     | boolean                  | false                    |
| `container_name`       | Filter services by OCI container name. Refer to [Container name](#container-name).                                                       | string (glob)            | (unset)                  |
| `k8s_namespace`        | Filter services by Kubernetes namespace. Refer to [K8s namespace](#k8s-namespace).                                                       | string (glob)            | (unset)                  |
| `k8s_pod_name`         | Filter services by Kubernetes Pod. Refer to [K8s Pod name](#k8s-pod-name).                                                               | string (glob)            | (unset)                  |
| `k8s_deployment_name`  | Filter services by Kubernetes Deployment. Refer to [K8s deployment name](#k8s-deployment-name).                                          | string (glob)            | (unset)                  |
| `k8s_replicaset_name`  | Filter services by Kubernetes ReplicaSet. Refer to [K8s ReplicaSet name](#k8s-replicaset-name).                                          | string (glob)            | (unset)                  |
| `k8s_statefulset_name` | Filter services by Kubernetes StatefulSet. Refer to [K8s StatefulSet name](#k8s-statefulset-name).                                       | string (glob)            | (unset)                  |
| `k8s_daemonset_name`   | Filter services by Kubernetes DaemonSet. Refer to [K8s DaemonSet name](#k8s-daemonset-name).                                             | string (glob)            | (unset)                  |
| `k8s_owner_name`       | Filter services by Kubernetes Pod owner (Deployment, ReplicaSet, DaemonSet, or StatefulSet). Refer to [K8s owner name](#k8s-owner-name). | string (glob)            | (unset)                  |
| `k8s_pod_labels`       | Filter services by Kubernetes Pod labels. Refer to [K8s Pod labels](#k8s-pod-labels).                                                    | map[string]string (glob) | (unset)                  |
| `k8s_pod_annotations`  | Filter services by Kubernetes Pod annotations. Refer to [K8s Pod annotations](#k8s-pod-annotations).                                     | map[string]string (glob) | (unset)                  |
| `exports`              | Control what telemetry data to export for the matching service. Refer to [Exports](#exports).                                             | list of strings          | (all signals)            |

### Name

Defines a name for the matching instrumented service. Beyla uses it to populate the `service.name` OTEL property and the `service_name` Prometheus property in the exported metrics and traces.

This option is deprecated, as multiple matches for the same `instrument` entry mean multiple services share the same name. Refer to the [override service name and namespace](#override-service-name-and-namespace) section to enable automatic configuration of service name and namespace from diverse metadata sources.

If you don't set this property, Beyla uses the following properties, in order of precedence:

- If Kubernetes is enabled:
  1. The name of the Deployment that runs the instrumented process, if any
  2. The name of the ReplicaSet, DaemonSet, or StatefulSet that runs the instrumented process, if any
  3. The name of the Pod that runs the instrumented process
- If Kubernetes isn't enabled:
  1. The name of the process executable file

If multiple processes match the service selection criteria, the metrics and traces for all the instances might share the same service name. For example, when multiple instrumented processes run under the same Deployment, or have the same executable name. In that case, the reported `instance` attribute lets you differentiate the different instances of the service.

### Namespace

Defines a namespace for the matching instrumented service. If you don't set this property, Beyla uses the Kubernetes namespace of the instrumented process, if available, or leaves it empty if Kubernetes isn't available.

This option is deprecated. Refer to the [overriding service name and namespace](#override-service-name-and-namespace) section to enable automatic configuration of service name and namespace from diverse metadata sources.

This namespace is not a selector for Kubernetes namespaces. Beyla uses its value to set the value of standard telemetry attributes. For example, the [OpenTelemetry `service.namespace` attribute](https://opentelemetry.io/docs/specs/otel/common/attribute-naming/).

### Service identity on Linux

On Linux hosts and Kubernetes nodes, use `service_name` and `service_namespace` in `discovery.instrument` or `discovery.exclude_instrument`. For example, this rule instruments processes named `payment` in the OpenTelemetry `shop` namespace, including processes that haven't opened a socket.

```yaml
discovery:
  instrument:
    - service_name: payment
      service_namespace: shop
```

Either field can appear on its own. Each accepts a glob. A process must satisfy every predicate in an entry, including any executable or port criteria. A namespace predicate requires a nonempty namespace, even for the glob `"*"`.

With Kubernetes metadata enabled, the selectors use the pod's identity for the process's container. Beyla waits until Kubernetes reports the pod and resolves its identity from the container environment declared in the pod, annotations, configured labels, naming template, and workload metadata. For example, a pod annotated with `resource.opentelemetry.io/service.name: payment` and `resource.opentelemetry.io/service.namespace: shop` can match the rule in the `production` Kubernetes namespace. Add `k8s_namespace: production` to require both. Beyla checks cached pod metadata at the discovery polling interval. If the pod metadata disappears, the process loses its identity match.

With Kubernetes metadata disabled, Beyla resolves the identity from the target's OpenTelemetry environment, runtime or executable, and available Docker and cloud metadata. For example, a process started with `OTEL_SERVICE_NAME=payment` and `OTEL_RESOURCE_ATTRIBUTES=service.namespace=shop` matches the rule. Beyla reads the OpenTelemetry SDK's `OTEL_CTX` shared-memory mapping once, when the process meets `discovery.min_process_age` (five seconds by default). The selectors can match SDK values already published at that point. They also match the `service.namespace` that Beyla infers for Go and Java services, unless you disable that inference, so a Go service built from the `github.com/acme/orders` module matches `service_namespace: acme`.

You can combine these predicates with the top-level `service_name` and `service_namespace` naming settings. In flat configuration, `OTEL_SERVICE_NAME` on Beyla sets the global name.

In a v2 configuration, the corresponding rule uses lists of globs under `match.process`. Global naming settings use the `service.name` and `service.namespace` resource attributes. When converting a flat file, `beyla config migrate --allow-partial` reports these two globals for manual migration.

```yaml
file_format: "1.0"
extensions:
  obi:
    version: "2.0"
    capture:
      policy:
        default_action: exclude
        match_order: first_match_wins
      rules:
        - action: include
          match:
            process:
              service_name_glob: [payment]
              service_namespace_glob: [shop]
```

Beyla evaluates predicates before applying a matching rule's `name` or `namespace` override. When metadata changes, Beyla re-evaluates the running process. It can begin or end instrumentation, or change per-rule settings such as exports and routes. Workers follow the existing parent-selection behavior.

Beyla retries missing Docker metadata for container processes on each discovery poll and caches the first successful lookup. After `docker rename`, selection continues to use the cached container name. Cloud inventory updates can change the selected name or restore the fallback when a cloud name disappears.

With `instrument_all_local: true`, an identity exclusion can remove a directly selected socket service and admit it again when its identity changes. Workers can still inherit selection from an eligible parent.

With these predicates enabled, Beyla inspects candidate processes before attachment. It batches identity changes at the discovery polling interval and refreshes the host's selection rules when membership changes. If Linux reuses a PID between updates, the replacement can briefly match the previous process's rule.

### Open ports

Selects the process to instrument by the port it has open (listens to). This property accepts a comma-separated list of ports, for example `80`, and port ranges, for example `8000-8999`. If the executable matches only one of the ports in the list, Beyla considers it a match.

For example, specifying the following property:

```yaml
discovery:
  instrument:
    - open_ports: 80,443,8000-8999
```

Beyla selects any executable that opens port 80, 443, or any of the ports between 8000 and 8999 included.

If you specify other selectors in the same `instrument` entry, the processes must match all the selector properties.

If an executable opens multiple ports, you only need to specify one of those ports for Beyla to instrument all the HTTP/S and GRPC requests on all application ports. Currently, you can't restrict the instrumentation only to the methods exposed through a specific port.

### Executable path

Selects the processes to instrument by their executable name path. This property accepts a glob to match against the full executable command line, including the directory where the executable resides on the file system.

Beyla tries to instrument all the processes with an executable path matching this property. For example, setting `exe_path: *` makes Beyla try to instrument all the executables in the host.

If you specify other selectors in the same `instrument` entry, the processes must match all the selector properties.

### Containers only

Selects processes to instrument which are running in an OCI container. To perform this check, Beyla inspects the process network namespace and matches it against its own network namespace. If Beyla doesn't have enough permissions to perform the network namespace inspection, it ignores this option.

If you specify other selectors in the same `instrument` entry, the processes must match all the selector properties.

### Container name

This selector property limits the instrumentation to the applications running in OCI containers (such as Docker) with a name matching the provided glob pattern.

For example:

```yaml
discovery:
  instrument:
    - container_name: "*testserver*"
    - container_name: "my-app-*"
```

This example discovers all processes running in containers whose names contain `testserver` or start with `my-app-`.

If you specify other selectors in the same `instrument` entry, the processes must match all the selector properties.

### K8s namespace

This selector property limits the instrumentation to the applications running in the Kubernetes Namespaces with a name matching the provided glob.

If you specify other selectors in the same `instrument` entry, the processes must match all the selector properties.

### K8s Pod name

This selector property limits the instrumentation to the applications running in the Kubernetes Pods with a name matching the provided glob.

If you specify other selectors in the same `instrument` entry, the processes must match all the selector properties.

### K8s deployment name

This selector property limits the instrumentation to the applications running in the Kubernetes Deployments with a name matching the provided glob.

If you specify other selectors in the same `instrument` entry, the processes must match all the selector properties.

### K8s replicaset name

This selector property limits the instrumentation to the applications running in the Kubernetes ReplicaSets with a name matching the provided glob.

If you specify other selectors in the same `instrument` entry, the processes must match all the selector properties.

### K8s statefulset name

This selector property limits the instrumentation to the applications running in the Kubernetes StatefulSets with a name matching the provided glob.

If you specify other selectors in the same `instrument` entry, the processes must match all the selector properties.

### K8s daemonset name

This selector property limits the instrumentation to the applications running in the Kubernetes DaemonSet with a name matching the provided glob.

If you specify other selectors in the same `instrument` entry, the processes must match all the selector properties.

### K8s owner name

This selector property limits the instrumentation to the applications running in the Pods owned by a `Deployment`, `ReplicaSet`, `DaemonSet`, or `StatefulSet` with a name matching the provided glob.

If you specify other selectors in the same `instrument` entry, the processes must match all the selector properties.

### K8s Pod labels

This selector property limits the instrumentation to the applications running in the Pods with labels matching the provided value as glob.

If you specify other selectors in the same `instrument` entry, the processes must match all the selector properties.

For example:

```yaml
discovery:
  instrument:
    - k8s_namespace: frontend
      k8s_pod_labels:
        instrument: beyla
```

The preceding example discovers all Pods in the `frontend` namespace that have a label `instrument` with a value that matches the glob `beyla`.

### K8s Pod annotations

This selector property limits the instrumentation to the applications running in the Pods with annotations matching the provided value as glob.

If you specify other selectors in the same `instrument` entry, the processes must match all the selector properties.

For example:

```yaml
discovery:
  instrument:
    - k8s_namespace: backend
      k8s_pod_annotations:
        beyla.instrument: "true"
```

The preceding example discovers all Pods in the `backend` namespace that have an annotation `beyla.instrument` with a value that matches the glob `true`.

### Exports

Controls which telemetry signals Beyla exports for the matching service. This property enables per-service feature enablement, allowing you to selectively enable specific observability capabilities for different services within a single Beyla instance.

The `exports` property accepts a list containing `metrics`, `traces`, or both. An empty list `[]` disables export for the service. If not specified, Beyla exports all configured telemetry signals.

For example:

```yaml
discovery:
  instrument:
    - k8s_deployment_name: "*"
      exports: [metrics]
    - k8s_deployment_name: backend
      exports: [traces]
    - k8s_deployment_name: worker
      exports: []
```

This example configures Beyla to export only metrics for all services. For the specific case of `backend`, only traces are enabled, and for `worker`, everything is disabled. The order of defined instrument selectors matters, as later entries can override earlier export rules.

For an export signal to function, you must configure the corresponding exporter in Beyla. For example, specifying `traces` in the `exports` list requires configuring the OTLP traces exporter via `otel_traces_export`. Specifying `metrics` requires configuring at least one metrics exporter, such as `prometheus_export` or `otel_metrics_export`. If you specify an export signal without configuring the corresponding exporter, Beyla ignores that signal.

### Metrics export features

Additionally to configuring custom export modes per discovery instrumentation criteria, Beyla allows you to override the global metrics export features
for each discovery criteria by adding `metrics > features` as a property to individual `discovery > instrument` entries.

Accepted values for `features` are: `application`, `application_red`, `application_sizes`, `application_span`, `application_span_otel`, `application_host`, `application_service_graph`, `application_service_graph_connection_info`, `application_process`, `application_runtime`, `network`, `network_flow_packets`, `network_inter_zone`, `stats`, `stats_tcp_successful_connections`, `stats_tcp_failed_connections`, `stats_tcp_io`, `stats_tcp_retransmits`, and `stats_tcp_rtt`. Refer to [metrics export features](../export-data/#metrics-export-features) for a description of each group.

For example:

```yaml
metrics:
  features: ['application_service_graph']
discovery:
  instrument:
    - open_ports: 3030,3040
      metrics:
        features:
          - 'application'
          - 'application_span'
          - 'application_service_graph'
    - name: pyserver
      open_ports: 7773
      metrics:
        features:
          - 'application'
    - name: apache
      open_ports: 8080
    - name: nginx
      open_ports: 8085
    - name: tomcat
      open_ports: 8090
```

This example configures Beyla to only export application service graph metrics by default, but it later overrides specific discovery criteria with different set of exported metrics.
The outcome of the configuration is as follows:

- The `apache`, `nginx`, and `tomcat` service instances only export
  `application_service_graph` metrics (as defined in the top-level
  `metrics > features` configuration).

- The `pyserver` service only exports the `application` group of metrics.

- Services listening on ports 3030 or 3040 export the `application`,
  `application_span`, and `application_service_graph` metric groups.

### Custom trace sampler

By using the `sampler` property for an `instrument` definition criteria, you can define individual trace sampling strategy for each `instrument` criteria. This option overrides the default specified trace sampling configuration if it is defined for all instrumented services. For more details on configuring sampling, refer to the [sample traces](../sample-traces/) documentation section.

For example:

```yaml
discovery:
  instrument:
    - k8s_deployment_name: backend
      sampler:
        name: "traceidratio"
        arg: "0.1"      
    - k8s_deployment_name: worker
otel_traces_export:
  sampler:
    name: "traceidratio"
    arg: "0.5"      
```

This example configures a global trace sampling configuration with the `traceidratio` sampling option of 50%, for all instrumented services. However, for the deployment name `backend`, this discovery criteria defines an override that uses the same `traceidratio` sampling option, but samples only 10% of the traces.

### Custom route matching rules

By using the `routes` property for an `instrument` definition criteria, you can define individual incoming and outgoing route matching rules for each `instrument` criteria. This option appends to the default specified route matching patterns if it is defined for all instrumented services. For more details on configuring route matching patterns, refer to the [routes decorator](../routes-decorator/) documentation section.

Unlike the default `routes` pattern matching configuration option, the `instrument` definition criteria routes option has separate section for defining route matching rules for `incoming` and `outgoing` requests. This allows for precise control of your HTTP route cardinality.

For example:

```yaml
discovery:
  instrument:
    - k8s_deployment_name: backend
      routes:
        incoming: ["/api/users/{user_id}", "/api/customers/{customer_id}"]
        outgoing: ["/*"]  
    - k8s_deployment_name: frontend
routes:
  patterns:
    - /user/{id}
```

In the example above, we have global route matching pattern definition for the HTTP route `/user/{id}`. However, the service `backend` has additional route matchers for incoming calls to `/api/users/{user_id}` and `/api/customers/{customer_id}`, and an additional outgoing request pattern for `/*`. If the `backend` service was making high-cardinality outgoing calls that we didn't want to store in out metrics database, by specifying a catch all outgoing pattern of `/*`, we can selectively remove the problematic cardinality source without impacting all other services.

## Survey mode

In survey mode, Beyla only performs service discovery and detects the programming language of each service, but doesn't instrument any discovered services.

Beyla writes the discovered information from survey mode to a metric called `survey_info`, which includes the attributes of the `target_info` metric and a `survey_state` attribute. The Prometheus exporter creates this metric based on the OpenTelemetry metric resource attributes. You can use survey mode to build external automated instrumentation solutions. For example, you can use the `survey_info` metric to list available instrumentation targets and choose which ones to instrument.

Configure the `survey` section exactly like the `instrument` section. For more details, see the [discovery services section](#discovery-services) of this document.

### Retain survey information after an instance leaves discovery

Prometheus and OTLP report `survey_info` with value `1` and
`survey_state="present"` while at least one process is observed for the
service instance. Set `discovery.survey_retention` to keep the last observed
attributes with `survey_state="recently_absent"` after its last process leaves
survey discovery. This can happen when a process exits or replaces its
executable and no longer matches the survey selection. The series expires after
the configured duration. A process observed again for the same instance
restores `present` immediately.

```yaml
discovery:
  survey:
    - exe_path: "/opt/worker"
  survey_retention: 5m
```

The equivalent environment variable is `BEYLA_DISCOVERY_SURVEY_RETENTION`.
The default is `0s`, which removes the series immediately after its last process
leaves survey discovery. The duration is independent of exporter metric TTLs.
Each exporter retains the three most recently absent instances per service name
and namespace, up to 10,000 absent instances total. When a limit is reached, the
oldest absence within that limit is evicted first.

In Kubernetes, a container restart within the same pod can restore `present`
for the same instance. A pod created with the same name and a new pod UID has
its own lifecycle. The state reflects observed processes. Containers whose
processes were never observed have no survey series. Outside Kubernetes, the
default instance ID includes the PID, so a restart with a new PID can appear as
a new instance alongside the retained old instance. An absence that starts and
ends between scrapes or exports can go unobserved.

### Survey only applications with sockets

Set `socket_apps.enabled: true` on a `discovery.survey` entry to hold back matching
survey candidates until Beyla observes socket activity. It defaults to `false` per
entry and it doesn't affect instrumentation selection, including when instrumentation
and survey are enabled together.

```yaml
discovery:
  survey:
    - exe_path: "*"
      socket_apps:
        enabled: true
    - exe_path: "/opt/batch/*"
```

Criteria within an entry are combined with AND, while entries are combined with OR.
In this example, processes under `/opt/batch/` qualify without socket activity, while
all other processes must use sockets. You can also use `socket_apps.enabled: true` alone
in an entry to select any process with socket activity. The socket watcher starts
only if at least one survey entry enables it.

A Beyla-specific eBPF watcher observes `connect`, `listen`, and `accept` attempts on valid
sockets, including failed or non-blocking connections and Unix sockets. A listening
port isn't required, meaning, client-only applications qualify too. At startup, a kernel
task/file iterator also records processes already holding sockets, including
inherited listeners and established keepalive connections across network namespaces.

Previously held candidates are promoted automatically to `survey_info`.
After being admitted, a process stays admitted until it exits, even if it closes
all sockets. PID reuse doesn't inherit admission.

#### Exclude root-owned services

Set `socket_apps.non_root: true` to additionally exclude processes running as
root (real UID 0), unless they listen on a privileged port below 1024. This is
useful for surveying user-deployed application services while skipping the
system daemons commonly found on a host, such as SSH or cron. System services
that legitimately serve privileged ports, for example a web server on port 443,
are still reported.

```yaml
discovery:
  survey:
    - exe_path: "*"
      socket_apps:
        enabled: true
        non_root: true
```

`non_root` requires `enabled: true` on the same entry and has no effect on its
own. The eBPF socket watcher records the ports a process listens on, so the
privileged-port check doesn't add per-process overhead. A root process that
starts listening on a privileged port later is promoted at that point.

Survey entries remain alternatives: a root process can qualify through another
matching entry without `non_root`, and an entry with socket filtering disabled
can admit it without socket activity.

## Exclude services from instrumentation

The `exclude_instrument` section lets you specify selection criteria for excluding services from being instrumented. It follows the same definition format as described in the [discovery services](#discovery-services) section of this document.

This option helps you avoid instrumenting services typically found in observability environments. For example, use this option to exclude instrumenting Prometheus.

The following example excludes any process whose executable name ends with `prometheus` from instrumentation:

```yaml
discovery:
  exclude_instrument:
    - exe_path: "*prometheus"
```

In Kubernetes, you can also exclude Prometheus by Pod metadata. For example, exclude every Pod in the `monitoring` namespace whose name starts with `prometheus-`:

```yaml
discovery:
  exclude_instrument:
    - k8s_namespace: monitoring
      k8s_pod_name: "prometheus-*"
```

`exclude_instrument` entries combine with the [default exclusions](#default-exclude-services-from-instrumentation), so you don't need to repeat them.

## Default exclude services from instrumentation

The `default_exclude_instrument` section disables instrumentation of Beyla itself (self-instrumentation), as well as Grafana Alloy and the OpenTelemetry Collector.
It also disables instrumentation of various Kubernetes system namespaces to reduce the overall cost of metric generation. The following section contains all excluded
components:

- Excluded services by `exe_path`: `*beyla`, `*alloy`, `*ebpf-instrument`, `*obi`, `*otelcol`, `*otelcol-contrib`, `*otelcol-contrib[!/]*`.
- Excluded services by `k8s_namespace`: `kube-system`, `kube-node-lease`, `local-path-storage`, `grafana-alloy`, `cert-manager`, `monitoring`,
  `gke-connect`, `gke-gmp-system`, `gke-managed-cim`, `gke-managed-filestorecsi`, `gke-managed-metrics-server`, `gke-managed-system`, `gke-system`, `gke-managed-volumepopulator`,
  `gatekeeper-system`.

Change this option to allow Beyla to instrument itself or some of the other excluded components.

Note: to enable such self-instrumentation, you still need to include them in the `instrument` section, or these components need to be
a part of an encompassing inclusion criteria.

## Change the discovery criteria without restarting

When Beyla starts with application instrumentation and a configuration file, through `-config` or `BEYLA_CONFIG_PATH`, it reads the file every second and applies compatible discovery and trace sampling changes without restarting.
Beyla also detects files replaced by editors and Kubernetes ConfigMap updates. In containers, mount the directory that contains the file, so Beyla sees the replaced files.
A change applies once two consecutive reads return the same contents, so Beyla doesn't apply a file in the middle of a write.

You can change the following settings at runtime:

- The `instrument`, `exclude_instrument`, and `default_exclude_instrument` sections of `discovery`, and their deprecated `services`, `exclude_services`, and `default_exclude_services` equivalents.
- The deprecated `open_port`, `executable_name`, and `target_pids` settings.
- The global trace sampler in `otel_traces_export.sampler` and the `sampler` on an individual instrumented service definition. You can change the sampler kind or ratio. Removing a service override restores the last matching rule with a sampler, or the global sampler if none applies.

Beyla re-evaluates running processes when discovery changes. It applies the new sampler to processes that stay selected and to processes it instruments later.

With `discovery.instrument_all_local`, you can change the global trace sampler while Beyla continues discovering local processes. This also works before the first process is selected. Changing local discovery exclusions requires a restart.

Beyla logs an error that names the changed settings, and keeps running the previous configuration, when an edit:

- Changes any other setting, including exporters, `survey`, and `instrument_all_local`.
- Supplies an invalid global or per-service sampler ratio. On reload, ratios must be finite numbers between 0 and 1, inclusive.
- Changes the name, namespace, routes, exports, or metric features of an existing definition, or changes those settings for an already selected process.
- Adds a definition that requires metric features that weren't enabled at startup.

A later compatible edit still applies. Beyla logs `discovery and trace sampling configuration refreshed` after each applied edit.

Beyla starts the file watcher when application instrumentation is enabled at startup. Survey-only deployments require a restart to enable application instrumentation.

## Skip go specific tracers

The `skip_go_specific_tracers` option disables the detection of Go specifics when the **ebpf** tracer inspects executables to be instrumented. The tracer falls back to using generic instrumentation, which is generally less efficient.
This option should only be used for Go services built with Go versions older than 1.17.

## Exclude otel instrumented services

The `exclude_otel_instrumented_services` option disables Beyla instrumentation of services already instrumented with OpenTelemetry. Since Beyla is often deployed to monitor all services in a Kubernetes cluster, monitoring already instrumented services can lead to duplicate telemetry data, unless you carefully craft the instrumentation selection (or exclusion) criteria. To avoid unnecessary configuration overhead, Beyla monitors for OpenTelemetry SDK calls to publish metrics and traces, and automatically turns off instrumentation of services that publish their own telemetry data. Turn this option off if your application-generated telemetry data doesn't conflict with the Beyla generated metrics and traces.

## Override service name and namespace

If you export instrumentation data via OpenTelemetry or Prometheus, Beyla follows the [service name conventions from the OpenTelemetry operator](https://github.com/open-telemetry/opentelemetry-operator/blob/main/README.md#how-resource-attributes-are-calculated-from-the-pods-metadata) to improve interoperability with other instrumentation solutions.

Beyla uses the following criteria in this order to automatically set the service name and namespace:

1. Resource attributes set via `OTEL_RESOURCE_ATTRIBUTES` and `OTEL_SERVICE_NAME` environment variables of the instrumented process or container.
2. In Kubernetes, resource attributes set via the following Pod annotations:
   - `resource.opentelemetry.io/service.name`
   - `resource.opentelemetry.io/service.namespace`
3. In Kubernetes, resource attributes set via the following Pod labels:
   - `app.kubernetes.io/name` sets the service name
   - `app.kubernetes.io/part-of` sets the service namespace
4. In Kubernetes, resource attributes calculated from the Pod owner's metadata, in the following order (according to their availability):
   - `k8s.deployment.name`
   - `k8s.replicaset.name`
   - `k8s.statefulset.name`
   - `k8s.daemonset.name`
   - `k8s.cronjob.name`
   - `k8s.job.name`
   - `k8s.pod.name`
   - `k8s.container.name`
5. The executable name of the instrumented process.

By default, Beyla infers a missing `service.namespace` for Go services from
the main Go module path. With configuration format v1, set
`BEYLA_DISCOVERY_INFER_SERVICE_NAMESPACE=false` or use the following YAML to
disable inference.

```yaml
discovery:
  infer_service_namespace: false
```

With configuration format v2, set `extensions.obi.capture.runtimes.go.infer_service_namespace`
to `false`.

By default, Beyla also infers a missing `service.namespace` for Java services.
With configuration format v1, set
`BEYLA_DISCOVERY_INFER_JAVA_SERVICE_NAMESPACE=false` or use the following YAML
to disable inference.

```yaml
discovery:
  infer_java_service_namespace: false
```

Beyla uses the first of these sources that yields a value:

1. `spring.application.group`, read from the same sources as `spring.application.name`: program arguments, system properties, the `SPRING_APPLICATION_GROUP` environment variable, and Spring configuration files.
2. `build.group` in Spring Boot's `META-INF/build-info.properties`.
3. The `groupId` in the launch JAR's `META-INF/maven/<groupId>/<artifactId>/pom.properties`, taken from the entry whose `artifactId` names the JAR file.
4. The package of the main class: the manifest `Start-Class` or `Main-Class`, or the class named on the command line. Launcher and application server packages are ignored.

Sources 2 to 4 yield the organization of the reverse-domain name, for example
`com.acme.orders` yields `acme`. Explicit and Kubernetes namespaces take
precedence.

With configuration format v2, set `extensions.obi.capture.runtimes.java.infer_service_namespace`
to `false`.

You can override the Kubernetes labels from the previous bullet 3 via configuration.

In YAML:

```yaml
attributes:
  kubernetes:
    resource_labels:
      service.name:
        # gets service name from the first existing Pod label
        - override-svc-name
        - app.kubernetes.io/name
      service.namespace:
        # gets service namespace from the first existing Pod label
        - override-svc-ns
        - app.kubernetes.io/part-of
```

They accept a comma-separated list of annotation and label names.

## Minimum process age

The `min_process_age` (environment variable `BEYLA_MIN_PROCESS_AGE`) option sets a requirement for a process to be alive for at least certain amount of time before it is considered for instrumentation. The default value is `"5s"` (five seconds). This option is a performance optimization related to cost of processing discovered binaries based on the chosen discovery criteria. It avoids instrumenting periodic short lived processes.

## Route harvesting

Since Beyla instruments at the protocol level, for HTTP requests we see the actual URL path, while the OpenTelemetry specification requires that we provide a low-cardinality URL route. Beyla has purpose built route detector, which uses heuristics and cardinality reduction logic to automatically determine the low-cardinality route from the protocol provided URL path (for more information on this refer to [Routes Decorator](../routes-decorator/)). However, for certain programming languages, Beyla can process the application symbols and extract the actual routes set in the application.

Route harvesting supports `java`, `nodejs`, `go`, `dotnet`, `python`, `php`, and `ruby`. An empty disabled list enables all eligible harvesters.

YAML section: `discovery`

| YAML option<p>Environment variable</p> | Description | Type | Default |
| --- | --- | --- | --- |
| `route_harvester_timeout`<p>`BEYLA_ROUTE_HARVESTER_TIMEOUT`</p> | Maximum time allowed for route harvesting. Must be greater than `0`. | Duration | `10s` |
| `disabled_route_harvesters` | Languages to skip: `java`, `nodejs`, `go`, `dotnet`, `python`, `php`, or `ruby`. | list of strings | `[]` |
| `route_harvester_advanced.java_harvest_delay`<p>`BEYLA_JAVA_ROUTE_HARVEST_DELAY`</p> | Minimum Java process age before harvesting routes, allowing the application to initialize. | Duration | `5s` |

The additional harvesters read application files accessible through the target process:

| Language | Route sources | Prerequisites |
| --- | --- | --- |
| `dotnet` | ASP.NET controller attributes and minimal API route registrations | Readable managed entry assembly with route metadata or IL |
| `python` | Flask, Django, and FastAPI declarations | Readable application Python source files |
| `php` | `Laravel`, `Symfony`, and `Slim` declarations | Readable project source and configuration files |
| `ruby` | Rails route declarations | Readable application route files |

Harvested routes supplement route detection in Beyla. Dynamically constructed routes might not be recoverable from static files.

For example, disable the Python and Ruby harvesters and give Java more time to initialize:

```yaml
discovery:
  disabled_route_harvesters: ["python", "ruby"]
  route_harvester_timeout: 15s
  route_harvester_advanced:
    java_harvest_delay: 30s
```
