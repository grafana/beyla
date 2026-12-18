# Generate the embedded agent first with make java-docker-build.
# Development version of the beyla Dockerfile that compiles for coverage
# and allows retrieving coverage files.
# The production-ready minimal image is in the project root's dockerfile.
FROM golang:1.27.4@sha256:6c84d962396dfb090cedb41e7ec9e9f979888641bb159a317a2bcb11c4f99bd5 AS builder

ARG TARGETARCH

ENV GOARCH=$TARGETARCH

WORKDIR /src

# Copy the go manifests and source
COPY .git/ .git/
COPY vendor/ vendor/
COPY cmd/ cmd/
COPY pkg/ pkg/
COPY go.mod go.mod
COPY go.sum go.sum
COPY Makefile Makefile
COPY internal/test/beyla_extensions/components/beyla/beyla_wrapper.sh /beyla_wrapper.sh

RUN test "$(head -c 2 vendor/go.opentelemetry.io/obi/pkg/internal/java/embedded/obi-java-agent.jar)" = PK || \
    { echo "Run make java-docker-build before building the Beyla test image" >&2; exit 1; }
# The Java-agent variant changes the embedded JAR but can reuse other Go packages.
RUN --mount=type=cache,id=beyla-go-build,target=/root/.cache/go-build \
    make compile-for-coverage

# The enrollment tests inspect BPF maps and exercise seccomp fallbacks.
COPY .obi-src/internal/test/integration/components/obi/testtool/ internal/test/obitesttool/
# Beyla exports its internal metrics with the beyla_ prefix instead of obi_.
RUN grep -q '"obi_instrumented_processes"' internal/test/obitesttool/wait_instrumented.go && \
    sed -i 's/"obi_instrumented_processes"/"beyla_instrumented_processes"/' internal/test/obitesttool/wait_instrumented.go
RUN go build -mod=vendor -buildvcs=false -o bin/obitesttool ./internal/test/obitesttool/

# Create final image from minimal + built binary
FROM ubuntu@sha256:678c6550cc43645e08669028bc177f50be4e7c5b8cca677067b1914d4afc7a03

COPY --from=builder /src/bin/beyla /beyla
COPY --from=builder /src/bin/obitesttool /obitesttool
# Wrap the executable in a script that waits for the processes to end
# in order to avoid issues when tearing down the container on kernels 6.14+.
# https://github.com/open-telemetry/opentelemetry-ebpf-instrumentation/issues/781
COPY --from=builder /beyla_wrapper.sh /beyla_wrapper.sh
RUN chmod +x /beyla_wrapper.sh

ENTRYPOINT [ "/beyla_wrapper.sh" ]
