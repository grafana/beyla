# "sdk" is the SDK artifact directory (sdk/build/beyla-sdk/<arch>/dist) and
# "configuration" the grafana-opentelemetry package directory, both named build
# contexts, not build stages.
# hadolint global ignore=DL3022,DL3029
FROM --platform=$BUILDPLATFORM docker.io/library/alpine:3.25.0@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc AS payload
SHELL ["/bin/ash", "-o", "pipefail", "-c"]
# hadolint ignore=DL3018
RUN apk add --no-cache curl unzip
ARG SDK_ARCH
ARG REVISION
ARG ALLOY_VERSION
WORKDIR /payload
COPY --from=sdk /injector/libotelinject.so injector/
COPY --from=sdk /agents/jvm/opentelemetry-javaagent.jar agents/java/
COPY --from=sdk /agents/node.js agents/nodejs/
COPY --from=sdk /agents/python/glibc agents/python/glibc/
COPY --from=sdk /agents/ruby/glibc agents/ruby/glibc/
COPY --from=sdk /agents/dotnet/glibc agents/dotnet/glibc/
COPY --from=configuration env.conf config.alloy etc/grafana-opentelemetry/
COPY --from=configuration grafana-opentelemetry.conf etc/opentelemetry/injector/conf.d/
COPY --from=sdk /versions /versions
WORKDIR /alloy
RUN release="https://github.com/grafana/alloy/releases/download/v${ALLOY_VERSION}" && \
    curl -sSfLO "${release}/alloy-linux-${SDK_ARCH}.zip" && \
    curl -sSfLO "${release}/SHA256SUMS" && \
    grep " alloy-linux-${SDK_ARCH}.zip$" SHA256SUMS | sha256sum -c - && \
    unzip -q "alloy-linux-${SDK_ARCH}.zip" && \
    mkdir -p /payload/alloy && \
    install -m 0755 "alloy-linux-${SDK_ARCH}" /payload/alloy/alloy
WORKDIR /payload
RUN chmod 0755 injector/libotelinject.so && \
    mkdir -p /output && \
    tar -cf - . | gzip -n > /output/payload.tar.gz && \
    id="${REVISION}-$(sha256sum /output/payload.tar.gz | cut -c1-12)" && \
    printf '{"revision":"%s","id":"%s","architecture":"%s","components":{"alloy":"%s","java":"%s","nodejs":"%s","python":"%s","ruby":"%s","dotnet":"%s","injector":"%s"}}\n' \
      "${REVISION}" "${id}" "${SDK_ARCH}" "${ALLOY_VERSION}" \
      "$(cat /versions/java)" "$(cat /versions/nodejs)" "$(cat /versions/python)" \
      "$(cat /versions/ruby)" "$(cat /versions/dotnet)" "$(cat /versions/injector)" \
      > /output/release.json

FROM --platform=$BUILDPLATFORM docker.io/library/golang:1.27.4-alpine3.23@sha256:f70850ef6ce341e8b6427f677049145d63c0b7ce002d4d7e3d464828b1b96dcd AS build
ARG SDK_ARCH
WORKDIR /source
COPY go.mod main.go ./
COPY internal internal
COPY --from=payload /output/payload.tar.gz /output/release.json ./
RUN go vet ./... && go test ./...
RUN CGO_ENABLED=0 GOOS=linux GOARCH="${SDK_ARCH}" go build -trimpath -ldflags='-s -w' \
    -o /output/grafana-opentelemetry-installer .

FROM scratch AS installer
COPY --from=build /output/grafana-opentelemetry-installer /
