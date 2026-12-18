# Fetch the operator's Python requirements and append beyla-specific additions
FROM docker.io/library/alpine:3.25.0@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc AS prepare-python-deps
WORKDIR /build
# Keep packages current with security updates from the pinned Alpine base.
# hadolint ignore=DL3018
RUN apk add --no-cache curl
COPY components/opentelemetry-operator/version.txt .
COPY components/python/requirements.extra.txt .
RUN OPERATOR_VERSION=$(cat version.txt) && \
    curl -sSfL "https://raw.githubusercontent.com/open-telemetry/opentelemetry-operator/v${OPERATOR_VERSION}/autoinstrumentation/python/requirements.txt" -o requirements.txt && \
    cat requirements.extra.txt >> requirements.txt

# Get the Python SDK for glibc
FROM docker.io/library/python:3.15.2-trixie@sha256:9cc0e46d7d90c646f7bf5083c955ca4d7f844ce747aee9fa1784f9d99b8881b4 AS build-python-glibc
WORKDIR /operator-build
COPY --from=prepare-python-deps /build/requirements.txt .
COPY components/python/build_dep_tree.sh .
COPY components/python/deps_analyser.py .
ENV PIP_DISABLE_PIP_VERSION_CHECK=1
# Avoid retaining pip's download cache in this build layer.
RUN pip install --no-cache-dir --root-user-action ignore --target . -r requirements.txt
# Keep dependency-tree generation in its own layer so the expensive install
# above remains cached when the helper script changes.
# hadolint ignore=DL3059
RUN ./build_dep_tree.sh
# Keep analysis cached separately from dependency-tree generation.
# hadolint ignore=DL3059
RUN python ./deps_analyser.py
# Remove build-only helpers in a separate layer after they have been used.
# hadolint ignore=DL3059
RUN rm -rf build_dep_tree.sh deps_analyser.py dependency-tree.txt .dep_tree_env
COPY components/python/sitecustomize.py .
COPY components/python/_beyla_otel ./_beyla_otel

# Get the Python SDK for musl
FROM docker.io/library/python:3.15.2-alpine3.23@sha256:32f06114a111c2467804d06194c5584f16804a78cfaf427fb1fcbb0b3391d0f1 AS build-python-musl
WORKDIR /operator-build
COPY --from=prepare-python-deps /build/requirements.txt .
COPY components/python/build_dep_tree.sh .
COPY components/python/deps_analyser.py .
ENV PIP_DISABLE_PIP_VERSION_CHECK=1
# Avoid retaining pip's download cache in this build layer.
RUN pip install --no-cache-dir --root-user-action ignore --target . -r requirements.txt
# Keep dependency-tree generation in its own layer so the expensive install
# above remains cached when the helper script changes.
# hadolint ignore=DL3059
RUN ./build_dep_tree.sh
# Keep analysis cached separately from dependency-tree generation.
# hadolint ignore=DL3059
RUN python ./deps_analyser.py
# Remove build-only helpers in a separate layer after they have been used.
# hadolint ignore=DL3059
RUN rm -rf build_dep_tree.sh deps_analyser.py dependency-tree.txt .dep_tree_env
COPY components/python/sitecustomize.py .
COPY components/python/_beyla_otel ./_beyla_otel

# Export stages: the build output is the tree installed at /operator-build.
FROM scratch AS glibc
COPY --from=build-python-glibc /operator-build/ /

FROM scratch AS musl
COPY --from=build-python-musl /operator-build/ /
