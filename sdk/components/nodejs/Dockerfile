# Fetch the operator's Node.js package.json and merge in beyla-specific dependencies
FROM docker.io/library/alpine:3.25.0@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc AS prepare-nodejs-deps
WORKDIR /build
# Keep security updates in the pinned Alpine base's package set.
# hadolint ignore=DL3018
RUN apk add --no-cache curl jq
COPY components/opentelemetry-operator/version.txt .
COPY components/nodejs/package.extra.json .
RUN OPERATOR_VERSION=$(cat version.txt) && \
    curl -sSfL "https://raw.githubusercontent.com/open-telemetry/opentelemetry-operator/v${OPERATOR_VERSION}/autoinstrumentation/nodejs/package.json" -o package-operator.json && \
    jq -s '.[0] + {dependencies: (.[0].dependencies + .[1].dependencies)}' \
        package-operator.json package.extra.json > package.json

# Build the Node.js artifacts
FROM docker.io/library/node:26@sha256:7cac8c49096be811e6fd4b965ace0998580f863837b09ad882cc236c461ac48a AS build-nodejs-sdk

WORKDIR /operator-build
COPY --from=prepare-nodejs-deps /build/package.json .
COPY components/nodejs/tsconfig.json .

RUN npm install
COPY components/nodejs/*.js .
# Resolve the package export instead of relying on its internal build/src or dist layout.
# Keep the resolved entrypoint and its sibling bundles together because the
# injector wrapper patches the same utils module used by auto-instrumentation.
RUN NODE_REGISTER_FILE="$(node -p "require.resolve('@opentelemetry/auto-instrumentations-node/register')")" && \
    NODE_REGISTER_DIR="$(dirname "${NODE_REGISTER_FILE}")" && \
    mkdir -p nodejs-runtime && \
    cp -R "${NODE_REGISTER_DIR}/." nodejs-runtime/ && \
    cp "${NODE_REGISTER_FILE}" nodejs-runtime/otel-register.js && \
    cp ./*.js nodejs-runtime/
RUN ls -al -- *

# Export stage: the runtime files and node_modules, as laid out under
# /dist/agents/node.js in the instrumentation image.
FROM scratch AS dist
COPY --from=build-nodejs-sdk /operator-build/nodejs-runtime/ /
COPY --from=build-nodejs-sdk /operator-build/node_modules /node_modules
