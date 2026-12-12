# Assemble the Kubernetes instrumentation image from prebuilt SDK artifacts.
#
# The "artifacts" named build context is the tree produced by `make -C sdk`
# (sdk/build/beyla-sdk/<arch>/dist). The build fails if any path copied from it is
# missing; this file contains no SDK build logic.
# "artifacts" is a named build context, not a build stage.
# hadolint global ignore=DL3022
FROM docker.io/library/alpine:3.25.0@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc
COPY copy-to-volume.sh /

COPY --from=artifacts /injector/libotelinject.so /injector/otelinject.conf /dist/injector/
COPY --from=artifacts /agents/jvm/opentelemetry-javaagent.jar /dist/agents/jvm/
COPY --from=artifacts /agents/dotnet/glibc /dist/agents/dotnet/glibc
COPY --from=artifacts /agents/dotnet/musl /dist/agents/dotnet/musl
COPY --from=artifacts /agents/node.js /dist/agents/node.js
# Fail if the Node.js artifact lacks its entry point.
COPY --from=artifacts /agents/node.js/register.js /dist/agents/node.js/register.js
COPY --from=artifacts /agents/python/glibc /dist/agents/python/glibc
COPY --from=artifacts /agents/python/musl /dist/agents/python/musl
COPY --from=artifacts /agents/ruby/glibc /dist/agents/ruby/glibc
COPY --from=artifacts /agents/ruby/musl /dist/agents/ruby/musl

WORKDIR /
CMD ["/copy-to-volume.sh"]
