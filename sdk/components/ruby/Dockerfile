FROM docker.io/library/ruby:4.0.10-alpine3.23@sha256:98c61bdf3fb06b4a50271f080052578650ad164b51ca1323aa1dd3ccf5686297 AS prepare-ruby
WORKDIR /source
# Use the latest patched Git package from the pinned Alpine base repository.
# hadolint ignore=DL3018
RUN apk add --no-cache git
COPY components/ruby/upstream-revision.txt .
RUN revision=$(cat upstream-revision.txt) && \
    git init --quiet && \
    git remote add origin https://github.com/open-telemetry/opentelemetry-ruby-instrumentation.git && \
    git fetch --quiet --depth 1 origin "${revision}" && \
    test "$(git rev-parse FETCH_HEAD)" = "${revision}" && \
    git checkout --quiet --detach FETCH_HEAD && \
    gem build opentelemetry-auto-instrumentation.gemspec --output /opentelemetry-auto-instrumentation.gem

FROM docker.io/library/ruby:4.0.10-slim-bookworm@sha256:5ac6b9f959a3356af5fc4f6a80a30106d99fd51785633f8a365be73cbe84e199 AS build-ruby-glibc
WORKDIR /
# Track current Debian security revisions rather than pinning package versions
# that can disappear from the archive.
# hadolint ignore=DL3008
RUN apt-get update && \
    apt-get install -y --no-install-recommends build-essential && \
    rm -rf /var/lib/apt/lists/*
COPY --from=prepare-ruby /opentelemetry-auto-instrumentation.gem /tmp/
COPY components/ruby/Gemfile.lock components/ruby/locked_gems.rb components/ruby/upstream-revision.txt /tmp/
# Gem versions come from the committed lockfile and locked_gems.rb; xargs keeps
# each name/version pair as a separate argument to gem install.
RUN ruby /tmp/locked_gems.rb /tmp/Gemfile.lock > /tmp/locked-gems.txt && \
    xargs -r gem install --install-dir /operator-build --no-document --ignore-dependencies /tmp/opentelemetry-auto-instrumentation.gem < /tmp/locked-gems.txt && \
    rm /tmp/locked-gems.txt
COPY components/ruby/opentelemetry-auto-instrumentation.rb /operator-build/
COPY components/ruby/beyla /operator-build/beyla
COPY components/ruby/verify_bundle.rb components/ruby/dependency_requirements_generator.rb /tmp/
RUN ruby /tmp/verify_bundle.rb /operator-build /tmp/Gemfile.lock /tmp/upstream-revision.txt

FROM docker.io/library/ruby:4.0.10-alpine3.23@sha256:98c61bdf3fb06b4a50271f080052578650ad164b51ca1323aa1dd3ccf5686297 AS build-ruby-musl
# Keep Alpine security updates current rather than pinning ephemeral versions.
# hadolint ignore=DL3018
RUN apk add --no-cache build-base
COPY --from=prepare-ruby /opentelemetry-auto-instrumentation.gem /tmp/
COPY components/ruby/Gemfile.lock components/ruby/locked_gems.rb components/ruby/upstream-revision.txt /tmp/
# Gem versions come from the committed lockfile and locked_gems.rb; xargs keeps
# each name/version pair as a separate argument to gem install.
RUN ruby /tmp/locked_gems.rb /tmp/Gemfile.lock > /tmp/locked-gems.txt && \
    xargs -r gem install --install-dir /operator-build --no-document --ignore-dependencies /tmp/opentelemetry-auto-instrumentation.gem < /tmp/locked-gems.txt && \
    rm /tmp/locked-gems.txt
COPY components/ruby/opentelemetry-auto-instrumentation.rb /operator-build/
COPY components/ruby/beyla /operator-build/beyla
COPY components/ruby/verify_bundle.rb components/ruby/dependency_requirements_generator.rb /tmp/
RUN ruby /tmp/verify_bundle.rb /operator-build /tmp/Gemfile.lock /tmp/upstream-revision.txt

# Export stages: the build output is the tree installed at /operator-build.
FROM scratch AS glibc
COPY --from=build-ruby-glibc /operator-build/ /

FROM scratch AS musl
COPY --from=build-ruby-musl /operator-build/ /
