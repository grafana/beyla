# Builds the upstream OpenTelemetry packages from a pinned revision of
# https://github.com/open-telemetry/opentelemetry-packaging, using its own
# builder. Included by the injector Makefile, which must define
# BUILD_ROOT and SDK_ARCH.

UPSTREAM_URL := https://github.com/open-telemetry/opentelemetry-packaging
# The exact upstream commit to build; change it to upgrade.
UPSTREAM_REV := f1b00cb8939227f7c69beeb88f419e4c5aac623b
# "~" sorts before the plain release, so a real upstream 0.0.4 supersedes ours.
UPSTREAM_PKG_VERSION := 0.0.4~grafana1

# Where the upstream source is checked out. Deferred (=) because BUILD_ROOT is
# defined after this file is included.
UPSTREAM_DIR = $(BUILD_ROOT)/upstream

# $(call upstream_deb,<component>) builds one component into $(BUILD_ROOT).
#
# Recipe lines, in order (no comments inside: they would be echoed by make):
#   1. Fail early unless SDK_ARCH is amd64 or arm64.
#   2. Create the checkout directory.
#   3. Make it an empty git repository, unless it already is one.
#   4. Fetch only the pinned commit, with no history, unless it is already
#      present (cat-file -e succeeds if the commit exists locally).
#   5. Check that commit out.
#   6. Run upstream's builder from the checkout. The output path is absolute
#      because the command runs in a different directory.
define upstream_deb
@test "$(SDK_ARCH)" = amd64 -o "$(SDK_ARCH)" = arm64 || { echo "error: SDK_ARCH (amd64 or arm64) is required" >&2; exit 1; }
mkdir -p $(UPSTREAM_DIR)
test -d $(UPSTREAM_DIR)/.git || git init -q $(UPSTREAM_DIR)
git -C $(UPSTREAM_DIR) cat-file -e $(UPSTREAM_REV)^{commit} 2>/dev/null || git -C $(UPSTREAM_DIR) fetch -q --depth 1 $(UPSTREAM_URL) $(UPSTREAM_REV)
git -C $(UPSTREAM_DIR) checkout -q $(UPSTREAM_REV)
cd $(UPSTREAM_DIR) && go run ./cmd/build-packages -version '$(UPSTREAM_PKG_VERSION)' -arch $(SDK_ARCH) -format deb -component $(1) -output $(abspath $(BUILD_ROOT))
endef
