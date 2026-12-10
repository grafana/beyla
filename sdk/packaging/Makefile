OCI_BIN ?= docker
BUILD_DIR ?= build
SDK_DIST ?=
SDK_ARCH ?=

# The packages and the installer of all architectures are collected in one
# directory, which holds nothing else. The upstream checkout used for the
# injector is kept beside it.
PACKAGES_ROOT := $(BUILD_DIR)/packages
UPSTREAM_DIR ?= $(BUILD_DIR)/upstream

DEB_PACKAGES := java nodejs python ruby dotnet injector alloy grafana-opentelemetry bundle

.PHONY: deb installer

deb:
	@test -n "$(SDK_DIST)" || { echo "error: SDK_DIST (the SDK artifact directory) is required" >&2; exit 1; }
	@test "$(SDK_ARCH)" = amd64 -o "$(SDK_ARCH)" = arm64 || { echo "error: SDK_ARCH (amd64 or arm64, the architecture of SDK_DIST) is required" >&2; exit 1; }
	for p in $(DEB_PACKAGES); do \
		$(MAKE) -C $$p deb "BUILD_ROOT=$(abspath $(PACKAGES_ROOT))" "UPSTREAM_DIR=$(abspath $(UPSTREAM_DIR))" "INPUTS_DIR=$(abspath $(BUILD_DIR))/bundle-inputs" "SDK_DIST=$(abspath $(SDK_DIST))" SDK_ARCH=$(SDK_ARCH) "OCI_BIN=$(OCI_BIN)" || exit 1; \
	done

installer:
	@test -n "$(SDK_DIST)" || { echo "error: SDK_DIST (the SDK artifact directory) is required" >&2; exit 1; }
	@test "$(SDK_ARCH)" = amd64 -o "$(SDK_ARCH)" = arm64 || { echo "error: SDK_ARCH (amd64 or arm64, the architecture of SDK_DIST) is required" >&2; exit 1; }
	$(MAKE) -C installer installer "BUILD_ROOT=$(abspath $(PACKAGES_ROOT))" "SDK_DIST=$(abspath $(SDK_DIST))" SDK_ARCH=$(SDK_ARCH) "OCI_BIN=$(OCI_BIN)"
