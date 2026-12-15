NFPM_VERSION := v2.49.0

OCI_BIN ?= docker
BUILD_DIR ?= build
BUILD_ROOT := $(BUILD_DIR)/beyla-packaging
SDK_DIST ?=
SDK_ARCH ?=
NODEJS_VERSION ?= $(shell cat $(SDK_DIST)/versions/nodejs 2>/dev/null)
REVISION ?= 0

NFPM ?= $(OCI_BIN) run --rm --user $$(id -u):$$(id -g) \
	-v $(CURDIR):$(CURDIR):ro \
	-v $(abspath $(SDK_DIST)):$(abspath $(SDK_DIST)):ro \
	-v $(abspath $(BUILD_ROOT)):$(abspath $(BUILD_ROOT)) \
	-e NODEJS_VERSION -e REVISION -e SDK_ARCH -e SDK_DIST -w $(CURDIR) ghcr.io/goreleaser/nfpm:$(NFPM_VERSION)

NODEJS_REGISTER = $(SDK_DIST)/agents/node.js/register.js

.PHONY: deb clean

deb:
	@test -n "$(NODEJS_VERSION)" || { echo "error: $(SDK_DIST)/versions/nodejs not found; set SDK_DIST to an SDK artifact directory built by make -C sdk nodejs, or set NODEJS_VERSION" >&2; exit 1; }
	@test "$(SDK_ARCH)" = amd64 -o "$(SDK_ARCH)" = arm64 || { echo "error: SDK_ARCH (amd64 or arm64, the architecture of SDK_DIST) is required" >&2; exit 1; }
	@test -f "$(NODEJS_REGISTER)" || { echo "error: $(NODEJS_REGISTER) not found; set SDK_DIST to an SDK artifact directory containing agents/node.js" >&2; exit 1; }
	mkdir -p $(BUILD_ROOT)
	NODEJS_VERSION=$(NODEJS_VERSION) REVISION=$(REVISION) SDK_ARCH=$(SDK_ARCH) SDK_DIST=$(abspath $(SDK_DIST)) \
		$(NFPM) package -f nfpm.yaml -p deb -t $(abspath $(BUILD_ROOT))

clean:
	rm -rf -- "$(BUILD_ROOT)"
