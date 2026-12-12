NFPM_VERSION := v2.49.0

OCI_BIN ?= docker
BUILD_DIR ?= build
BUILD_ROOT := $(BUILD_DIR)/beyla-packaging
SDK_DIST ?=
SDK_ARCH ?=
PYTHON_SDK_VERSION ?= $(shell cat $(SDK_DIST)/versions/python 2>/dev/null)
REVISION ?= 0

NFPM ?= $(OCI_BIN) run --rm --user $$(id -u):$$(id -g) \
	-v $(CURDIR):$(CURDIR):ro \
	-v $(abspath $(SDK_DIST)):$(abspath $(SDK_DIST)):ro \
	-v $(abspath $(BUILD_ROOT)):$(abspath $(BUILD_ROOT)) \
	-e PYTHON_SDK_VERSION -e REVISION -e SDK_ARCH -e SDK_DIST -w $(CURDIR) ghcr.io/goreleaser/nfpm:$(NFPM_VERSION)

PYTHON_DIR = $(SDK_DIST)/agents/python

.PHONY: deb clean

deb:
	@test -n "$(PYTHON_SDK_VERSION)" || { echo "error: $(SDK_DIST)/versions/python not found; set SDK_DIST to an SDK artifact directory built by make -C sdk python, or set PYTHON_SDK_VERSION" >&2; exit 1; }
	@test "$(SDK_ARCH)" = amd64 -o "$(SDK_ARCH)" = arm64 || { echo "error: SDK_ARCH (amd64 or arm64, the architecture of SDK_DIST) is required" >&2; exit 1; }
	@test -d "$(PYTHON_DIR)/glibc" || { echo "error: $(PYTHON_DIR)/glibc is required; set SDK_DIST to an SDK artifact directory containing agents/python" >&2; exit 1; }
	mkdir -p $(BUILD_ROOT)
	PYTHON_SDK_VERSION=$(PYTHON_SDK_VERSION) REVISION=$(REVISION) SDK_ARCH=$(SDK_ARCH) SDK_DIST=$(abspath $(SDK_DIST)) \
		$(NFPM) package -f nfpm.yaml -p deb -t $(abspath $(BUILD_ROOT))

clean:
	rm -rf -- "$(BUILD_ROOT)"
