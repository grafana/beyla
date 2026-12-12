NFPM_VERSION := v2.49.0

OCI_BIN ?= docker
BUILD_DIR ?= build
BUILD_ROOT := $(BUILD_DIR)/beyla-packaging
REVISION ?= 0

NFPM ?= $(OCI_BIN) run --rm --user $$(id -u):$$(id -g) \
	-v $(CURDIR):$(CURDIR):ro \
	-v $(abspath $(BUILD_ROOT)):$(abspath $(BUILD_ROOT)) \
	-e REVISION -w $(CURDIR) ghcr.io/goreleaser/nfpm:$(NFPM_VERSION)

.PHONY: deb clean

deb:
	mkdir -p $(BUILD_ROOT)
	REVISION=$(REVISION) $(NFPM) package -f nfpm.yaml -p deb -t $(abspath $(BUILD_ROOT))

clean:
	rm -rf -- "$(BUILD_ROOT)"
