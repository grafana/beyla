include ../upstream.mk

BUILD_DIR ?= build
BUILD_ROOT := $(BUILD_DIR)/beyla-packaging
SDK_ARCH ?=

.PHONY: deb clean

deb:
	$(call upstream_deb,injector)

clean:
	rm -rf -- "$(BUILD_ROOT)"
