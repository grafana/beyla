OCI_BIN ?= docker
BUILD_DIR ?= build
BUILD_ROOT := $(BUILD_DIR)/beyla-packaging
SDK_DIST ?=
SDK_ARCH ?=
REVISION ?= 0
ALLOY_VERSION ?= $(shell cat ../alloy/version.txt)

SDK_FILES := injector/libotelinject.so agents/jvm/opentelemetry-javaagent.jar agents/node.js \
	agents/python/glibc agents/ruby/glibc agents/dotnet/glibc \
	versions/injector versions/java versions/nodejs versions/python versions/ruby versions/dotnet

.PHONY: installer test test-systemd clean

installer:
	@test "$(SDK_ARCH)" = amd64 -o "$(SDK_ARCH)" = arm64 || { echo "error: SDK_ARCH (amd64 or arm64, the architecture of SDK_DIST) is required" >&2; exit 1; }
	@for f in $(SDK_FILES); do \
		test -e "$(SDK_DIST)/$$f" || { echo "error: $(SDK_DIST)/$$f not found; set SDK_DIST to an SDK artifact directory built by make -C sdk" >&2; exit 1; }; \
	done
	mkdir -p $(BUILD_ROOT)
	$(OCI_BIN) build --target installer \
		--build-context sdk=$(abspath $(SDK_DIST)) --build-context configuration=$(abspath ../grafana-opentelemetry) \
		--build-arg SDK_ARCH=$(SDK_ARCH) --build-arg REVISION=$(REVISION) --build-arg ALLOY_VERSION=$(ALLOY_VERSION) \
		--output type=local,dest=$(abspath $(BUILD_ROOT))/staging-$(SDK_ARCH) .
	mv $(BUILD_ROOT)/staging-$(SDK_ARCH)/grafana-opentelemetry-installer $(BUILD_ROOT)/grafana-opentelemetry-installer_$(REVISION)_linux_$(SDK_ARCH)
	rmdir $(BUILD_ROOT)/staging-$(SDK_ARCH)

test:
	cd internal/installer && go test ./...

INSTALLER_OLD ?=
INSTALLER_NEW ?=

test-systemd:
	@test -x "$(INSTALLER_OLD)" -a -x "$(INSTALLER_NEW)" || { echo "error: INSTALLER_OLD and INSTALLER_NEW (generic installers of two revisions, built with this Makefile) are required" >&2; exit 1; }
	OCI_BIN="$(OCI_BIN)" test/systemd.sh $(abspath $(INSTALLER_OLD)) $(abspath $(INSTALLER_NEW))

clean:
	rm -rf -- "$(BUILD_ROOT)"
