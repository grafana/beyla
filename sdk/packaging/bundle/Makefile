NFPM_VERSION := v2.49.0
# Unpacks the injector and Alloy packages. Any image with dpkg-deb works.
DPKG_IMAGE ?= debian:trixie-slim

OCI_BIN ?= docker
BUILD_DIR ?= build
BUILD_ROOT := $(BUILD_DIR)/beyla-packaging
# The injector and Alloy packages the bundle is built from, and their unpacked
# contents.
INPUTS_DIR ?= $(BUILD_DIR)/beyla-packaging-inputs
SDK_DIST ?=
SDK_ARCH ?=
REVISION ?= 0

NFPM ?= $(OCI_BIN) run --rm --user $$(id -u):$$(id -g) \
	-v $(CURDIR):$(CURDIR):ro \
	-v $(abspath ..):$(abspath ..):ro \
	-v $(abspath $(SDK_DIST)):$(abspath $(SDK_DIST)):ro \
	-v $(abspath $(INPUTS_DIR)):$(abspath $(INPUTS_DIR)):ro \
	-v $(abspath $(BUILD_ROOT)):$(abspath $(BUILD_ROOT)) \
	-e REVISION -e SDK_ARCH -e SDK_DIST -e INPUTS_DIR -e COMPONENTS -w $(CURDIR) ghcr.io/goreleaser/nfpm:$(NFPM_VERSION)

DPKG ?= $(OCI_BIN) run --rm --user $$(id -u):$$(id -g) \
	-v $(abspath $(INPUTS_DIR)):/work -w /work $(DPKG_IMAGE)

# What the SDK build must have produced.
SDK_FILES := agents/jvm/opentelemetry-javaagent.jar agents/node.js agents/python/glibc \
	agents/ruby/glibc agents/dotnet/glibc \
	versions/java versions/nodejs versions/python versions/ruby versions/dotnet

.PHONY: deb clean

deb:
	@test "$(SDK_ARCH)" = amd64 -o "$(SDK_ARCH)" = arm64 || { echo "error: SDK_ARCH (amd64 or arm64, the architecture of SDK_DIST) is required" >&2; exit 1; }
	@for f in $(SDK_FILES); do \
		test -e "$(SDK_DIST)/$$f" || { echo "error: $(SDK_DIST)/$$f not found; set SDK_DIST to an SDK artifact directory built by make -C sdk" >&2; exit 1; }; \
	done
	mkdir -p $(BUILD_ROOT) $(INPUTS_DIR)/injector $(INPUTS_DIR)/alloy
	rm -f -- $(INPUTS_DIR)/injector/*.deb $(INPUTS_DIR)/alloy/*.deb
	$(MAKE) -C ../injector deb BUILD_ROOT=$(abspath $(INPUTS_DIR))/injector SDK_ARCH=$(SDK_ARCH)
	$(MAKE) -C ../alloy deb BUILD_ROOT=$(abspath $(INPUTS_DIR))/alloy SDK_ARCH=$(SDK_ARCH)
	rm -rf -- "$(INPUTS_DIR)/files" "$(INPUTS_DIR)/scripts"
	$(DPKG) sh -ec 'for p in injector alloy; do mkdir -p files scripts; dpkg-deb -x $$p/*.deb files; dpkg-deb -e $$p/*.deb scripts/$$p; done'
	@# The files below /etc are listed in nfpm.yaml, as conffiles: there must be no others.
	@test "$$(cd $(INPUTS_DIR)/files/etc && find . -type f | sort | tr '\n' ' ')" = "./alloy/config.alloy ./alloy/config.yaml ./default/alloy ./opentelemetry/injector/default_env.conf ./opentelemetry/injector/injector.conf " || { echo "error: the injector or Alloy package has other files below /etc; update nfpm.yaml" >&2; exit 1; }
	@# The bundle declares no dependencies: if the injector or Alloy package gains one, nfpm.yaml must declare it too.
	@if grep -E '^(Pre-)?Depends:' $(INPUTS_DIR)/scripts/injector/control $(INPUTS_DIR)/scripts/alloy/control; then echo "error: the injector or Alloy package declares dependencies; add them to nfpm.yaml" >&2; exit 1; fi
	COMPONENTS="Alloy $$(cat ../alloy/version.txt), injector $$(sed -n 's/^Version: //p' $(INPUTS_DIR)/scripts/injector/control), Java $$(cat $(SDK_DIST)/versions/java), Node.js $$(cat $(SDK_DIST)/versions/nodejs), Python $$(cat $(SDK_DIST)/versions/python), Ruby $$(cat $(SDK_DIST)/versions/ruby), .NET $$(cat $(SDK_DIST)/versions/dotnet)" \
	REVISION=$(REVISION) SDK_ARCH=$(SDK_ARCH) SDK_DIST=$(abspath $(SDK_DIST)) INPUTS_DIR=$(abspath $(INPUTS_DIR)) \
		$(NFPM) package -f nfpm.yaml -p deb -t $(abspath $(BUILD_ROOT))

clean:
	rm -rf -- "$(BUILD_ROOT)" "$(INPUTS_DIR)"
