OCI_BIN ?= docker
BUILD_DIR ?= build
BUILD_ROOT := $(BUILD_DIR)/beyla-packaging
SDK_ARCH ?=
ALLOY_VERSION ?= $(shell cat version.txt)

# The upstream package, not built here: the product package depends on it.
# "-1" is the package revision of the upstream release.
ALLOY_DEB := alloy-$(ALLOY_VERSION)-1.$(SDK_ARCH).deb
ALLOY_URL := https://github.com/grafana/alloy/releases/download/v$(ALLOY_VERSION)

.PHONY: deb clean

# Download the package and check it against the release's SHA256SUMS, in a
# temporary directory, so that BUILD_ROOT never holds a partial download.
deb:
	@test "$(SDK_ARCH)" = amd64 -o "$(SDK_ARCH)" = arm64 || { echo "error: SDK_ARCH (amd64 or arm64) is required" >&2; exit 1; }
	mkdir -p $(BUILD_ROOT)
	test -f $(BUILD_ROOT)/$(ALLOY_DEB) || { \
		tmp=$$(mktemp -d) && cd $$tmp && \
		curl -sSfLO $(ALLOY_URL)/$(ALLOY_DEB) && curl -sSfLO $(ALLOY_URL)/SHA256SUMS && \
		grep " $(ALLOY_DEB)$$" SHA256SUMS | sha256sum -c - && \
		mv $(ALLOY_DEB) $(abspath $(BUILD_ROOT)); \
		rc=$$?; rm -f $(ALLOY_DEB) SHA256SUMS; cd /; rmdir $$tmp; exit $$rc; }

clean:
	rm -rf -- "$(BUILD_ROOT)"
