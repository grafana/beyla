NFPM_VERSION := v2.49.0

OCI_BIN ?= docker
BUILD_DIR ?= build
BUILD_ROOT := $(BUILD_DIR)/beyla-packaging
SDK_DIST ?=
JAVA_VERSION ?= $(shell cat $(SDK_DIST)/versions/java 2>/dev/null)
REVISION ?= 0

NFPM ?= $(OCI_BIN) run --rm --user $$(id -u):$$(id -g) \
	-v $(CURDIR):$(CURDIR):ro \
	-v $(abspath $(SDK_DIST)):$(abspath $(SDK_DIST)):ro \
	-v $(abspath $(BUILD_ROOT)):$(abspath $(BUILD_ROOT)) \
	-e JAVA_VERSION -e REVISION -e SDK_DIST -w $(CURDIR) ghcr.io/goreleaser/nfpm:$(NFPM_VERSION)

JAVA_JAR = $(SDK_DIST)/agents/jvm/opentelemetry-javaagent.jar

.PHONY: deb clean

deb:
	@test -n "$(JAVA_VERSION)" || { echo "error: $(SDK_DIST)/versions/java not found; set SDK_DIST to an SDK artifact directory built by make -C sdk java, or set JAVA_VERSION" >&2; exit 1; }
	@test -f "$(JAVA_JAR)" || { echo "error: $(JAVA_JAR) not found; set SDK_DIST to an SDK artifact directory containing agents/jvm" >&2; exit 1; }
	mkdir -p $(BUILD_ROOT)
	JAVA_VERSION=$(JAVA_VERSION) REVISION=$(REVISION) SDK_DIST=$(abspath $(SDK_DIST)) \
		$(NFPM) package -f nfpm.yaml -p deb -t $(abspath $(BUILD_ROOT))

clean:
	rm -rf -- "$(BUILD_ROOT)"
