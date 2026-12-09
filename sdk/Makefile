HOST_ARCH := $(shell uname -m | sed -e 's/^x86_64$$/amd64/' -e 's/^aarch64$$/arm64/')

SDK_ARCH ?= $(HOST_ARCH)
OCI_BIN ?= docker
BUILD_DIR ?= build

ifeq ($(filter $(SDK_ARCH),amd64 arm64),)
$(error unsupported SDK_ARCH '$(SDK_ARCH)' (want amd64 or arm64))
endif

# Everything the SDK build writes lives below BUILD_ROOT, so that `clean` never
# deletes anything else the caller keeps in BUILD_DIR.
BUILD_ROOT := $(BUILD_DIR)/beyla-sdk

DIST := $(BUILD_ROOT)/$(SDK_ARCH)/dist
WORK := $(BUILD_ROOT)/$(SDK_ARCH)/.work

.PHONY: all image build-image clean injector java dotnet python python-glibc python-musl nodejs ruby ruby-glibc ruby-musl

all: injector java dotnet python nodejs ruby

python: python-glibc python-musl

ruby: ruby-glibc ruby-musl

# publish <name> <dest>: move the finished $(WORK)/<name> to $(DIST)/<dest>.
# Directories are set to 0755 because `build --output` creates them with the
# caller's umask, and the resulting image and packages should not depend on it.
define publish
find $(WORK)/$(1) -type d -exec chmod 0755 {} +
(umask 022 && mkdir -p $(dir $(DIST)/$(2)))
mv $(WORK)/$(1) $(DIST)/$(2)
endef

injector:
	rm -rf $(DIST)/injector $(WORK)/injector
	mkdir -p $(WORK)/injector
	curl -sSfL -o $(WORK)/injector/libotelinject.so \
		"https://github.com/open-telemetry/opentelemetry-injector/releases/download/v$$(cat components/opentelemetry-injector/version.txt)/libotelinject_$(SDK_ARCH).so"
	chmod 0644 $(WORK)/injector/libotelinject.so
	install -m 0644 components/opentelemetry-injector/otelinject.conf $(WORK)/injector/otelinject.conf
	$(call publish,injector,injector)

java:
	rm -rf $(DIST)/agents/jvm $(WORK)/java
	mkdir -p $(WORK)/java
	curl -sSfL -o $(WORK)/java/opentelemetry-javaagent.jar \
		"https://github.com/grafana/grafana-opentelemetry-java/releases/download/v$$(cat components/java/version.txt)/grafana-opentelemetry-java.jar"
	chmod 0644 $(WORK)/java/opentelemetry-javaagent.jar
	$(call publish,java,agents/jvm)

dotnet:
	rm -rf $(DIST)/agents/dotnet $(WORK)/dotnet
	mkdir -p $(WORK)/dotnet
	components/dotnet/fetch.sh $(SDK_ARCH) $(WORK)/dotnet
	$(call publish,dotnet,agents/dotnet)

python-glibc:
	rm -rf $(DIST)/agents/python/glibc $(WORK)/python-glibc
	mkdir -p $(WORK)/python-glibc
	$(OCI_BIN) build --platform linux/$(SDK_ARCH) --target glibc \
		--output type=local,dest=$(WORK)/python-glibc -f components/python/Dockerfile .
	$(call publish,python-glibc,agents/python/glibc)

python-musl:
	rm -rf $(DIST)/agents/python/musl $(WORK)/python-musl
	mkdir -p $(WORK)/python-musl
	$(OCI_BIN) build --platform linux/$(SDK_ARCH) --target musl \
		--output type=local,dest=$(WORK)/python-musl -f components/python/Dockerfile .
	$(call publish,python-musl,agents/python/musl)

ruby-glibc:
	rm -rf $(DIST)/agents/ruby/glibc $(WORK)/ruby-glibc
	mkdir -p $(WORK)/ruby-glibc
	$(OCI_BIN) build --platform linux/$(SDK_ARCH) --target glibc \
		--output type=local,dest=$(WORK)/ruby-glibc -f components/ruby/Dockerfile .
	$(call publish,ruby-glibc,agents/ruby/glibc)

ruby-musl:
	rm -rf $(DIST)/agents/ruby/musl $(WORK)/ruby-musl
	mkdir -p $(WORK)/ruby-musl
	$(OCI_BIN) build --platform linux/$(SDK_ARCH) --target musl \
		--output type=local,dest=$(WORK)/ruby-musl -f components/ruby/Dockerfile .
	$(call publish,ruby-musl,agents/ruby/musl)

nodejs:
	rm -rf $(DIST)/agents/node.js $(WORK)/nodejs
	mkdir -p $(WORK)/nodejs
	$(OCI_BIN) build --platform linux/$(SDK_ARCH) --target dist \
		--output type=local,dest=$(WORK)/nodejs -f components/nodejs/Dockerfile .
	$(call publish,nodejs,agents/node.js)

image:
	$(MAKE) -C packaging/docker image "SDK_DIST=$(abspath $(DIST))" SDK_ARCH=$(SDK_ARCH) "OCI_BIN=$(OCI_BIN)"

build-image: all
	$(MAKE) image

clean:
	rm -rf -- "$(BUILD_ROOT)"
