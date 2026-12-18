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

.PHONY: all image build-image deb build-deb installer build-installer clean injector java dotnet python python-glibc python-musl nodejs ruby ruby-glibc ruby-musl

all: injector java dotnet python nodejs ruby

python: python-glibc python-musl
	$(call combine,python)

ruby: ruby-glibc ruby-musl
	$(call combine,ruby)

# version <component> <command>: run <command>, which prints the version of the
# component built in $(WORK), and stage it as $(WORK)/versions/<component>. It
# fails, before anything is published, unless the version is a single word of
# letters, digits and . + ~ _ - . <command> must not be a pipeline, because a
# pipeline reports only the status of its last command.
define version
mkdir -p $(WORK)/versions
umask 022; v=$$($(2)) || { echo "error: cannot determine the $(1) version" >&2; exit 1; }; \
case "$$v" in ''|*[!0-9A-Za-z.+~_-]*) echo "error: invalid $(1) version '$$v'" >&2; exit 1;; esac; \
printf '%s\n' "$$v" > $(WORK)/versions/$(1)
endef

# combine <component>: publish $(DIST)/versions/<component> from the versions
# recorded by the glibc and musl builds. It runs only after both have been
# built, and fails, leaving no version, unless they are identical.
define combine
cmp -s $(DIST)/versions/$(1)-glibc $(DIST)/versions/$(1)-musl || { echo "error: the glibc and musl builds do not have the same $(1) version" >&2; exit 1; }
mkdir -p $(WORK)/versions $(DIST)/versions
umask 022; cp $(DIST)/versions/$(1)-glibc $(WORK)/versions/$(1)
mv $(WORK)/versions/$(1) $(DIST)/versions/$(1)
endef

# publish <name> <dest> [<component>]: move the finished $(WORK)/<name> to
# $(DIST)/<dest>, and the version staged by `version` for <component> to
# $(DIST)/versions/<component>.
# Directories are set to 0755 because `build --output` creates them with the
# caller's umask, and the resulting image and packages should not depend on it.
define publish
find $(WORK)/$(1) -type d -exec chmod 0755 {} +
(umask 022 && mkdir -p $(dir $(DIST)/$(2)))
mv $(WORK)/$(1) $(DIST)/$(2)
$(if $(3),(umask 022 && mkdir -p $(DIST)/versions) && mv $(WORK)/versions/$(3) $(DIST)/versions/$(3))
endef

injector:
	rm -rf $(DIST)/injector $(DIST)/versions/injector $(WORK)/injector
	mkdir -p $(WORK)/injector
	curl -sSfL -o $(WORK)/injector/libotelinject.so \
		"https://github.com/open-telemetry/opentelemetry-injector/releases/download/v$$(cat components/opentelemetry-injector/version.txt)/libotelinject_$(SDK_ARCH).so"
	chmod 0644 $(WORK)/injector/libotelinject.so
	install -m 0644 components/opentelemetry-injector/otelinject.conf $(WORK)/injector/otelinject.conf
	$(call version,injector,cat components/opentelemetry-injector/version.txt)
	$(call publish,injector,injector,injector)

java:
	rm -rf $(DIST)/agents/jvm $(DIST)/versions/java $(WORK)/java
	mkdir -p $(WORK)/java
	curl -sSfL -o $(WORK)/java/opentelemetry-javaagent.jar \
		"https://github.com/grafana/grafana-opentelemetry-java/releases/download/v$$(cat components/java/version.txt)/grafana-opentelemetry-java.jar"
	chmod 0644 $(WORK)/java/opentelemetry-javaagent.jar
	$(call version,java,cat components/java/version.txt)
	$(call publish,java,agents/jvm,java)

dotnet:
	rm -rf $(DIST)/agents/dotnet $(DIST)/versions/dotnet $(WORK)/dotnet
	mkdir -p $(WORK)/dotnet
	components/dotnet/fetch.sh $(SDK_ARCH) $(WORK)/dotnet
	$(call version,dotnet,head -n 1 $(WORK)/dotnet/glibc/VERSION)
	$(call publish,dotnet,agents/dotnet,dotnet)

python-glibc:
	rm -rf $(DIST)/agents/python/glibc $(DIST)/versions/python $(DIST)/versions/python-glibc $(WORK)/python-glibc
	mkdir -p $(WORK)/python-glibc
	$(OCI_BIN) build --platform linux/$(SDK_ARCH) --target glibc \
		--output type=local,dest=$(WORK)/python-glibc -f components/python/Dockerfile .
	$(call version,python-glibc,set -- $(WORK)/python-glibc/opentelemetry_distro-*.dist-info; test $$# -eq 1 -a -d "$$1" && v=$${1##*/opentelemetry_distro-} && echo "$${v%.dist-info}")
	$(call publish,python-glibc,agents/python/glibc,python-glibc)

python-musl:
	rm -rf $(DIST)/agents/python/musl $(DIST)/versions/python $(DIST)/versions/python-musl $(WORK)/python-musl
	mkdir -p $(WORK)/python-musl
	$(OCI_BIN) build --platform linux/$(SDK_ARCH) --target musl \
		--output type=local,dest=$(WORK)/python-musl -f components/python/Dockerfile .
	$(call version,python-musl,set -- $(WORK)/python-musl/opentelemetry_distro-*.dist-info; test $$# -eq 1 -a -d "$$1" && v=$${1##*/opentelemetry_distro-} && echo "$${v%.dist-info}")
	$(call publish,python-musl,agents/python/musl,python-musl)

ruby-glibc:
	rm -rf $(DIST)/agents/ruby/glibc $(DIST)/versions/ruby $(DIST)/versions/ruby-glibc $(WORK)/ruby-glibc
	mkdir -p $(WORK)/ruby-glibc
	$(OCI_BIN) build --platform linux/$(SDK_ARCH) --target glibc \
		--output type=local,dest=$(WORK)/ruby-glibc -f components/ruby/Dockerfile .
	$(call version,ruby-glibc,set -- $(WORK)/ruby-glibc/gems/opentelemetry-auto-instrumentation-*; test $$# -eq 1 -a -d "$$1" && echo "$${1##*/opentelemetry-auto-instrumentation-}")
	$(call publish,ruby-glibc,agents/ruby/glibc,ruby-glibc)

ruby-musl:
	rm -rf $(DIST)/agents/ruby/musl $(DIST)/versions/ruby $(DIST)/versions/ruby-musl $(WORK)/ruby-musl
	mkdir -p $(WORK)/ruby-musl
	$(OCI_BIN) build --platform linux/$(SDK_ARCH) --target musl \
		--output type=local,dest=$(WORK)/ruby-musl -f components/ruby/Dockerfile .
	$(call version,ruby-musl,set -- $(WORK)/ruby-musl/gems/opentelemetry-auto-instrumentation-*; test $$# -eq 1 -a -d "$$1" && echo "$${1##*/opentelemetry-auto-instrumentation-}")
	$(call publish,ruby-musl,agents/ruby/musl,ruby-musl)

nodejs:
	rm -rf $(DIST)/agents/node.js $(DIST)/versions/nodejs $(WORK)/nodejs
	mkdir -p $(WORK)/nodejs
	$(OCI_BIN) build --platform linux/$(SDK_ARCH) --target dist \
		--output type=local,dest=$(WORK)/nodejs -f components/nodejs/Dockerfile .
	$(call version,nodejs,sed -n '/^ *"version": *"/{s/^ *"version": *"\([^"]*\)".*/\1/p;q;}' $(WORK)/nodejs/node_modules/@opentelemetry/auto-instrumentations-node/package.json)
	$(call publish,nodejs,agents/node.js,nodejs)

image:
	$(MAKE) -C packaging/docker image "SDK_DIST=$(abspath $(DIST))" SDK_ARCH=$(SDK_ARCH) "OCI_BIN=$(OCI_BIN)"

build-image: all
	$(MAKE) image

deb:
	$(MAKE) -C packaging deb "BUILD_DIR=$(abspath $(BUILD_ROOT))" "SDK_DIST=$(abspath $(DIST))" SDK_ARCH=$(SDK_ARCH) "OCI_BIN=$(OCI_BIN)"

build-deb: all
	$(MAKE) deb

installer:
	$(MAKE) -C packaging installer "BUILD_DIR=$(abspath $(BUILD_ROOT))" "SDK_DIST=$(abspath $(DIST))" SDK_ARCH=$(SDK_ARCH) "OCI_BIN=$(OCI_BIN)"

build-installer: all
	$(MAKE) installer

clean:
	rm -rf -- "$(BUILD_ROOT)"
