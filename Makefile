# Main binary configuration
CMD ?= beyla
JAVA_AGENT ?= obi-java-agent.jar
MAIN_GO_FILE ?= cmd/$(CMD)/main.go

# populated from go.mod replace, as you might need to temporarily change it during development
OBI_MODULE ?= $(shell sh -c "echo $$(grep 'replace go.opentelemetry.io/obi =>' go.mod | awk '{print $$4}')")

CACHE_CMD ?= k8s-cache
CACHE_MAIN_GO_FILE ?= cmd/$(CACHE_CMD)/main.go

GOOS ?= linux
GOARCH ?= amd64

# RELEASE_VERSION will contain the tag name, or the branch name if current commit is not a tag
RELEASE_VERSION := $(shell git describe --all | cut -d/ -f2)
RELEASE_REVISION := $(shell git rev-parse --short HEAD )
BUILDINFO_PKG ?= github.com/grafana/beyla/v3/pkg/buildinfo
TEST_OUTPUT ?= ./testoutput

IMG_REGISTRY ?= docker.io
# Set your registry username. You mustn't use 'grafana' for manual pushing.
IMG_ORG ?= grafana
IMG_NAME ?= beyla

# Container image creation
VERSION ?= dev
IMG = $(IMG_REGISTRY)/$(IMG_ORG)/$(IMG_NAME):$(VERSION)

# The generator is a container image that provides a reproducible environment for
# building eBPF binaries
GEN_IMG ?= $(if $(GEN_IMG_VERSION),ghcr.io/open-telemetry/obi-generator:$(GEN_IMG_VERSION),$(shell sed -n 's/^ARG GEN_IMG=//p' $(PROJECT_DIR)/Dockerfile))

COMPOSE_ARGS ?= -f internal/testgenerated/integration/docker-compose.yml

OCI_BIN ?= docker

# Single source of truth: extracted from the `uses: docker://...` line in the
# helm-test workflow so Renovate's github-actions manager keeps it up to date
# and we don't locally generate documents that later differ from the CI tests.
HELM_DOCS_IMG ?= $(shell sed -n 's|.*docker://\(jnorwood/helm-docs[^[:space:]]*\).*|\1|p' .github/workflows/helm-test.yml | head -1)
HELM_UNITTEST_IMG ?= helmunittest/helm-unittest:3.21.0-1.0.3

SHELLCHECK_IMG ?= koalaman/shellcheck:v0.11.0@sha256:61862eba1fcf09a484ebcc6feea46f1782532571a34ed51fedf90dd25f925a8d
HADOLINT_IMG ?= hadolint/hadolint:v2.15.1@sha256:32dac94127fd60b7b7e3fbfc65e1383b9b5e25c9bfd7b8536de7a539fe68a12d
RUMDL_IMG ?= ghcr.io/rvben/rumdl:0.3.7@sha256:5a671c4a5398116b83c83b3ed85a4b62d5f9e8f860f207bfaa6ca1432fd4ec01
TAPLO_IMG ?= tamasfe/taplo:0.10.0@sha256:e0e247250609d2c0f3a77bc8003dc21eaa16ffd1b07ef4bad16c35f6845eec2b
ACTIONLINT_IMG ?= rhysd/actionlint:1.7.12@sha256:b1934ee5f1c509618f2508e6eb47ee0d3520686341fec936f3b79331f9315667

# Direct Make lint/fmt defaults to native PATH tools. The pinned container
# fallback is explicit via `make lint-docker` for callers without those tools.
NATIVE_LINT ?= 1
ifeq ($(NATIVE_LINT),0)
SHELLCHECK ?= $(OCI_BIN) run --rm -u "$$(id -u):$$(id -g)" -v "$(PROJECT_DIR):/src:z" -w /src $(SHELLCHECK_IMG)
HADOLINT ?= $(OCI_BIN) run --rm -u "$$(id -u):$$(id -g)" -v "$(PROJECT_DIR):/src:z" -w /src $(HADOLINT_IMG) hadolint
RUMDL ?= $(OCI_BIN) run --rm -u "$$(id -u):$$(id -g)" -v "$(PROJECT_DIR):/src:z" -w /src $(RUMDL_IMG)
TAPLO ?= $(OCI_BIN) run --rm -u "$$(id -u):$$(id -g)" -v "$(PROJECT_DIR):/src:z" -w /src $(TAPLO_IMG)
ACTIONLINT ?= $(OCI_BIN) run --rm -u "$$(id -u):$$(id -g)" -v "$(PROJECT_DIR):/src:z" -w /src $(ACTIONLINT_IMG)
else
SHELLCHECK ?= shellcheck
HADOLINT ?= hadolint
RUMDL ?= rumdl
TAPLO ?= taplo
ACTIONLINT ?= actionlint
endif

SHELL_SCRIPTS = $(sort $(shell git ls-files -- '*.sh' '*.bash' ':!vendor') $(shell git grep -nI -E '^.!.*[/ ](ba)?sh( |$$)' -- ':!vendor' | awk -F: '$$2 == 1 { print $$1 }'))
DOCKERFILES = $(shell git ls-files -- ':(glob)**/Dockerfile*' ':!vendor')
TOML_FILES = $(shell git ls-files -- '*.toml' ':!vendor')

# BPF code generator dependencies
CLANG ?= clang
CFLAGS := -O2 -g -Wunaligned-access -Wpacked -Wpadded -Wall -Werror $(CFLAGS)

CLANG_TIDY ?= clang-tidy
CLANG_FORMAT ?= clang-format

# regular expressions for excluded file patterns
EXCLUDE_COVERAGE_FILES="(_bpfel.go)|(/beyla/v2/internal/test/)|(/beyla/v2/configs/)|(/v2/examples/)|(.pb.go)|(/beyla/v2/pkg/export/otel/metric/)"

.DEFAULT_GOAL := all

# Tool versions are pinned declaratively in the tools sub-module at
# $(TOOLS_MOD_DIR). Binaries are compiled into $(TOOLS_DIR) via `go install`,
# invoked from the sub-module so the parent module's vendor/ directory is not
# in scope. Bumping a tool version is `cd internal/tools && go get -tool pkg@vX`.
PROJECT_DIR := $(shell dirname $(abspath $(firstword $(MAKEFILE_LIST))))

TOOLS_DIR ?= $(PROJECT_DIR)/bin
TOOLS_MOD_DIR := $(PROJECT_DIR)/internal/tools
TOOLS_MOD := $(TOOLS_MOD_DIR)/go.mod $(TOOLS_MOD_DIR)/go.sum

# go-install-tool installs $(2) (a package import path declared in the tools
# sub-module) into $(1). Versions are resolved from $(TOOLS_MOD_DIR)/go.mod.
# $(1) destination binary path
# $(2) package import path
define go-install-tool
@mkdir -p $(dir $(1))
@echo "### Installing $(2)"
@cd $(TOOLS_MOD_DIR) && GOBIN=$(abspath $(dir $(1))) GOOS=$$(go env GOHOSTOS) GOARCH=$$(go env GOHOSTARCH) go install $(2)
endef

# Check that given variables are set and all have non-empty values,
# die with an error otherwise.
#
# Params:
#   1. Variable name(s) to test.
#   2. (optional) Error message to print.
check_defined = \
	$(strip $(foreach 1,$1, \
		$(call __check_defined,$1,$(strip $(value 2)))))
__check_defined = \
	$(if $(value $1),, \
	  $(error Undefined $1$(if $2, ($2))))

# prereqs binary dependencies
GOLANGCI_LINT = $(TOOLS_DIR)/golangci-lint
BPF2GO ?= $(TOOLS_DIR)/bpf2go
GO_LICENSES = $(TOOLS_DIR)/go-licenses
KIND = $(TOOLS_DIR)/kind
GOTESTSUM = $(TOOLS_DIR)/gotestsum
SHFMT = $(TOOLS_DIR)/shfmt

# Required for k8s-cache unit tests
ENVTEST = $(TOOLS_DIR)/setup-envtest
ENVTEST_K8S_VERSION = 1.30.0

.PHONY: obi-submodule
obi-submodule:
	@echo "# Updating OBI Git submodule..."
	git submodule sync --recursive
	git submodule update --init --recursive

.PHONY: install-hooks
install-hooks:
	@hooks_dir=$$(git rev-parse --git-common-dir)/hooks; \
	if [ ! -f $$hooks_dir/pre-commit ]; then \
		echo "Installing pre-commit hook..."; \
		mkdir -p $$hooks_dir && cp hooks/pre-commit $$hooks_dir/pre-commit && chmod +x $$hooks_dir/pre-commit; \
		echo "Pre-commit hook installed."; \
	fi

# An explicitly supplied tool (for example the generator image's bpf2go) is
# managed by its caller. Don't try to overwrite it when local manifests are newer.
$(BPF2GO): $(if $(filter $(TOOLS_DIR)/bpf2go,$(BPF2GO)),$(TOOLS_MOD))
	$(call go-install-tool,$@,github.com/cilium/ebpf/cmd/bpf2go)

$(GOLANGCI_LINT): $(if $(filter $(TOOLS_DIR)/golangci-lint,$(GOLANGCI_LINT)),$(TOOLS_MOD))
	$(call go-install-tool,$@,github.com/golangci/golangci-lint/v2/cmd/golangci-lint)

$(GO_LICENSES): $(if $(filter $(TOOLS_DIR)/go-licenses,$(GO_LICENSES)),$(TOOLS_MOD))
	$(call go-install-tool,$@,github.com/google/go-licenses/v2)

$(KIND): $(if $(filter $(TOOLS_DIR)/kind,$(KIND)),$(TOOLS_MOD))
	$(call go-install-tool,$@,sigs.k8s.io/kind)

$(ENVTEST): $(if $(filter $(TOOLS_DIR)/setup-envtest,$(ENVTEST)),$(TOOLS_MOD))
	$(call go-install-tool,$@,sigs.k8s.io/controller-runtime/tools/setup-envtest)

$(GOTESTSUM): $(if $(filter $(TOOLS_DIR)/gotestsum,$(GOTESTSUM)),$(TOOLS_MOD))
	$(call go-install-tool,$@,gotest.tools/gotestsum)

$(SHFMT): $(if $(filter $(TOOLS_DIR)/shfmt,$(SHFMT)),$(TOOLS_MOD))
	$(call go-install-tool,$@,mvdan.cc/sh/v3/cmd/shfmt)

.PHONY: bpf2go
bpf2go: $(BPF2GO)

.PHONY: check-bpf2go-version
check-bpf2go-version:
	@expected=$$(go list -m -f '{{.Version}}' github.com/cilium/ebpf) && \
	actual=$$(cd $(TOOLS_MOD_DIR) && go list -m -f '{{.Version}}' github.com/cilium/ebpf) && \
	if [ "$$actual" != "$$expected" ]; then \
		echo "bpf2go $$actual from $(TOOLS_MOD_DIR) does not match github.com/cilium/ebpf $$expected"; \
		exit 1; \
	fi

.PHONY: prereqs
prereqs: $(BPF2GO) $(GOLANGCI_LINT) $(GO_LICENSES) $(KIND) $(ENVTEST) $(GOTESTSUM) $(SHFMT)
	@echo "### Check if prerequisites are met, and installing missing dependencies"
	mkdir -p $(TEST_OUTPUT)/run

.PHONY: fmt
fmt: $(GOLANGCI_LINT) $(SHFMT)
	@echo "### Formatting code and fixing imports"
	$(GOLANGCI_LINT) fmt
	$(SHFMT) -w -i 2 --apply-ignore $(SHELL_SCRIPTS)
	$(RUMDL) check --no-cache --fix .
	$(TAPLO) format $(TOML_FILES)

# Native equivalent of formatting, including the C sources that the existing
# `fmt` target intentionally does not touch. Preserve every caller override.
.PHONY: fmt-native
fmt-native:
	@$(MAKE) NATIVE_LINT=1 fmt
	@$(MAKE) CLANG_FORMAT="$(CLANG_FORMAT)" clang-format-native

.PHONY: clang-format-native
clang-format-native: SHELL := bash
clang-format-native: .SHELLFLAGS := -e -o pipefail -c
clang-format-native:
	@git ls-files -z -- '*.c' '*.h' '*.cpp' ':!vendor/**' ':!.obi-src/**' | \
		while IFS= read -r -d '' file; do "$(CLANG_FORMAT)" -i "$$file"; done

.PHONY: checkfmt
checkfmt: $(GOLANGCI_LINT)
	@echo '### check correct formatting and imports'
	@$(GOLANGCI_LINT) fmt --diff || { \
		echo "Above files are not properly formatted. Run 'make fmt' to fix them"; \
		exit 1; \
	}

.PHONY: clang-tidy
clang-tidy:
	cd bpf && find . -type f \( -name '*.c' -o -name '*.h' \) ! -path "./bpfcore/*" | xargs $(CLANG_TIDY)

# Native toolchain checks share the exact same lint recipes as `lint`; callers
# can provision the executable tools on PATH (or override them individually).
# Keep this sequential so clang-tidy never races lint's prerequisite installs.
.PHONY: lint-native
lint-native:
	@$(MAKE) NATIVE_LINT=1 lint
	@$(MAKE) clang-tidy

.PHONY: lint-docker
lint-docker:
	@$(MAKE) NATIVE_LINT=0 lint
	@$(MAKE) docker-clang-tidy

# Keep the Renovate dependency policy check available without making it part of
# ordinary/native lint (Flint is provisioned only in the CI job that runs it).
.PHONY: check-renovate-deps
check-renovate-deps:
	@git ls-files -- . ':!.obi-src/**' ':!vendor/**' ':!internal/testgenerated/**' | flint checker renovate-deps --files-from -

.PHONY: docker-clang-tidy
docker-clang-tidy: obi-submodule
	$(OCI_BIN) run --rm -u "$$(id -u):$$(id -g)" \
		-v "$(PROJECT_DIR):/src:z" -w /src \
		--entrypoint /bin/sh $(GEN_IMG) -c \
		'for llvm_bin in /usr/lib/llvm*/bin; do PATH="$$llvm_bin:$$PATH"; done; \
		export PATH; make clang-tidy'

.PHONY: lint
lint: $(GOLANGCI_LINT) checkfmt lint-shell lint-actions lint-dockerfiles lint-markdown lint-toml
	@echo "### Linting code"
	$(GOLANGCI_LINT) run ./... --timeout=6m

.PHONY: lint-shell
lint-shell: $(SHFMT)
	@echo "### Linting shell scripts"
	$(SHELLCHECK) $(SHELL_SCRIPTS)
	$(SHFMT) -d -i 2 --apply-ignore $(SHELL_SCRIPTS)

.PHONY: lint-actions
lint-actions:
	@echo "### Linting GitHub Actions workflows"
	$(ACTIONLINT)

.PHONY: lint-dockerfiles
lint-dockerfiles:
	@echo "### Linting Dockerfiles"
	$(HADOLINT) $(DOCKERFILES)

.PHONY: lint-markdown
lint-markdown:
	@echo "### Linting Markdown"
	$(RUMDL) check --no-cache .

.PHONY: lint-toml
lint-toml:
	@echo "### Checking TOML formatting"
	$(TAPLO) format --check --diff $(TOML_FILES)

# OBI's incremental `generate` only rebuilds files that already exist. A
# package with a bpf2go directive but no generated output (e.g. a package
# that gained a directive after a submodule bump) would be silently skipped.
# Set FORCE=1 to regenerate everything.
OBI_BPF_PACKAGES = $(sort $(dir $(shell grep -rl --include='*.go' '^//go:generate \$$BPF2GO' $(OBI_MODULE)/pkg)))
OBI_UNGENERATED_BPF_PACKAGES = $(strip $(foreach p,$(OBI_BPF_PACKAGES),$(if $(wildcard $(p)*_bpfel.go),,$(p))))
OBI_GENERATE_ALL = $(FORCE)$(OBI_UNGENERATED_BPF_PACKAGES)

.PHONY: generate
generate: obi-submodule $(BPF2GO)
	@echo "### Generating files..."
	@cd $(OBI_MODULE) && GOOS=linux make $(if $(OBI_GENERATE_ALL),generate/all,generate) BPF2GO=$(BPF2GO)
	@$(MAKE) generate-beyla
	@$(MAKE) vendor-obi-generated

# Beyla-owned BPF programs use OBI's headers, but never write into OBI or vendor.
.PHONY: generate-beyla
generate-beyla: export BPF_CLANG := $(CLANG)
generate-beyla: export BPF_CFLAGS := $(CFLAGS)
generate-beyla: export BPF2GO := $(BPF2GO)
generate-beyla: export OBI_BPF_INCLUDE := $(abspath $(OBI_MODULE))/bpf
generate-beyla: $(BPF2GO)
	GOOS=linux go generate ./pkg/internal/ebpf/surveywatcher

.PHONY: docker-generate
docker-generate: obi-submodule
	@echo "### Generating files (submodule:  $(OBI_MODULE))"
	$(if $(OBI_GENERATE_ALL),find $(OBI_MODULE)/pkg -name '*_bpfel*' -delete)
	@$(MAKE) -C "$(OBI_MODULE)" docker-generate GEN_IMG="$(GEN_IMG)"
	$(OCI_BIN) run --rm -u "$$(id -u):$$(id -g)" \
		-v "$(PROJECT_DIR):/src:z" -w /src \
		-e GOCACHE=/tmp/go-build -e GOPATH=/tmp/go -e GOTOOLCHAIN=auto \
		--entrypoint /bin/sh $(GEN_IMG) -c \
		'for llvm_bin in /usr/lib/llvm*/bin; do PATH="$$llvm_bin:$$PATH"; done; \
		export PATH; make generate-beyla BPF2GO=/go/bin/bpf2go'
	@$(MAKE) vendor-obi-generated

.PHONY: vendor-obi-generated
vendor-obi-generated: SHELL := bash
vendor-obi-generated: .SHELLFLAGS := -o pipefail -c
vendor-obi-generated:
	@echo "### Copying generated eBPF files into vendor..."
	cd $(OBI_MODULE) && find pkg \( -name '*_bpfel.go' -o -name '*_bpfel.o' -o -name '*_bpfeb.go' -o -name '*_bpfeb.o' \) | \
		tar -cf - -T - | tar -xf - -C $(PROJECT_DIR)/vendor/go.opentelemetry.io/obi

.PHONY: copy-obi-vendor
copy-obi-vendor: vendor-obi-tests
	@echo "### Vendoring OBI submodule..."
	go get go.opentelemetry.io/obi
	go mod tidy
	go mod vendor

.PHONY: vendor-obi-tests
vendor-obi-tests:
	@echo "### Vendoring OBI test dependencies..."
	go get -t ./internal/testgenerated/integration/...
	go mod tidy
	go mod vendor

CONFIG_SCHEMA_FILE ?= docs/config-schema.json

.PHONY: generate-config-schema
generate-config-schema:
	@echo "### Generating JSON schema for Beyla configuration"
	@mkdir -p $(dir $(CONFIG_SCHEMA_FILE))
	go run ./cmd/beyla-schema -output $(CONFIG_SCHEMA_FILE)

.PHONY: check-config-schema
check-config-schema:
	@echo "### Checking if JSON schema is up-to-date"
	@mkdir -p $(dir $(CONFIG_SCHEMA_FILE))
	@go run ./cmd/beyla-schema -output $(CONFIG_SCHEMA_FILE).tmp
	@if ! diff -q $(CONFIG_SCHEMA_FILE) $(CONFIG_SCHEMA_FILE).tmp > /dev/null 2>&1; then \
		echo "JSON schema is out of date. Run 'make generate-config-schema' to update it."; \
		echo "Diff:"; \
		diff $(CONFIG_SCHEMA_FILE) $(CONFIG_SCHEMA_FILE).tmp || true; \
		rm -f $(CONFIG_SCHEMA_FILE).tmp; \
		exit 1; \
	fi
	@rm -f $(CONFIG_SCHEMA_FILE).tmp

.PHONY: vendor-obi
vendor-obi: obi-submodule docker-generate generate-obi-tests
	@$(MAKE) copy-obi-vendor

.PHONY: vendor-obi-native
vendor-obi-native: obi-submodule generate generate-obi-tests
	@$(MAKE) copy-obi-vendor

.PHONY: verify
verify: prereqs vendor-obi
	@$(MAKE) check-bpf2go-version lint-docker test

.PHONY: build
build: verify
	@$(MAKE) compile

.PHONY: build-native
# Keep generation, Java embedding, and compilation ordered: vendor refreshes
# the embedded package, and compile requires the Java agent to be present.
build-native:
	@$(MAKE) vendor-obi-native
	@$(MAKE) java-build
	@$(MAKE) compile

# Verified native flow mirrors the historical `mise run build` contract:
# validate generator compatibility, run native lint and unit tests, then
# generate/vendor OBI and Java inputs before compiling. Recursive makes make
# these barriers explicit even when the caller uses `-j`.
.PHONY: verify-native build-verified-native
# Mise supplies this override for changed-file hk lint. Keep the Make default
# as the complete native lint path for direct Make callers and CI.
verify-native:
	@$(MAKE) check-bpf2go-version
	@$(MAKE) vendor-obi-native
ifneq ($(strip $(VERIFY_NATIVE_LINT)),)
	@$(VERIFY_NATIVE_LINT)
else
	@$(MAKE) lint-native
endif
	@$(MAKE) test

build-verified-native: verify-native
	@$(MAKE) java-build
	@$(MAKE) compile

.PHONY: all
all: vendor-obi build

GPU_INTERPRETER_amd64 := /lib64/ld-linux-x86-64.so.2
GPU_INTERPRETER_arm64 := /lib/ld-linux-aarch64.so.1
GPU_LDFLAGS = $(if $(and $(filter beyla_nvml,$(BUILD_TAGS)),$(filter linux,$(GOOS)),$(GPU_INTERPRETER_$(GOARCH))),-I $(GPU_INTERPRETER_$(GOARCH)))

.PHONY: compile compile-cache
compile:
	@echo "### Compiling Beyla"
	CGO_ENABLED=0 GOOS=$(GOOS) GOARCH=$(GOARCH) go build -mod vendor -tags "$(BUILD_TAGS)" -ldflags="-s -w $(GPU_LDFLAGS) -X '$(BUILDINFO_PKG).Version=$(RELEASE_VERSION)' -X '$(BUILDINFO_PKG).Revision=$(RELEASE_REVISION)'" -a -o bin/$(CMD) $(MAIN_GO_FILE)
compile-cache:
	@echo "### Compiling Beyla K8s cache"
	CGO_ENABLED=0 GOOS=$(GOOS) GOARCH=$(GOARCH) go build -mod vendor -ldflags="-s -w -X '$(BUILDINFO_PKG).Version=$(RELEASE_VERSION)' -X '$(BUILDINFO_PKG).Revision=$(RELEASE_REVISION)'" -a -o bin/$(CACHE_CMD) $(CACHE_MAIN_GO_FILE)

.PHONY: debug
debug:
	CGO_ENABLED=0 GOOS=$(GOOS) GOARCH=$(GOARCH) go build -mod vendor -gcflags "-N -l" -ldflags="-X '$(BUILDINFO_PKG).Version=$(RELEASE_VERSION)' -X '$(BUILDINFO_PKG).Revision=$(RELEASE_REVISION)'" -a -o bin/$(CMD) $(MAIN_GO_FILE)

.PHONY: dev
dev: generate
	@$(MAKE) compile-for-coverage

# Generated binary can provide coverage stats according to https://go.dev/blog/integration-test-coverage
.PHONY: compile-for-coverage compile-cache-for-coverage
compile-for-coverage:
	@echo "### Compiling project to generate coverage profiles"
	CGO_ENABLED=0 GOOS=$(GOOS) GOARCH=$(GOARCH) go build -mod vendor -ldflags="-X '$(BUILDINFO_PKG).Version=test-$(RELEASE_VERSION)' -X '$(BUILDINFO_PKG).Revision=test-$(RELEASE_REVISION)'" -cover -o bin/$(CMD) $(MAIN_GO_FILE)
compile-cache-for-coverage:
	@echo "### Compiling K8s cache service to generate coverage profiles"
	CGO_ENABLED=0 GOOS=$(GOOS) GOARCH=$(GOARCH) go build -mod vendor -cover -a -o bin/$(CACHE_CMD) $(CACHE_MAIN_GO_FILE)

# Java agent targets
JAVA_AGENT_DIR      := .obi-src/pkg/internal/java
JAVA_AGENT_PATCH_DIR := internal/java
JAVA_AGENT_EMBED_DIR := vendor/go.opentelemetry.io/obi/pkg/internal/java/embedded

.PHONY: java-build
java-build: obi-submodule
	@echo "### Building Java agent"
	mkdir -p $(JAVA_AGENT_EMBED_DIR)
	cp -r $(JAVA_AGENT_PATCH_DIR)/* $(JAVA_AGENT_DIR)
	cd $(JAVA_AGENT_DIR) && gradle build -PnativeOnly=true
	cp $(JAVA_AGENT_DIR)/build/$(JAVA_AGENT) $(JAVA_AGENT_EMBED_DIR)/$(JAVA_AGENT)

.PHONY: java-docker-build
java-docker-build:
	@echo "### Building Java agent with Docker"
	mkdir -p $(JAVA_AGENT_EMBED_DIR)
	cp -r $(JAVA_AGENT_PATCH_DIR)/* $(JAVA_AGENT_DIR)
	$(OCI_BIN) build --output type=local,dest=$(JAVA_AGENT_EMBED_DIR) --target=export -f javaagent.Dockerfile .

.PHONY: java-test
java-test: obi-submodule
	@echo "### Testing Java agent"
	cp -r $(JAVA_AGENT_PATCH_DIR)/* $(JAVA_AGENT_DIR)
	cd $(JAVA_AGENT_DIR) && gradle test

.PHONY: java-spotless-check
java-spotless-check: obi-submodule
	@echo "### Checking Java code formatting"
	cp -r $(JAVA_AGENT_PATCH_DIR)/* $(JAVA_AGENT_DIR)
	cd $(JAVA_AGENT_DIR) && gradle spotlessCheck

.PHONY: java-spotless-apply
java-spotless-apply: obi-submodule
	@echo "### Formatting Java code"
	cp -r $(JAVA_AGENT_PATCH_DIR)/* $(JAVA_AGENT_DIR)
	cd $(JAVA_AGENT_DIR) && gradle spotlessApply

.PHONY: java-clean
java-clean:
	@echo "### Cleaning Java agent build artifacts"
	cd $(JAVA_AGENT_DIR) && gradle clean

.PHONY: java-verify
java-verify: java-spotless-check java-test java-build

.PHONY: test
test: $(ENVTEST) | test-output-dir
	@echo "### Testing code"
	KUBEBUILDER_ASSETS="$(shell $(ENVTEST) use $(ENVTEST_K8S_VERSION) -p path)" go test -race -mod vendor -a ./... -coverpkg=./... -coverprofile $(TEST_OUTPUT)/cover.all.txt

.PHONY: test-privileged
test-privileged: $(ENVTEST) | test-output-dir
	@echo "### Testing code with privileged tests enabled"
	KUBEBUILDER_ASSETS="$(shell $(ENVTEST) use $(ENVTEST_K8S_VERSION) -p path)" PRIVILEGED_TESTS=true go test -race -mod vendor -a ./... -coverpkg=./... -coverprofile $(TEST_OUTPUT)/cover.all.txt

# GPU integration tests use fixtures and require no GPU hardware.
.PHONY: test-gpu-integration
test-gpu-integration:
	CGO_ENABLED=0 go test -mod=vendor -tags "integration $(BUILD_TAGS)" ./pkg/export/gpumetrics -run TestGPUIntegration -count=1

.PHONY: test-gpu-nvml-integration
test-gpu-nvml-integration:
	CGO_ENABLED=0 go test -mod=vendor -tags "integration beyla_nvml" ./pkg/internal/infraolly/gpu -run TestNVMLIntegration -count=1

.PHONY: helm-unittest
helm-unittest:
	@echo "### Running Helm chart unit tests"
	$(OCI_BIN) run --rm -v "$(PROJECT_DIR):/apps" -w /apps -u "$$(id -u)" \
		-e HELM_CACHE_HOME=/tmp/.cache -e XDG_CACHE_HOME=/tmp/.cache -e HOME=/tmp \
		$(HELM_UNITTEST_IMG) -f 'tests/unit/*.yaml' charts/beyla

.PHONY: helm-docs
helm-docs:
	@echo "### Generating Helm chart documentation"
	cd charts && $(OCI_BIN) run --rm --volume "$$(pwd):/helm-docs" -u "$$(id -u)" $(HELM_DOCS_IMG)

.PHONY: cov-exclude-generated
cov-exclude-generated:
	grep -vE $(EXCLUDE_COVERAGE_FILES) $(TEST_OUTPUT)/cover.all.txt > $(TEST_OUTPUT)/cover.txt

.PHONY: cov-exclude-generated-shard
cov-exclude-generated-shard:
	grep -vE $(EXCLUDE_COVERAGE_FILES) $(TEST_OUTPUT)/cover-shard-$(SHARD_ID).all.txt > $(TEST_OUTPUT)/cover-shard-$(SHARD_ID).txt

.PHONY: unit-test-matrix-json
unit-test-matrix-json: SHELL := bash
unit-test-matrix-json: .SHELLFLAGS := -o pipefail -c
unit-test-matrix-json: $(GOTESTSUM)
	@go list -mod vendor ./... | grep -v /internal/testgenerated/ | $(GOTESTSUM) tool ci-matrix --partitions $${PARTITIONS:-3} --timing-files=$(TEST_OUTPUT)/unit-test-shard-*.log

.PHONY: run-unit-test-shard
run-unit-test-shard: $(ENVTEST) $(GOTESTSUM) | test-output-dir
	@echo "### Running unit test shard $(SHARD_ID)"
	KUBEBUILDER_ASSETS="$(shell $(ENVTEST) use $(ENVTEST_K8S_VERSION) -p path)" \
	$(GOTESTSUM) \
		--jsonfile=$(TEST_OUTPUT)/unit-test-shard-$(SHARD_ID).log \
		-- -race -mod vendor -a -coverpkg=./... \
		-coverprofile $(TEST_OUTPUT)/cover-shard-$(SHARD_ID).all.txt \
		$(strip $(UNIT_TEST_PACKAGES))

.PHONY: test-output-dir
test-output-dir:
	mkdir -p "$(TEST_OUTPUT)/run"

.PHONY: coverage-report
coverage-report: cov-exclude-generated
	@echo "### Generating coverage report"
	go tool cover --func=$(TEST_OUTPUT)/cover.txt

.PHONY: coverage-report-html
coverage-report-html: cov-exclude-generated
	@echo "### Generating HTML coverage report"
	go tool cover --html=$(TEST_OUTPUT)/cover.txt

.PHONY: image-build
image-build: vendor-obi
	$(call check_defined, IMG_ORG, Your Docker repository user name)
	@echo "### Building the auto-instrumenter image"
	$(OCI_BIN) buildx build --build-arg GEN_IMG="$(GEN_IMG)" --platform linux/amd64,linux/arm64 -t ${IMG} .

.PHONY: dev-image-build
dev-image-build: vendor-obi
	$(call check_defined, IMG_ORG, Your Docker repository user name)
	@echo "### Building the auto-instrumenter dev image"
	$(OCI_BIN) buildx build --build-arg GEN_IMG="$(GEN_IMG)" --build-arg DEV_OBI=1 -t ${IMG} .

.PHONY: prepare-integration-test
prepare-integration-test: vendor-obi
	@echo "### Removing resources from previous integration tests, if any"
	rm -rf $(TEST_OUTPUT)/* || true
	$(MAKE) cleanup-integration-test

.PHONY: cleanup-integration-test
cleanup-integration-test: $(KIND)
	@echo "### Removing integration test clusters"
	$(KIND) delete cluster -n test-kind-cluster || true
	@echo "### Removing docker containers and images"
	$(OCI_BIN) compose $(COMPOSE_ARGS) stop || true
	$(OCI_BIN) compose $(COMPOSE_ARGS) rm -f || true
	$(OCI_BIN) rm -f $(shell $(OCI_BIN) ps --format '{{.Names}}' | grep 'integration-') || true
	$(OCI_BIN) rmi -f $(shell $(OCI_BIN) images --format '{{.Repository}}:{{.Tag}}' | grep 'hatest-') || true

.PHONY: run-integration-test
run-integration-test:
	@echo "### Running integration tests"
	go clean -testcache
	go test -p 1 -failfast -v -timeout 60m -mod vendor -a ./internal/testgenerated/integration --tags=integration

.PHONY: run-integration-test-k8s
run-integration-test-k8s:
	@echo "### Running K8s integration tests"
	go clean -testcache
	go test -p 1 -failfast -v -timeout 60m -mod vendor -a ./internal/testgenerated/integration/k8s/... --tags=integration

.PHONY: run-integration-test-vm
run-integration-test-vm:
	@echo "### Running integration tests (pattern: $(TEST_PATTERN))"
	@TEST_TIMEOUT="60m"; \
	TEST_PARALLEL="1"; \
	if [ -f "/precompiled-tests/integration.test" ]; then \
		echo "Using pre-compiled integration tests"; \
		chmod +x /precompiled-tests/integration.test; \
		/precompiled-tests/integration.test \
			-test.parallel=$$TEST_PARALLEL \
			-test.timeout=$$TEST_TIMEOUT \
			-test.failfast \
			-test.v \
			-test.run="^($(TEST_PATTERN))\$$"; \
	else \
		echo "Pre-compiled tests not found, compiling in VM"; \
		go test \
			-p $$TEST_PARALLEL \
			-timeout $$TEST_TIMEOUT \
			-failfast \
			-v -a \
			-mod vendor \
			-tags=integration \
			-run="^($(TEST_PATTERN))\$$" ./internal/testgenerated/integration; \
	fi

.PHONY: run-integration-test-arm
run-integration-test-arm:
	@echo "### Running integration tests (ARM)"
	go clean -testcache
	go test -p 1 -failfast -v -timeout 90m -mod vendor -a ./internal/testgenerated/integration --tags=integration -run "^TestMultiProcess"

.PHONY: integration-test-matrix-json
integration-test-matrix-json:
	@./scripts/generate-integration-matrix.sh "$${TEST_TAGS:-integration}" internal/testgenerated/integration "$${PARTITIONS:-5}"

.PHONY: vm-integration-test-matrix-json
vm-integration-test-matrix-json:
	@./scripts/generate-integration-matrix.sh "$${TEST_TAGS:-integration}" internal/testgenerated/integration "$${PARTITIONS:-3}" "TestMultiProcess"

.PHONY: k8s-integration-test-matrix-json
k8s-integration-test-matrix-json:
	@./scripts/generate-dir-matrix.sh internal/testgenerated/integration/k8s common

.PHONY: oats-integration-test-matrix-json
oats-integration-test-matrix-json:
	@./scripts/generate-dir-matrix.sh internal/testgenerated/oats "" oats-config.yaml

.PHONY: beyla-integration-test-matrix-json
beyla-integration-test-matrix-json:
	@WEIGHTS_FILE=scripts/beyla-integration-test-weights.generated.json \
		./scripts/generate-integration-matrix.sh "$${TEST_TAGS:-integration}" internal/test/integration "$${PARTITIONS:-5}"

.PHONY: run-beyla-integration-test
run-beyla-integration-test:
	@echo "### Running Beyla integration tests"
	go clean -testcache
	go test -p 1 -failfast -v -timeout 60m -mod vendor -a ./internal/test/integration --tags=integration

.PHONY: integration-test
integration-test: prereqs generate-obi-tests prepare-integration-test
	$(MAKE) run-integration-test || (ret=$$?; $(MAKE) cleanup-integration-test && exit $$ret)
	$(MAKE) itest-coverage-data
	$(MAKE) cleanup-integration-test

.PHONY: integration-test-k8s
integration-test-k8s: prereqs generate-obi-tests prepare-integration-test
	$(MAKE) run-integration-test-k8s || (ret=$$?; $(MAKE) cleanup-integration-test && exit $$ret)
	$(MAKE) itest-coverage-data
	$(MAKE) cleanup-integration-test

.PHONY: integration-test-arm
integration-test-arm: prereqs generate-obi-tests prepare-integration-test
	$(MAKE) run-integration-test-arm || (ret=$$?; $(MAKE) cleanup-integration-test && exit $$ret)
	$(MAKE) itest-coverage-data
	$(MAKE) cleanup-integration-test

.PHONY: generate-obi-tests
generate-obi-tests: obi-submodule
	@echo "### Generating OBI integration tests from .obi-src"
	./scripts/generate-obi-tests.sh

.PHONY: clean-obi-tests
clean-obi-tests:
	@echo "### Cleaning generated OBI tests"
	./scripts/generate-obi-tests.sh --clean

.PHONY: itest-coverage-data
itest-coverage-data:
	# merge coverage data from all the integration tests
	mkdir -p $(TEST_OUTPUT)/merge
	go tool covdata merge -i=$(TEST_OUTPUT) -o $(TEST_OUTPUT)/merge
	go tool covdata textfmt -i=$(TEST_OUTPUT)/merge -o $(TEST_OUTPUT)/itest-covdata.raw.txt
	# replace the unexpected /src/cmd/beyla/main.go file by the module path
	sed 's/^\/src\/cmd\//github.com\/grafana\/beyla\/cmd\//' $(TEST_OUTPUT)/itest-covdata.raw.txt > $(TEST_OUTPUT)/itest-covdata.all.txt
	# exclude generated files from coverage data
	grep -vE $(EXCLUDE_COVERAGE_FILES) $(TEST_OUTPUT)/itest-covdata.all.txt > $(TEST_OUTPUT)/itest-covdata.txt || true

OATS_DIR := internal/testgenerated/oats
OATS_SUITES := sql mongo redis kafka http memcached ai nats amqp
OATS_TOOLS_DIR := $(PROJECT_DIR)/.tools/oats
OATS_BIN_EXPLICIT := $(if $(filter command line environment,$(origin OATS_BIN)),yes,)
GCX_BIN_EXPLICIT := $(if $(filter command line environment,$(origin GCX_BIN)),yes,)
OATS_PATH := $(shell command -v oats 2>/dev/null)
GCX_PATH := $(shell command -v gcx 2>/dev/null)
OATS_SUPPLIED := $(if $(OATS_BIN_EXPLICIT),yes,$(if $(OATS_PATH),yes,))
GCX_SUPPLIED := $(if $(GCX_BIN_EXPLICIT),yes,$(if $(GCX_PATH),yes,))
ifeq ($(OATS_SUPPLIED)$(GCX_SUPPLIED),yesyes)
OATS_BIN ?= $(OATS_PATH)
GCX_BIN ?= $(GCX_PATH)
else
OATS_BIN ?= $(OATS_TOOLS_DIR)/oats
GCX_BIN ?= $(OATS_TOOLS_DIR)/gcx
endif
OATS_FINALIZER := $(OATS_TOOLS_DIR)/weaver-finalizer
OATS_RUNNER = $(abspath $(OBI_MODULE))/scripts/run-oats-with-log.sh

.PHONY: oats-install-tools
oats-install-tools: obi-submodule
	@if [ "$(OATS_BIN_EXPLICIT)" = yes ] && ! command -v "$(OATS_BIN)" >/dev/null 2>&1; then \
		echo "OATS_BIN is not executable or available on PATH: $(OATS_BIN)" >&2; exit 1; \
	fi
	@if [ "$(GCX_BIN_EXPLICIT)" = yes ] && ! command -v "$(GCX_BIN)" >/dev/null 2>&1; then \
		echo "GCX_BIN is not executable or available on PATH: $(GCX_BIN)" >&2; exit 1; \
	fi
	@if [ "$(OATS_SUPPLIED)$(GCX_SUPPLIED)" = yesyes ] && command -v "$(OATS_BIN)" >/dev/null 2>&1 && command -v "$(GCX_BIN)" >/dev/null 2>&1; then \
		echo '### Using supplied OATS and gcx executables'; \
	else \
		$(OBI_MODULE)/scripts/install-oats-tools.sh $(OATS_TOOLS_DIR); \
	fi

# Stable machine-readable source for generated task aliases.
.PHONY: oats-suite-names
oats-suite-names:
	@printf '%s\n' $(OATS_SUITES)

.PHONY: oats-build-finalizer
oats-build-finalizer: vendor-obi
	mkdir -p $(OATS_TOOLS_DIR)
	go build -o $(OATS_FINALIZER) ./$(OATS_DIR)/finalizer

.PHONY: oats-prereq
oats-prereq: vendor-obi oats-install-tools oats-build-finalizer
	mkdir -p $(TEST_OUTPUT)/run
	DOCKER_BUILDKIT=1 $(OCI_BIN) build -t hatest-obi -f internal/test/beyla_extensions/components/beyla/Dockerfile .

.PHONY: $(addprefix oats-test-,$(OATS_SUITES))
$(addprefix oats-test-,$(OATS_SUITES)): oats-test-%: oats-prereq
	mkdir -p $(OATS_DIR)/$*/build
	cd $(OATS_DIR)/$* && OATS_ARTIFACT_DIR="$(PROJECT_DIR)/$(OATS_DIR)/$*/build" $(OATS_RUNNER) build/oats.log $(OATS_BIN) run --config oats-config.yaml --container-runtime docker --gcx $(GCX_BIN) --timeout "$${TESTCASE_TIMEOUT:-5m}" --absent-timeout 10s --no-cache -vvv

.PHONY: oats-test-finalizer
oats-test-finalizer: vendor-obi
	go test -race ./$(OATS_DIR)/finalizer

.PHONY: oats-test
oats-test: $(addprefix oats-test-,$(OATS_SUITES))
	$(MAKE) itest-coverage-data

.PHONY: oats-test-debug
oats-test-debug: oats-prereq
	mkdir -p $(OATS_DIR)/kafka/build
	cd $(OATS_DIR)/kafka && OATS_ARTIFACT_DIR="$(PROJECT_DIR)/$(OATS_DIR)/kafka/build" $(OATS_RUNNER) build/oats.log $(OATS_BIN) run --config oats-config.yaml --container-runtime docker --gcx $(GCX_BIN) --timeout "$${TESTCASE_TIMEOUT:-1h}" --absent-timeout 10s --no-cache --pause-on-failure -vvv

.PHONY: update-licenses check-license
update-licenses: SHELL := bash
update-licenses: .SHELLFLAGS := -o pipefail -c
update-licenses: $(GO_LICENSES) generate-obi-tests
	@echo "### Updating third_party_licenses.csv"
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GO_LICENSES) report --ignore testing --ignore debug --ignore expvar --ignore structs --ignore go --ignore html --ignore text --ignore compress --ignore mime --ignore database --ignore unique --ignore vendor/golang.org --ignore hash --ignore embed --ignore flag --ignore weak --ignore cmp --ignore net --ignore context --ignore bufio --ignore container --ignore crypto --ignore iter --ignore path --ignore strconv --ignore strings --ignore encoding --ignore reflect --ignore fmt --ignore log --ignore maps --ignore errors --ignore io --ignore slices --ignore runtime --ignore syscall --ignore time --ignore sync --ignore sort --ignore bytes --ignore os --ignore regex --ignore internal --ignore math --ignore unicode --ignore go.opentelemetry.io/obi ./... 2>/dev/null | sed 's/\r$$//' > third_party_licenses.csv

check-licenses: update-licenses
	@echo "### Checking third party licenses"
	@if [ "$(strip $(shell git diff HEAD third_party_licenses.csv))" != "" ]; then \
		echo "### Diff for third_party_licenses.csv"; \
		git --no-pager diff -- third_party_licenses.csv; \
		echo "ERROR: third_party_licenses.csv is not up to date. Run 'make update-licenses' and push the changes to your PR"; \
		exit 1; \
	fi

.PHONY: artifact
# Keep these steps sequential (even under `make -j`): vendor-obi may refresh
# the embedded package, so build the Java agent before compiling the binary.
artifact: vendor-obi
	$(MAKE) java-build
	$(MAKE) compile
	@echo "### Packing generated artifact"
	cp LICENSE ./bin
	cp NOTICE ./bin
	cp third_party_licenses.csv ./bin
	tar -C ./bin -cvzf bin/beyla.tar.gz beyla LICENSE NOTICE third_party_licenses.csv

.PHONY: clean-testoutput
clean-testoutput:
	@echo "### Cleaning ${TEST_OUTPUT} folder"
	rm -rf ${TEST_OUTPUT}/*


.PHONY: clang-format
clang-format:
	find ./bpf -type f \( -name "*.c" -o -name "*.h" \) -exec $(CLANG_FORMAT) -i {} +

.PHONY: clean-ebpf-generated-files
clean-ebpf-generated-files:
	find . -name "*_bpfel*" | xargs rm
