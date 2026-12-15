OCI_BIN ?= docker
IMAGE ?= ghcr.io/grafana/beyla/inject-sdk-image:dev
SDK_DIST ?=
SDK_ARCH ?=

.PHONY: image

image:
	@test -n "$(SDK_DIST)" || { echo "error: SDK_DIST (the SDK artifact directory) is required" >&2; exit 1; }
	@test "$(SDK_ARCH)" = amd64 -o "$(SDK_ARCH)" = arm64 || { echo "error: SDK_ARCH (amd64 or arm64, the architecture of SDK_DIST) is required" >&2; exit 1; }
	$(OCI_BIN) build --platform linux/$(SDK_ARCH) --load \
		--build-context "artifacts=$(SDK_DIST)" -t $(IMAGE) -f Dockerfile .
