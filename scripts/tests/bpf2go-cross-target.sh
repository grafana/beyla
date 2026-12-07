#!/usr/bin/env bash
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

host_os=$(go env GOHOSTOS)
host_arch=$(go env GOHOSTARCH)
if [[ "$host_os" == linux ]]; then target_os=darwin; else target_os=linux; fi
if [[ "$host_arch" == arm64 ]]; then target_arch=amd64; else target_arch=arm64; fi

check_host_binary() {
  "$1" -h >/dev/null 2>&1
  local info
  info=$(go version -m "$1")
  grep -q "GOOS=$host_os$" <<<"$info"
  grep -q "GOARCH=$host_arch$" <<<"$info"
}

echo "Installing bpf2go with a $target_os/$target_arch target in the environment"
GOOS=$target_os GOARCH=$target_arch GOARM=7 \
  make -s -C "$root" "$tmp/env/bpf2go" TOOLS_DIR="$tmp/env" >/dev/null
check_host_binary "$tmp/env/bpf2go"

echo "Installing bpf2go with a $target_os/$target_arch target on the command line"
make -s -C "$root" "$tmp/cmdline/bpf2go" TOOLS_DIR="$tmp/cmdline" \
  GOOS=$target_os GOARCH=$target_arch >/dev/null
check_host_binary "$tmp/cmdline/bpf2go"

# OBI generation must use the host-built bpf2go instead of building its own
# for the target platform.
plan=$(make -n -C "$root" generate TOOLS_DIR="$tmp/env" GOOS=$target_os GOARCH=$target_arch)
grep -q "make generate\(/all\)\? BPF2GO=$tmp/env/bpf2go$" <<<"$plan"

echo "Cross-target bpf2go regression passed"
