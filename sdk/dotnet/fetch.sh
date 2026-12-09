#!/bin/sh
# Download the OpenTelemetry .NET auto-instrumentation distributions (glibc and
# musl) matching the pinned OpenTelemetry Operator release.
#
# Usage: fetch.sh <amd64|arm64> <output-dir>
# Creates <output-dir>/glibc and <output-dir>/musl.
set -eu

arch=${1:?usage: fetch.sh <amd64|arm64> <output-dir>}
out=${2:?usage: fetch.sh <amd64|arm64> <output-dir>}
here=$(cd -- "$(dirname -- "$0")" && pwd)

case ${arch} in
amd64) dotnet_arch=x64 ;;
arm64) dotnet_arch=arm64 ;;
*)
  echo "architecture unsupported: ${arch}" >&2
  exit 1
  ;;
esac

operator_version=$(cat "${here}/../opentelemetry-operator/version.txt")
version="v$(curl -sSfL "https://raw.githubusercontent.com/open-telemetry/opentelemetry-operator/v${operator_version}/autoinstrumentation/dotnet/version.txt")"
base="https://github.com/open-telemetry/opentelemetry-dotnet-instrumentation/releases/download/${version}"

mkdir -p "${out}/glibc" "${out}/musl"
for libc in glibc musl; do
  zip="${out}/dotnet-instrumentation-${libc}.zip"
  curl -sSfL -o "${zip}" "${base}/opentelemetry-dotnet-instrumentation-linux-${libc}-${dotnet_arch}.zip"
  unzip -q "${zip}" -d "${out}/${libc}"
  rm -f "${zip}"
done
