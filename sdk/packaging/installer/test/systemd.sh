#!/usr/bin/env bash
set -euo pipefail

OCI_BIN=${OCI_BIN:-docker}
OLD=${1:?usage: systemd.sh GENERIC_INSTALLER_OLD GENERIC_INSTALLER_NEW}
NEW=${2:?usage: systemd.sh GENERIC_INSTALLER_OLD GENERIC_INSTALLER_NEW}
IMAGE=grafana-opentelemetry-installer-systemd-test
NAME=grafana-opentelemetry-installer-systemd-$$
SECRET='glc_synthetic_secret_value'

failures=0

cleanup() {
  "$OCI_BIN" rm -f "$NAME" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
WORK=$(mktemp -d)
trap cleanup EXIT

in_host() { "$OCI_BIN" exec "$NAME" bash -c "$*"; }

check() {
  local description=$1
  shift
  if "$@"; then
    echo "ok   $description"
  else
    echo "FAIL $description"
    failures=$((failures + 1))
  fi
}

service_environment() {
  # shellcheck disable=SC2016
  in_host 'tr "\0" "\n" < /proc/$(systemctl show -p MainPID --value alloy.service)/environ'
}

service_has() { grep -qxF -- "$1" < <(service_environment); }
service_lacks() { ! grep -qF -- "$1" < <(service_environment); }

INJECTOR=/opt/grafana-opentelemetry/current/injector/libotelinject.so
preload_has() { in_host "grep -qxF -- '$1' /etc/ld.so.preload"; }
preload_lacks() { ! in_host "grep -qxF -- '$1' /etc/ld.so.preload 2>/dev/null"; }

build_image() {
  printf 'FROM ubuntu:24.04\nRUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq systemd systemd-sysv python3 >/dev/null\nSTOPSIGNAL SIGRTMIN+3\nCMD ["/sbin/init"]\n' |
    "$OCI_BIN" build -q -t "$IMAGE" - >/dev/null
}

start_host() {
  "$OCI_BIN" run -d --name "$NAME" --privileged --cgroupns=host --tmpfs /run --tmpfs /run/lock \
    -v /sys/fs/cgroup:/sys/fs/cgroup:rw "$IMAGE" >/dev/null
  in_host 'systemctl is-system-running --wait >/dev/null || true'
  "$OCI_BIN" cp "$OLD" "$NAME":/root/generic-old
  "$OCI_BIN" cp "$NEW" "$NAME":/root/generic-new
}

write_configuration() {
  mkdir -p "$WORK/first" "$WORK/rotated" "$WORK/broken"
  printf 'logging {\n  level = sys.env("ALLOY_LOG_LEVEL")\n}\n' >"$WORK/first/config.alloy"
  cat >"$WORK/first/alloy.env" <<ENV
# comment
; another comment
ALLOY_LOG_LEVEL=debug
GCLOUD_RW_API_KEY="$SECRET"
SINGLE='single quoted \\ value'
ENV
  printf 'SPACED=   padded value   \n' >>"$WORK/first/alloy.env"
  printf 'EMPTY=\n' >>"$WORK/first/alloy.env"
  printf 'ALLOY_LOG_LEVEL=warn\nGCLOUD_RW_API_KEY=rotated_value\nHOSTNAME=rotated-host\n' >"$WORK/rotated/alloy.env"
  printf 'logging {\n  level = sys.env("ALLOY_LOG_LEVEL")\n' >"$WORK/broken/config.alloy"
  printf 'ALLOY_LOG_LEVEL=debug\n' >"$WORK/broken/alloy.env"
  "$OCI_BIN" cp "$WORK/first" "$NAME":/root/first
  "$OCI_BIN" cp "$WORK/rotated" "$NAME":/root/rotated
  "$OCI_BIN" cp "$WORK/broken" "$NAME":/root/broken
}

main() {
  build_image
  start_host
  write_configuration

  unrelated=$(in_host "sed -n '/^[[:space:]]*libm\.so\.6 /s/.*=> //p' <(ldconfig -p) | head -1")
  in_host "printf '%s\n' '$unrelated' >/etc/ld.so.preload"

  in_host '/root/generic-old install'
  check "install adds the injector to /etc/ld.so.preload" preload_has "$INJECTOR"
  check "install keeps the unrelated preload entry" preload_has "$unrelated"
  check "the installed unit passes systemd-analyze verify" in_host 'systemd-analyze verify /etc/systemd/system/alloy.service'
  check "a generic install does not enable Alloy" bash -c "! $OCI_BIN exec $NAME systemctl is-enabled --quiet alloy.service"
  check "a generic install does not start Alloy" bash -c "! $OCI_BIN exec $NAME systemctl is-active --quiet alloy.service"
  in_host '/root/generic-old uninstall --purge'
  check "uninstall removes the injector from /etc/ld.so.preload" preload_lacks "$INJECTOR"
  check "uninstall keeps the unrelated preload entry" preload_has "$unrelated"
  in_host 'rm -f /etc/ld.so.preload'

  in_host '/root/generic-old personalize --from /root/first --output /root/personalized-first'
  in_host '/root/generic-new personalize --from /root/rotated --output /root/personalized-rotated'
  in_host '/root/generic-new personalize --from /root/broken --output /root/personalized-broken'
  # shellcheck disable=SC2016
  check "the personalized executable is private" in_host '[ "$(stat -c %a /root/personalized-first)" = 700 ]'

  in_host '/root/personalized-first install --start'
  check "install without other entries creates /etc/ld.so.preload with the injector" preload_has "$INJECTOR"
  check "install --start leaves Alloy active" in_host 'systemctl is-active --quiet alloy.service'
  check "install --start enables Alloy" in_host 'systemctl is-enabled --quiet alloy.service'
  # shellcheck disable=SC2016
  check "alloy.env is private" in_host '[ "$(stat -c %a /etc/grafana-opentelemetry/alloy.env)" = 600 ]'
  check "the service sees a plain value" service_has "ALLOY_LOG_LEVEL=debug"
  check "the service sees a double-quoted value" service_has "GCLOUD_RW_API_KEY=$SECRET"
  check "the service sees a single-quoted value" service_has 'SINGLE=single quoted \ value'
  check "the service sees a padded value trimmed" service_has "SPACED=padded value"
  check "the service sees an empty value" service_has "EMPTY="
  check "the service gets the HOSTNAME of its unit" service_has "HOSTNAME=$(in_host "cat /proc/sys/kernel/hostname")"

  in_host 'python3 -c "import os, time; open(\"/tmp/app-environment\", \"w\").write(\"\\n\".join(k + \"=\" + v for k, v in os.environ.items()))"'
  check "an instrumented application is injected with env.conf" in_host 'grep -q "^OTEL_EXPORTER_OTLP_ENDPOINT=" /tmp/app-environment'
  check "an instrumented application never sees the Alloy credentials" in_host "! grep -q -e $SECRET -e GCLOUD_RW_API_KEY -e ALLOY_LOG_LEVEL /tmp/app-environment"

  in_host '/root/personalized-rotated install'
  check "rotation restarts Alloy with the new credentials" service_has "GCLOUD_RW_API_KEY=rotated_value"
  check "alloy.env overrides the HOSTNAME of the unit" service_has "HOSTNAME=rotated-host"
  check "rotation leaves no trace of the old credentials" service_lacks "$SECRET"
  check "rotation keeps Alloy active" in_host 'systemctl is-active --quiet alloy.service'

  in_host 'cp /etc/grafana-opentelemetry/alloy.env /tmp/alloy.env.before; cp /etc/grafana-opentelemetry/config.alloy /tmp/config.alloy.before'
  check "a rejected configuration fails the install" bash -c "! $OCI_BIN exec $NAME /root/personalized-broken install"
  check "a rejected configuration leaves Alloy active" in_host 'systemctl is-active --quiet alloy.service'
  check "a rejected configuration keeps the credentials" in_host 'cmp /etc/grafana-opentelemetry/alloy.env /tmp/alloy.env.before'
  check "a rejected configuration keeps config.alloy" in_host 'cmp /etc/grafana-opentelemetry/config.alloy /tmp/config.alloy.before'
  check "a rejected configuration leaves the running service on the rotated credentials" service_has "GCLOUD_RW_API_KEY=rotated_value"

  in_host '/root/generic-new uninstall'
  check "uninstall removes the injector from /etc/ld.so.preload" preload_lacks "$INJECTOR"
  check "uninstall removes /etc/ld.so.preload when no entries remain" bash -c "! $OCI_BIN exec $NAME test -e /etc/ld.so.preload"
  check "uninstall keeps the release that the injected shell still runs under" in_host 'ls /opt/grafana-opentelemetry | grep -q "^[0-9]"'
  check "uninstall clears the configuration ownership of the retained manifest" in_host 'grep -q "\"provisioned\": null" /opt/grafana-opentelemetry/manifest.json && grep -q "\"editableFileHashes\": {}" /opt/grafana-opentelemetry/manifest.json'
  check "uninstall keeps the credentials without --purge" in_host 'test -f /etc/grafana-opentelemetry/alloy.env'
  in_host '/root/generic-new uninstall --purge'
  check "a later purge, from a process that is not injected, removes the retained release" bash -c "! $OCI_BIN exec $NAME test -e /opt/grafana-opentelemetry"
  check "a later purge removes the configuration and the credentials" bash -c "! $OCI_BIN exec $NAME test -e /etc/grafana-opentelemetry"
  check "uninstall disables the unit it removes" bash -c "! $OCI_BIN exec $NAME test -L /etc/systemd/system/multi-user.target.wants/alloy.service"
  in_host 'rm -rf /etc/grafana-opentelemetry'

  in_host '/root/generic-new install'
  in_host 'systemctl enable alloy.service >/dev/null 2>&1'
  in_host '/root/generic-new personalize --from /root/first --output /root/personalized-first-new'
  in_host '/root/personalized-first-new install --start'
  in_host '/root/generic-new uninstall --purge'
  check "uninstall disables the unit it removes, whoever enabled it" bash -c "! $OCI_BIN exec $NAME test -L /etc/systemd/system/multi-user.target.wants/alloy.service"

  if [ "$failures" -ne 0 ]; then
    echo "$failures check(s) failed"
    exit 1
  fi
  echo "all checks passed"
}

main
