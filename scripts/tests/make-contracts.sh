#!/usr/bin/env bash
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
tmp=$(cd "$(mktemp -d)" && pwd -P)
trap 'rm -rf "$tmp"' EXIT

# Make never invokes Mise, even if it is on PATH. Every make call below runs
# with this mise first on PATH.
mkdir -p "$tmp/hostile-bin"
cat >"$tmp/hostile-bin/mise" <<'SH'
#!/usr/bin/env bash
touch "$MISE_SENTINEL"
exit 97
SH
chmod +x "$tmp/hostile-bin/mise"
export MISE_SENTINEL="$tmp/mise-was-called"
export PATH="$tmp/hostile-bin:$PATH"

run_make() {
  if ! make -s "$@" >"$tmp/make.log" 2>&1; then
    cat "$tmp/make.log" >&2
    exit 1
  fi
}

for goal in all build build-native verify lint lint-native fmt generate docker-generate vendor-obi vendor-obi-native \
  compile test artifact integration-test oats-test java-build; do
  if ! plan=$(make -n -C "$root" "$goal" 2>&1); then
    printf '%s\n' "$plan" >&2
    exit 1
  fi
  if grep -qE '(^|[^[:alnum:]_.-])mise([[:space:]]|$)' <<<"$plan"; then
    echo "make $goal invokes mise" >&2
    exit 1
  fi
done

# Native build preserves the required order: OBI generation/vendoring, Java
# agent embedding, then Go compilation. The native lint wrapper uses shared
# lint recipes and clang-tidy without invoking Docker.
native_build=$(make -n -C "$root" build-native 2>&1)
vendor_line=$(grep -nF 'make vendor-obi-native' <<<"$native_build" | head -1 | cut -d: -f1)
java_line=$(grep -nF 'make java-build' <<<"$native_build" | head -1 | cut -d: -f1)
compile_line=$(grep -nF 'make compile' <<<"$native_build" | head -1 | cut -d: -f1)
[[ -n $vendor_line && -n $java_line && -n $compile_line && $vendor_line -lt $java_line && $java_line -lt $compile_line ]]
native_lint=$(make -n -C "$root" lint-native 2>&1)
grep -qF 'make NATIVE_LINT=1 lint' <<<"$native_lint"
grep -qF 'shellcheck ' <<<"$native_lint"
grep -qF 'clang-tidy' <<<"$native_lint"
if grep -qE '(^|[[:space:]])docker([[:space:]]|$)' <<<"$native_lint"; then
  echo 'make lint-native invokes Docker' >&2
  exit 1
fi
override_lint=$(make -n -C "$root" lint-native SHELLCHECK=/approved/bin/shellcheck 2>&1)
grep -qF '/approved/bin/shellcheck' <<<"$override_lint"

# Make uses the Dockerfile's digest-pinned generator image.
gen_img=$(sed -n 's/^ARG GEN_IMG=//p' "$root/Dockerfile")
[[ $gen_img == *@sha256:* ]]
grep -qF -- "--entrypoint /bin/sh $gen_img " <<<"$(make -n -C "$root" docker-generate)"
grep -qF "GEN_IMG=\"$gen_img\"" <<<"$(make -n -C "$root" docker-generate)"

# The standalone Renovate dependency policy target feeds tracked paths to Flint
# and excludes generated/vendor trees without becoming part of native lint.
mkdir -p "$tmp/bin"
cat >"$tmp/bin/flint" <<'SH'
#!/usr/bin/env bash
printf '%s\n' "$*" >"$FLINT_ARGS"
cat >"$FLINT_FILES"
SH
chmod +x "$tmp/bin/flint"
FLINT_ARGS="$tmp/flint-args" FLINT_FILES="$tmp/flint-files" PATH="$tmp/bin:$PATH" \
  run_make -C "$root" check-renovate-deps
grep -qF 'checker renovate-deps --files-from -' "$tmp/flint-args"
if grep -qE '^(\.obi-src|vendor|internal/testgenerated)/' "$tmp/flint-files"; then
  echo 'check-renovate-deps includes an excluded generated/vendor path' >&2
  exit 1
fi

# Shell linting also selects extensionless scripts by their shebang.
grep -qE -- '--apply-ignore .*hooks/pre-commit( |$)' <<<"$(make -n -C "$root" lint-shell)"

# The integration matrix keeps multiple test paths as separate arguments,
# including when a filename contains spaces.
matrix_dir="$tmp/matrix inputs"
mkdir -p "$matrix_dir"
cat >"$matrix_dir/first file_test.go" <<'GO'
//go:build integration

package test

func TestAlpha() {}
GO
cat >"$matrix_dir/second_test.go" <<'GO'
//go:build integration

package test

func TestBeta() {}
GO
printf '{}\n' >"$tmp/matrix-weights.json"
matrix_output=$(WEIGHTS_FILE="$tmp/matrix-weights.json" \
  bash "$root/scripts/generate-integration-matrix.sh" "" "$matrix_dir" 2 Test 2>&1)
grep -q "Total tests matching 'Test': 2" <<<"$matrix_output"
grep -q 'TestAlpha' <<<"$matrix_output"
grep -q 'TestBeta' <<<"$matrix_output"

# kind comes from TOOLS_DIR, and an explicit KIND override still wins without
# being reinstalled, even when older than the tools module. Mocks ensure
# cleanup invokes no real containers or images.
mkdir -p "$tmp/bin" "$tmp/tools"
cat >"$tmp/bin/docker" <<'SH'
#!/usr/bin/env bash
exit 0
SH
cat >"$tmp/tools/kind" <<'SH'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$KIND_LOG"
SH
chmod +x "$tmp/bin/docker" "$tmp/tools/kind"
cp "$tmp/tools/kind" "$tmp/custom-kind"
touch -t 200001010000 "$tmp/custom-kind"
KIND_LOG="$tmp/kind" run_make -C "$root" cleanup-integration-test \
  TOOLS_DIR="$tmp/tools" OCI_BIN="$tmp/bin/docker" COMPOSE_ARGS=
grep -q 'delete cluster' "$tmp/kind"
KIND_LOG="$tmp/kind-override" run_make -C "$root" cleanup-integration-test \
  KIND="$tmp/custom-kind" OCI_BIN="$tmp/bin/docker" COMPOSE_ARGS=
grep -q 'delete cluster' "$tmp/kind-override"

# Integration coverage obeys the configured exclusion expression.
mkdir -p "$tmp/cov-bin" "$tmp/test-output"
cat >"$tmp/cov-bin/go" <<'SH'
#!/usr/bin/env bash
if [[ "$*" == *'covdata textfmt'* ]]; then
  while (($#)); do
    if [[ $1 == -o ]]; then shift; printf 'mode: set\ncustom.go:1.1,2.1 1 1\nkeep.go:1.1,2.1 1 1\n' >"$1"; fi
    shift || true
  done
fi
SH
chmod +x "$tmp/cov-bin/go"
PATH="$tmp/cov-bin:$PATH" run_make -C "$root" itest-coverage-data \
  TEST_OUTPUT="$tmp/test-output" EXCLUDE_COVERAGE_FILES=custom.go
grep -q custom.go "$tmp/test-output/itest-covdata.txt" && exit 1
grep -q keep.go "$tmp/test-output/itest-covdata.txt"

# The workflow passes the shard ID, and the target reads the matching profile
# (not a profile written by another shard).
coverage_step=$(sed -n '/- name: Exclude generated files from coverage/,/- name: Report coverage/p' \
  "$root/.github/workflows/pull_request.yml")
# shellcheck disable=SC2016 # The workflow's literal shell expansion is expected.
grep -qF 'make cov-exclude-generated-shard SHARD_ID="${MATRIX_ID}"' <<<"$coverage_step"
mkdir -p "$tmp/shard-output"
printf 'mode: set\nkeep-3.go:1.1,2.1 1 1\n' >"$tmp/shard-output/cover-shard-3.all.txt"
printf 'mode: set\nwrong-shard.go:1.1,2.1 1 1\n' >"$tmp/shard-output/cover-shard-2.all.txt"
run_make -C "$root" cov-exclude-generated-shard \
  TEST_OUTPUT="$tmp/shard-output" SHARD_ID=3 EXCLUDE_COVERAGE_FILES=never-match
grep -q keep-3.go "$tmp/shard-output/cover-shard-3.txt"
[[ ! -e "$tmp/shard-output/cover-shard-2.txt" ]]

# Unit-shard packages are a whitespace-separated list, which may span lines,
# and each is passed as a separate argument.
cat >"$tmp/bin/setup-envtest" <<'SH'
#!/usr/bin/env bash
echo /fake/envtest
SH
cat >"$tmp/bin/gotestsum" <<'SH'
#!/usr/bin/env bash
printf '<%s>\n' "$@" >"$GOTESTSUM_LOG"
SH
chmod +x "$tmp/bin/setup-envtest" "$tmp/bin/gotestsum"
mkdir -p "$tmp/unit-output"
GOTESTSUM_LOG="$tmp/gotestsum" run_make -C "$root" run-unit-test-shard \
  ENVTEST="$tmp/bin/setup-envtest" GOTESTSUM="$tmp/bin/gotestsum" \
  TEST_OUTPUT="$tmp/unit-output" SHARD_ID=3 UNIT_TEST_PACKAGES=$'./pkg/alpha  ./pkg/beta\n./pkg/gamma'
grep -Fx '<./pkg/alpha>' "$tmp/gotestsum" >/dev/null
grep -Fx '<./pkg/beta>' "$tmp/gotestsum" >/dev/null
grep -Fx '<./pkg/gamma>' "$tmp/gotestsum" >/dev/null

# OATS suites run the OATS CLI from the suite directory, with the shared
# tools, artifact directory, log and timeouts. A fixture tree keeps this check
# independent of OBI generation; -o skips the real prerequisites.
fixture="$tmp/oats-repo"
suites=(sql mongo redis kafka http memcached ai nats amqp)
mkdir -p "$fixture/.obi-src/scripts" "$fixture/.tools/oats" "$fixture/scripts"
cp "$root/Makefile" "$root/go.mod" "$fixture/"
cp "$root/scripts/generate-dir-matrix.sh" "$fixture/scripts/"
for suite in "${suites[@]}" common; do
  mkdir -p "$fixture/internal/testgenerated/oats/$suite"
  printf 'meta:\n  version: 3\ncases: []\n' >"$fixture/internal/testgenerated/oats/$suite/oats-config.yaml"
done
cat >"$fixture/.obi-src/scripts/run-oats-with-log.sh" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
log=$1
shift
mkdir -p "$(dirname "$log")"
"$@" 2>&1 | tee "$log"
SH
cat >"$fixture/.tools/oats/oats" <<'SH'
#!/usr/bin/env bash
printf '%s|%s|%s\n' "$PWD" "$*" "${OATS_ARTIFACT_DIR:-}" >>"$OATS_CALL_LOG"
SH
chmod +x "$fixture/.obi-src/scripts/run-oats-with-log.sh" "$fixture/.tools/oats/oats"

oats_args() {
  echo "run --config oats-config.yaml --container-runtime docker --gcx $fixture/.tools/oats/gcx --timeout $1 --absent-timeout 10s --no-cache$2 -vvv"
}
for suite in "${suites[@]}"; do
  suite_dir="$fixture/internal/testgenerated/oats/$suite"
  OATS_CALL_LOG="$tmp/oats-$suite" run_make -C "$fixture" -o oats-prereq "oats-test-$suite"
  [[ $(cat "$tmp/oats-$suite") == "$suite_dir|$(oats_args 5m '')|$suite_dir/build" ]]
  [[ -f "$suite_dir/build/oats.log" ]]
done
OATS_CALL_LOG="$tmp/oats-timeout" TESTCASE_TIMEOUT=7m run_make -C "$fixture" -o oats-prereq oats-test-sql
grep -qF -- "--timeout 7m " "$tmp/oats-timeout"
kafka_dir="$fixture/internal/testgenerated/oats/kafka"
OATS_CALL_LOG="$tmp/oats-debug" run_make -C "$fixture" -o oats-prereq oats-test-debug
[[ $(cat "$tmp/oats-debug") == "$kafka_dir|$(oats_args 1h ' --pause-on-failure')|$kafka_dir/build" ]]

# The OATS matrix lists every generated suite directory.
oats_matrix=$(make -s -C "$fixture" oats-integration-test-matrix-json 2>/dev/null)
for suite in "${suites[@]}" common; do
  grep -qF "\"basename\":\"$suite\"" <<<"$oats_matrix"
done

[[ ! -e "$MISE_SENTINEL" ]]
echo 'Make contract tests passed'
