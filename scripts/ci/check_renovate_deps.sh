#!/usr/bin/env bash
set -euo pipefail

# Keep the normal checker as the sole green-path invocation. Only regenerate
# after Flint positively identifies a stale snapshot; other failures must not
# be disguised as an inventory update.
inventory=.github/renovate-tracked-deps.json
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
git ls-files -- . ':!.obi-src/**' ':!vendor/**' ':!internal/testgenerated/**' >"$tmp/files"

set +e
flint checker renovate-deps --files-from "$tmp/files" >"$tmp/stdout" 2>"$tmp/stderr"
status=$?
set -e
cat "$tmp/stdout"
cat "$tmp/stderr" >&2
if [[ $status -eq 0 ]]; then
  exit 0
fi

if ! python3 - "$tmp/stdout" <<'PY'
import json
import sys

try:
    report = json.load(open(sys.argv[1], encoding="utf-8"))
except (OSError, json.JSONDecodeError):
    raise SystemExit(1)

stale = any(
    "ERROR: renovate-tracked-deps.json is out of date."
    in result.get("message", {}).get("text", "")
    for run in report.get("runs", [])
    for result in run.get("results", [])
)
raise SystemExit(0 if stale else 1)
PY
then
  exit "$status"
fi

mkdir -p "${RUNNER_TEMP:?RUNNER_TEMP must be set by GitHub Actions}/renovate-deps"
artifact_dir="$RUNNER_TEMP/renovate-deps"
cp "$inventory" "$tmp/original.json"

if ! flint checker renovate-deps --fix --files-from "$tmp/files"; then
  echo 'Flint could not regenerate the stale Renovate inventory.' >&2
  exit 1
fi
cp "$inventory" "$artifact_dir/renovate-tracked-deps.json"
python3 -m json.tool "$artifact_dir/renovate-tracked-deps.json" >/dev/null
set +e
diff -u --label "a/$inventory" --label "b/$inventory" "$tmp/original.json" "$inventory" >"$artifact_dir/renovate-deps.patch"
diff_status=$?
set -e
if [[ $diff_status -ne 1 || ! -s "$artifact_dir/renovate-deps.patch" ]]; then
  echo 'Could not produce the Renovate inventory patch.' >&2
  exit 1
fi
cp "$tmp/original.json" "$inventory"

echo 'stale=true' >>"${GITHUB_OUTPUT:?GITHUB_OUTPUT must be set by GitHub Actions}"
run_attempt=${GITHUB_RUN_ATTEMPT:-1}
summary="The Renovate dependency inventory is stale. Download the PR artifact \`renovate-deps-${run_attempt}\`, review the diff, then run \`git apply renovate-deps.patch\`."
echo "$summary" >&2
if [[ -n ${GITHUB_STEP_SUMMARY:-} ]]; then
  printf '%s\n' "$summary" >>"$GITHUB_STEP_SUMMARY"
fi
exit "$status"
