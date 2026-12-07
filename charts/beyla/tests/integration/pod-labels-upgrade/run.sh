#!/usr/bin/env bash
set -euo pipefail

chart_dir="$(realpath "$(dirname "${BASH_SOURCE[0]}")/../../..")"
legacy_chart_version="${LEGACY_CHART_VERSION:-1.16.21}"
chart_repository="https://grafana.github.io/helm-charts"
cluster_name="beyla-pod-labels-upgrade-$$"
test_dir="$(mktemp -d)"
kubeconfig="${test_dir}/kubeconfig"
upgrade_log="${test_dir}/legacy-labels-upgrade.log"

export KUBECONFIG="${kubeconfig}"
export HELM_CACHE_HOME="${test_dir}/helm-cache"
export HELM_CONFIG_HOME="${test_dir}/helm-config"
export HELM_DATA_HOME="${test_dir}/helm-data"

cleanup() {
  kind delete cluster --name "${cluster_name}" --kubeconfig "${kubeconfig}" >/dev/null 2>&1 || true
  rm -rf "${test_dir}"
}
trap cleanup EXIT

assert_jsonpath() {
  local namespace="$1"
  local resource="$2"
  local path="$3"
  local expected="$4"
  local actual

  actual="$(kubectl --namespace "${namespace}" get "${resource}" -o "jsonpath=${path}")"
  if [[ "${actual}" != "${expected}" ]]; then
    printf 'Expected %s in namespace %s at %s to be %q, got %q\n' \
      "${resource}" "${namespace}" "${path}" "${expected}" "${actual}" >&2
    exit 1
  fi
}

assert_fixed_daemonset_selector() {
  local namespace="$1"
  local name="$2"
  local release="$3"

  assert_jsonpath "${namespace}" "daemonset/${name}" \
    '{.spec.selector.matchLabels.app\.kubernetes\.io/name}' 'beyla'
  assert_jsonpath "${namespace}" "daemonset/${name}" \
    '{.spec.selector.matchLabels.app\.kubernetes\.io/instance}' "${release}"
  assert_jsonpath "${namespace}" "daemonset/${name}" \
    '{.spec.selector.matchLabels.custom-label}' ''
}

kind create cluster --name "${cluster_name}" --kubeconfig "${kubeconfig}" --wait 60s

# A legacy installation without podLabels keeps the same selectors when labels
# are added and changed on the fixed chart. No waiting for Beyla Pods is needed:
# these assertions exercise Helm upgrades and Kubernetes API validation.
helm upgrade --install legacy-clean beyla \
  --repo "${chart_repository}" \
  --version "${legacy_chart_version}" \
  --namespace legacy-clean \
  --create-namespace \
  --set service.enabled=true
clean_selector_before="$(kubectl --namespace legacy-clean get daemonset legacy-clean-beyla -o jsonpath='{.spec.selector.matchLabels}')"

helm upgrade legacy-clean "${chart_dir}" \
  --namespace legacy-clean \
  --set service.enabled=true \
  --set podLabels.custom-label=first
clean_selector_after_add="$(kubectl --namespace legacy-clean get daemonset legacy-clean-beyla -o jsonpath='{.spec.selector.matchLabels}')"
[[ "${clean_selector_after_add}" == "${clean_selector_before}" ]]
assert_fixed_daemonset_selector legacy-clean legacy-clean-beyla legacy-clean
assert_jsonpath legacy-clean daemonset/legacy-clean-beyla \
  '{.spec.template.metadata.labels.custom-label}' 'first'
assert_jsonpath legacy-clean service/legacy-clean-beyla \
  '{.spec.selector.custom-label}' ''

helm upgrade legacy-clean "${chart_dir}" \
  --namespace legacy-clean \
  --set service.enabled=true \
  --set podLabels.custom-label=second \
  --set 'podLabels.app\.kubernetes\.io/name=not-beyla' \
  --set 'podLabels.app\.kubernetes\.io/instance=not-legacy-clean'
clean_selector_after_change="$(kubectl --namespace legacy-clean get daemonset legacy-clean-beyla -o jsonpath='{.spec.selector.matchLabels}')"
[[ "${clean_selector_after_change}" == "${clean_selector_before}" ]]
assert_fixed_daemonset_selector legacy-clean legacy-clean-beyla legacy-clean
assert_jsonpath legacy-clean daemonset/legacy-clean-beyla \
  '{.spec.template.metadata.labels.custom-label}' 'second'
assert_jsonpath legacy-clean daemonset/legacy-clean-beyla \
  '{.spec.template.metadata.labels.app\.kubernetes\.io/name}' 'beyla'
assert_jsonpath legacy-clean daemonset/legacy-clean-beyla \
  '{.spec.template.metadata.labels.app\.kubernetes\.io/instance}' 'legacy-clean'

# A legacy installation that already used podLabels has an immutable selector
# containing those labels. Removing them requires one final DaemonSet recreation.
helm upgrade --install legacy-labeled beyla \
  --repo "${chart_repository}" \
  --version "${legacy_chart_version}" \
  --namespace legacy-labeled \
  --create-namespace \
  --set service.enabled=true \
  --set podLabels.custom-label=before
assert_jsonpath legacy-labeled daemonset/legacy-labeled-beyla \
  '{.spec.selector.matchLabels.custom-label}' 'before'

if helm upgrade legacy-labeled "${chart_dir}" \
  --namespace legacy-labeled \
  --set service.enabled=true \
  --set podLabels.custom-label=before >"${upgrade_log}" 2>&1; then
  printf 'Expected the legacy selector with podLabels to reject an in-place upgrade\n' >&2
  exit 1
fi
if ! grep -q 'DaemonSet.apps' "${upgrade_log}" || ! grep -q 'field is immutable' "${upgrade_log}"; then
  printf 'Upgrade failed for an unexpected reason:\n' >&2
  cat "${upgrade_log}" >&2
  exit 1
fi
assert_jsonpath legacy-labeled daemonset/legacy-labeled-beyla \
  '{.spec.selector.matchLabels.custom-label}' 'before'

kubectl --namespace legacy-labeled delete daemonset legacy-labeled-beyla
helm upgrade legacy-labeled "${chart_dir}" \
  --namespace legacy-labeled \
  --set service.enabled=true \
  --set podLabels.custom-label=after
assert_fixed_daemonset_selector legacy-labeled legacy-labeled-beyla legacy-labeled
assert_jsonpath legacy-labeled daemonset/legacy-labeled-beyla \
  '{.spec.template.metadata.labels.custom-label}' 'after'

printf 'Pod label upgrade compatibility checks passed\n'
