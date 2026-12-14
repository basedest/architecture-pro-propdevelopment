#!/usr/bin/env bash
set -euo pipefail
DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
: "${KUBECONFIG:?Укажите изолированный KUBECONFIG}" "${PD_PROFILE:?Укажите профиль лаборатории}"
[[ "$KUBECONFIG" != *:* && -s "$KUBECONFIG" && $(kubectl config current-context) == "$PD_PROFILE" ]] || { echo 'Неверный kubeconfig или контекст' >&2; exit 1; }
command -v gator >/dev/null
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
check_gator() {
  local file=$1 expected=$2 result status=0
  result=$(gator test -f="$DIR/gatekeeper/" -f="$DIR/01-create-namespace.yaml" -f="$file" 2>&1) || status=$?
  if [[ $expected == pass ]]; then
    [[ $status -eq 0 ]] || { echo "Gator неожиданно отклонил $file: $result" >&2; exit 1; }
  else
    [[ $status -eq 1 && $result == *"$expected"* ]] || { echo "Ожидался отказ Gator $expected для $file: $result" >&2; exit 1; }
  fi
  echo "Gator: $(basename "$file") — $expected"
}
check_gator "$DIR/insecure-manifests/01-privileged-pod.yaml" deny-privileged
check_gator "$DIR/insecure-manifests/02-hostpath-pod.yaml" deny-hostpath
check_gator "$DIR/insecure-manifests/03-root-user-pod.yaml" require-nonroot
for f in "$DIR"/secure-manifests/*.yaml; do check_gator "$f" pass; done
kubectl create --dry-run=client -f "$DIR/secure-manifests/01-secure.yaml" -o json > "$work/base.json"
jq 'del(.spec.containers[0].securityContext.readOnlyRootFilesystem)' "$work/base.json" > "$work/missing-readonly.json"
jq '.spec.containers[0].securityContext.readOnlyRootFilesystem = false' "$work/base.json" > "$work/false-readonly.json"
jq '.spec.containers[0].securityContext.runAsUser = 0' "$work/base.json" > "$work/uid-zero.json"
jq 'del(.spec.securityContext.runAsNonRoot)' "$work/base.json" > "$work/missing-nonroot.json"
jq '.spec.initContainers = [{"name":"init", "image":"example", "securityContext":{"runAsNonRoot":false,"readOnlyRootFilesystem":true}}]' "$work/base.json" > "$work/init-nonroot.json"
jq '.spec.ephemeralContainers = [{"name":"debug", "image":"example", "securityContext":{"privileged":true,"readOnlyRootFilesystem":true}}]' "$work/base.json" > "$work/ephemeral-privileged.json"
check_gator "$work/missing-readonly.json" require-readonly-root
check_gator "$work/false-readonly.json" require-readonly-root
check_gator "$work/uid-zero.json" require-nonroot
check_gator "$work/missing-nonroot.json" require-nonroot
check_gator "$work/init-nonroot.json" require-nonroot
check_gator "$work/ephemeral-privileged.json" deny-privileged
# Базовый Pod наследует runAsNonRoot от Pod, что проверено положительным случаем выше.
jq --arg name "gk-check-$(date +%s)-${RANDOM}-${RANDOM}" '.metadata.name = $name | .spec.containers[0].securityContext.readOnlyRootFilesystem = false' "$work/base.json" > "$work/webhook.json"
deadline=$((SECONDS + 90))
while :; do
  status=0
  result=$(kubectl create --dry-run=server -f "$work/webhook.json" 2>&1) || status=$?
  if [[ $status -ne 0 && $result == *validation.gatekeeper.sh* && $result == *require-readonly-root* ]]; then
    echo 'Gatekeeper отклонил require-readonly-root'; break
  fi
  if [[ $status -ne 0 || $SECONDS -ge $deadline ]]; then
    echo "Ожидался отказ Gatekeeper require-readonly-root: $result" >&2; exit 1
  fi
  sleep 2
done
kubectl -n audit-zone wait --for=condition=Ready pod/secure-01 pod/secure-02 pod/secure-03 --timeout=120s
kubectl -n audit-zone get pods -o json | jq -e '[.items[].metadata.name] | sort == ["secure-01", "secure-02", "secure-03"]' >/dev/null || { echo 'В audit-zone обнаружены посторонние Pod' >&2; exit 1; }
