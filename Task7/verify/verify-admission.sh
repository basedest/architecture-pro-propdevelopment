#!/usr/bin/env bash
set -euo pipefail
DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
: "${KUBECONFIG:?Укажите изолированный KUBECONFIG}" "${PD_PROFILE:?Укажите профиль лаборатории}"
[[ "$KUBECONFIG" != *:* && -s "$KUBECONFIG" && $(kubectl config current-context) == "$PD_PROFILE" ]] || { echo 'Неверный kubeconfig или контекст' >&2; exit 1; }
for mode in enforce audit warn; do
  value=$(kubectl get namespace audit-zone -o json | jq -r --arg key "pod-security.kubernetes.io/$mode" '.metadata.labels[$key] // ""')
  version=$(kubectl get namespace audit-zone -o json | jq -r --arg key "pod-security.kubernetes.io/$mode-version" '.metadata.labels[$key] // ""')
  [[ $value == restricted && $version == v1.36 ]] || { echo "Неверные метки $mode" >&2; exit 1; }
done
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
unique_json() {
  kubectl create --dry-run=client -f "$1" -o json | jq --arg name "check-$(date +%s)-${RANDOM}-${RANDOM}" '.metadata.name = $name'
}
check_rejected() {
  local file=$1 field=$2 result status=0
  unique_json "$file" > "$work/pod.json"
  result=$(kubectl create --dry-run=server -f "$work/pod.json" 2>&1) || status=$?
  if [[ $status -eq 0 || $result != *'violates PodSecurity'* || $result != *"$field"* ]]; then
    echo "Ожидался отказ PSA по $field: $result" >&2; exit 1
  fi
  echo "PSA отклонил $field"
}
check_rejected "$DIR/insecure-manifests/01-privileged-pod.yaml" privileged
check_rejected "$DIR/insecure-manifests/02-hostpath-pod.yaml" hostPath
check_rejected "$DIR/insecure-manifests/03-root-user-pod.yaml" runAsNonRoot
for file in "$DIR"/secure-manifests/*.yaml; do
  unique_json "$file" > "$work/pod.json"
  kubectl create --dry-run=server -f "$work/pod.json" >/dev/null
  echo "Допущен $(basename "$file")"
done
