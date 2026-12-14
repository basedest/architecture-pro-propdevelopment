#!/usr/bin/env bash
set -euo pipefail
: "${KUBECONFIG:?Укажите отдельный KUBECONFIG лаборатории}"
: "${PD_PROFILE:?Укажите профиль лаборатории}"
[[ "$KUBECONFIG" != *:* && -s "$KUBECONFIG" ]] || { echo 'Нужен один непустой KUBECONFIG' >&2; exit 1; }
[[ "$(kubectl config current-context)" == "$PD_PROFILE" ]] || { echo 'Текущий контекст не совпадает с PD_PROFILE' >&2; exit 1; }
for domain in sales housing finance data; do
  kubectl apply -f - <<EOF
apiVersion: v1
kind: Namespace
metadata:
  name: pd-${domain}
EOF
done
kubectl apply -f - <<'EOF'
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: pd-domain-view
rules:
  - apiGroups: [""]
    resources: ["pods", "services"]
    verbs: ["get", "list", "watch"]
  - apiGroups: ["apps"]
    resources: ["deployments", "replicasets", "statefulsets"]
    verbs: ["get", "list", "watch"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: pd-domain-scale
rules:
  - apiGroups: ["apps"]
    resources: ["deployments/scale", "statefulsets/scale"]
    verbs: ["get", "patch", "update"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: pd-platform-view
rules:
  - apiGroups: [""]
    resources: ["nodes", "namespaces"]
    verbs: ["get", "list", "watch"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: pd-platform-config
rules:
  - apiGroups: [""]
    resources: ["limitranges", "resourcequotas"]
    verbs: ["get", "list", "watch", "create", "update", "patch", "delete"]
  - apiGroups: ["networking.k8s.io"]
    resources: ["networkpolicies"]
    verbs: ["get", "list", "watch", "create", "update", "patch", "delete"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: pd-partner-secret
  namespace: pd-housing
rules:
  - apiGroups: [""]
    resources: ["secrets"]
    resourceNames: ["partner-api-credentials"]
    verbs: ["get"]
EOF
