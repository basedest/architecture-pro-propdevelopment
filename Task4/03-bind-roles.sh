#!/usr/bin/env bash
set -euo pipefail
: "${KUBECONFIG:?Укажите отдельный KUBECONFIG лаборатории}"
: "${PD_PROFILE:?Укажите профиль лаборатории}"
[[ "$KUBECONFIG" != *:* && -s "$KUBECONFIG" ]] || { echo 'Нужен один непустой KUBECONFIG' >&2; exit 1; }
[[ "$(kubectl config current-context)" == "$PD_PROFILE" ]] || { echo 'Текущий контекст не совпадает с PD_PROFILE' >&2; exit 1; }
for domain in sales housing finance data; do
  kubectl apply -f - <<EOF
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: pd-domain-view
  namespace: pd-${domain}
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: pd-domain-view
subjects:
  - kind: Group
    apiGroup: rbac.authorization.k8s.io
    name: pd-${domain}-viewers
  - kind: Group
    apiGroup: rbac.authorization.k8s.io
    name: pd-${domain}-ops
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: pd-domain-scale
  namespace: pd-${domain}
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: pd-domain-scale
subjects:
  - kind: Group
    apiGroup: rbac.authorization.k8s.io
    name: pd-${domain}-ops
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: pd-platform-config
  namespace: pd-${domain}
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: pd-platform-config
subjects:
  - kind: Group
    apiGroup: rbac.authorization.k8s.io
    name: pd-platform
EOF
done
kubectl apply -f - <<'EOF'
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: pd-platform-view
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: pd-platform-view
subjects:
  - kind: Group
    apiGroup: rbac.authorization.k8s.io
    name: pd-platform
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: pd-partner-secret
  namespace: pd-housing
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: pd-partner-secret
subjects:
  - kind: Group
    apiGroup: rbac.authorization.k8s.io
    name: pd-security
EOF
