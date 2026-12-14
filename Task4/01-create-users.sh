#!/usr/bin/env bash
set -euo pipefail
umask 077

: "${KUBECONFIG:?Укажите отдельный KUBECONFIG лаборатории}"
: "${PD_PROFILE:?Укажите профиль лаборатории}"
: "${PD_USERS_DIR:?Укажите каталог пользовательских сертификатов}"
[[ "$KUBECONFIG" != *:* && -s "$KUBECONFIG" ]] || { echo 'Нужен один непустой KUBECONFIG' >&2; exit 1; }
[[ "$(kubectl config current-context)" == "$PD_PROFILE" ]] || { echo 'Текущий контекст не совпадает с PD_PROFILE' >&2; exit 1; }
mkdir -p "$PD_USERS_DIR"
server=$(kubectl config view --minify --flatten --raw -o jsonpath='{.clusters[0].cluster.server}')
ca_data=$(kubectl config view --minify --flatten --raw -o jsonpath='{.clusters[0].cluster.certificate-authority-data}')
[[ -n "$server" && -n "$ca_data" ]] || { echo 'Не удалось получить адрес или CA кластера' >&2; exit 1; }

users=(sales-reader housing-operator platform-engineer security-officer)
groups=(pd-sales-viewers pd-housing-ops pd-platform pd-security)
for i in "${!users[@]}"; do
  user=${users[$i]}; group=${groups[$i]}
  key="$PD_USERS_DIR/$user.key"; csr="$PD_USERS_DIR/$user.csr"
  cert="$PD_USERS_DIR/$user.crt"; config="$PD_USERS_DIR/$user.kubeconfig"
  ca="$PD_USERS_DIR/$user.ca.crt"
  if [[ -e "$key" || -e "$csr" || -e "$cert" || -e "$config" || -e "$ca" ]]; then
    [[ -s "$key" && -s "$csr" && -s "$cert" && -s "$config" && -s "$ca" ]] || { echo "Неполный комплект $user; удалите его вручную после проверки" >&2; exit 1; }
    existing_server=$(kubectl --kubeconfig="$config" config view --minify --raw -o jsonpath='{.clusters[0].cluster.server}')
    [[ "$existing_server" == "$server" ]] || { echo "Другой сервер в $config" >&2; exit 1; }
    openssl x509 -in "$cert" -noout -checkend 0 >/dev/null || { echo "Сертификат $user недействителен или истёк" >&2; exit 1; }
    identity=$(kubectl --kubeconfig="$config" auth whoami -o json) || { echo "Не удалось проверить идентичность $user" >&2; exit 1; }
    printf '%s' "$identity" | jq -e --arg user "$user" --arg group "$group" '.status.userInfo.username == $user and ((.status.userInfo.groups | sort) == ([$group, "system:authenticated"] | sort))' >/dev/null || { echo "Неверная идентичность или группы в $config" >&2; exit 1; }
    continue
  fi
  printf '%s' "$ca_data" | openssl base64 -d -A > "$ca"
  openssl genrsa -out "$key" 3072
  openssl req -new -key "$key" -out "$csr" -subj "/CN=$user/O=$group"
  request=$(openssl base64 -in "$csr" -A)
  name=$(kubectl create -f - -o jsonpath='{.metadata.name}' <<EOF
apiVersion: certificates.k8s.io/v1
kind: CertificateSigningRequest
metadata:
  generateName: pd-${user}-
spec:
  request: ${request}
  signerName: kubernetes.io/kube-apiserver-client
  expirationSeconds: 86400
  usages: ["client auth"]
EOF
  )
  [[ -n "$name" ]] || { echo "Не получено имя CSR для $user" >&2; exit 1; }
  kubectl certificate approve "$name"
  kubectl wait --for=jsonpath='{.status.certificate}' --timeout=60s "csr/$name" || { echo "Сертификат $user не выдан вовремя" >&2; exit 1; }
  kubectl get "csr/$name" -o jsonpath='{.status.certificate}' | openssl base64 -d -A > "$cert"
  [[ -s "$cert" ]] || { echo "Пустой сертификат $user" >&2; exit 1; }
  kubectl config --kubeconfig="$config" set-cluster "$PD_PROFILE" --server="$server" --certificate-authority="$ca" --embed-certs=true
  kubectl config --kubeconfig="$config" set-credentials "$user" --client-certificate="$cert" --client-key="$key" --embed-certs=true
  kubectl config --kubeconfig="$config" set-context "$PD_PROFILE" --cluster="$PD_PROFILE" --user="$user"
  kubectl config --kubeconfig="$config" use-context "$PD_PROFILE"
done
