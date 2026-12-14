# PropDevelopment · спринт 5: аудит безопасности

| Задание | Результат |
|---|---|
| 1. Классификация данных | [Карта](Task1/data-security.drawio) · [PNG](Task1/data-security.png) |
| 2. Чек-лист ИБ | [Оценка текущего состояния и меры](Task2/checklist.md) |
| 3. Умный домофон и въезд | [Контекст](Task3/context.drawio) ([PNG](Task3/context.png)) · [Контейнеры](Task3/containers.drawio) ([PNG](Task3/containers.png)) · [Требования и приёмка](Task3/requirements.md) |
| 4. Права API Kubernetes | [Матрица ролей](Task4/roles.md) · [Скрипты](Task4/) |
| 5. Изоляция трафика | [NetworkPolicy](Task5/non-admin-api-allow.yaml) |
| 6. Аудит Kubernetes | [Фильтр](Task6/filter_audit.py) · [Выжимка](Task6/audit-extract.json) · [Что подтверждают записи](Task6/analysis.md) |
| 7. Допуск контейнеров | [Проверка PSA и Gatekeeper](Task7/README_FOR_REVIEWER.md) · [Политика аудита](Task7/audit-policy.yaml) |

Task1–2 описывают исходный кейс; Task3 — проект, а не готовые услуги. Task4–7 — конфигурация и проверки для одноразового стенда, не для рабочего кластера. Task6 использует реальные отказы защитных проверок и отдельно проверяет фильтр на синтетических данных; цепочка компрометации не воспроизводится.

![Классификация данных](Task1/data-security.png)

## Подготовка на macOS ARM64

Из корня репозитория, в Bash. Нужны Docker Desktop (`desktop-linux`), `kubectl` 1.36.3, Bash, OpenSSL, jq, Python 3.9+, `gh`, `curl`, `shasum`, `ditto`, `xmllint`. Загрузки и ключи хранятся вне Git. Перед распаковкой и запуском проверяется SHA-256 по метаданным релиза.

```bash
set -euo pipefail
umask 077
export LAB="$(mktemp -d)" PD_PROFILE="pd-s5-$(date +%s)"
export MINIKUBE_HOME="$LAB/.minikube" KUBECONFIG="$LAB/kubeconfig" PD_USERS_DIR="$LAB/users"
export DOCKER_CONTEXT=desktop-linux PATH="$LAB/bin:$PATH"
mkdir -p "$LAB/bin" "$MINIKUBE_HOME/files/etc/ssl/certs" "$PD_USERS_DIR"
fetch_release() {
  local repo="$1" tag="$2" name="$3" hash url
  read -r hash url < <(gh api "repos/$repo/releases/tags/$tag" --jq \
    ".assets[] | select(.name == \"$name\") | [.digest,.browser_download_url] | @tsv")
  [[ $hash =~ ^sha256:[0-9a-f]{64}$ && $url == https://github.com/* ]]
  curl --retry 2 -fsSL "$url" -o "$LAB/$name"
  printf '%s  %s\n' "${hash#sha256:}" "$LAB/$name" | shasum -a 256 -c -
}
fetch_release kubernetes/minikube v1.39.0 minikube-darwin-arm64
mv "$LAB/minikube-darwin-arm64" "$LAB/bin/minikube"
fetch_release open-policy-agent/gatekeeper v3.24.0 gator-v3.24.0-darwin-arm64.tar.gz
archive="$LAB/gator-v3.24.0-darwin-arm64.tar.gz"
member=$(tar -tzf "$archive" | grep -E '(^|/)gator$')
tar -xOzf "$archive" "$member" > "$LAB/bin/gator"
chmod 700 "$LAB/bin/minikube" "$LAB/bin/gator"
fetch_release jgraph/drawio-desktop v32.8.0 draw.io-arm64-32.8.0.zip
ditto -x -k "$LAB/draw.io-arm64-32.8.0.zip" "$LAB/drawio"
apps=("$LAB/drawio"/*.app)
[[ ${#apps[@]} == 1 ]]
exe=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleExecutable' "${apps[0]}/Contents/Info.plist")
export DRAWIO="${apps[0]}/Contents/MacOS/$exe"
```

Схемы: `xmllint --noout Task1/*.drawio Task3/*.drawio`. Для независимой перегенерации введите `for f in Task1/*.drawio Task3/*.drawio; do "$DRAWIO" -x -f png -b 20 -s 1.5 -o "${f%.drawio}.png" "$f"; done`.

## Запуск кластера

```bash
cp Task7/audit-policy.yaml "$MINIKUBE_HOME/files/etc/ssl/certs/audit-policy.yaml"
minikube start -p "$PD_PROFILE" --driver=docker --container-runtime=docker \
  --kubernetes-version=v1.36.3 --cni=calico --cpus=4 --memory=4096 \
  --extra-config=apiserver.audit-policy-file=/etc/ssl/certs/audit-policy.yaml \
  --extra-config=apiserver.audit-log-path=/var/log/audit.log
lab_context() {
  [[ -n ${PD_PROFILE:-} && -n ${KUBECONFIG:-} && $KUBECONFIG != *:* && -s $KUBECONFIG ]] &&
    [[ $(kubectl config current-context) == "$PD_PROFILE" ]]
}
lab_context
minikube -p "$PD_PROFILE" status
kubectl -n kube-system rollout status daemonset/calico-node --timeout=240s
kubectl get nodes -o json | jq -e '.items | length == 1'
kubectl wait --for=condition=Ready nodes --all --timeout=80s
kubectl -n kube-system rollout status deployment/coredns --timeout=120s
```

`minikube` [переносит файл политики](https://minikube.sigs.k8s.io/docs/tutorials/audit-policy/) с хоста; kubeadm предоставляет каталог API server только для чтения. Если registry недоступен из ноды, скачайте тот же образ через `docker --context desktop-linux pull IMAGE` и загрузите `minikube -p "$PD_PROFILE" image load IMAGE`. Не заменяйте реальные сетевые проверки проверкой YAML без CNI.

## RBAC: проверить выданные сертификаты

```bash
# BEGIN RBAC
lab_context
for pass in 1 2; do
  bash Task4/01-create-users.sh
  bash Task4/02-create-roles.sh
  bash Task4/03-bind-roles.sh
done
check_right() {
  local expected="$1" user="$2" out rc=0
  shift 2
  out=$(kubectl --kubeconfig="$PD_USERS_DIR/$user.kubeconfig" auth can-i "$@") || rc=$?
  [[ $out == "$expected" && ( $expected == yes && $rc == 0 || $expected == no && $rc == 1 ) ]]
  printf '%s %s %s\n' "$user" "$out" "$*"
}
users=(sales-reader housing-operator platform-engineer security-officer)
groups=(pd-sales-viewers pd-housing-ops pd-platform pd-security)
for i in "${!users[@]}"; do
  u=${users[i]}
  kubectl --kubeconfig="$PD_USERS_DIR/$u.kubeconfig" auth whoami -o json | jq -e \
    --arg user "$u" --arg group "${groups[i]}" \
    '.status.userInfo | .username == $user and ((.groups | sort) == ([$group,"system:authenticated"] | sort))'
  expected=no; if [[ $u == security-officer ]]; then expected=yes; fi
  check_right "$expected" "$u" get secret/partner-api-credentials -n pd-housing
  check_right no "$u" get secret/other -n pd-housing
  check_right no "$u" get secret/partner-api-credentials -n pd-sales
  check_right no "$u" list secrets -n pd-housing
  check_right no "$u" create rolebindings.rbac.authorization.k8s.io -n pd-housing
done
check_right yes sales-reader list pods -n pd-sales
check_right no sales-reader list pods -n pd-finance
check_right no sales-reader delete pods -n pd-sales
check_right yes housing-operator update deployments --subresource=scale -n pd-housing
check_right no housing-operator update deployments --subresource=scale -n pd-data
check_right no housing-operator patch deployments -n pd-housing
check_right no housing-operator create pods --subresource=exec -n pd-housing
check_right yes platform-engineer list nodes
check_right yes platform-engineer create networkpolicies.networking.k8s.io -n pd-housing
check_right yes platform-engineer patch resourcequotas -n pd-data
check_right no platform-engineer create networkpolicies.networking.k8s.io -n kube-system
# END RBAC
```

## Сеть: проверить разрешённые и запрещённые направления

```bash
# BEGIN NETWORK
lab_context
ns=pd-housing
roles=(front-end back-end-api admin-front-end admin-back-end-api)
for r in "${roles[@]}"; do
  kubectl -n "$ns" run "$r-app" --image=nginx:stable-alpine --labels="role=$r" --expose --port=80
done
kubectl -n "$ns" wait --for=condition=Ready pod --all --timeout=120s
ips=()
for r in "${roles[@]}"; do
  ips+=("$(kubectl -n "$ns" get svc "$r-app" -o jsonpath='{.spec.clusterIP}')")
  kubectl -n "$ns" wait --for=jsonpath='{.endpoints[0].conditions.ready}'=true \
    endpointslice -l "kubernetes.io/service-name=$r-app" --timeout=60s
done
request() { kubectl -n "$ns" exec "$1" -- wget -T 2 -O - "http://$2/"; }
for ip in "${ips[@]}"; do
  html=$(request front-end-app "$ip" 2>&1); [[ $html == *'Welcome to nginx!'* ]]
done
kubectl apply -f Task5/non-admin-api-allow.yaml
for i in "${!roles[@]}"; do
  for j in "${!roles[@]}"; do
    [[ $i != "$j" ]] || continue
    src=${roles[i]}-app dst=${roles[j]}-app ip=${ips[j]}
    rc=0; out=$(request "$src" "$ip" 2>&1) || rc=$?
    if (( (i ^ 1) == j )); then
      [[ $rc == 0 && $out == *'Welcome to nginx!'* ]]
      out=$(request "$src" "$dst" 2>&1); [[ $out == *'Welcome to nginx!'* ]]
      printf '%s → %s: HTTP через ClusterIP и DNS\n' "$src" "$dst"
    else
      [[ $rc == 1 && $out == *'wget: download timed out'* ]]
      printf '%s → %s: тайм-аут\n' "$src" "$dst"
    fi
  done
done
for ip in "${ips[@]}"; do
  rc=0
  out=$(kubectl -n "$ns" run "test-$RANDOM" --rm -i --restart=Never --image=alpine -- wget -T 2 -O - "http://$ip/" 2>&1) || rc=$?
  [[ $rc != 0 && $out == *'wget: download timed out'* ]]
  printf 'Pod без role → %s: тайм-аут\n' "$ip"
done
# END NETWORK
```

Должны пройти четыре направления, восемь — завершиться сетевым тайм-аутом, а Pod без `role` — не достичь ни одного сервиса. DNS-исключение даёт только UDP/TCP 53 к CoreDNS. Метки `role` — доверенная настройка деплоя; роли Task4 не дают создавать Pod или менять его метки, иначе принадлежность к разрешённой паре можно было бы подделать.

## Допуск и аудит

После `lab_context` выполните [проверку Task7](Task7/README_FOR_REVIEWER.md). Затем получите аудит из контейнера API server (путь внутри контейнера не равен пути на ноде):

```bash
lab_context
cid=$(kubectl -n kube-system get pod -l component=kube-apiserver \
  -o jsonpath='{.items[0].status.containerStatuses[0].containerID}')
[[ $cid =~ ^docker://[0-9a-f]+$ ]]
minikube -p "$PD_PROFILE" ssh -- "sudo docker cp ${cid#docker://}:/var/log/audit.log /var/log/audit.log"
minikube -p "$PD_PROFILE" ssh -- 'sudo cat /var/log/audit.log' > "$LAB/audit.log"
jq -e -s 'length > 0 and all(.[]; .kind == "Event" and .apiVersion == "audit.k8s.io/v1")' "$LAB/audit.log"
python3 Task6/filter_audit.py "$LAB/audit.log" > "$LAB/audit-extract.json"
python3 Task6/filter_audit.py "$LAB/audit.log" | cmp - "$LAB/audit-extract.json"
```

В `audit-policy.yaml` первым совпадением применяется `Metadata` для Secrets и `pods/exec`, без тел запросов и ответов. `RequestResponse` ограничен изменениями Pod и RBAC в нужных namespace; роли относятся к группе `rbac.authorization.k8s.io`, не к core. `ConfigMap` и ServiceAccount остаются на `Metadata`. Это обычные YAML-списки без экранированных скобок из примера. Запрос, отклонённый admission, виден в логе, но не означает, что объект был создан или команда выполнена. Сырые логи могут содержать чувствительные метаданные и параметры exec в URI. Не публикуйте их.

Завершение: `lab_context && minikube delete -p "$PD_PROFILE"`; после сверки отчёта удалите только созданный `mktemp` каталог `$LAB` с временными ключами, конфигами и сырым журналом. Не оставляйте одноразовый профиль при сбое проверки.
