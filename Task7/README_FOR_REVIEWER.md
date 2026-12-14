# Проверка допуска Pod

Проверка выполняется **только в изолированной лаборатории**, созданной по корневой инструкции, из корня репозитория. Нужны Kubernetes 1.36, `kubectl`, `jq`, Bash и Gator 3.24.0. `KUBECONFIG` должен содержать путь к одному непустому файлу, а `PD_PROFILE` — имя созданного профиля и текущего контекста. Скрипты не переключают контекст. Политика `audit-policy.yaml` общая с Task6: она задаётся при запуске API server, а не применяется как объект Kubernetes.

## Pod Security Admission

```bash
kubectl apply -f Task7/01-create-namespace.yaml
bash Task7/verify/verify-admission.sh
```

Namespace закрепляет версии режимов `enforce`, `audit`, `warn` на `restricted/v1.36`. Скрипт проверяет метки и делает только серверные dry-run запросы с уникальными именами. Каждый отрицательный ответ должен содержать `violates PodSecurity` и соответствующее поле: `privileged`, `hostPath` или `runAsNonRoot`. Три исправленных Pod должны пройти. Отказы из-за ошибок связи, схемы или существующего имени не считаются успехом. Небезопасные манифесты не запускаются.

## Gatekeeper

```bash
kubectl apply -f https://raw.githubusercontent.com/open-policy-agent/gatekeeper/v3.24.0/deploy/gatekeeper.yaml
kubectl -n gatekeeper-system rollout status deployment/gatekeeper-controller-manager --timeout=180s
kubectl -n gatekeeper-system rollout status deployment/gatekeeper-audit --timeout=180s
kubectl apply -f Task7/gatekeeper/constraint-templates/
for kind in k8snoprivileged k8snohostpath k8srunasnonroot k8sreadonlyroot; do
  crd="$kind.constraints.gatekeeper.sh"
  kubectl wait --for=create "crd/$crd" --timeout=90s
  kubectl wait --for=condition=Established "crd/$crd" --timeout=90s
done
kubectl apply -f Task7/gatekeeper/constraints/
kubectl apply -f Task7/secure-manifests/
bash Task7/verify/validate-security.sh
```

Четыре ограничения применяются только к Pod в `audit-zone`, включая init- и ephemeral-контейнеры. Ожидаются отказы Gator с `deny-privileged`, `deny-hostpath`, `require-nonroot`, `require-readonly-root`; безопасные примеры, включая наследование `runAsNonRoot` от Pod, проходят. Скрипт дополнительно проверяет отсутствие и `false` у `readOnlyRootFilesystem`, UID 0, отсутствие эффективного `runAsNonRoot`, переопределение в init-контейнере и привилегированный ephemeral-контейнер. Реальный webhook проверяется серверным dry-run Pod, который проходит PSA, но имеет `readOnlyRootFilesystem: false`: отказ должен содержать `validation.gatekeeper.sh` и `require-readonly-root`. На распространение ограничений отводится до 90 секунд. В конце все три безопасных Pod должны быть Ready, других Pod в namespace быть не должно.

Используется nginx на порту 8080 с неизменяемой корневой файловой системой и записываемым `/tmp`; сетевое взаимодействие проверяется отдельно в Task5. После лаборатории следуйте корневой инструкции по удалению одноразового профиля.
