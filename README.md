# Go HTTP-сервис с авторизацией через OPA

HTTP-сервис на Go с Bearer JWT-аутентификацией и встроенной OPA-авторизацией через `github.com/open-policy-agent/opa/rego`.

## Возможности

- Защищенный эндпоинт `GET /resource`.
- Локальные HS256 JWT-токены для мокирования claims в стиле Keycloak.
- Роли читаются из `roles`, `realm_access.roles` и `resource_access.*.roles`.
- OPA встроена как Go-библиотека. На каждый запрос в policy передается input с `method`, `path` и `roles`.
- Rego-политика: `reader` может вызывать `GET /resource`, `admin` может вызывать любой метод, `default allow = false`.
- `PrepareForEval` выполняется при старте и переиспользуется между запросами.
- Hot-reload политики из `policies/authz.rego` по времени изменения файла.
- Юнит-тесты middleware и политики.
- Запрещенные запросы возвращают `403` с понятным JSON-телом.
- Ошибки логируются структурированно через `go.uber.org/zap`.

## Запуск

```bash
go mod tidy
go run ./cmd
```

По умолчанию сервис слушает `:8080`.

Переменные окружения:

- `HTTP_ADDR` - адрес HTTP-сервера, по умолчанию `:8080`.
- `POLICY_PATH` - путь к Rego-политике, по умолчанию `policies/authz.rego`.
- `JWT_SECRET` - секрет для HS256 JWT, по умолчанию `dev-secret`.
- `POLICY_RELOAD_INTERVAL` - интервал проверки изменений политики, по умолчанию `1s`.

## Пример токена и curl

Создать тестовый токен с ролью `reader`:

```bash
go run ./cmd/token -role reader
```

Вызвать защищенный эндпоинт:

```bash
curl -i http://localhost:8080/resource \
  -H "Authorization: Bearer <TOKEN>"
```

Пользователь без роли `reader` или `admin` получит:

```json
{"error":"forbidden","message":"access denied: role reader is required for GET requests, or admin for any method"}
```

## Тесты

Go-тесты:

```bash
go test ./...
```

Тесты Rego-политики:

```bash
opa test policies
```

Если CLI `opa` не установлен, политика все равно проверяется в `internal/policy/opa_authorizer_test.go` через embedded OPA API.
