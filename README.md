# Keycloak QA — Тестовый стенд и API-проверки

Локальный стенд для тестирования Keycloak: PostgreSQL + Keycloak с преднастроенным `test-realm`, покрытие токен-эндпоинта pytest-тестами с Allure-отчётом.

## Структура проекта

```
keycloak-qa/
├── docker-compose.yml          # Keycloak + PostgreSQL
├── keycloak/
│   └── test-realm.json         # Преднастроенный realm (импортируется автоматически)
├── tests/
│   ├── conftest.py             # Fixtures: токены, URL-константы
│   └── test_keycloak.py        # Тест-кейсы (pytest + Allure)
├── requirements.txt
├── pytest.ini
├── TEST_CASES.md               # Тест-кейсы в Markdown-таблицах
└── README.md
```

## Тестовые данные (преднастроены в realm)

| Параметр | Значение |
|---|---|
| Realm | `test-realm` |
| Client ID | `test-client` |
| Client Secret | `test-secret` |
| Admin Client ID | `test-admin-client` |
| Admin Client Secret | `test-admin-secret` |
| Test User | `testuser` / `testpass` |
| Disabled User | `disabled-user` / `testpass` |

---

## Быстрый старт: 5 команд

### 1. Поднять стенд

```bash
docker compose up -d
```

Keycloak автоматически импортирует `test-realm.json` при старте.  
Дождаться готовности (≈60 секунд):

```bash
docker compose ps
# keycloak должен показывать status: healthy
```

Или вручную проверить доступность realm:

```bash
curl -s http://localhost:8080/realms/test-realm/.well-known/openid-configuration | python3 -m json.tool | head -5
```

---

### 2. Установить зависимости Python

```bash
pip install -r requirements.txt
```

---

### 3. Запустить все тесты

```bash
pytest
```

Или только smoke-тесты:

```bash
pytest -m smoke
```

Только негативные / JWT-сценарии:

```bash
pytest -m "negative or jwt or security"
```

---

### 4. Сгенерировать и открыть Allure-отчёт

```bash
allure serve allure-results
```

> Если Allure CLI не установлен: `brew install allure` (macOS) или скачать с [allurereport.org](https://allurereport.org/docs/install/)

Для сохранения статичного отчёта:

```bash
allure generate allure-results -o allure-report --clean
open allure-report/index.html
```

---

### 5. Остановить стенд

```bash
docker compose down -v
```

Флаг `-v` удаляет volume с данными PostgreSQL (чистый сброс).

---

## Что покрывают тесты

| Класс | Что проверяет |
|---|---|
| `TestClientCredentials` | grant_type=client_credentials: success, wrong secret, missing client_id |
| `TestPasswordFlow` | grant_type=password: success, wrong password, nonexistent user |
| `TestUserInfo` | /userinfo: success, no token, garbage token |
| `TestJWTValidation` | JWT claims: exp, iss, aud, наличие роли admin, обязательные поля |
| `TestTokenSecurity` | 🔴 Бонус: expired token→401, tampered JWT→401, 401 vs 403, logout→revoke |

---

## Keycloak Admin UI

- URL: [http://localhost:8080/admin](http://localhost:8080/admin)
- Логин: `admin` / `admin`

---

## Известные ограничения

- `grant_type=authorization_code` требует реального browser-flow для получения code, поэтому в автоматических тестах покрыт только через тест-кейсы в `TEST_CASES.md`. Для e2e-автоматизации рекомендуется Selenium/Playwright.
- Тест `BONUS-04` (logout→revoke) зависит от настройки `revokeRefreshToken=true` в realm — уже включена в `test-realm.json`.
