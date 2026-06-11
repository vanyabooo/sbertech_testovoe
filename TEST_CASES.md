# Тест-кейсы: Keycloak Token Endpoint

**Base URL:** `http://localhost:8080/realms/test-realm/protocol/openid-connect`

---

## 1. grant_type: `client_credentials`

| ID | Название | Шаги | Входные данные | Ожидаемый код | Ожидаемое тело |
|----|----------|------|----------------|---------------|----------------|
| TC-CC-01 | ✅ Успешное получение токена | POST `/token` с корректными credentials | `grant_type=client_credentials`, `client_id=test-client`, `client_secret=valid-secret` | **200** | JSON с полями `access_token`, `token_type=Bearer`, `expires_in` |
| TC-CC-02 | ❌ Неверный client_secret | POST `/token` с невалидным секретом | `grant_type=client_credentials`, `client_id=test-client`, `client_secret=wrong-secret` | **401** | `{"error":"unauthorized_client","error_description":"Invalid client credentials"}` |
| TC-CC-03 | ❌ Несуществующий client_id | POST `/token` с несуществующим клиентом | `grant_type=client_credentials`, `client_id=nonexistent`, `client_secret=any` | **401** | `{"error":"invalid_client","error_description":"Invalid client credentials"}` |
| TC-CC-04 | ❌ Отсутствует client_id | POST `/token` без client_id | `grant_type=client_credentials`, `client_secret=valid-secret` | **400** | `{"error":"invalid_request","error_description":"Missing parameter: client_id"}` |
| TC-CC-05 | ❌ grant_type не разрешён для клиента | Клиент без serviceAccountsEnabled | `grant_type=client_credentials`, `client_id=public-client`, `client_secret=secret` | **401** | `{"error":"unauthorized_client"}` |

---

## 2. grant_type: `password` (Resource Owner Password Credentials)

| ID | Название | Шаги | Входные данные | Ожидаемый код | Ожидаемое тело |
|----|----------|------|----------------|---------------|----------------|
| TC-PW-01 | ✅ Успешная аутентификация по паролю | POST `/token` с корректными user credentials | `grant_type=password`, `client_id=test-client`, `username=testuser`, `password=testpass` | **200** | JSON с `access_token`, `refresh_token`, `token_type=Bearer` |
| TC-PW-02 | ❌ Неверный пароль | POST `/token` с неправильным паролем | `grant_type=password`, `client_id=test-client`, `username=testuser`, `password=wrongpass` | **401** | `{"error":"invalid_grant","error_description":"Invalid user credentials"}` |
| TC-PW-03 | ❌ Несуществующий пользователь | POST `/token` с несуществующим username | `grant_type=password`, `client_id=test-client`, `username=nobody`, `password=pass` | **401** | `{"error":"invalid_grant","error_description":"Invalid user credentials"}` |
| TC-PW-04 | ❌ Отключённый пользователь | POST `/token` для disabled-аккаунта | `grant_type=password`, `client_id=test-client`, `username=disabled-user`, `password=testpass` | **401** | `{"error":"invalid_grant","error_description":"Account disabled"}` |
| TC-PW-05 | ❌ Пустые username и password | POST `/token` без учётных данных | `grant_type=password`, `client_id=test-client`, `username=`, `password=` | **401** | `{"error":"invalid_grant"}` |
| TC-PW-06 | ❌ grant_type=password отключён для клиента | Клиент без directAccessGrantsEnabled | `grant_type=password`, `client_id=restricted-client`, `username=testuser`, `password=testpass` | **401** | `{"error":"unauthorized_client","error_description":"Client not allowed for direct access grants"}` |

---

## 3. grant_type: `authorization_code`

| ID | Название | Шаги | Входные данные | Ожидаемый код | Ожидаемое тело |
|----|----------|------|----------------|---------------|----------------|
| TC-AC-01 | ✅ Успешный обмен кода на токен | 1. Получить code через redirect; 2. POST `/token` | `grant_type=authorization_code`, `code=valid-code`, `redirect_uri=http://localhost:8888/callback`, `client_id=test-client` | **200** | JSON с `access_token`, `refresh_token`, `id_token` |
| TC-AC-02 | ❌ Невалидный код авторизации | POST `/token` с истёкшим/поддельным code | `grant_type=authorization_code`, `code=invalid-code`, `redirect_uri=http://localhost:8888/callback`, `client_id=test-client` | **400** | `{"error":"invalid_grant","error_description":"Code not valid"}` |
| TC-AC-03 | ❌ redirect_uri не совпадает | POST `/token` с другим redirect_uri | `grant_type=authorization_code`, `code=valid-code`, `redirect_uri=http://evil.com/callback`, `client_id=test-client` | **400** | `{"error":"invalid_grant","error_description":"Incorrect redirect_uri"}` |
| TC-AC-04 | ❌ Повторное использование кода | POST `/token` с уже использованным code | `grant_type=authorization_code`, `code=used-code`, `redirect_uri=http://localhost:8888/callback` | **400** | `{"error":"invalid_grant","error_description":"Code not valid"}` |
| TC-AC-05 | ❌ Отсутствует redirect_uri | POST `/token` без redirect_uri | `grant_type=authorization_code`, `code=valid-code`, `client_id=test-client` | **400** | `{"error":"invalid_request","error_description":"Missing parameter: redirect_uri"}` |

---

## 4. Бонус: Негативные кейсы на JWT-токен

| ID | Название | Шаги | Входные данные | Ожидаемый код | Ожидаемое тело |
|----|----------|------|----------------|---------------|----------------|
| TC-JWT-01 | ❌ Истёкший токен | GET `/userinfo` с exp в прошлом | `Authorization: Bearer <expired_jwt>` | **401** | `{"error":"invalid_token","error_description":"Token is expired"}` |
| TC-JWT-02 | ❌ Подделанная подпись | GET `/userinfo` с изменённым payload | `Authorization: Bearer <tampered_jwt>` | **401** | `{"error":"invalid_token","error_description":"Token verification failed"}` |
| TC-JWT-03 | ❌ Токен с неверным iss | GET `/userinfo` с чужим issuer в claims | `Authorization: Bearer <wrong_iss_jwt>` | **401** | `{"error":"invalid_token"}` |
| TC-JWT-04 | ❌ Недостаточно прав (403 vs 401) | GET защищённого ресурса без нужной роли | Валидный токен без роли `admin` | **403** | `{"error":"access_denied","error_description":"Insufficient permissions"}` |
| TC-JWT-05 | ❌ Отозванный токен (logout) | 1. Получить токен; 2. POST `/logout`; 3. GET `/userinfo` | Токен после logout | **401** | `{"error":"invalid_token","error_description":"Token is not active"}` |

---

## Матрица покрытия

| grant_type | Позитивных | Негативных | Итого |
|------------|-----------|------------|-------|
| client_credentials | 1 | 4 | 5 |
| password | 1 | 5 | 6 |
| authorization_code | 1 | 4 | 5 |
| JWT validation | 0 | 5 | 5 |
| **Итого** | **3** | **18** | **21** |
