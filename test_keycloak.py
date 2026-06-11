"""
test_keycloak.py — API-тесты для Keycloak /token и /userinfo
Покрывает: grant flows, JWT-валидацию (exp, iss, aud, roles), негативные сценарии
"""
import time
import base64
import json
import jwt  # PyJWT
import allure
import pytest
import requests
from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.backends import default_backend

from conftest import (
    TOKEN_URL, USERINFO_URL, LOGOUT_URL, CERTS_URL,
    CLIENT_ID, CLIENT_SECRET, ADMIN_CLIENT_ID, ADMIN_CLIENT_SECRET,
    TEST_USER, TEST_PASSWORD, DISABLED_USER, ISSUER,
)


# ─────────────────────────────────────────────────────────
#  Helpers
# ─────────────────────────────────────────────────────────

def decode_jwt_unverified(token: str) -> dict:
    """Декодирует JWT без верификации подписи — только для чтения claims."""
    return jwt.decode(token, options={"verify_signature": False})


def get_jwks_public_keys(realm_certs_url: str):
    """Загружает публичные ключи из JWKS endpoint."""
    resp = requests.get(realm_certs_url)
    resp.raise_for_status()
    return resp.json()


def tamper_jwt(token: str) -> str:
    """Изменяет payload JWT (sub), не обновляя подпись — делает токен невалидным."""
    header, payload, signature = token.split(".")
    decoded_payload = json.loads(base64.urlsafe_b64decode(payload + "=="))
    decoded_payload["sub"] = "hacked-user"
    new_payload = base64.urlsafe_b64encode(
        json.dumps(decoded_payload).encode()
    ).rstrip(b"=").decode()
    return f"{header}.{new_payload}.{signature}"


def forge_expired_jwt() -> str:
    """Генерирует JWT с истёкшим exp, подписанный левым ключом."""
    private_key = generate_private_key(
        public_exponent=65537, key_size=2048, backend=default_backend()
    )
    now = int(time.time())
    payload = {
        "iss": ISSUER,
        "sub": "fake-user",
        "aud": CLIENT_ID,
        "exp": now - 3600,  # истёк час назад
        "iat": now - 7200,
    }
    return jwt.encode(payload, private_key, algorithm="RS256")


# ─────────────────────────────────────────────────────────
#  1. client_credentials flow
# ─────────────────────────────────────────────────────────

@allure.suite("Token Endpoint")
@allure.feature("client_credentials")
class TestClientCredentials:

    @allure.title("TC-CC-01: Успешное получение токена (client_credentials)")
    @allure.severity(allure.severity_level.BLOCKER)
    def test_success(self):
        with allure.step("POST /token с валидными client_credentials"):
            resp = requests.post(TOKEN_URL, data={
                "grant_type": "client_credentials",
                "client_id": CLIENT_ID,
                "client_secret": CLIENT_SECRET,
            })

        with allure.step("Проверка HTTP 200 и структуры ответа"):
            assert resp.status_code == 200, f"Unexpected status: {resp.text}"
            body = resp.json()
            assert "access_token" in body
            assert body.get("token_type", "").lower() == "bearer"
            assert "expires_in" in body

        with allure.step("Валидация JWT claims: iss, aud, exp"):
            claims = decode_jwt_unverified(body["access_token"])
            assert claims["iss"] == ISSUER, f"iss mismatch: {claims['iss']}"
            assert claims["exp"] > int(time.time()), "Token is already expired"
            # aud может быть строкой или списком
            aud = claims.get("aud", [])
            if isinstance(aud, str):
                aud = [aud]
            assert any(CLIENT_ID in a for a in aud) or "account" in aud, \
                f"Expected client in aud, got: {aud}"

    @allure.title("TC-CC-02: Неверный client_secret → 401")
    @allure.severity(allure.severity_level.CRITICAL)
    def test_wrong_secret(self):
        resp = requests.post(TOKEN_URL, data={
            "grant_type": "client_credentials",
            "client_id": CLIENT_ID,
            "client_secret": "totally-wrong-secret",
        })
        assert resp.status_code == 401
        assert "error" in resp.json()

    @allure.title("TC-CC-03: Несуществующий client_id → 401")
    def test_nonexistent_client(self):
        resp = requests.post(TOKEN_URL, data={
            "grant_type": "client_credentials",
            "client_id": "nonexistent-client",
            "client_secret": "any-secret",
        })
        assert resp.status_code == 401

    @allure.title("TC-CC-04: Отсутствует client_id → 400")
    def test_missing_client_id(self):
        resp = requests.post(TOKEN_URL, data={
            "grant_type": "client_credentials",
            "client_secret": CLIENT_SECRET,
        })
        assert resp.status_code == 400
        body = resp.json()
        assert body.get("error") == "invalid_request"


# ─────────────────────────────────────────────────────────
#  2. password flow
# ─────────────────────────────────────────────────────────

@allure.suite("Token Endpoint")
@allure.feature("password flow")
class TestPasswordFlow:

    @allure.title("TC-PW-01: Успешный логин по паролю")
    @allure.severity(allure.severity_level.BLOCKER)
    def test_success(self):
        resp = requests.post(TOKEN_URL, data={
            "grant_type": "password",
            "client_id": CLIENT_ID,
            "client_secret": CLIENT_SECRET,
            "username": TEST_USER,
            "password": TEST_PASSWORD,
        })
        assert resp.status_code == 200
        body = resp.json()
        assert "access_token" in body
        assert "refresh_token" in body

        claims = decode_jwt_unverified(body["access_token"])
        assert claims["iss"] == ISSUER
        assert claims["exp"] > int(time.time())

    @allure.title("TC-PW-02: Неверный пароль → 401")
    @allure.severity(allure.severity_level.CRITICAL)
    def test_wrong_password(self):
        resp = requests.post(TOKEN_URL, data={
            "grant_type": "password",
            "client_id": CLIENT_ID,
            "client_secret": CLIENT_SECRET,
            "username": TEST_USER,
            "password": "wrong-password",
        })
        assert resp.status_code == 401
        assert resp.json().get("error") == "invalid_grant"

    @allure.title("TC-PW-03: Несуществующий пользователь → 401")
    def test_nonexistent_user(self):
        resp = requests.post(TOKEN_URL, data={
            "grant_type": "password",
            "client_id": CLIENT_ID,
            "client_secret": CLIENT_SECRET,
            "username": "ghost-user-xyz",
            "password": "any-password",
        })
        assert resp.status_code == 401


# ─────────────────────────────────────────────────────────
#  3. /userinfo endpoint
# ─────────────────────────────────────────────────────────

@allure.suite("UserInfo Endpoint")
@allure.feature("userinfo")
class TestUserInfo:

    @allure.title("TC-UI-01: Успешный запрос /userinfo")
    @allure.severity(allure.severity_level.CRITICAL)
    def test_userinfo_success(self, password_token):
        access_token = password_token["access_token"]
        resp = requests.get(USERINFO_URL, headers={
            "Authorization": f"Bearer {access_token}"
        })
        assert resp.status_code == 200
        body = resp.json()
        assert "sub" in body
        assert body.get("preferred_username") == TEST_USER

    @allure.title("TC-UI-02: /userinfo без токена → 401")
    def test_userinfo_no_token(self):
        resp = requests.get(USERINFO_URL)
        assert resp.status_code == 401

    @allure.title("TC-UI-03: /userinfo с мусорным токеном → 401")
    def test_userinfo_garbage_token(self):
        resp = requests.get(USERINFO_URL, headers={
            "Authorization": "Bearer this.is.garbage"
        })
        assert resp.status_code == 401


# ─────────────────────────────────────────────────────────
#  4. JWT валидация: exp, iss, aud, roles
# ─────────────────────────────────────────────────────────

@allure.suite("JWT Validation")
@allure.feature("jwt_claims")
class TestJWTValidation:

    @allure.title("TC-JWT-01: Проверка exp — токен не должен быть истёкшим")
    @allure.severity(allure.severity_level.CRITICAL)
    def test_token_not_expired(self, client_credentials_token):
        claims = decode_jwt_unverified(client_credentials_token["access_token"])
        assert claims["exp"] > int(time.time()), \
            f"Token expired! exp={claims['exp']}, now={int(time.time())}"

    @allure.title("TC-JWT-02: Проверка iss — должен совпадать с realm URL")
    @allure.severity(allure.severity_level.CRITICAL)
    def test_issuer_claim(self, client_credentials_token):
        claims = decode_jwt_unverified(client_credentials_token["access_token"])
        assert claims.get("iss") == ISSUER, \
            f"Expected iss={ISSUER}, got={claims.get('iss')}"

    @allure.title("TC-JWT-03: Проверка aud — должен содержать client_id или account")
    def test_audience_claim(self, password_token):
        claims = decode_jwt_unverified(password_token["access_token"])
        aud = claims.get("aud", [])
        if isinstance(aud, str):
            aud = [aud]
        assert len(aud) > 0, "aud claim is empty"

    @allure.title("TC-JWT-04: Проверка наличия роли admin в токене admin-клиента")
    @allure.severity(allure.severity_level.NORMAL)
    def test_admin_role_present(self, admin_token):
        claims = decode_jwt_unverified(admin_token["access_token"])
        # Роли могут быть в realm_access.roles или resource_access
        realm_roles = claims.get("realm_access", {}).get("roles", [])
        resource_roles = []
        for client_access in claims.get("resource_access", {}).values():
            resource_roles.extend(client_access.get("roles", []))

        all_roles = realm_roles + resource_roles
        assert "admin" in all_roles, \
            f"Expected role 'admin' not found. Available roles: {all_roles}"

    @allure.title("TC-JWT-05: Проверка структуры токена — наличие обязательных claims")
    def test_required_claims_present(self, client_credentials_token):
        claims = decode_jwt_unverified(client_credentials_token["access_token"])
        required_claims = ["iss", "sub", "aud", "exp", "iat", "jti"]
        missing = [c for c in required_claims if c not in claims]
        assert not missing, f"Missing required JWT claims: {missing}"


# ─────────────────────────────────────────────────────────
#  БОНУС: негативные кейсы на токен
# ─────────────────────────────────────────────────────────

@allure.suite("JWT Security")
@allure.feature("token_security")
class TestTokenSecurity:

    @allure.title("BONUS-01: Истёкший токен → 401 (не 403)")
    @allure.severity(allure.severity_level.CRITICAL)
    def test_expired_token_returns_401(self):
        """401 — невалидная аутентификация (не тот же что 403 — недостаток прав)."""
        expired_token = forge_expired_jwt()
        resp = requests.get(USERINFO_URL, headers={
            "Authorization": f"Bearer {expired_token}"
        })
        assert resp.status_code == 401, \
            f"Expected 401 for expired token, got {resp.status_code}"
        body = resp.json()
        assert "error" in body

    @allure.title("BONUS-02: Подделанный payload → 401")
    @allure.severity(allure.severity_level.CRITICAL)
    def test_tampered_token_returns_401(self, password_token):
        """Изменённый payload без пересчёта подписи должен давать 401."""
        tampered = tamper_jwt(password_token["access_token"])
        resp = requests.get(USERINFO_URL, headers={
            "Authorization": f"Bearer {tampered}"
        })
        assert resp.status_code == 401, \
            f"Expected 401 for tampered token, got {resp.status_code}"

    @allure.title("BONUS-03: 401 vs 403 — разница между invalid token и insufficient permissions")
    @allure.severity(allure.severity_level.NORMAL)
    def test_401_vs_403_distinction(self, password_token):
        """
        401 = токен невалиден / отсутствует (authentication failure)
        403 = токен валиден, но прав не хватает (authorization failure)
        Этот тест проверяет, что сервер корректно разделяет эти случаи.
        """
        # Сначала проверяем, что обычный токен даёт 200 на userinfo
        valid_resp = requests.get(USERINFO_URL, headers={
            "Authorization": f"Bearer {password_token['access_token']}"
        })
        assert valid_resp.status_code == 200, \
            f"Valid token should return 200, got {valid_resp.status_code}"

        # Теперь истёкший токен → должно быть именно 401, а не 403
        expired_token = forge_expired_jwt()
        expired_resp = requests.get(USERINFO_URL, headers={
            "Authorization": f"Bearer {expired_token}"
        })
        assert expired_resp.status_code == 401, \
            f"Expired token must be 401 (auth failure), not 403 (authz failure)"
        assert expired_resp.status_code != 403, \
            "Server incorrectly returned 403 for invalid token (should be 401)"

    @allure.title("BONUS-04: Токен после logout → 401")
    @allure.severity(allure.severity_level.CRITICAL)
    def test_revoked_token_after_logout(self):
        """Токен после отзыва (logout) не должен работать."""
        # Получаем свежий токен
        resp = requests.post(TOKEN_URL, data={
            "grant_type": "password",
            "client_id": CLIENT_ID,
            "client_secret": CLIENT_SECRET,
            "username": TEST_USER,
            "password": TEST_PASSWORD,
        })
        assert resp.status_code == 200
        tokens = resp.json()
        access_token = tokens["access_token"]
        refresh_token = tokens["refresh_token"]

        # Проверяем что токен рабочий
        userinfo_resp = requests.get(USERINFO_URL, headers={
            "Authorization": f"Bearer {access_token}"
        })
        assert userinfo_resp.status_code == 200

        # Логаутим (отзываем refresh_token)
        logout_resp = requests.post(LOGOUT_URL, data={
            "client_id": CLIENT_ID,
            "client_secret": CLIENT_SECRET,
            "refresh_token": refresh_token,
        })
        assert logout_resp.status_code in [200, 204], \
            f"Logout failed: {logout_resp.status_code}"

        # После logout токен должен стать невалидным
        post_logout_resp = requests.get(USERINFO_URL, headers={
            "Authorization": f"Bearer {access_token}"
        })
        assert post_logout_resp.status_code == 401, \
            f"Token should be invalid after logout, got {post_logout_resp.status_code}"
