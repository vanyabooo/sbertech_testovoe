"""
conftest.py — shared fixtures for Keycloak API tests
"""
import time
import pytest
import requests

BASE_URL = "http://localhost:8080"
REALM = "test-realm"
TOKEN_URL = f"{BASE_URL}/realms/{REALM}/protocol/openid-connect/token"
USERINFO_URL = f"{BASE_URL}/realms/{REALM}/protocol/openid-connect/userinfo"
LOGOUT_URL = f"{BASE_URL}/realms/{REALM}/protocol/openid-connect/logout"
CERTS_URL = f"{BASE_URL}/realms/{REALM}/protocol/openid-connect/certs"

# Тестовые учётные данные (должны совпадать с realm-импортом)
CLIENT_ID = "test-client"
CLIENT_SECRET = "test-secret"
ADMIN_CLIENT_ID = "test-admin-client"
ADMIN_CLIENT_SECRET = "test-admin-secret"
TEST_USER = "testuser"
TEST_PASSWORD = "testpass"
DISABLED_USER = "disabled-user"
ISSUER = f"{BASE_URL}/realms/{REALM}"


@pytest.fixture(scope="session")
def client_credentials_token():
    """Токен через client_credentials flow."""
    resp = requests.post(TOKEN_URL, data={
        "grant_type": "client_credentials",
        "client_id": CLIENT_ID,
        "client_secret": CLIENT_SECRET,
    })
    resp.raise_for_status()
    return resp.json()


@pytest.fixture(scope="session")
def password_token():
    """Токен через password flow."""
    resp = requests.post(TOKEN_URL, data={
        "grant_type": "password",
        "client_id": CLIENT_ID,
        "client_secret": CLIENT_SECRET,
        "username": TEST_USER,
        "password": TEST_PASSWORD,
    })
    resp.raise_for_status()
    return resp.json()


@pytest.fixture(scope="session")
def admin_token():
    """Токен с ролью admin."""
    resp = requests.post(TOKEN_URL, data={
        "grant_type": "client_credentials",
        "client_id": ADMIN_CLIENT_ID,
        "client_secret": ADMIN_CLIENT_SECRET,
    })
    resp.raise_for_status()
    return resp.json()
