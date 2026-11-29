import pytest

from app import app
from core import database
from tests.test_credentials import TEST_ADMIN_PASSWORD, TEST_OPERATOR_PASSWORD


@pytest.fixture
def csrf_enabled_client(client):
    previous_testing = app.config["TESTING"]
    app.config["TESTING"] = False
    response = client.get("/admin")
    assert response.status_code == 200
    with client.session_transaction() as session:
        csrf_token = session["csrf_token"]
    try:
        yield client, csrf_token
    finally:
        app.config["TESTING"] = previous_testing


def test_admin_portal_is_a_separate_sign_in_page(csrf_enabled_client):
    client, _ = csrf_enabled_client
    page = client.get("/admin").get_data(as_text=True)
    assert 'id="admin-login-form"' in page
    assert 'name="csrf-token"' in page
    assert 'id="symmetric"' not in page


def test_admin_login_requires_environment_configuration_and_keeps_public_viewer(
    csrf_enabled_client, monkeypatch
):
    client, csrf_token = csrf_enabled_client
    monkeypatch.delenv("APP_ADMIN_USERNAME", raising=False)
    monkeypatch.delenv("APP_ADMIN_PASSWORD", raising=False)

    response = client.post(
        "/api/admin/login",
        json={"username": "admin", "password": TEST_ADMIN_PASSWORD},
        headers={"X-CSRF-Token": csrf_token},
    )
    assert response.status_code == 503
    assert response.get_json()["code"] == "ADMIN_NOT_CONFIGURED"

    identity = client.get("/api/auth/me").get_json()
    assert identity["authenticated"] is False
    assert identity["user"]["role"] == "Viewer"
    denied = client.post(
        "/api/keys/aes",
        json={"name": "Public visitor key"},
        headers={"X-CSRF-Token": csrf_token},
    )
    assert denied.status_code == 401


def test_configured_admin_can_sign_in_and_use_protected_modules(
    csrf_enabled_client, monkeypatch
):
    client, csrf_token = csrf_enabled_client
    monkeypatch.setenv("APP_ADMIN_USERNAME", "cybervault-admin")
    monkeypatch.setenv("APP_ADMIN_PASSWORD", TEST_ADMIN_PASSWORD)
    database.init_and_migrate_db()

    response = client.post(
        "/api/admin/login",
        json={"username": "cybervault-admin", "password": TEST_ADMIN_PASSWORD},
        headers={"X-CSRF-Token": csrf_token},
    )
    assert response.status_code == 200
    data = response.get_json()
    assert data["user"]["role"] == "Administrator"
    assert "Expires=" in next(
        cookie for cookie in response.headers.getlist("Set-Cookie")
        if cookie.startswith("session=")
    )

    created_key = client.post(
        "/api/keys/aes",
        json={"name": "Administrator access test"},
        headers={"X-CSRF-Token": data["csrf_token"]},
    )
    assert created_key.status_code == 201
    assert client.get("/admin").status_code == 302


def test_admin_login_only_accepts_the_environment_provisioned_account(
    csrf_enabled_client, monkeypatch
):
    client, csrf_token = csrf_enabled_client
    monkeypatch.setenv("APP_ADMIN_USERNAME", "cybervault-admin")
    monkeypatch.setenv("APP_ADMIN_PASSWORD", TEST_ADMIN_PASSWORD)
    database.init_and_migrate_db()

    response = client.post(
        "/api/admin/login",
        json={"username": "admin", "password": TEST_ADMIN_PASSWORD},
        headers={"X-CSRF-Token": csrf_token},
    )
    assert response.status_code == 401
    assert response.get_json()["code"] == "INVALID_CREDENTIALS"


def test_configured_admin_password_tracks_environment_rotation(
    csrf_enabled_client, monkeypatch
):
    client, csrf_token = csrf_enabled_client
    monkeypatch.setenv("APP_ADMIN_USERNAME", "cybervault-admin")
    monkeypatch.setenv("APP_ADMIN_PASSWORD", TEST_ADMIN_PASSWORD)
    database.init_and_migrate_db()

    monkeypatch.setenv("APP_ADMIN_PASSWORD", TEST_OPERATOR_PASSWORD)
    database.init_and_migrate_db()

    old_password = client.post(
        "/api/admin/login",
        json={"username": "cybervault-admin", "password": TEST_ADMIN_PASSWORD},
        headers={"X-CSRF-Token": csrf_token},
    )
    assert old_password.status_code == 401

    new_password = client.post(
        "/api/admin/login",
        json={"username": "cybervault-admin", "password": TEST_OPERATOR_PASSWORD},
        headers={"X-CSRF-Token": csrf_token},
    )
    assert new_password.status_code == 200
