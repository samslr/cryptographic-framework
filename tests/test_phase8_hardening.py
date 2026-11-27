import os

import pytest


def test_demo_mode_is_disabled_by_default(client):
    response = client.post("/api/demo/session", json={})
    assert response.status_code == 400


def test_demo_mode_creates_viewer_only_session(client, monkeypatch):
    monkeypatch.setenv("CYBERVAULT_DEMO_MODE", "true")
    response = client.post("/api/demo/session", json={})
    assert response.status_code == 200
    data = response.get_json()
    assert data["demo"] is True
    assert data["user"]["username"] == "faculty-demo"
    assert data["user"]["role"] == "Viewer"

    denied = client.post("/api/keys/aes", json={"name": "Demo key"})
    assert denied.status_code == 403


def test_session_cookie_is_http_only_and_demo_session_is_permanent(client, monkeypatch):
    monkeypatch.setenv("CYBERVAULT_DEMO_MODE", "1")
    response = client.post("/api/demo/session", json={})
    assert response.status_code == 200
    cookie = next((c for c in response.headers.getlist("Set-Cookie") if c.startswith("session=")), "")
    assert "HttpOnly" in cookie
    assert "Expires=" in cookie or "Max-Age=" in cookie


def test_presentation_and_responsive_markup(client):
    html = client.get("/").get_data(as_text=True)
    assert 'id="btn-presentation"' in html
    assert 'id="loading-overlay"' in html
    script = client.get("/static/app.js").get_data(as_text=True)
    assert "presentation-mode" in script


def test_reset_demo_guard(monkeypatch):
    monkeypatch.delenv("CYBERVAULT_DEMO_RESET", raising=False)
    import reset_demo_db
    with pytest.raises(RuntimeError, match="Refusing demo reset"):
        reset_demo_db.reset_demo_database()
