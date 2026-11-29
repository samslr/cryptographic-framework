import os
import sqlite3
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
import pytest

# Ensure project root is in sys.path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

# Importing app initializes its configured paths, so keep that initialization disposable.
_TEST_RUNTIME = tempfile.TemporaryDirectory(prefix="cybervault-pytest-")
_TEST_RUNTIME_DIR = Path(_TEST_RUNTIME.name)
os.environ.update({
    "APP_DATA_DIR": str(_TEST_RUNTIME_DIR),
    "DATABASE_PATH": str(_TEST_RUNTIME_DIR / "framework.sqlite3"),
    "MASTER_KEY_PATH": str(_TEST_RUNTIME_DIR / "master.key"),
    "VAULT_DATA_DIR": str(_TEST_RUNTIME_DIR / "vault"),
    "APP_ADMIN_USERNAME": "",
    "APP_ADMIN_PASSWORD": "",
    "APP_MASTER_KEY": "",
    "APP_ENV": "testing",
    "FLASK_DEBUG": "0",
    "FLASK_SECRET_KEY": "test-only-cybervault-secret",
    "CYBERVAULT_DEMO_MODE": "false",
    "CYBERVAULT_DEMO_RESET": "false",
})

from app import app
from core import database
from core.database import init_and_migrate_db
from core.security import hash_password, ROLE_ADMIN, ROLE_OPERATOR, ROLE_VIEWER
from tests.test_credentials import (
    TEST_ADMIN_PASSWORD,
    TEST_OPERATOR_PASSWORD,
    TEST_VIEWER_PASSWORD,
)

@pytest.fixture(autouse=True)
def setup_test_db(tmp_path, monkeypatch):
    test_db = tmp_path / "framework.sqlite3"
    monkeypatch.setattr(database, "DB_PATH", test_db)
    monkeypatch.delenv("APP_ADMIN_USERNAME", raising=False)
    monkeypatch.delenv("APP_ADMIN_PASSWORD", raising=False)

    init_and_migrate_db()
    accounts = (
        ("admin", TEST_ADMIN_PASSWORD, ROLE_ADMIN),
        ("operator", TEST_OPERATOR_PASSWORD, ROLE_OPERATOR),
        ("auditor", TEST_VIEWER_PASSWORD, ROLE_VIEWER),
    )
    with sqlite3.connect(test_db) as conn:
        for username, password, role in accounts:
            conn.execute(
                """
                INSERT INTO users(username, password_hash, role, created_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(username) DO UPDATE SET password_hash = excluded.password_hash,
                    role = excluded.role
                """,
                (username, hash_password(password), role, datetime.now(timezone.utc).isoformat())
            )
    yield

@pytest.fixture
def client():
    app.config["TESTING"] = True
    with app.test_client() as c:
        yield c

@pytest.fixture
def admin_client():
    app.config["TESTING"] = True
    c = app.test_client()
    c.post("/api/auth/login", json={"username": "admin", "password": TEST_ADMIN_PASSWORD})
    return c

@pytest.fixture
def operator_client():
    app.config["TESTING"] = True
    c = app.test_client()
    c.post("/api/auth/login", json={"username": "operator", "password": TEST_OPERATOR_PASSWORD})
    return c

@pytest.fixture
def auditor_client():
    app.config["TESTING"] = True
    c = app.test_client()
    c.post("/api/auth/login", json={"username": "auditor", "password": TEST_VIEWER_PASSWORD})
    return c
