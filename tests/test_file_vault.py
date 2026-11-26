import io
import sqlite3

import pytest

from core.database import DB_PATH, get_db
from core.file_vault import resolve_vault_path
from tests.test_credentials import TEST_ADMIN_PASSWORD


def create_vault_key(client):
    response = client.post("/api/keys/aes", json={"name": "Vault Encryption Key"})
    assert response.status_code == 201
    return response.get_json()["key_id"]


def test_vault_upload_download_verify_and_sha256(operator_client):
    key_id = create_vault_key(operator_client)
    response = operator_client.post(
        "/api/vault/upload",
        data={
            "key_id": str(key_id),
            "file": (io.BytesIO(b"vault plaintext payload"), "../../safe report.txt"),
        },
        content_type="multipart/form-data",
    )
    assert response.status_code == 201
    result = response.get_json()["file"]
    assert result["original_name"] == "safe_report.txt"
    assert len(result["sha256"]) == 64

    file_id = result["id"]
    verify = operator_client.post(f"/api/vault/files/{file_id}/verify")
    assert verify.status_code == 200
    assert verify.get_json()["verified"] is True

    download = operator_client.post(f"/api/vault/files/{file_id}/download")
    assert download.status_code == 200
    assert download.data == b"vault plaintext payload"


def test_vault_tampering_marks_file_and_threat_event(operator_client):
    key_id = create_vault_key(operator_client)
    upload = operator_client.post(
        "/api/vault/upload",
        data={
            "key_id": str(key_id),
            "file": (io.BytesIO(b"tamper-sensitive data"), "sensitive.bin"),
        },
        content_type="multipart/form-data",
    )
    file_id = upload.get_json()["file"]["id"]

    with operator_client.application.app_context():
        row = get_db().execute("SELECT stored_name FROM vault_files WHERE id = ?", (file_id,)).fetchone()
        path = resolve_vault_path(row["stored_name"])
        package = bytearray(path.read_bytes())
        package[-1] ^= 0xff
        path.write_bytes(package)

    download = operator_client.post(f"/api/vault/files/{file_id}/download")
    assert download.status_code == 400
    assert "tampering detected" in download.get_json()["error"]

    verify = operator_client.post(f"/api/vault/files/{file_id}/verify")
    assert verify.status_code == 200
    assert verify.get_json()["status"] == "TAMPERED"

    events = operator_client.get("/api/threats/events").get_json()["events"]
    tampering = [event for event in events if event["event_type"] == "CIPHERTEXT_TAMPERING"]
    assert tampering


def test_vault_search_filter_summary_and_metadata(operator_client):
    key_id = create_vault_key(operator_client)
    upload = operator_client.post(
        "/api/vault/upload",
        data={
            "key_id": str(key_id),
            "file": (io.BytesIO(b"metadata payload"), "quarterly report.pdf"),
        },
        content_type="multipart/form-data",
    )
    file_id = upload.get_json()["file"]["id"]

    renamed = operator_client.patch(
        f"/api/vault/files/{file_id}",
        json={"original_name": "../../renamed report.pdf"},
    )
    assert renamed.status_code == 200
    assert renamed.get_json()["original_name"] == "renamed_report.pdf"

    search = operator_client.get("/api/vault/files?search=renamed")
    assert search.status_code == 200
    assert any(file["id"] == file_id for file in search.get_json()["files"])

    filter_result = operator_client.get("/api/vault/files?status=VERIFIED")
    assert filter_result.status_code == 200
    assert all(file["status"] == "VERIFIED" for file in filter_result.get_json()["files"])

    summary = operator_client.get("/api/vault/summary")
    assert summary.status_code == 200
    assert summary.get_json()["file_count"] >= 1
    assert summary.get_json()["encrypted_bytes"] >= len(b"metadata payload")


def test_vault_ownership_and_role_access(client, operator_client, auditor_client):
    key_id = create_vault_key(operator_client)
    upload = operator_client.post(
        "/api/vault/upload",
        data={
            "key_id": str(key_id),
            "file": (io.BytesIO(b"owned payload"), "owned.txt"),
        },
        content_type="multipart/form-data",
    )
    assert upload.status_code == 201
    file_id = upload.get_json()["file"]["id"]

    viewer_download = auditor_client.post(f"/api/vault/files/{file_id}/download")
    assert viewer_download.status_code == 403

    anonymous_upload = client.post(
        "/api/vault/upload",
        data={
            "key_id": str(key_id),
            "file": (io.BytesIO(b"anonymous"), "anonymous.txt"),
        },
        content_type="multipart/form-data",
    )
    assert anonymous_upload.status_code == 401

    viewer_upload = auditor_client.post(
        "/api/vault/upload",
        data={
            "key_id": str(key_id),
            "file": (io.BytesIO(b"viewer"), "viewer.txt"),
        },
        content_type="multipart/form-data",
    )
    assert viewer_upload.status_code == 403

    admin_login = client.post("/api/auth/login", json={
        "username": "admin",
        "password": TEST_ADMIN_PASSWORD,
    })
    assert admin_login.status_code == 200
    admin_identity = client.get("/api/auth/me").get_json()
    assert admin_identity["authenticated"] is True
    assert admin_identity["user"]["role"] == "Administrator"

    admin_download = client.post(f"/api/vault/files/{file_id}/download")
    assert admin_download.status_code == 200
    assert admin_download.data == b"owned payload"


def test_vault_invalid_uploads_and_safe_name(operator_client):
    key_id = create_vault_key(operator_client)

    missing = operator_client.post(
        "/api/vault/upload",
        data={"key_id": str(key_id)},
        content_type="multipart/form-data",
    )
    assert missing.status_code == 400

    empty = operator_client.post(
        "/api/vault/upload",
        data={
            "key_id": str(key_id),
            "file": (io.BytesIO(b""), "empty.txt"),
        },
        content_type="multipart/form-data",
    )
    assert empty.status_code == 400

    too_large = operator_client.post(
        "/api/vault/upload",
        data={
            "key_id": str(key_id),
            "file": (io.BytesIO(b"x" * (20 * 1024 * 1024 + 1)), "large.bin"),
        },
        content_type="multipart/form-data",
    )
    assert too_large.status_code == 413

    unsafe = operator_client.post(
        "/api/vault/upload",
        data={
            "key_id": str(key_id),
            "file": (io.BytesIO(b"safe payload"), "..\\..\\secret.txt"),
        },
        content_type="multipart/form-data",
    )
    assert unsafe.status_code == 201
    assert unsafe.get_json()["file"]["original_name"] == "secret.txt"


def test_vault_file_deletion_confirmation_is_backend_confirmed(operator_client):
    key_id = create_vault_key(operator_client)
    upload = operator_client.post(
        "/api/vault/upload",
        data={
            "key_id": str(key_id),
            "file": (io.BytesIO(b"delete payload"), "delete-me.txt"),
        },
        content_type="multipart/form-data",
    )
    file_id = upload.get_json()["file"]["id"]

    deleted = operator_client.delete(f"/api/vault/files/{file_id}")
    assert deleted.status_code == 200

    missing = operator_client.post(f"/api/vault/files/{file_id}/download")
    assert missing.status_code == 400

    files = operator_client.get("/api/vault/files").get_json()["files"]
    assert all(file["id"] != file_id for file in files)
