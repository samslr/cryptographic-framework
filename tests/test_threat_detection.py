import base64
import io
import secrets

from core.database import get_db, utc_now_iso
from core.threat_detection import (
    classify_risk,
    evaluate_operation_frequency,
    evaluate_suspicious_key_usage,
)
from tests.test_credentials import TEST_ADMIN_PASSWORD


def test_dynamic_risk_and_classification_boundaries():
    assert classify_risk(-1) == "Low"
    assert classify_risk(39) == "Low"
    assert classify_risk(40) == "Medium"
    assert classify_risk(69) == "Medium"
    assert classify_risk(70) == "High"
    assert classify_risk(89) == "High"
    assert classify_risk(90) == "Critical"
    assert classify_risk(100) == "Critical"


def test_repeated_failed_login_detection(client):
    for _ in range(5):
        response = client.post("/api/auth/login", json={
            "username": "missing-account",
            "password": "WrongPassword123!",
        })
        assert response.status_code == 401

    client.post("/api/auth/login", json={
        "username": "admin",
        "password": TEST_ADMIN_PASSWORD,
    })

    summary = client.get("/api/threats/summary")
    assert summary.status_code == 200
    data = summary.get_json()
    assert data["total"] >= 5

    events = client.get("/api/threats/events").get_json()["events"]
    repeated = [event for event in events if event["event_type"] == "REPEATED_FAILED_LOGIN"]
    assert repeated
    assert repeated[0]["risk_score"] >= 75


def test_unauthorized_access_detection(auditor_client):
    response = auditor_client.post("/api/keys/aes", json={"name": "Forbidden Key"})
    assert response.status_code == 403

    events = auditor_client.get("/api/threats/events").get_json()["events"]
    unauthorized = [event for event in events if event["event_type"] == "UNAUTHORIZED_ACCESS"]
    assert unauthorized
    assert unauthorized[0]["classification"] in ("Medium", "High", "Critical")


def test_ciphertext_tampering_detection(operator_client):
    created = operator_client.post("/api/keys/aes", json={"name": "Tamper Key"})
    key_id = created.get_json()["key_id"]
    encrypted = operator_client.post("/api/symmetric/encrypt", json={
        "key_id": key_id,
        "text": "integrity payload",
    }).get_json()

    tampered = bytearray(base64.b64decode(encrypted["ciphertext"]))
    tampered[0] ^= 0xff
    response = operator_client.post("/api/symmetric/decrypt", json={
        "key_id": key_id,
        "nonce": encrypted["nonce"],
        "ciphertext": base64.b64encode(tampered).decode("ascii"),
    })
    assert response.status_code == 400

    events = operator_client.get("/api/threats/events").get_json()["events"]
    tamper_events = [event for event in events if event["event_type"] == "CIPHERTEXT_TAMPERING"]
    assert tamper_events
    assert tamper_events[0]["risk_score"] >= 80


def test_abnormal_operation_frequency_detection(client):
    with client.application.app_context():
        db = get_db()
        for index in range(31):
            db.execute(
                """
                INSERT INTO audit_logs(
                    operation_id, user_id, action, algorithm, status, duration_ms, details, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    f"frequency-test-{index}",
                    "test",
                    "FREQUENCY_TEST",
                    "TEST",
                    "SUCCESS",
                    1.0,
                    "synthetic test",
                    utc_now_iso(),
                ),
            )
        db.commit()
        event = evaluate_operation_frequency()
    assert event is not None
    assert event["event_type"] == "ABNORMAL_OPERATION_FREQUENCY"
    assert 40 <= event["risk_score"] <= 100


def test_suspicious_key_usage_detection(client):
    key_id = secrets.randbelow(1_000_000_000) + 1_000_000_000
    with client.application.app_context():
        event = evaluate_suspicious_key_usage(key_id, 100)
    assert event is not None
    assert event["event_type"] == "SUSPICIOUS_KEY_USAGE"
    assert event["key_id"] == key_id

    with client.application.app_context():
        duplicate = evaluate_suspicious_key_usage(key_id, 101)
    assert duplicate is None


def test_controlled_simulation_and_real_flag(admin_client):
    for scenario in ("failed_login", "unauthorized", "tampering", "frequency", "key_usage"):
        response = admin_client.post("/api/threats/simulate", json={"scenario": scenario})
        assert response.status_code == 201
        event = response.get_json()["event"]
        assert event["synthetic"] == 1
        assert event["risk_score"] >= 0
        assert event["classification"] in ("Low", "Medium", "High", "Critical")

    unknown = admin_client.post("/api/threats/simulate", json={"scenario": "unknown"})
    assert unknown.status_code == 400

    events = admin_client.get("/api/threats/events").get_json()["events"]
    synthetic_events = [event for event in events if event["synthetic"] == 1]
    assert len(synthetic_events) >= 5


def test_incident_report_and_csv_export(admin_client):
    report = admin_client.get("/api/threats/report")
    assert report.status_code == 200
    data = report.get_json()
    assert data["report_type"] == "CyberVault Security Incident Report"
    assert "summary" in data
    assert "events" in data
    assert data["method"] == "Explainable SQLite-backed rules"

    exported = admin_client.get("/api/threats/export")
    assert exported.status_code == 200
    assert "text/csv" in exported.content_type
    text = exported.get_data(as_text=True)
    assert "Risk Score" in text
    assert "Synthetic" in text
