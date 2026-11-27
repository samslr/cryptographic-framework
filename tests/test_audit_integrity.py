from core.audit import record_audit
from core.audit_integrity import (
    backfill_audit_chain,
    create_audit_checkpoint,
    verify_audit_chain,
    verify_latest_checkpoint,
)
from core.database import get_db


def test_hash_chain_roundtrip_and_modified_record_detection(admin_client):
    with admin_client.application.test_request_context():
        op_id = record_audit("INTEGRITY_TEST", "SHA-256", "SUCCESS", "synthetic")
        assert op_id
        backfill_audit_chain()
        result = verify_audit_chain()
    assert result["valid"] is True

    with admin_client.application.app_context():
        db = get_db()
        db.execute(
            "UPDATE audit_logs SET details='modified without recalculation' WHERE operation_id=?",
            (op_id,),
        )
        db.commit()

    with admin_client.application.test_request_context():
        result = verify_audit_chain()
        assert result["valid"] is False
        assert any(issue["issue"] == "MODIFIED_RECORD" for issue in result["issues"])


def test_hash_chain_detects_deleted_record(admin_client):
    with admin_client.application.test_request_context():
        op_id = record_audit("DELETE_INTEGRITY_TEST", "SHA-256", "SUCCESS", "record to delete")
        backfill_audit_chain()
        create_audit_checkpoint()
        db = get_db()
        db.execute("DELETE FROM audit_logs WHERE operation_id=?", (op_id,))
        db.commit()
        result = verify_audit_chain()
    assert result["valid"] is False
    assert any(issue["issue"] in (
        "DELETED_OR_REORDERED_RECORD",
        "BROKEN_PREVIOUS_HASH",
        "DELETED_RECORD_AFTER_CHECKPOINT",
    ) for issue in result["issues"])


def test_ed25519_checkpoint_and_anchor_verification(admin_client):
    with admin_client.application.test_request_context():
        record_audit("CHECKPOINT_TEST", "ED25519", "SUCCESS", "checkpoint")
        backfill_audit_chain()
        checkpoint = create_audit_checkpoint()
        verified = verify_latest_checkpoint()
    assert checkpoint["chain_digest"]
    assert checkpoint["signature_b64"]
    assert checkpoint["public_key_b64"]
    assert checkpoint["anchor_sha256"]

    assert verified["valid"] is True
    assert verified["signature_valid"] is True
    assert verified["anchor_valid"] is True


def test_audit_integrity_api_and_admin_tamper_demo(admin_client, auditor_client, operator_client):
    integrity = auditor_client.get("/api/audit/integrity")
    assert integrity.status_code == 200
    assert integrity.get_json()["status"] in ("VERIFIED", "TAMPERED")

    checkpoint = admin_client.post("/api/audit/checkpoint", json={})
    assert checkpoint.status_code == 200

    json_report = admin_client.get("/api/audit/report/json")
    assert json_report.status_code == 200
    assert "records" in json_report.get_json()
    csv_report = admin_client.get("/api/audit/report/csv")
    assert csv_report.status_code == 200
    assert "Previous Hash" in csv_report.get_data(as_text=True)

    denied = operator_client.post("/api/audit/tamper-demo", json={"scenario": "modify"})
    assert denied.status_code == 403

    demo = admin_client.post("/api/audit/tamper-demo", json={"scenario": "modify"})
    assert demo.status_code == 201
    assert demo.get_json()["verification"]["valid"] is False
