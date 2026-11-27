import base64
import hashlib
import json
import os
import uuid
from pathlib import Path
from typing import Dict, List, Optional

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from core.crypto_vault import decrypt_secret, encrypt_secret
from core.database import get_db, utc_now_iso
from core.security import get_current_username
from core.threat_detection import record_security_event


ANCHOR_DIR = Path(os.environ.get("APP_DATA_DIR", Path(__file__).resolve().parent.parent / "instance")).expanduser()
ANCHOR_DIR.mkdir(parents=True, exist_ok=True)
ANCHOR_PATH = ANCHOR_DIR / "audit_verification_anchor.json"
SIGNING_KEY_PATH = ANCHOR_DIR / "audit_signing_key.enc"


def _canonical_record(row: Dict) -> str:
    fields = (
        str(row.get("id", "")),
        str(row.get("operation_id", "")),
        str(row.get("user_id", "") or "system"),
        str(row.get("action", "")),
        str(row.get("algorithm", "") or "SYSTEM"),
        str(row.get("status", "") or "SUCCESS"),
        str(row.get("duration_ms", 0.0)),
        str(row.get("details", "") or ""),
        str(row.get("created_at", "")),
        str(row.get("previous_hash", "") or ""),
    )
    return "\0".join(fields)


def calculate_record_hash(row: Dict) -> str:
    return hashlib.sha256(_canonical_record(row).encode("utf-8")).hexdigest()


def backfill_audit_chain() -> int:
    db = get_db()
    rows = db.execute(
        "SELECT * FROM audit_logs ORDER BY id ASC"
    ).fetchall()
    previous = "0" * 64
    changed = 0
    for raw in rows:
        row = dict(raw)
        if row.get("previous_hash") and row.get("current_hash"):
            previous = row["current_hash"]
            continue
        row["previous_hash"] = previous
        current = calculate_record_hash(row)
        db.execute(
            "UPDATE audit_logs SET previous_hash=?, current_hash=? WHERE id=?",
            (previous, current, row["id"]),
        )
        previous = current
        changed += 1
    db.commit()
    return changed


def verify_audit_chain() -> Dict:
    db = get_db()
    rows = db.execute("SELECT * FROM audit_logs ORDER BY id ASC").fetchall()
    issues: List[Dict] = []
    previous = "0" * 64
    valid_count = 0
    previous_id = None
    for raw in rows:
        row = dict(raw)
        if previous_id is not None and row["id"] != previous_id + 1:
            issues.append({
                "record_id": row["id"],
                "issue": "DELETED_OR_REORDERED_RECORD",
                "expected": previous_id + 1,
                "observed": row["id"],
            })
        previous_id = row["id"]
        if row["previous_hash"] != previous:
            issues.append({
                "record_id": row["id"],
                "issue": "BROKEN_PREVIOUS_HASH",
                "expected": previous,
                "observed": row["previous_hash"],
            })
        expected_hash = calculate_record_hash(row)
        if row["current_hash"] != expected_hash:
            issues.append({
                "record_id": row["id"],
                "issue": "MODIFIED_RECORD",
                "expected": expected_hash,
                "observed": row["current_hash"],
            })
        if row["current_hash"] == expected_hash and row["previous_hash"] == previous:
            valid_count += 1
        previous = row["current_hash"]

    ordered_ids = [row["id"] for row in rows]
    if ordered_ids != sorted(ordered_ids):
        issues.append({"record_id": None, "issue": "REORDERED_RECORDS"})
    checkpoint = db.execute(
        "SELECT * FROM audit_checkpoints ORDER BY id DESC LIMIT 1"
    ).fetchone()
    if checkpoint:
        if len(rows) < checkpoint["record_count"]:
            issues.append({
                "record_id": checkpoint["to_record_id"],
                "issue": "DELETED_RECORD_AFTER_CHECKPOINT",
                "expected": checkpoint["record_count"],
                "observed": len(rows),
            })
        if rows and rows[-1]["id"] < checkpoint["to_record_id"]:
            issues.append({
                "record_id": checkpoint["to_record_id"],
                "issue": "DELETED_RECORD_AFTER_CHECKPOINT",
                "expected": checkpoint["to_record_id"],
                "observed": rows[-1]["id"],
            })

    if issues:
        from core.threat_detection import record_security_event
        record_security_event(
            "AUDIT_INTEGRITY_VIOLATION",
            "Audit log integrity violation",
            f"Audit chain verification failed with {len(issues)} issue(s).",
            95,
        )

    return {
        "valid": not issues,
        "status": "VERIFIED" if not issues else "TAMPERED",
        "record_count": len(rows),
        "valid_count": valid_count,
        "issue_count": len(issues),
        "issues": issues[:100],
        "chain_head": rows[-1]["current_hash"] if rows else "0" * 64,
        "verified_at": utc_now_iso(),
        "limitations": [
            "Hash chaining detects database modification only when the verifier and verification result are trustworthy.",
            "A privileged attacker can modify records and recompute every hash.",
            "Deleted records are detectable from broken links or missing sequence IDs when records are still otherwise ordered.",
            "Checkpoint signatures depend on secure, independently retained public verification anchors.",
        ],
    }


def _get_signing_key():
    if SIGNING_KEY_PATH.exists():
        private_key = Ed25519PrivateKey.from_private_bytes(decrypt_secret(SIGNING_KEY_PATH.read_bytes()))
        return private_key
    private_key = Ed25519PrivateKey.generate()
    private_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    SIGNING_KEY_PATH.parent.mkdir(parents=True, exist_ok=True)
    SIGNING_KEY_PATH.write_bytes(encrypt_secret(private_bytes))
    try:
        os.chmod(SIGNING_KEY_PATH, 0o600)
    except OSError:
        pass
    return private_key


def create_audit_checkpoint() -> Dict:
    db = get_db()
    result = verify_audit_chain()
    if not result["valid"]:
        raise ValueError("Cannot sign an audit checkpoint while the audit chain is tampered.")

    first = db.execute("SELECT MIN(id) AS id FROM audit_logs").fetchone()
    last = db.execute("SELECT MAX(id) AS id FROM audit_logs").fetchone()
    first_id = first["id"] or 0
    last_id = last["id"] or 0
    private_key = _get_signing_key()
    public_key = private_key.public_key()
    public_raw = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    checkpoint_uuid = str(uuid.uuid4())
    payload = json.dumps(
        {
            "checkpoint_uuid": checkpoint_uuid,
            "from_record_id": first_id,
            "to_record_id": last_id,
            "record_count": result["record_count"],
            "chain_head": result["chain_head"],
            "created_at": result["verified_at"],
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    signature = private_key.sign(payload)
    public_b64 = base64.b64encode(public_raw).decode("ascii")
    signature_b64 = base64.b64encode(signature).decode("ascii")
    anchor = json.dumps(
        {
            "anchor_id": checkpoint_uuid,
            "public_key_b64": public_b64,
            "chain_head": result["chain_head"],
            "checkpoint_payload_sha256": hashlib.sha256(payload).hexdigest(),
            "created_at": result["verified_at"],
        },
        sort_keys=True,
    )
    ANCHOR_PATH.write_text(anchor, encoding="utf-8")
    anchor_bytes = anchor.encode("utf-8")
    db.execute(
        """
        INSERT INTO audit_checkpoints(
            checkpoint_uuid, from_record_id, to_record_id, record_count,
            chain_head_hash, merkle_or_chain_digest, signature_b64,
            public_key_b64, anchor_b64, anchor_sha256, created_at, created_by
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            checkpoint_uuid,
            first_id,
            last_id,
            result["record_count"],
            result["chain_head"],
            hashlib.sha256(payload).hexdigest(),
            signature_b64,
            public_b64,
            base64.b64encode(anchor_bytes).decode("ascii"),
            hashlib.sha256(anchor_bytes).hexdigest(),
            result["verified_at"],
            get_current_username(),
        ),
    )
    db.commit()
    return {
        "checkpoint_uuid": checkpoint_uuid,
        "from_record_id": first_id,
        "to_record_id": last_id,
        "record_count": result["record_count"],
        "chain_head": result["chain_head"],
        "chain_digest": hashlib.sha256(payload).hexdigest(),
        "signature_b64": signature_b64,
        "public_key_b64": public_b64,
        "anchor_sha256": hashlib.sha256(anchor_bytes).hexdigest(),
        "anchor_path": str(ANCHOR_PATH),
        "created_at": result["verified_at"],
    }


def verify_latest_checkpoint() -> Dict:
    db = get_db()
    row = db.execute(
        "SELECT * FROM audit_checkpoints ORDER BY id DESC LIMIT 1"
    ).fetchone()
    chain = verify_audit_chain()
    if not row:
        return {"valid": False, "status": "NO_CHECKPOINT", "chain": chain}
    checkpoint = dict(row)
    payload = json.dumps(
        {
            "checkpoint_uuid": checkpoint["checkpoint_uuid"],
            "from_record_id": checkpoint["from_record_id"],
            "to_record_id": checkpoint["to_record_id"],
            "record_count": checkpoint["record_count"],
            "chain_head": checkpoint["chain_head_hash"],
            "created_at": checkpoint["created_at"],
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    try:
        public_key = Ed25519PublicKey.from_public_bytes(base64.b64decode(checkpoint["public_key_b64"]))
        public_key.verify(base64.b64decode(checkpoint["signature_b64"]), payload)
        signature_valid = True
    except Exception:
        signature_valid = False
    chain_head_valid = chain["chain_head"] == checkpoint["chain_head_hash"]
    anchor_valid = False
    try:
        if ANCHOR_PATH.exists():
            anchor = json.loads(ANCHOR_PATH.read_text(encoding="utf-8"))
            anchor_valid = (
                anchor.get("public_key_b64") == checkpoint["public_key_b64"]
                and anchor.get("chain_head") == checkpoint["chain_head_hash"]
            )
    except Exception:
        anchor_valid = False
    return {
        "valid": signature_valid and anchor_valid and chain_head_valid and chain["valid"],
        "status": "VERIFIED" if signature_valid and anchor_valid and chain_head_valid and chain["valid"] else "INVALID",
        "signature_valid": signature_valid,
        "anchor_valid": anchor_valid,
        "chain_head_valid": chain_head_valid,
        "chain": chain,
        "checkpoint": checkpoint,
    }


def export_audit_integrity_json() -> Dict:
    db = get_db()
    rows = db.execute(
        "SELECT id, operation_id, user_id, action, algorithm, status, duration_ms, details, created_at, previous_hash, current_hash FROM audit_logs ORDER BY id ASC"
    ).fetchall()
    checkpoints = db.execute(
        "SELECT * FROM audit_checkpoints ORDER BY id DESC"
    ).fetchall()
    return {
        "exported_at": utc_now_iso(),
        "chain_verification": verify_audit_chain(),
        "records": [dict(row) for row in rows],
        "checkpoints": [dict(row) for row in checkpoints],
        "verification_anchor": {
            "path": str(ANCHOR_PATH),
            "sha256": hashlib.sha256(ANCHOR_PATH.read_bytes()).hexdigest() if ANCHOR_PATH.exists() else None,
            "exists": ANCHOR_PATH.exists(),
        },
    }
