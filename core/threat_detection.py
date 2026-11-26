import csv
import io
from datetime import datetime, timedelta, timezone
from typing import Dict, Iterable, Optional

from flask import has_request_context, request

from core.database import get_db, utc_now_iso
from core.security import get_current_username


SYNTHETIC_SCENARIOS = {
    "failed_login": ("REPEATED_FAILED_LOGIN", "Repeated failed login activity", 75),
    "unauthorized": ("UNAUTHORIZED_ACCESS", "Unauthorized access attempt", 45),
    "tampering": ("CIPHERTEXT_TAMPERING", "Ciphertext integrity violation", 82),
    "frequency": ("ABNORMAL_OPERATION_FREQUENCY", "Abnormal cryptographic operation frequency", 62),
    "key_usage": ("SUSPICIOUS_KEY_USAGE", "Suspicious key usage activity", 70),
}


def classify_risk(score: int) -> str:
    score = max(0, min(100, int(score)))
    if score >= 90:
        return "Critical"
    if score >= 70:
        return "High"
    if score >= 40:
        return "Medium"
    return "Low"


def record_security_event(
    event_type: str,
    title: str,
    details: str,
    risk_score: int,
    user_id: Optional[str] = None,
    key_id: Optional[int] = None,
    synthetic: bool = False,
) -> Dict:
    db = get_db()
    risk_score = max(0, min(100, int(risk_score)))
    if has_request_context():
        source_ip = request.remote_addr
        current_user = user_id or get_current_username()
    else:
        source_ip = None
        current_user = user_id or "system"
    row = db.execute(
        """
        INSERT INTO security_events(
            event_type, classification, risk_score, title, details,
            source_ip, user_id, key_id, synthetic, created_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            event_type,
            classify_risk(risk_score),
            risk_score,
            title,
            details[:500],
            source_ip,
            current_user,
            key_id,
            1 if synthetic else 0,
            utc_now_iso(),
        ),
    )
    db.commit()
    event = db.execute("SELECT * FROM security_events WHERE id = ?", (row.lastrowid,)).fetchone()
    return dict(event)


def record_failed_login(username: str) -> Dict:
    db = get_db()
    cutoff = (datetime.now(timezone.utc) - timedelta(minutes=10)).isoformat(timespec="seconds")
    failures = db.execute(
        """
        SELECT COUNT(*) FROM security_events
        WHERE event_type = 'REPEATED_FAILED_LOGIN'
           OR (event_type = 'FAILED_LOGIN' AND created_at >= ?)
        """,
        (cutoff,),
    ).fetchone()[0]

    recent = db.execute(
        "SELECT COUNT(*) FROM security_events WHERE event_type = 'FAILED_LOGIN' AND created_at >= ?",
        (cutoff,),
    ).fetchone()[0]

    risk = 25
    if recent >= 2:
        risk = 75
    if recent >= 4:
        risk = 95
    event = record_security_event(
        "FAILED_LOGIN" if recent < 2 else "REPEATED_FAILED_LOGIN",
        "Repeated failed login" if recent >= 2 else "Failed login",
        f"Authentication failed for account '{username}'. Repeated failures in 10 minutes: {recent + 1}.",
        risk,
        user_id=username,
    )
    return event


def record_unauthorized_access(details: str) -> Dict:
    return record_security_event(
        "UNAUTHORIZED_ACCESS",
        "Unauthorized access attempt",
        details,
        55,
    )


def record_ciphertext_tampering(key_id: Optional[int], operation: str) -> Dict:
    return record_security_event(
        "CIPHERTEXT_TAMPERING",
        "Ciphertext tampering detected",
        f"Authenticated {operation} decryption failed; ciphertext or integrity tag may have been modified.",
        82,
        key_id=key_id,
    )


def evaluate_operation_frequency() -> Optional[Dict]:
    db = get_db()
    cutoff = (datetime.now(timezone.utc) - timedelta(seconds=60)).isoformat(timespec="seconds")
    operations = db.execute(
        "SELECT COUNT(*) FROM audit_logs WHERE created_at >= ?",
        (cutoff,),
    ).fetchone()[0]
    if operations < 30:
        return None

    duplicate = db.execute(
        """
        SELECT id FROM security_events
        WHERE event_type = 'ABNORMAL_OPERATION_FREQUENCY'
          AND created_at >= ?
        LIMIT 1
        """,
        (cutoff,),
    ).fetchone()
    if duplicate:
        return None

    risk = 62 if operations < 50 else 78
    return record_security_event(
        "ABNORMAL_OPERATION_FREQUENCY",
        "Abnormal cryptographic operation frequency",
        f"{operations} audited operations occurred within the most recent 60 seconds.",
        risk,
    )


def evaluate_suspicious_key_usage(key_id: int, usage_count: int) -> Optional[Dict]:
    if usage_count < 100:
        return None
    db = get_db()
    cutoff = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat(timespec="seconds")
    duplicate = db.execute(
        """
        SELECT id FROM security_events
        WHERE event_type = 'SUSPICIOUS_KEY_USAGE'
          AND key_id = ? AND created_at >= ?
        LIMIT 1
        """,
        (key_id, cutoff),
    ).fetchone()
    if duplicate:
        return None
    return record_security_event(
        "SUSPICIOUS_KEY_USAGE",
        "Suspicious key usage detected",
        f"Key #{key_id} has reached {usage_count} recorded uses.",
        70,
        key_id=key_id,
    )


def query_security_events(limit: int = 50, offset: int = 0, classification: str = ""):
    db = get_db()
    params = []
    where = ""
    if classification:
        where = " WHERE classification = ?"
        params.append(classification)

    total = db.execute(
        "SELECT COUNT(*) FROM security_events" + where,
        params,
    ).fetchone()[0]
    rows = db.execute(
        "SELECT * FROM security_events" + where + " ORDER BY id DESC LIMIT ? OFFSET ?",
        params + [limit, offset],
    ).fetchall()
    return [dict(row) for row in rows], total


def threat_summary() -> Dict:
    db = get_db()
    cutoff = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat(timespec="seconds")
    total = db.execute("SELECT COUNT(*) FROM security_events").fetchone()[0]
    recent = db.execute(
        "SELECT COUNT(*) FROM security_events WHERE created_at >= ?",
        (cutoff,),
    ).fetchone()[0]
    highest = db.execute(
        "SELECT COALESCE(MAX(risk_score), 0) FROM security_events"
    ).fetchone()[0]
    classifications = {}
    for classification in ("Low", "Medium", "High", "Critical"):
        count = db.execute(
            "SELECT COUNT(*) FROM security_events WHERE classification = ?",
            (classification,),
        ).fetchone()[0]
        classifications[classification] = count

    trend = []
    for hours_ago in range(24, -1, -3):
        end = datetime.now(timezone.utc) - timedelta(hours=hours_ago)
        start = end - timedelta(hours=3)
        count = db.execute(
            "SELECT COUNT(*) FROM security_events WHERE created_at >= ? AND created_at < ?",
            (start.isoformat(timespec="seconds"), end.isoformat(timespec="seconds")),
        ).fetchone()[0]
        trend.append({"label": end.strftime("%H:%M"), "count": count})

    return {
        "total": total,
        "recent_24h": recent,
        "highest_risk": highest,
        "current_risk": classify_risk(highest),
        "classifications": classifications,
        "trend": trend,
    }


def incident_report() -> Dict:
    events, total = query_security_events(limit=200)
    summary = threat_summary()
    return {
        "report_type": "CyberVault Security Incident Report",
        "generated_at": utc_now_iso(),
        "summary": summary,
        "event_count": total,
        "events": events,
        "method": "Explainable SQLite-backed rules",
    }


def export_security_csv() -> str:
    events, _ = query_security_events(limit=10000)
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow([
        "ID", "Timestamp (UTC)", "Event Type", "Classification", "Risk Score",
        "Title", "Details", "Source IP", "User", "Key ID", "Synthetic",
    ])
    for event in events:
        writer.writerow([
            event["id"], event["created_at"], event["event_type"], event["classification"],
            event["risk_score"], event["title"], event["details"], event["source_ip"],
            event["user_id"], event["key_id"], "YES" if event["synthetic"] else "NO",
        ])
    return output.getvalue()


def simulate_scenario(scenario: str) -> Dict:
    if scenario not in SYNTHETIC_SCENARIOS:
        raise ValueError("Unknown attack simulation scenario.")
    event_type, title, risk = SYNTHETIC_SCENARIOS[scenario]
    return record_security_event(
        event_type,
        title,
        f"Controlled synthetic simulation: {title}. No real account, key, or ciphertext was affected.",
        risk,
        synthetic=True,
    )
