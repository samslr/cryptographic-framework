import pytest


def test_recommender_encrypts_large_file_with_aes(operator_client):
    res = operator_client.post("/api/recommendations", json={
        "operation": "encryption",
        "data_type": "file",
        "file_size_bytes": 1024 * 1024,
        "security_requirement": "high",
        "performance_priority": "balanced",
    })
    assert res.status_code == 200
    data = res.get_json()
    assert data["engine"] == "deterministic-rule-based"
    assert data["recommendation"]["algorithm"] == "AES-256-GCM"
    assert data["recommendation"]["target_module"] == "symmetric"
    assert data["benchmark_context"]["available"] is True
    assert data["risk_assessment"]["score"] >= 0


def test_recommender_selects_rsa_for_signing_and_rsa_wrap(operator_client):
    signing = operator_client.post("/api/recommendations", json={
        "operation": "signing",
        "data_type": "document",
        "file_size_bytes": 4096,
        "security_requirement": "maximum",
        "performance_priority": "security",
    }).get_json()
    assert signing["recommendation"]["algorithm"] == "RSA-PSS-SHA256"
    assert signing["recommendation"]["target_module"] == "asymmetric"

    wrapping = operator_client.post("/api/recommendations", json={
        "operation": "key_wrapping",
        "data_type": "key",
        "file_size_bytes": 32,
        "security_requirement": "maximum",
        "performance_priority": "balanced",
    }).get_json()
    assert wrapping["recommendation"]["algorithm"] == "RSA-2048-OAEP-SHA256"


def test_recommender_selects_hash_for_integrity(operator_client):
    res = operator_client.post("/api/recommendations", json={
        "operation": "integrity",
        "data_type": "binary",
        "file_size_bytes": 64 * 1024,
        "security_requirement": "high",
        "performance_priority": "speed",
    })
    assert res.status_code == 200
    names = [item["algorithm"] for item in res.get_json()["recommendations"]]
    assert "SHA-256" in names
    assert "SHA-512" in names


@pytest.mark.parametrize("payload", [
    {"operation": "unknown", "data_type": "file", "file_size_bytes": 10,
     "security_requirement": "high", "performance_priority": "speed"},
    {"operation": "encryption", "data_type": "unknown", "file_size_bytes": 10,
     "security_requirement": "high", "performance_priority": "speed"},
    {"operation": "encryption", "data_type": "file", "file_size_bytes": -1,
     "security_requirement": "high", "performance_priority": "speed"},
    {"operation": "encryption", "data_type": "file", "file_size_bytes": 10,
     "security_requirement": "unknown", "performance_priority": "speed"},
    {"operation": "encryption", "data_type": "file", "file_size_bytes": 10,
     "security_requirement": "high", "performance_priority": "unknown"},
])
def test_recommender_rejects_invalid_inputs(operator_client, payload):
    res = operator_client.post("/api/recommendations", json=payload)
    assert res.status_code == 400
    assert "BAD_REQUEST" in res.get_json().get("code", "")


def test_recommender_requires_authentication(client):
    res = client.post("/api/recommendations", json={
        "operation": "encryption",
        "data_type": "file",
        "file_size_bytes": 1024,
        "security_requirement": "high",
        "performance_priority": "balanced",
    })
    assert res.status_code == 401


def test_recommender_is_available_to_authenticated_viewer(auditor_client):
    res = auditor_client.post("/api/recommendations", json={
        "operation": "hashing",
        "data_type": "text",
        "file_size_bytes": 1024,
        "security_requirement": "standard",
        "performance_priority": "balanced",
    })
    assert res.status_code == 200
