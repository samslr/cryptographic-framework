import pytest

def test_crypto_benchmarking_endpoints(operator_client):
    # 1. Fetch latest or cached benchmark
    res = operator_client.get("/api/benchmarks/latest")
    assert res.status_code == 200
    data = res.get_json()
    assert "symmetric_aes_gcm" in data
    assert "asymmetric_rsa" in data
    assert "signatures_rsa_pss" in data
    assert "hashing" in data

    # 2. Verify symmetric benchmark has measurements
    aes_metrics = data["symmetric_aes_gcm"]
    assert len(aes_metrics) == 4
    for m in aes_metrics:
        assert m["encrypt_ms"] >= 0
        assert m["encrypt_mb_s"] >= 0

    # 3. Verify asymmetric RSA metrics
    rsa_metrics = data["asymmetric_rsa"]
    assert "keygen_ms" in rsa_metrics
    assert "hybrid_encrypt_ms" in rsa_metrics
    assert "hybrid_decrypt_ms" in rsa_metrics

    # 4. Verify signatures metrics
    sig_metrics = data["signatures_rsa_pss"]
    assert "sign_ms" in sig_metrics
    assert "verify_ms" in sig_metrics
    assert sig_metrics["sign_ops_per_sec"] > 0


def test_anonymous_visitor_cannot_run_benchmarks(client, monkeypatch):
    import app as app_module

    monkeypatch.setattr(app_module, "run_comprehensive_benchmark", lambda: {"verified": True})
    assert client.post("/api/benchmarks/run").status_code == 401


def test_viewer_cannot_run_benchmarks(auditor_client, monkeypatch):
    import app as app_module

    monkeypatch.setattr(app_module, "run_comprehensive_benchmark", lambda: {"verified": True})
    assert auditor_client.post("/api/benchmarks/run").status_code == 403


def test_operator_can_run_benchmarks(operator_client, monkeypatch):
    import app as app_module

    monkeypatch.setattr(app_module, "run_comprehensive_benchmark", lambda: {"verified": True})
    operator_identity = operator_client.get("/api/auth/me").get_json()
    assert operator_identity["user"]["role"] == "Operator"
    operator_response = operator_client.post("/api/benchmarks/run")
    assert operator_response.status_code == 200, operator_response.get_json()
