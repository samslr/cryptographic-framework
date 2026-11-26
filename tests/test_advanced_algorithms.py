import base64


def test_chacha20_poly1305_roundtrip_and_tamper(operator_client):
    key_response = operator_client.post("/api/keys/chacha", json={"name": "Phase 5 ChaCha Key"})
    assert key_response.status_code == 201
    key_id = key_response.get_json()["key_id"]

    encrypted = operator_client.post("/api/chacha/encrypt", json={
        "key_id": key_id,
        "text": "Advanced authenticated encryption",
    })
    assert encrypted.status_code == 200
    payload = encrypted.get_json()
    assert payload["algorithm"] == "ChaCha20-Poly1305"

    decrypted = operator_client.post("/api/chacha/decrypt", json={
        "key_id": key_id,
        "nonce": payload["nonce"],
        "ciphertext": payload["ciphertext"],
    })
    assert decrypted.status_code == 200
    assert decrypted.get_json()["plaintext"] == "Advanced authenticated encryption"

    ciphertext = bytearray(base64.b64decode(payload["ciphertext"]))
    ciphertext[0] ^= 0xff
    tampered = operator_client.post("/api/chacha/decrypt", json={
        "key_id": key_id,
        "nonce": payload["nonce"],
        "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
    })
    assert tampered.status_code == 400
    assert "authentication" in tampered.get_json()["error"].lower()


def test_blake2_known_answer_and_integrity(client):
    blake2b = client.post("/api/hash", json={"text": "abc", "algorithm": "BLAKE2b"})
    assert blake2b.status_code == 200
    import hashlib
    assert blake2b.get_json()["hash"] == hashlib.blake2b(b"abc").hexdigest()

    blake2s = client.post("/api/blake2", json={"text": "abc", "algorithm": "BLAKE2s"})
    assert blake2s.status_code == 200
    assert blake2s.get_json()["hash"] == hashlib.blake2s(b"abc").hexdigest()

    verify = client.post("/api/hash/verify", json={
        "text": "abc",
        "expected_hash": hashlib.blake2b(b"abc").hexdigest(),
        "algorithm": "BLAKE2b",
    })
    assert verify.status_code == 200
    assert verify.get_json()["valid"] is True


def test_advanced_benchmarks_and_recommendations(operator_client):
    benchmark = operator_client.get("/api/benchmarks/latest")
    assert benchmark.status_code == 200
    advanced = benchmark.get_json()["advanced_algorithms"]
    assert len(advanced["chacha20_poly1305"]) == 4
    assert len(advanced["blake2"]) == 4
    assert advanced["library"]

    recommendation = operator_client.post("/api/recommendations", json={
        "operation": "encryption",
        "data_type": "document",
        "file_size_mb": 0.01,
        "security_requirement": "high",
        "performance_priority": "speed",
    })
    assert recommendation.status_code == 200
    result = recommendation.get_json()
    algorithms = {item["algorithm"] for item in result["recommendations"]}
    assert "ChaCha20-Poly1305" in algorithms
