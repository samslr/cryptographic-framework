import base64

from core.post_quantum import (
    generate_ml_dsa65_keypair,
    generate_ml_kem_768_keypair,
    hybrid_decrypt,
    hybrid_encrypt,
    ml_dsa65_sign,
    ml_dsa65_verify,
)


def test_ml_kem_hybrid_roundtrip_and_tamper():
    public_key, private_key = generate_ml_kem_768_keypair()
    package = hybrid_encrypt(b"Post-quantum hybrid payload", public_key)

    plaintext = hybrid_decrypt(
        private_key,
        package["kem_ciphertext"],
        package["nonce"],
        package["ciphertext"],
    )
    assert plaintext == b"Post-quantum hybrid payload"

    tampered = bytearray(package["ciphertext"])
    tampered[0] ^= 0xff
    try:
        hybrid_decrypt(
            private_key,
            package["kem_ciphertext"],
            package["nonce"],
            bytes(tampered),
        )
        assert False, "Tampered ciphertext was accepted"
    except ValueError as exc:
        assert "authentication" in str(exc).lower()


def test_ml_dsa_roundtrip_and_tamper():
    public_key, private_key = generate_ml_dsa65_keypair()
    message = b"FIPS 204 test message"
    signature = ml_dsa65_sign(private_key, message)

    assert ml_dsa65_verify(public_key, message, signature) is True
    assert ml_dsa65_verify(public_key, b"Tampered message", signature) is False


def test_post_quantum_api_routes(operator_client):
    kem = operator_client.post("/api/keys/ml-kem", json={"name": "API ML-KEM"})
    assert kem.status_code == 201
    kem_id = kem.get_json()["key_id"]

    encrypted = operator_client.post("/api/pq/hybrid/encrypt", json={
        "key_id": kem_id,
        "text": "hybrid API payload",
    })
    assert encrypted.status_code == 200
    package = encrypted.get_json()

    decrypted = operator_client.post("/api/pq/hybrid/decrypt", json={
        "key_id": kem_id,
        "kem_ciphertext": package["kem_ciphertext"],
        "nonce": package["nonce"],
        "ciphertext": package["ciphertext"],
    })
    assert decrypted.status_code == 200
    assert decrypted.get_json()["plaintext"] == "hybrid API payload"

    dsa = operator_client.post("/api/keys/ml-dsa", json={"name": "API ML-DSA"})
    assert dsa.status_code == 201
    dsa_id = dsa.get_json()["key_id"]
    signed = operator_client.post("/api/pq/ml-dsa/sign", json={
        "key_id": dsa_id,
        "text": "signed API message",
    })
    assert signed.status_code == 200
    signature = signed.get_json()["signature"]

    verified = operator_client.post("/api/pq/ml-dsa/verify", json={
        "key_id": dsa_id,
        "text": "signed API message",
        "signature": signature,
    })
    assert verified.status_code == 200
    assert verified.get_json()["valid"] is True

    tampered = bytearray(base64.b64decode(signature))
    tampered[0] ^= 0xff
    invalid = operator_client.post("/api/pq/ml-dsa/verify", json={
        "key_id": dsa_id,
        "text": "signed API message",
        "signature": base64.b64encode(tampered).decode("ascii"),
    })
    assert invalid.status_code == 200
    assert invalid.get_json()["valid"] is False


def test_post_quantum_recommendations(operator_client):
    result = operator_client.post("/api/recommendations", json={
        "operation": "encryption",
        "data_type": "document",
        "file_size_bytes": 1048576,
        "security_requirement": "maximum",
        "performance_priority": "security",
    })
    assert result.status_code == 200
    algorithms = {item["algorithm"] for item in result.get_json()["recommendations"]}
    assert "ML-KEM-768" in algorithms

    signing = operator_client.post("/api/recommendations", json={
        "operation": "signing",
        "data_type": "document",
        "security_requirement": "maximum",
        "performance_priority": "security",
    })
    assert signing.status_code == 200
    signing_algorithms = {item["algorithm"] for item in signing.get_json()["recommendations"]}
    assert "ML-DSA-65" in signing_algorithms
