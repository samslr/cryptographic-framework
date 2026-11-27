import secrets
import time
from typing import Dict

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from pqcrypto.pqcrypto import MlKem768, Mldsa65


def generate_ml_kem_768_keypair():
    return MlKem768.keygen()


def ml_kem_768_encapsulate(public_key: bytes):
    if len(public_key) != MlKem768.EK_LEN:
        raise ValueError("Invalid ML-KEM-768 public key length.")
    ciphertext, shared_secret = MlKem768.encaps(public_key)
    return ciphertext, shared_secret


def ml_kem_768_decapsulate(private_key: bytes, ciphertext: bytes):
    if len(private_key) != MlKem768.DK_LEN:
        raise ValueError("Invalid ML-KEM-768 private key length.")
    if len(ciphertext) != MlKem768.CT_LEN:
        raise ValueError("Invalid ML-KEM-768 ciphertext length.")
    shared_secret = MlKem768.decaps(private_key, ciphertext)
    if shared_secret is None or len(shared_secret) != MlKem768.SS_LEN:
        raise ValueError("ML-KEM-768 decapsulation failed.")
    return shared_secret


def derive_aes256_key(shared_secret: bytes, info: bytes = b"CyberVault ML-KEM-768 AES-256-GCM") -> bytes:
    if len(shared_secret) != MlKem768.SS_LEN:
        raise ValueError("Invalid ML-KEM-768 shared secret length.")
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=info,
    ).derive(shared_secret)


def hybrid_encrypt(plaintext: bytes, public_key: bytes) -> Dict[str, bytes]:
    ciphertext_kem, shared_secret = ml_kem_768_encapsulate(public_key)
    aes_key = derive_aes256_key(shared_secret)
    nonce = secrets.token_bytes(12)
    ciphertext = AESGCM(aes_key).encrypt(nonce, plaintext, ciphertext_kem)
    return {
        "kem_ciphertext": ciphertext_kem,
        "nonce": nonce,
        "ciphertext": ciphertext,
    }


def hybrid_decrypt(private_key: bytes, kem_ciphertext: bytes, nonce: bytes, ciphertext: bytes) -> bytes:
    if len(nonce) != 12:
        raise ValueError("Hybrid encryption nonce must be exactly 12 bytes.")
    shared_secret = ml_kem_768_decapsulate(private_key, kem_ciphertext)
    aes_key = derive_aes256_key(shared_secret)
    try:
        return AESGCM(aes_key).decrypt(nonce, ciphertext, kem_ciphertext)
    except Exception as exc:
        raise ValueError("Hybrid decryption failed: AES-GCM authentication mismatch or ciphertext tampering.") from exc


def generate_ml_dsa65_keypair():
    return Mldsa65.keygen()


def ml_dsa65_sign(private_key: bytes, message: bytes) -> bytes:
    if len(private_key) != Mldsa65.SK_SIZE:
        raise ValueError("Invalid ML-DSA-65 private key length.")
    return Mldsa65.sign(private_key, message)


def ml_dsa65_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    if len(public_key) != Mldsa65.PK_SIZE:
        raise ValueError("Invalid ML-DSA-65 public key length.")
    if len(signature) != Mldsa65.SIG_SIZE:
        raise ValueError("Invalid ML-DSA-65 signature length.")
    try:
        Mldsa65.verify(public_key, message, signature)
        return True
    except Exception:
        return False


def run_post_quantum_benchmark() -> Dict:
    ml_kem_t0 = time.perf_counter()
    kem_public, kem_private = generate_ml_kem_768_keypair()
    kem_keygen_ms = (time.perf_counter() - ml_kem_t0) * 1000

    ml_kem_t0 = time.perf_counter()
    kem_ciphertext, _ = ml_kem_768_encapsulate(kem_public)
    encaps_ms = (time.perf_counter() - ml_kem_t0) * 1000

    ml_kem_t0 = time.perf_counter()
    ml_kem_768_decapsulate(kem_private, kem_ciphertext)
    decaps_ms = (time.perf_counter() - ml_kem_t0) * 1000

    dsa_t0 = time.perf_counter()
    dsa_public, dsa_private = generate_ml_dsa65_keypair()
    dsa_keygen_ms = (time.perf_counter() - dsa_t0) * 1000
    message = secrets.token_bytes(1024)

    dsa_t0 = time.perf_counter()
    signature = ml_dsa65_sign(dsa_private, message)
    sign_ms = (time.perf_counter() - dsa_t0) * 1000

    dsa_t0 = time.perf_counter()
    verify_valid = ml_dsa65_verify(dsa_public, message, signature)
    verify_ms = (time.perf_counter() - dsa_t0) * 1000

    rsa_t0 = time.perf_counter()
    from cryptography.hazmat.primitives.asymmetric import rsa
    rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rsa_keygen_ms = (time.perf_counter() - rsa_t0) * 1000

    return {
        "library": "pqcrypto",
        "ml_kem_768": {
            "keygen_ms": round(kem_keygen_ms, 3),
            "encapsulate_ms": round(encaps_ms, 3),
            "decapsulate_ms": round(decaps_ms, 3),
            "public_key_bytes": MlKem768.EK_LEN,
            "private_key_bytes": MlKem768.DK_LEN,
            "ciphertext_bytes": MlKem768.CT_LEN,
            "shared_secret_bytes": MlKem768.SS_LEN,
        },
        "ml_dsa65": {
            "keygen_ms": round(dsa_keygen_ms, 3),
            "sign_ms": round(sign_ms, 3),
            "verify_ms": round(verify_ms, 3),
            "public_key_bytes": Mldsa65.PK_SIZE,
            "private_key_bytes": Mldsa65.SK_SIZE,
            "signature_bytes": Mldsa65.SIG_SIZE,
            "verify_valid": verify_valid,
        },
        "classical_rsa2048": {
            "keygen_ms": round(rsa_keygen_ms, 3),
        },
        "disclaimer": "Real measurements from this host. Values vary by CPU, runtime, operating system and workload.",
    }
