import hashlib
import secrets
import time
from typing import Dict

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305


def encrypt_chacha20_poly1305(plaintext: bytes, key: bytes, aad: bytes = None):
    if len(key) != 32:
        raise ValueError("ChaCha20-Poly1305 requires a 32-byte (256-bit) key.")
    nonce = secrets.token_bytes(12)
    ciphertext = ChaCha20Poly1305(key).encrypt(nonce, plaintext, aad)
    return nonce, ciphertext


def decrypt_chacha20_poly1305(nonce: bytes, ciphertext: bytes, key: bytes, aad: bytes = None) -> bytes:
    if len(nonce) != 12:
        raise ValueError("ChaCha20-Poly1305 nonce must be exactly 12 bytes.")
    if len(key) != 32:
        raise ValueError("ChaCha20-Poly1305 requires a 32-byte (256-bit) key.")
    try:
        return ChaCha20Poly1305(key).decrypt(nonce, ciphertext, aad)
    except Exception as exc:
        raise ValueError("Decryption failed: authentication tag mismatch or corrupted ciphertext.") from exc


def hash_blake2b(data: bytes, digest_size: int = 64) -> str:
    if not 1 <= digest_size <= 64:
        raise ValueError("BLAKE2b digest size must be between 1 and 64 bytes.")
    return hashlib.blake2b(data, digest_size=digest_size).hexdigest()


def hash_blake2s(data: bytes, digest_size: int = 32) -> str:
    if not 1 <= digest_size <= 32:
        raise ValueError("BLAKE2s digest size must be between 1 and 32 bytes.")
    return hashlib.blake2s(data, digest_size=digest_size).hexdigest()


def run_advanced_benchmark() -> Dict:
    sizes = [
        ("1 KB", 1024),
        ("64 KB", 64 * 1024),
        ("512 KB", 512 * 1024),
        ("1 MB", 1024 * 1024),
    ]
    chacha_rows = []
    blake_rows = []

    for label, byte_count in sizes:
        sample = secrets.token_bytes(byte_count)
        nonce = secrets.token_bytes(12)
        key = ChaCha20Poly1305.generate_key()

        start = time.perf_counter()
        encrypted = ChaCha20Poly1305(key).encrypt(nonce, sample, None)
        encrypt_ms = (time.perf_counter() - start) * 1000

        start = time.perf_counter()
        ChaCha20Poly1305(key).decrypt(nonce, encrypted, None)
        decrypt_ms = (time.perf_counter() - start) * 1000

        chacha_rows.append({
            "size_label": label,
            "bytes": byte_count,
            "encrypt_ms": round(encrypt_ms, 3),
            "decrypt_ms": round(decrypt_ms, 3),
            "encrypt_mb_s": round((byte_count / (1024 * 1024)) / (encrypt_ms / 1000), 2),
            "decrypt_mb_s": round((byte_count / (1024 * 1024)) / (decrypt_ms / 1000), 2),
        })

        start = time.perf_counter()
        hashlib.blake2b(sample).digest()
        blake2b_ms = (time.perf_counter() - start) * 1000
        start = time.perf_counter()
        hashlib.blake2s(sample).digest()
        blake2s_ms = (time.perf_counter() - start) * 1000
        blake_rows.append({
            "size_label": label,
            "bytes": byte_count,
            "blake2b_ms": round(blake2b_ms, 3),
            "blake2b_mb_s": round((byte_count / (1024 * 1024)) / (blake2b_ms / 1000), 2),
            "blake2s_ms": round(blake2s_ms, 3),
            "blake2s_mb_s": round((byte_count / (1024 * 1024)) / (blake2s_ms / 1000), 2),
        })

    return {
        "timestamp": time.time(),
        "chacha20_poly1305": chacha_rows,
        "blake2": blake_rows,
        "library": "Python cryptography / Python hashlib",
        "disclaimer": "Values are real measurements from this local host and vary by CPU, runtime, and workload.",
    }
