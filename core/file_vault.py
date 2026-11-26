import hashlib
import os
import secrets
import uuid
from pathlib import Path
from secrets import token_hex

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


DEFAULT_VAULT_DIR = Path(__file__).resolve().parent.parent / "instance" / "vault"
VAULT_DIR = Path(os.environ.get("VAULT_DATA_DIR", DEFAULT_VAULT_DIR)).expanduser()
VAULT_DIR.mkdir(parents=True, exist_ok=True)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def safe_original_filename(filename: str) -> str:
    import re
    from werkzeug.utils import secure_filename

    name = secure_filename(filename or "")
    name = re.sub(r"\.{2,}", ".", name)
    if not name or name in (".", ".."):
        raise ValueError("A valid safe filename is required.")
    if len(name) > 180:
        name = name[:180]
    return name


def generate_stored_name() -> str:
    return f"{uuid.uuid4().hex}_{token_hex(8)}.enc"


def resolve_vault_path(stored_name: str) -> Path:
    if not stored_name or "/" in stored_name or "\\" in stored_name:
        raise ValueError("Invalid encrypted file path.")
    path = (VAULT_DIR / stored_name).resolve()
    if path.parent != VAULT_DIR.resolve():
        raise ValueError("Invalid encrypted file path.")
    return path


def encrypt_vault_file(payload: bytes, key: bytes) -> tuple[bytes, str, str]:
    if len(key) != 32:
        raise ValueError("Vault encryption requires a 32-byte AES-256 key.")
    nonce = secrets.token_bytes(12)
    encrypted = AESGCM(key).encrypt(nonce, payload, None)
    package = nonce + encrypted
    return package, sha256_bytes(payload), sha256_bytes(package)


def decrypt_vault_package(package: bytes, key: bytes) -> tuple[bytes, str]:
    if len(key) != 32:
        raise ValueError("Vault decryption requires a 32-byte AES-256 key.")
    if len(package) < 28:
        raise ValueError("Encrypted vault file is incomplete.")
    nonce = package[:12]
    ciphertext = package[12:]
    plaintext = AESGCM(key).decrypt(nonce, ciphertext, None)
    return plaintext, sha256_bytes(plaintext)


def write_vault_file(stored_name: str, package: bytes) -> None:
    path = resolve_vault_path(stored_name)
    temporary = path.with_name(path.name + ".tmp")
    with temporary.open("xb") as output:
        output.write(package)
        output.flush()
        os.fsync(output.fileno())
    os.replace(temporary, path)
