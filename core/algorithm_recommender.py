from typing import Dict, Any


SUPPORTED_OPERATIONS = {
    "encryption": "Encrypt",
    "decryption": "Decrypt",
    "signing": "Digital signature",
    "signature_verification": "Signature verification",
    "hashing": "Hashing",
    "integrity": "Integrity verification",
    "key_wrapping": "Key wrapping",
}

SUPPORTED_DATA_TYPES = {"text", "file", "binary", "password", "key", "credentials", "document"}
SUPPORTED_SECURITY_LEVELS = {"standard", "high", "maximum"}
SUPPORTED_PERFORMANCE_LEVELS = {"speed", "balanced", "security"}

ALGORITHMS = {
    "ML-KEM-768": {
        "operation": "asymmetric",
        "module": "advanced",
        "security": "FIPS 203 key encapsulation mechanism for quantum-resistant hybrid encryption.",
        "limitation": "Use with HKDF and authenticated encryption for payloads; ML-KEM does not directly encrypt arbitrary bulk data.",
    },
    "ML-DSA-65": {
        "operation": "signature",
        "module": "advanced",
        "security": "FIPS 204 lattice-based digital signatures at a high security level.",
        "limitation": "Does not provide confidentiality and produces larger signatures than many classical algorithms.",
    },
    "ChaCha20-Poly1305": {
        "operation": "symmetric",
        "module": "advanced",
        "security": "Authenticated encryption with 256-bit keys and a 96-bit nonce.",
        "limitation": "Nonce reuse is catastrophic; use one-time random nonces and secure key management.",
    },
    "BLAKE2b": {
        "operation": "hash",
        "module": "hashing",
        "security": "Fast 64-byte-capable cryptographic digest, especially on 64-bit platforms.",
        "limitation": "Not encryption or password storage; interoperability may differ from SHA-2.",
    },
    "BLAKE2s": {
        "operation": "hash",
        "module": "hashing",
        "security": "Fast 32-byte-capable cryptographic digest optimized for smaller platforms.",
        "limitation": "Not encryption or password storage; interoperability may differ from SHA-2.",
    },
    "AES-256-GCM": {
        "operation": "symmetric",
        "module": "symmetric",
        "security": "Authenticated encryption with confidentiality and integrity.",
        "limitation": "Requires secure nonce and key management; not intended for digital signatures.",
    },
    "RSA-2048-OAEP-SHA256": {
        "operation": "asymmetric",
        "module": "asymmetric",
        "security": "RSA OAEP protects small payloads or wrapped symmetric keys.",
        "limitation": "Not suitable for direct bulk file encryption; RSA-2048 has a large per-operation cost.",
    },
    "RSA-PSS-SHA256": {
        "operation": "signature",
        "module": "asymmetric",
        "security": "RSA-PSS provides probabilistic digital signatures with SHA-256.",
        "limitation": "Does not encrypt data or provide anonymity; requires private-key protection.",
    },
    "SHA-256": {
        "operation": "hash",
        "module": "hashing",
        "security": "Strong general-purpose 256-bit cryptographic digest.",
        "limitation": "Not encryption and not suitable alone for password storage.",
    },
    "SHA-512": {
        "operation": "hash",
        "module": "hashing",
        "security": "Strong 512-bit cryptographic digest, often efficient on 64-bit platforms.",
        "limitation": "Not encryption and not suitable alone for password storage.",
    },
}


def _normalize(value: Any, aliases: Dict[str, str]) -> str:
    normalized = str(value or "").strip().lower().replace("-", "_").replace(" ", "_")
    return aliases.get(normalized, normalized)


def _file_size_bytes(payload: Dict[str, Any]) -> int:
    if payload.get("file_size_bytes") is not None:
        value = payload["file_size_bytes"]
    elif payload.get("file_size_mb") is not None:
        value = float(payload["file_size_mb"]) * 1024 * 1024
    elif payload.get("file_size") is not None:
        value = payload["file_size"]
    else:
        value = 0
    if isinstance(value, bool):
        raise ValueError("file_size_bytes must be a non-negative number.")
    try:
        size = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError("file_size_bytes must be a non-negative number.") from exc
    if size < 0 or size > 10 * 1024 * 1024 * 1024:
        raise ValueError("file_size_bytes must be between 0 and 10 GB.")
    return size


def recommend(payload: Dict[str, Any], benchmarks: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(payload, dict):
        raise ValueError("Recommendation request must be a JSON object.")

    operation = _normalize(payload.get("operation") or payload.get("intended_operation"), {
        "encrypt": "encryption",
        "decrypt": "decryption",
        "sign": "signing",
        "verify_signature": "signature_verification",
        "verify": "signature_verification",
        "integrity_check": "integrity",
        "wrap_key": "key_wrapping",
        "digest": "hashing",
    })
    data_type = _normalize(payload.get("data_type"), {})
    security = _normalize(payload.get("security_requirement") or payload.get("security_level"), {
        "standard": "standard",
        "high": "high",
        "maximum": "maximum",
    })
    performance = _normalize(payload.get("performance_priority"), {
        "speed": "speed",
        "fast": "speed",
        "high": "speed",
        "balanced": "balanced",
        "security": "security",
        "secure": "security",
    })

    if operation not in SUPPORTED_OPERATIONS:
        raise ValueError("operation must be one of: " + ", ".join(SUPPORTED_OPERATIONS))
    if data_type not in SUPPORTED_DATA_TYPES:
        raise ValueError("data_type must be one of: " + ", ".join(sorted(SUPPORTED_DATA_TYPES)))
    if security not in SUPPORTED_SECURITY_LEVELS:
        raise ValueError("security_requirement must be standard, high, or maximum.")
    if performance not in SUPPORTED_PERFORMANCE_LEVELS:
        raise ValueError("performance_priority must be speed, balanced, or security.")

    size_bytes = _file_size_bytes(payload)

    candidates = []
    for name, metadata in ALGORITHMS.items():
        compatible = False
        if operation in ("encryption", "decryption", "key_wrapping"):
            compatible = name in ("AES-256-GCM", "ChaCha20-Poly1305", "RSA-2048-OAEP-SHA256", "ML-KEM-768")
        elif operation in ("signing", "signature_verification"):
            compatible = name in ("RSA-PSS-SHA256", "ML-DSA-65")
        elif operation in ("hashing", "integrity"):
            compatible = name in ("SHA-256", "SHA-512", "BLAKE2b", "BLAKE2s")

        if operation in ("encryption", "decryption"):
            if name == "RSA-2048-OAEP-SHA256" and size_bytes > 16 * 1024:
                compatible = False
        if operation == "key_wrapping":
            compatible = name in ("AES-256-GCM", "RSA-2048-OAEP-SHA256")

        if not compatible:
            continue

        score = 70
        reasons = []
        tradeoffs = []

        if name == "AES-256-GCM":
            score += 12 if size_bytes > 16 * 1024 else 5
            score += 8 if security in ("high", "maximum") else 3
            score += 8 if performance in ("speed", "balanced") else 2
            if data_type in ("key", "credentials", "password"):
                score -= 8
                tradeoffs.append("A symmetric key must be protected by a separate key-management process.")
            else:
                reasons.append("AES-256-GCM provides confidentiality and authenticated integrity for bulk data.")
            reasons.append("It is the existing vault and symmetric-module algorithm.")
        elif name == "ML-KEM-768":
            score += 18 if security == "maximum" else 8
            score -= 8 if performance == "speed" else 2
            reasons.append("ML-KEM-768 provides a standardized post-quantum key encapsulation mechanism.")
            tradeoffs.append("It must be combined with HKDF-SHA256 and AES-256-GCM for bulk payload confidentiality.")
        elif name == "ML-DSA-65":
            score += 8 if security == "maximum" else 4
            reasons.append("ML-DSA-65 provides standardized post-quantum digital signatures.")
            tradeoffs.append("Signature and public-key sizes are larger than RSA or ECDSA signatures.")
        elif name == "ChaCha20-Poly1305":
            score += 12 if performance in ("speed", "balanced") else 4
            score += 8 if security in ("high", "maximum") else 3
            score += 6 if size_bytes <= 16 * 1024 else 3
            reasons.append("ChaCha20-Poly1305 provides authenticated encryption and can perform well on platforms without AES acceleration.")
            tradeoffs.append("Nonce reuse is unsafe; the implementation generates a fresh random 96-bit nonce.")
        elif name == "RSA-2048-OAEP-SHA256":
            score += 10 if security == "maximum" else 6
            score += 10 if operation == "key_wrapping" else 0
            score -= 8 if performance == "speed" else 2
            reasons.append("OAEP with SHA-256 is appropriate for small payloads or wrapping a symmetric key.")
            tradeoffs.append("Direct bulk encryption is inefficient; use a hybrid AES-GCM envelope.")
        elif name == "RSA-PSS-SHA256":
            score += 12 if security in ("high", "maximum") else 5
            score += 5 if performance == "balanced" else 0
            reasons.append("RSA-PSS-SHA256 provides authentication and non-repudiation-oriented signatures.")
            tradeoffs.append("It does not provide confidentiality and private RSA keys require careful protection.")
        elif name == "SHA-256":
            score += 12 if performance == "speed" else 6
            score += 8 if security in ("high", "maximum") else 4
            if data_type == "password":
                score -= 30
                tradeoffs.append("Passwords require slow KDFs such as Scrypt, not plain hashing.")
            else:
                reasons.append("SHA-256 is a broadly supported integrity and fingerprint digest.")
            if performance == "security":
                score -= 3
        elif name == "SHA-512":
            score += 10 if performance == "speed" else 5
            score += 8 if security == "maximum" else 4
            reasons.append("SHA-512 is a strong digest and may perform better on 64-bit hosts.")
            tradeoffs.append("On 32-bit environments it may be slower; SHA-256 is generally the interoperability choice.")
            if performance == "security":
                score += 2
        elif name in ("BLAKE2b", "BLAKE2s"):
            score += 12 if performance == "speed" else 6
            score += 8 if security in ("high", "maximum") else 4
            reasons.append(f"{name} is a fast cryptographic digest with a simple keyed-hash design.")
            tradeoffs.append("It does not provide password hardening and should not replace established protocols without review.")

        benchmark = _algorithm_benchmark(name, size_bytes, benchmarks)
        if benchmark:
            reasons.append(benchmark["explanation"])

        candidates.append({
            "algorithm": name,
            "score": max(0, min(100, score)),
            "security_characteristics": metadata["security"],
            "why_recommended": reasons,
            "limitations": tradeoffs or [metadata["limitation"]],
            "target_module": metadata["module"],
            "benchmark": benchmark,
        })

    candidates.sort(key=lambda item: (-item["score"], item["algorithm"]))
    top = candidates[0] if candidates else None

    risk_score = 20
    risk_factors = []
    if security in ("high", "maximum"):
        risk_score -= 8
    if performance == "speed" and security == "standard":
        risk_score += 8
        risk_factors.append("Speed is prioritized over stronger configuration review.")
    if data_type in ("password", "credentials"):
        risk_score += 30
        risk_factors.append("Sensitive credential material requires a purpose-built KDF and careful key handling.")
    if size_bytes > 20 * 1024 * 1024:
        risk_score += 10
        risk_factors.append("The requested size exceeds the Secure File Vault's 20 MB upload limit.")
    if operation in ("decryption", "signature_verification"):
        risk_score += 5
        risk_factors.append("Verify integrity and authorization at the consuming module.")
    if not risk_factors:
        risk_factors.append("No high-risk input pattern detected; normal key and nonce hygiene still applies.")
    risk_score = max(0, min(100, risk_score))

    return {
        "engine": "deterministic-rule-based",
        "input": {
            "operation": operation,
            "data_type": data_type,
            "file_size_bytes": size_bytes,
            "security_requirement": security,
            "performance_priority": performance,
        },
        "recommendation": top,
        "recommendations": candidates,
        "risk_assessment": {
            "score": risk_score,
            "level": "Low" if risk_score < 30 else "Medium" if risk_score < 60 else "High",
            "factors": risk_factors,
        },
        "benchmark_context": {
            "available": bool(benchmarks),
            "timestamp": benchmarks.get("timestamp") if benchmarks else None,
            "source": "Actual local hardware benchmark" if benchmarks else "No benchmark measurement available",
            "disclaimer": "Scores combine explainable rules with available measurements; benchmark values vary by host.",
        },
    }


def _algorithm_benchmark(name: str, size_bytes: int, benchmarks: Dict[str, Any]):
    if not benchmarks:
        return None
    post_quantum = benchmarks.get("post_quantum") or {}
    if name == "ML-KEM-768":
        row = post_quantum.get("ml_kem_768") or {}
        if row:
            return {
                "measurement": f"{row.get('encapsulate_ms', 0)} ms encapsulation",
                "explanation": f"Local benchmark measured {row.get('encapsulate_ms', 0)} ms for ML-KEM-768 encapsulation.",
            }
    if name == "ML-DSA-65":
        row = post_quantum.get("ml_dsa65") or {}
        if row:
            return {
                "measurement": f"{row.get('sign_ms', 0)} ms signing",
                "explanation": f"Local benchmark measured {row.get('sign_ms', 0)} ms for ML-DSA-65 signing.",
            }
    if name == "AES-256-GCM":
        rows = benchmarks.get("symmetric_aes_gcm") or []
        row = min(rows, key=lambda item: abs(int(item.get("bytes", 0)) - size_bytes)) if rows else None
        if row:
            return {
                "measurement": f"{row.get('encrypt_mb_s', 0)} MB/s encryption",
                "explanation": f"Local benchmark for the nearest payload ({row.get('size_label')}): AES-GCM measured {row.get('encrypt_mb_s', 0)} MB/s encryption.",
            }
    if name == "ChaCha20-Poly1305":
        rows = benchmarks.get("advanced_algorithms", {}).get("chacha20_poly1305") or []
        row = min(rows, key=lambda item: abs(int(item.get("bytes", 0)) - size_bytes)) if rows else None
        if row:
            return {
                "measurement": f"{row.get('encrypt_mb_s', 0)} MB/s encryption",
                "explanation": f"Local benchmark for the nearest payload ({row.get('size_label')}): ChaCha20-Poly1305 measured {row.get('encrypt_mb_s', 0)} MB/s encryption.",
            }
    elif name == "RSA-2048-OAEP-SHA256":
        row = benchmarks.get("asymmetric_rsa") or {}
        if row:
            return {
                "measurement": f"{row.get('hybrid_encrypt_ms', 0)} ms hybrid encryption",
                "explanation": f"Local RSA-2048 hybrid benchmark measured {row.get('hybrid_encrypt_ms', 0)} ms for the 16 KB sample.",
            }
    elif name == "RSA-PSS-SHA256":
        row = benchmarks.get("signatures_rsa_pss") or {}
        if row:
            return {
                "measurement": f"{row.get('sign_ms', 0)} ms signing",
                "explanation": f"Local RSA-PSS benchmark measured {row.get('sign_ms', 0)} ms to sign a 1 KB sample.",
            }
    elif name in ("SHA-256", "SHA-512"):
        rows = benchmarks.get("hashing") or []
        row = min(rows, key=lambda item: abs(int(item.get("bytes", 0)) - size_bytes)) if rows else None
        if row:
            key = "sha256_mb_s" if name == "SHA-256" else "sha512_mb_s"
            return {
                "measurement": f"{row.get(key, 0)} MB/s",
                "explanation": f"Local benchmark for the nearest payload ({row.get('size_label')}): {name} measured {row.get(key, 0)} MB/s.",
            }
    elif name in ("BLAKE2b", "BLAKE2s"):
        rows = benchmarks.get("advanced_algorithms", {}).get("blake2") or []
        row = min(rows, key=lambda item: abs(int(item.get("bytes", 0)) - size_bytes)) if rows else None
        if row:
            key = "blake2b_mb_s" if name == "BLAKE2b" else "blake2s_mb_s"
            return {
                "measurement": f"{row.get(key, 0)} MB/s",
                "explanation": f"Local benchmark for the nearest payload ({row.get('size_label')}): {name} measured {row.get(key, 0)} MB/s.",
            }
    return None
