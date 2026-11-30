from __future__ import annotations


def classify_quantum_algorithm(algorithm: str) -> tuple[str, bool, str | None]:
    """Authoritative SaaS-side quantum classification (Section 18).

    Returns (classification, pqc_supported, recommended_target).
    """
    alg = algorithm.strip().upper()
    if not alg or alg == "UNKNOWN":
        return "Not verified", False, None
    if any(k in alg for k in ("MLKEM", "ML-KEM", "KYBER")):
        return "PQC key establishment", True, "FIPS 203 (ML-KEM)"
    if any(k in alg for k in ("ML-DSA", "MLDSA", "DILITHIUM")):
        return "PQC digital signatures", True, "FIPS 204 (ML-DSA)"
    if any(k in alg for k in ("SLH-DSA", "SPHINCS")):
        return "PQC digital signatures", True, "FIPS 205 (SLH-DSA)"
    if any(k in alg for k in ("HYBRID", "X25519MLKEM")):
        return "Hybrid protection; validation required", True, "Validate PQC hybrid negotiation"
    if any(k in alg for k in ("RSA", "ECDSA", "ECDHE", "ECDH", "ED25519", "ED448", "X25519", "X448", "DHE", "DSA", "ECC")):
        return "Quantum vulnerable", False, "ML-KEM / ML-DSA"
    if "AES-128" in alg or "AES_128" in alg:
        return "Reduced quantum margin; contextual review", False, "Evaluate AES-256"
    if "AES-256" in alg or "AES_256" in alg or "CHACHA20" in alg:
        return "Generally resistant symmetric primitive", False, "Retain and validate dependencies"
    if any(k in alg for k in ("SHA-256", "SHA256", "SHA-384", "SHA384", "SHA-512", "SHA512", "SHA-3")):
        return "Usage-dependent", False, "Retain as applicable"
    if any(k in alg for k in ("MD5", "SHA-1", "SHA1", "DES", "3DES", "RC4")):
        return "Classically insecure", False, "Approved SHA-2 / AES-256"
    return "Not verified", False, None
