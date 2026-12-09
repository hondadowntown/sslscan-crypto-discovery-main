"""Separately Authorized Software, Package, Container, Config, Cert, SBOM & CBOM Inspector (Prompt 14).

Supports inspection of all 10 artifact categories:
  library, dependency, source, package, executable, container_image,
  configuration, certificate_file, sbom, cbom.

Guardrails:
- Requires explicit separate authorization (`separately_authorized=True`).
- Strictly distinguishes 6 usage states:
    `installed`, `supported`, `referenced`, `configured`, `runtime_observed`, `unverified`.
- Returns ONLY normalized cryptographic metadata and sanitized locators — NEVER raw sensitive
  source code or private/secret key material.
"""

from __future__ import annotations

try:
    from enum import StrEnum
except ImportError:
    from enum import Enum

    class StrEnum(str, Enum):  # type: ignore[no-redef]
        pass

import json
import re
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from .certificates import PRIVATE_KEY_HEADER_RE, build_certificate_record


class ArtifactType(StrEnum):
    LIBRARY = "library"
    DEPENDENCY = "dependency"
    SOURCE = "source"
    PACKAGE = "package"
    EXECUTABLE = "executable"
    CONTAINER_IMAGE = "container_image"
    CONFIGURATION = "configuration"
    CERTIFICATE_FILE = "certificate_file"
    SBOM = "sbom"
    CBOM = "cbom"


class ArtifactUsageState(StrEnum):
    INSTALLED = "installed"
    SUPPORTED = "supported"
    REFERENCED = "referenced"
    CONFIGURED = "configured"
    RUNTIME_OBSERVED = "runtime_observed"
    UNVERIFIED = "unverified"


_CRYPTO_LIB_PATTERNS: tuple[tuple[re.Pattern[str], str, str], ...] = (
    (re.compile(r"\b(openssl|libssl|libcrypto)\b", re.I), "OpenSSL", "crypto_library"),
    (re.compile(r"\b(bouncycastle|bcprov|bcpkix)\b", re.I), "BouncyCastle", "crypto_library"),
    (re.compile(r"\b(cryptography|pycryptodome|pynacl|liboqs|oqs)\b", re.I), "Python/OQS Crypto Library", "crypto_library"),
    (re.compile(r"\b(wolfssl|mbedtls|boringssl|gnutls|nss|libsodium)\b", re.I), "TLS/Crypto Library", "crypto_library"),
    (re.compile(r"\b(jsonwebtoken|jose|node-forge|crypto-js)\b", re.I), "JS Crypto Library", "crypto_library"),
)

_ALG_REF_RE = re.compile(
    r"\b(RSA-?(?:1024|2048|3072|4096)|ECDSA|Ed25519|AES-?(?:128|192|256)(?:-(?:GCM|CBC|CTR|CCM))?|ChaCha20-Poly1305|SHA-?(?:1|256|384|512)|MD5|3DES|RC4|ML-KEM-(?:512|768|1024)|ML-DSA-(?:44|65|87)|SLH-DSA)\b",
    re.I,
)


class ArtifactCryptoFinding(BaseModel):
    model_config = ConfigDict(extra="ignore")

    artifact_type: ArtifactType
    artifact_locator: str  # sanitized relative path / identifier (no raw source code!)
    component_or_algorithm: str
    usage_state: ArtifactUsageState
    version: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)
    sanitized_evidence: str = ""


def inspect_artifact_path(
    target_path: Path | str,
    *,
    artifact_type: ArtifactType,
    separately_authorized: bool = False,
    usage_state_override: ArtifactUsageState | None = None,
) -> dict[str, Any]:
    """Inspect a local file/artifact with separate authorization, returning sanitized metadata only."""
    if not separately_authorized:
        return {
            "status": "not_authorized",
            "artifact_type": artifact_type.value,
            "findings": [],
            "limitations": ["Software/artifact inspection requires separate customer authorization."],
        }

    p = Path(target_path)
    if not p.exists():
        return {
            "status": "not_found",
            "artifact_type": artifact_type.value,
            "findings": [],
            "limitations": [f"Artifact path not found: {p.name}"],
        }

    findings: list[ArtifactCryptoFinding] = []
    limitations: list[str] = []
    secrets_redacted = 0
    locator = p.name

    # 1. Certificate file inspection (refuses private keys!)
    if artifact_type == ArtifactType.CERTIFICATE_FILE:
        text = p.read_text(encoding="utf-8", errors="replace")[:512 * 1024]
        if PRIVATE_KEY_HEADER_RE.search(text):
            secrets_redacted += 1
            limitations.append("Private key material detected in file and strictly withheld; only public certificate metadata is allowed.")
            # Strip private key blocks completely
            text = re.sub(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----", "", text, flags=re.I)
        if "-----BEGIN CERTIFICATE-----" in text:
            cert_rec = build_certificate_record({"pem": text}, endpoint=f"file:{locator}")
            findings.append(
                ArtifactCryptoFinding(
                    artifact_type=ArtifactType.CERTIFICATE_FILE,
                    artifact_locator=locator,
                    component_or_algorithm=cert_rec.public_key_algorithm or "X.509 Certificate",
                    usage_state=usage_state_override or ArtifactUsageState.CONFIGURED,
                    metadata={"der_sha256": cert_rec.der_sha256, "spki_sha256": cert_rec.spki_sha256, "identity_type": cert_rec.identity_type},
                    sanitized_evidence=f"Verified DER SHA-256: {cert_rec.der_sha256}",
                )
            )
        return {
            "status": "inspected",
            "artifact_type": artifact_type.value,
            "findings": [f.model_dump() for f in findings],
            "secrets_redacted": secrets_redacted,
            "limitations": limitations,
        }

    # 2. SBOM / CBOM JSON inspection
    if artifact_type in (ArtifactType.SBOM, ArtifactType.CBOM):
        raw = json.loads(p.read_text(encoding="utf-8", errors="replace")[:2 * 1024 * 1024])
        comps = raw.get("components") or []
        for comp in comps:
            if not isinstance(comp, dict):
                continue
            cname = str(comp.get("name") or "")
            ctype = str(comp.get("type") or "")
            cver = comp.get("version")
            if ctype == "cryptographic-asset" or any(rx.search(cname) for rx, _, _ in _CRYPTO_LIB_PATTERNS):
                findings.append(
                    ArtifactCryptoFinding(
                        artifact_type=artifact_type,
                        artifact_locator=f"{locator}#{comp.get('bom-ref') or cname}",
                        component_or_algorithm=cname,
                        usage_state=usage_state_override or (ArtifactUsageState.INSTALLED if artifact_type == ArtifactType.SBOM else ArtifactUsageState.CONFIGURED),
                        version=str(cver) if cver else None,
                        metadata={"component_type": ctype, "bom_format": raw.get("bomFormat"), "spec_version": raw.get("specVersion")},
                        sanitized_evidence=f"Declared in {artifact_type.value.upper()} component '{cname}'",
                    )
                )
        return {
            "status": "inspected",
            "artifact_type": artifact_type.value,
            "findings": [f.model_dump() for f in findings],
            "secrets_redacted": secrets_redacted,
            "limitations": limitations,
        }

    # 3. Source / Dependency / Package / Config / Library / Executable metadata extraction (NEVER returns raw source!)
    text = p.read_text(encoding="utf-8", errors="replace")[:512 * 1024]
    if PRIVATE_KEY_HEADER_RE.search(text):
        secrets_redacted += 1
        limitations.append("Private key material encountered during inspection and strictly withheld.")

    default_state = usage_state_override or (
        ArtifactUsageState.CONFIGURED if artifact_type == ArtifactType.CONFIGURATION
        else ArtifactUsageState.INSTALLED if artifact_type in (ArtifactType.LIBRARY, ArtifactType.PACKAGE, ArtifactType.CONTAINER_IMAGE, ArtifactType.EXECUTABLE)
        else ArtifactUsageState.REFERENCED
    )

    seen_hits: set[str] = set()
    for rx, label, kind in _CRYPTO_LIB_PATTERNS:
        for m in rx.finditer(text):
            token = m.group(1)
            key = f"lib:{token.lower()}"
            if key in seen_hits:
                continue
            seen_hits.add(key)
            findings.append(
                ArtifactCryptoFinding(
                    artifact_type=artifact_type,
                    artifact_locator=locator,
                    component_or_algorithm=token,
                    usage_state=default_state,
                    metadata={"library_family": label, "kind": kind},
                    sanitized_evidence=f"Library identifier '{token}' detected in {artifact_type.value} metadata (source omitted).",
                )
            )

    for m in _ALG_REF_RE.finditer(text):
        alg = m.group(1)
        key = f"alg:{alg.lower()}"
        if key in seen_hits:
            continue
        seen_hits.add(key)
        findings.append(
            ArtifactCryptoFinding(
                artifact_type=artifact_type,
                artifact_locator=locator,
                component_or_algorithm=alg,
                usage_state=default_state,
                metadata={"kind": "algorithm_identifier"},
                sanitized_evidence=f"Algorithm identifier '{alg}' detected in {artifact_type.value} (source code withheld).",
            )
        )

    return {
        "status": "inspected",
        "artifact_type": artifact_type.value,
        "findings": [f.model_dump() for f in findings],
        "secrets_redacted": secrets_redacted,
        "limitations": limitations,
    }
