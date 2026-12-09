"""Enterprise X.509 Certificate Inventory, DER/SPKI Fingerprinting & Key Reuse Engine (Prompt 11).

Rules enforced:
- Computes actual DER SHA-256 and SPKI SHA-256 directly from X.509 DER/PEM bytes.
- NEVER substitutes metadata hashes for actual fingerprints; provisional identities are labeled `PROV-CERT-*` separately.
- Normalizes validity dates to UTC and flags suspicious dates (1970 epoch, inverted validity, extreme dates) without altering raw evidence.
- Deduplicates verified certificates by DER SHA-256 while preserving all endpoint associations.
- Identifies public key reuse clusters by verified SPKI SHA-256.
- Strictly refuses private key material (never collects private keys).
"""

from __future__ import annotations

import base64
import hashlib
import re
from datetime import datetime, timezone
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from .cipher_suites import parse_cert_date_iso

PRIVATE_KEY_HEADER_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----", re.IGNORECASE)
PEM_CERT_RE = re.compile(
    r"-----BEGIN CERTIFICATE-----\s*([A-Za-z0-9+/=\r\n]+?)\s*-----END CERTIFICATE-----",
    re.DOTALL,
)


def _read_der_tlv(buf: bytes, offset: int) -> tuple[int, int, int, int]:
    """Read a single ASN.1 DER TLV at offset.

    Returns (tag, content_start, content_len, next_offset).
    """
    if offset >= len(buf):
        raise ValueError("Truncated DER buffer")
    tag = buf[offset]
    pos = offset + 1
    if pos >= len(buf):
        raise ValueError("Truncated DER length")
    first_len = buf[pos]
    pos += 1
    if first_len < 0x80:
        length = first_len
    else:
        num_octets = first_len & 0x7F
        if num_octets == 0 or pos + num_octets > len(buf):
            raise ValueError("Invalid DER length encoding")
        length = int.from_bytes(buf[pos : pos + num_octets], "big")
        pos += num_octets
    end = pos + length
    if end > len(buf):
        raise ValueError("DER element exceeds buffer")
    return tag, pos, length, end


def extract_spki_der_from_x509_der(der_bytes: bytes) -> bytes | None:
    """Extract the exact SubjectPublicKeyInfo ASN.1 DER bytes from an X.509 Certificate DER."""
    try:
        # Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
        tag, c_start, _, _ = _read_der_tlv(der_bytes, 0)
        if tag != 0x30:
            return None
        # tbsCertificate ::= SEQUENCE { [0] version OPTIONAL, serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo, ... }
        t_tag, pos, _, tbs_end = _read_der_tlv(der_bytes, c_start)
        if t_tag != 0x30:
            return None
        # Optional explicit [0] version tag (0xA0)
        if pos < tbs_end and der_bytes[pos] == 0xA0:
            _, _, _, pos = _read_der_tlv(der_bytes, pos)
        # Skip 5 mandatory fields: serialNumber, signature, issuer, validity, subject
        for _ in range(5):
            _, _, _, pos = _read_der_tlv(der_bytes, pos)
        # Next element is subjectPublicKeyInfo (SEQUENCE)
        spki_tag, _, _, spki_end = _read_der_tlv(der_bytes, pos)
        if spki_tag != 0x30:
            return None
        return der_bytes[pos:spki_end]
    except Exception:
        return None


def decode_pem_to_der(pem_text: str) -> bytes | None:
    """Decode an X.509 certificate PEM to DER bytes; raises ValueError if private key material is present."""
    if PRIVATE_KEY_HEADER_RE.search(pem_text or ""):
        raise ValueError("Private key material detected; scanner strictly prohibits collecting private keys.")
    m = PEM_CERT_RE.search(pem_text or "")
    if not m:
        return None
    body = re.sub(r"\s+", "", m.group(1))
    return base64.b64decode(body)


def compute_verified_fingerprints(*, pem: str | None = None, der: bytes | str | None = None) -> tuple[str | None, str | None]:
    """Compute actual (der_sha256, spki_sha256) strictly from real X.509 DER/PEM bytes."""
    der_bytes: bytes | None = None
    if isinstance(der, (bytes, bytearray)):
        if PRIVATE_KEY_HEADER_RE.search(der.decode("latin1", errors="ignore")):
            raise ValueError("Private key material detected; prohibited.")
        der_bytes = bytes(der)
    elif isinstance(der, str) and der.strip():
        if PRIVATE_KEY_HEADER_RE.search(der):
            raise ValueError("Private key material detected; prohibited.")
        der_bytes = base64.b64decode(der.strip())
    elif isinstance(pem, str) and pem.strip():
        der_bytes = decode_pem_to_der(pem)

    if not der_bytes:
        return None, None

    der_sha256 = hashlib.sha256(der_bytes).hexdigest()
    spki_der = extract_spki_der_from_x509_der(der_bytes)
    spki_sha256 = hashlib.sha256(spki_der).hexdigest() if spki_der else None
    return der_sha256, spki_sha256


def normalize_cert_date_utc(raw_value: str | None) -> tuple[str | None, list[str]]:
    """Normalize a certificate date to UTC ISO-8601 and flag suspicious dates without altering raw evidence."""
    flags: list[str] = []
    if not raw_value or not str(raw_value).strip():
        return None, ["missing_date"]
    raw_s = str(raw_value).strip()
    iso = parse_cert_date_iso(raw_s)
    if not iso:
        return None, [f"unparseable_date:{raw_s}"]
    try:
        dt = datetime.fromisoformat(iso.replace("Z", "+00:00")).astimezone(timezone.utc)
        if dt.year == 1970 and dt.month == 1 and dt.day == 1:
            flags.append("suspicious_epoch_1970_default")
        elif dt.year < 1990:
            flags.append("suspicious_pre_1990_date")
        elif dt.year > 2100:
            flags.append("suspicious_far_future_date")
    except Exception:
        flags.append("date_parse_warning")
    return iso, flags


class CertificateInventoryRecord(BaseModel):
    model_config = ConfigDict(extra="ignore")

    identity_type: str  # verified_der | provisional
    der_sha256: str | None = None
    spki_sha256: str | None = None
    provisional_id: str | None = None
    subject: str = ""
    issuer: str = ""
    serial_number: str = ""
    sans: list[str] = Field(default_factory=list)
    ski: str | None = None
    aki: str | None = None
    public_key_algorithm: str = ""
    public_key_parameters: dict[str, Any] = Field(default_factory=dict)
    public_key_length_bits: int | None = None
    signature_algorithm: str = ""
    not_before_raw: str | None = None
    not_before_utc: str | None = None
    not_after_raw: str | None = None
    not_after_utc: str | None = None
    suspicious_date_flags: list[str] = Field(default_factory=list)
    chain_position: str = "leaf"
    chain_length: int = 1
    self_signed: bool = False
    trust_verification: str = "unverified"  # verified | untrusted | self_signed | expired | unverified
    endpoints: list[str] = Field(default_factory=list)


def build_certificate_record(cert: dict[str, Any], *, endpoint: str = "") -> CertificateInventoryRecord:
    """Build a normalized CertificateInventoryRecord without ever substituting metadata hashes for DER SHA-256."""
    der_sha256, spki_sha256 = compute_verified_fingerprints(pem=cert.get("pem"), der=cert.get("der"))

    subj = str(cert.get("subject") or "").strip()
    issuer = str(cert.get("issuer") or "").strip()
    serial = str(cert.get("serial") or cert.get("serial_number") or "").strip()
    nvb_raw = cert.get("not_valid_before") or cert.get("not_before")
    nva_raw = cert.get("not_valid_after") or cert.get("not_after")
    nvb_utc, nvb_flags = normalize_cert_date_utc(nvb_raw)
    nva_utc, nva_flags = normalize_cert_date_utc(nva_raw)
    date_flags = list(nvb_flags) + list(nva_flags)
    if nvb_utc and nva_utc and nvb_utc > nva_utc:
        date_flags.append("inverted_validity_window")

    if der_sha256:
        identity_type = "verified_der"
        provisional_id = None
    else:
        identity_type = "provisional"
        prov_basis = f"{subj}|{issuer}|{serial}|{nvb_raw or ''}|{nva_raw or ''}"
        provisional_id = f"PROV-CERT-{hashlib.sha256(prov_basis.encode('utf-8')).hexdigest()[:16]}"

    self_signed = bool(cert.get("self_signed")) or (bool(subj) and subj == issuer)
    trust = str(cert.get("trust_verification") or ("self_signed" if self_signed else "unverified"))

    return CertificateInventoryRecord(
        identity_type=identity_type,
        der_sha256=der_sha256,
        spki_sha256=spki_sha256,
        provisional_id=provisional_id,
        subject=subj,
        issuer=issuer,
        serial_number=serial,
        sans=[str(s) for s in (cert.get("sans") or []) if s],
        ski=cert.get("ski"),
        aki=cert.get("aki"),
        public_key_algorithm=str(cert.get("pk_algorithm") or cert.get("public_key_algorithm") or ""),
        public_key_parameters=dict(cert.get("public_key_parameters") or ({"curve": cert["pk_curve"]} if cert.get("pk_curve") else {})),
        public_key_length_bits=int(cert["pk_bits"]) if str(cert.get("pk_bits") or "").isdigit() else cert.get("public_key_length_bits"),
        signature_algorithm=str(cert.get("signature_algorithm") or ""),
        not_before_raw=str(nvb_raw) if nvb_raw is not None else None,
        not_before_utc=nvb_utc,
        not_after_raw=str(nva_raw) if nva_raw is not None else None,
        not_after_utc=nva_utc,
        suspicious_date_flags=date_flags,
        chain_position=str(cert.get("chain_position") or "leaf"),
        chain_length=int(cert.get("chain_length") or 1),
        self_signed=self_signed,
        trust_verification=trust,
        endpoints=[endpoint] if endpoint else list(cert.get("endpoints") or []),
    )


def deduplicate_certificates_and_detect_key_reuse(
    records: list[CertificateInventoryRecord],
) -> dict[str, Any]:
    """Deduplicate verified certificates by DER SHA-256 while preserving all endpoints, and identify SPKI key reuse."""
    verified_by_der: dict[str, CertificateInventoryRecord] = {}
    provisional_list: list[CertificateInventoryRecord] = []

    for rec in records:
        if rec.identity_type == "verified_der" and rec.der_sha256:
            existing = verified_by_der.get(rec.der_sha256)
            if existing is None:
                verified_by_der[rec.der_sha256] = rec.model_copy(deep=True)
            else:
                merged_eps = sorted(set(existing.endpoints) | set(rec.endpoints))
                existing.endpoints = merged_eps
        else:
            provisional_list.append(rec)

    deduped = list(verified_by_der.values()) + provisional_list

    # Identify key reuse clusters strictly by verified SPKI SHA-256
    spki_clusters: dict[str, dict[str, Any]] = {}
    for rec in verified_by_der.values():
        if not rec.spki_sha256:
            continue
        cluster = spki_clusters.setdefault(
            rec.spki_sha256,
            {"spki_sha256": rec.spki_sha256, "der_sha256_list": [], "endpoints": set(), "public_key_algorithm": rec.public_key_algorithm, "public_key_length_bits": rec.public_key_length_bits},
        )
        cluster["der_sha256_list"].append(rec.der_sha256)
        cluster["endpoints"].update(rec.endpoints)

    key_reuse_clusters = [
        {
            "spki_sha256": c["spki_sha256"],
            "certificate_count": len(c["der_sha256_list"]),
            "der_sha256_list": c["der_sha256_list"],
            "endpoints": sorted(c["endpoints"]),
            "public_key_algorithm": c["public_key_algorithm"],
            "public_key_length_bits": c["public_key_length_bits"],
        }
        for c in spki_clusters.values()
        if len(c["der_sha256_list"]) > 1 or len(c["endpoints"]) > 1
    ]

    return {
        "certificates": deduped,
        "verified_unique_count": len(verified_by_der),
        "provisional_count": len(provisional_list),
        "key_reuse_clusters": key_reuse_clusters,
    }
