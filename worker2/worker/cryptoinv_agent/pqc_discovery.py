"""Enterprise Post-Quantum Cryptography (PQC) Discovery & Evidence Module (Prompt 10).

Collects and classifies:
- NIST FIPS 203: ML-KEM-512, ML-KEM-768, ML-KEM-1024
- NIST FIPS 204: ML-DSA-44, ML-DSA-65, ML-DSA-87
- NIST FIPS 205: SLH-DSA-SHA2-* and SLH-DSA-SHAKE-* (128/192/256, s/f)
- Hybrid key establishment & hybrid signature mechanisms (TLS & SSH)
- Experimental / pre-standard / proprietary variants (KyberDraft00, Dilithium, SPHINCS+, sntrup761, CECPQ2, etc.)

Guardrails:
- Strictly distinguishes `standardized` vs `experimental_or_proprietary`.
- Records all 9 PQC states separately.
- Records scanner toolchain PQC capabilities; inability to test is NEVER proof an endpoint lacks PQC.
- Records classical fallback where safely observable.
- Marks `quantum_assessment_authority="saas"` (SaaS remains authoritative for quantum risk/readiness).
"""

from __future__ import annotations

try:
    from enum import StrEnum
except ImportError:
    from enum import Enum

    class StrEnum(str, Enum):  # type: ignore[no-redef]
        pass

import re
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from .models import ToolCapability


class PqcObservationState(StrEnum):
    ADVERTISED = "advertised"
    NEGOTIATED = "negotiated"
    HYBRID_NEGOTIATED = "hybrid_negotiated"
    CERTIFICATE_PRESENT = "certificate_present"
    CONFIGURED = "configured"
    NOT_DETECTED_WITHIN_TESTED_CAPABILITIES = "not_detected_within_tested_capabilities"
    NOT_ASSESSED = "not_assessed"
    UNSUPPORTED = "unsupported"
    VERIFICATION_FAILED = "verification_failed"


# (regex, canonical_family, parameter_set_hint, mechanism_role, is_hybrid, variant_class, standard_ref)
_PQC_CATALOG: tuple[tuple[re.Pattern[str], str, str, str, bool, str, str], ...] = (
    # Standardized Hybrid Key Establishment (TLS & SSH)
    (re.compile(r"x25519[_-]?mlkem768|mlkem768x25519", re.I), "ML-KEM-768", "ML-KEM-768 + X25519", "key_establishment", True, "standardized", "FIPS-203 / IETF Hybrid"),
    (re.compile(r"(?:secp256r1|p256|nistp256)[_-]?mlkem768|mlkem768(?:nistp256|p256)", re.I), "ML-KEM-768", "ML-KEM-768 + P-256", "key_establishment", True, "standardized", "FIPS-203 / IETF Hybrid"),
    (re.compile(r"(?:secp384r1|p384|nistp384)[_-]?mlkem1024|mlkem1024(?:nistp384|p384)", re.I), "ML-KEM-1024", "ML-KEM-1024 + P-384", "key_establishment", True, "standardized", "FIPS-203 / IETF Hybrid"),
    # Standardized Pure ML-KEM (FIPS 203)
    (re.compile(r"\bml[-_]?kem[-_]?512\b", re.I), "ML-KEM", "ML-KEM-512", "key_establishment", False, "standardized", "NIST FIPS 203"),
    (re.compile(r"\bml[-_]?kem[-_]?768\b", re.I), "ML-KEM", "ML-KEM-768", "key_establishment", False, "standardized", "NIST FIPS 203"),
    (re.compile(r"\bml[-_]?kem[-_]?1024\b", re.I), "ML-KEM", "ML-KEM-1024", "key_establishment", False, "standardized", "NIST FIPS 203"),
    # Standardized Hybrid Signatures
    (re.compile(r"(?:p256|p384|rsa\d+|ed25519)[_-]?ml[-_]?dsa[-_]?(44|65|87)", re.I), "ML-DSA", "Hybrid ML-DSA", "signature", True, "standardized", "FIPS-204 / Composite"),
    # Standardized Pure ML-DSA (FIPS 204)
    (re.compile(r"\bml[-_]?dsa[-_]?44\b", re.I), "ML-DSA", "ML-DSA-44", "signature", False, "standardized", "NIST FIPS 204"),
    (re.compile(r"\bml[-_]?dsa[-_]?65\b", re.I), "ML-DSA", "ML-DSA-65", "signature", False, "standardized", "NIST FIPS 204"),
    (re.compile(r"\bml[-_]?dsa[-_]?87\b", re.I), "ML-DSA", "ML-DSA-87", "signature", False, "standardized", "NIST FIPS 204"),
    # Standardized SLH-DSA (FIPS 205)
    (re.compile(r"\bslh[-_]?dsa[-_]?(sha2|shake)[-_]?(128|192|256)(s|f)\b", re.I), "SLH-DSA", "SLH-DSA", "signature", False, "standardized", "NIST FIPS 205"),
    # Experimental / Pre-Standard / Proprietary
    (re.compile(r"x25519[_-]?kyber768|kyber768.*draft|p256[_-]?kyber", re.I), "Kyber-Draft", "Hybrid Kyber Draft", "key_establishment", True, "experimental_or_proprietary", "Pre-Standard Draft"),
    (re.compile(r"\bkyber[-_]?(512|768|1024)\b", re.I), "Kyber-Draft", "Kyber Pre-Standard", "key_establishment", False, "experimental_or_proprietary", "Pre-Standard Draft"),
    (re.compile(r"sntrup761x25519", re.I), "sntrup761", "sntrup761 + X25519", "key_establishment", True, "experimental_or_proprietary", "OpenSSH Hybrid Experimental"),
    (re.compile(r"\bdilithium[-_]?(2|3|5)\b", re.I), "Dilithium-Draft", "Dilithium Pre-Standard", "signature", False, "experimental_or_proprietary", "Pre-Standard Draft"),
    (re.compile(r"\bsphincs\+", re.I), "SPHINCS+-Draft", "SPHINCS+ Pre-Standard", "signature", False, "experimental_or_proprietary", "Pre-Standard Draft"),
    (re.compile(r"\bcecpq2\b|frodokem|classic[-_]?mceliece|\bbike\b|\bhqc\b", re.I), "Experimental-PQC", "Experimental/Proprietary", "key_establishment", True, "experimental_or_proprietary", "Experimental / Proprietary"),
    # Legacy Classical Asymmetric (Shor-vulnerable — explicitly distinguished from standardized & experimental PQC)
    (re.compile(r"\b(?:rsa|dsa|dh|dhe|ecdhe|ecdsa|ed25519|ed448|x25519|x448|secp256r1|secp384r1|secp521r1)\b", re.I), "Classical-Legacy", "Classical Asymmetric", "key_establishment_or_signature", False, "legacy", "Pre-PQC Classical"),
)


def classify_pqc_identifier(identifier: str) -> dict[str, Any] | None:
    """Classify a PQC mechanism identifier into family, parameter set, hybrid flag, and standardized vs experimental."""
    text = (identifier or "").strip()
    if not text:
        return None
    for rx, family, param_hint, role, is_hybrid, variant_class, std_ref in _PQC_CATALOG:
        m = rx.search(text)
        if m:
            param = text if family == "SLH-DSA" else param_hint
            return {
                "identifier": text,
                "family": family,
                "parameter_set": param,
                "mechanism_role": role,
                "is_hybrid": is_hybrid,
                "variant_class": variant_class,  # standardized | experimental_or_proprietary
                "standard_reference": std_ref,
            }
    return None


class PqcDiscoveryRecord(BaseModel):
    model_config = ConfigDict(extra="ignore")

    endpoint: str
    protocol: str
    state: PqcObservationState
    mechanisms: list[dict[str, Any]] = Field(default_factory=list)
    key_establishment_mechanisms: list[dict[str, Any]] = Field(default_factory=list)
    digital_signature_mechanisms: list[dict[str, Any]] = Field(default_factory=list)
    certificate_evidence: list[dict[str, Any]] = Field(default_factory=list)
    library_capabilities: dict[str, Any] = Field(default_factory=dict)
    protocol_negotiation_evidence: list[dict[str, Any]] = Field(default_factory=list)
    classical_fallback_observed: bool = False
    classical_fallback_mechanism: str | None = None
    scanner_toolchain_capabilities: dict[str, Any] = Field(default_factory=dict)
    negotiation_evidence_ref: str | None = None
    quantum_assessment_authority: str = "saas"
    limitations: str = ""


def build_pqc_discovery_record(
    *,
    endpoint: str,
    protocol: str,
    tools: dict[str, ToolCapability],
    observed_identifiers: list[tuple[str, PqcObservationState]] | None = None,
    probe_attempted: bool = False,
    probe_failed: bool = False,
    classical_fallback_mechanism: str | None = None,
    negotiation_evidence_ref: str | None = None,
) -> PqcDiscoveryRecord:
    """Build a PqcDiscoveryRecord with explicit toolchain capabilities and honest non-detection semantics."""
    pqc_cap = tools.get("pqcscan")
    ossl_cap = tools.get("openssl")
    pqc_client_capable = bool(pqc_cap and pqc_cap.available)
    ossl_ver = (ossl_cap.version or "") if ossl_cap else ""
    openssl_mlkem_capable = bool(ossl_cap and ossl_cap.available and re.search(r"OpenSSL\s+3\.[5-9]|OpenSSL\s+[4-9]\.", ossl_ver))

    toolchain_info = {
        "pqcscan_available": pqc_client_capable,
        "pqcscan_version": pqc_cap.version if pqc_cap else None,
        "openssl_available": bool(ossl_cap and ossl_cap.available),
        "openssl_version": ossl_ver or None,
        "openssl_native_mlkem_capable": openssl_mlkem_capable,
        "can_test_pqc": pqc_client_capable or openssl_mlkem_capable,
    }

    classified: list[dict[str, Any]] = []
    states_seen: list[PqcObservationState] = []
    for ident, st in observed_identifiers or []:
        meta = classify_pqc_identifier(ident)
        if meta:
            meta["state"] = st.value
            classified.append(meta)
            states_seen.append(st)

    limitations = ""
    if classified:
        # Pick highest-fidelity observed state
        if PqcObservationState.HYBRID_NEGOTIATED in states_seen:
            final_state = PqcObservationState.HYBRID_NEGOTIATED
        elif PqcObservationState.NEGOTIATED in states_seen:
            final_state = PqcObservationState.NEGOTIATED
        elif PqcObservationState.CERTIFICATE_PRESENT in states_seen:
            final_state = PqcObservationState.CERTIFICATE_PRESENT
        elif PqcObservationState.CONFIGURED in states_seen:
            final_state = PqcObservationState.CONFIGURED
        else:
            final_state = PqcObservationState.ADVERTISED
    elif not toolchain_info["can_test_pqc"]:
        final_state = PqcObservationState.UNSUPPORTED
        limitations = "Scanner toolchain lacks PQC-capable client (pqcscan or OpenSSL >=3.5); inability to test is NOT proof the endpoint lacks PQC."
    elif not probe_attempted:
        final_state = PqcObservationState.NOT_ASSESSED
        limitations = "PQC probe was not requested or not executed for this endpoint."
    elif probe_failed:
        final_state = PqcObservationState.VERIFICATION_FAILED
        limitations = "PQC verification handshake failed or timed out; endpoint PQC support remains unverified."
    else:
        final_state = PqcObservationState.NOT_DETECTED_WITHIN_TESTED_CAPABILITIES
        limitations = "No PQC mechanism detected within the scanner toolchain's tested parameter sets; untested PQC mechanisms may still exist."

    kex_mechs = [m for m in classified if m.get("mechanism_role") == "key_establishment"]
    sig_mechs = [m for m in classified if m.get("mechanism_role") == "signature"]
    cert_ev = [m for m in classified if m.get("state") == PqcObservationState.CERTIFICATE_PRESENT.value]
    neg_ev = [m for m in classified if m.get("state") in (PqcObservationState.NEGOTIATED.value, PqcObservationState.HYBRID_NEGOTIATED.value)]

    return PqcDiscoveryRecord(
        endpoint=endpoint,
        protocol=protocol,
        state=final_state,
        mechanisms=classified,
        key_establishment_mechanisms=kex_mechs,
        digital_signature_mechanisms=sig_mechs,
        certificate_evidence=cert_ev,
        library_capabilities=toolchain_info,
        protocol_negotiation_evidence=neg_ev,
        classical_fallback_observed=bool(classical_fallback_mechanism),
        classical_fallback_mechanism=classical_fallback_mechanism,
        scanner_toolchain_capabilities=toolchain_info,
        negotiation_evidence_ref=negotiation_evidence_ref,
        quantum_assessment_authority="saas",
        limitations=limitations,
    )
