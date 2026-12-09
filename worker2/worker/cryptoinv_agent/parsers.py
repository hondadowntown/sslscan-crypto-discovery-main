"""TLS/SSH Cryptographic Observation Parsers & Claim-Type Normalizer.

Enforces:
- Separate claim types: `offered`, `negotiated`, `certificate_present`, `configured`, `inferred`, `unverified`.
- Per-endpoint, per-protocol-version, per-handshake attribution with SNI/logical endpoint identity.
- Strict rule: NEVER infer TLS 1.3 key exchange or authentication from TLS 1.3 cipher suite names.
"""

from __future__ import annotations

from typing import Any

from .cipher_suites import lookup_cipher_suite
from .models import ObservationClaimType, ObservationRecord


def make_logical_endpoint_id(address: str, port: int, sni: str = "") -> str:
    """Canonical logical endpoint identity combining address, port, and SNI."""
    sni_norm = (sni or address).strip().lower()
    return f"{address.strip().lower()}:{int(port)}|sni={sni_norm}"


def decompose_tls_cipher_suite(
    suite_name: str,
    *,
    protocol_version: str | None = None,
    claim_type: ObservationClaimType = ObservationClaimType.OFFERED,
) -> list[dict[str, Any]]:
    """Decompose a TLS cipher suite into constituent cryptographic observations.

    CRITICAL RULE: For TLS 1.3 suites (e.g. TLS_AES_256_GCM_SHA384), key exchange and
    authentication are negotiated separately via key_share / signature_algorithms extensions,
    so this function NEVER infers TLS 1.3 key exchange or authentication from the suite name.
    """
    spec = lookup_cipher_suite(suite_name)
    if spec is None:
        return [
            {
                "function": "cipher",
                "algorithm": suite_name,
                "claim_type": claim_type.value,
                "protocol_version": protocol_version,
                "parameters": {"unrecognized_suite": True},
            }
        ]

    is_tls13 = (
        spec.key_exchange == "TLS13-KEX"
        or (protocol_version or "").replace(" ", "").lower() in ("tlsv1.3", "tls1.3", "1.3")
    )
    items: list[dict[str, Any]] = [
        {
            "function": "cipher",
            "algorithm": spec.iana_name,
            "claim_type": claim_type.value,
            "protocol_version": protocol_version,
            "parameters": {
                "openssl_name": spec.openssl_name,
                "hex_id": list(spec.identifiers),
                "primitive": spec.primitive,
                "mode": spec.mode,
                "key_size_bits": spec.key_size,
                "tag_length_bits": spec.tag_length,
            },
        },
        {
            "function": "symmetric",
            "algorithm": spec.cipher,
            "claim_type": claim_type.value,
            "protocol_version": protocol_version,
            "parameters": {
                "primitive": spec.primitive,
                "mode": spec.mode,
                "key_size_bits": spec.key_size,
                "tag_length_bits": spec.tag_length,
            },
        },
    ]

    if spec.hash_alg:
        items.append(
            {
                "function": "hash",
                "algorithm": spec.hash_alg,
                "claim_type": claim_type.value,
                "protocol_version": protocol_version,
                "parameters": {"role": "prf_or_hkdf" if is_tls13 else "prf_or_hmac"},
            }
        )
        # Non-AEAD suites (CBC / stream) use explicit HMAC
        if spec.primitive != "ae":
            items.append(
                {
                    "function": "mac",
                    "algorithm": f"HMAC-{spec.hash_alg}",
                    "claim_type": claim_type.value,
                    "protocol_version": protocol_version,
                    "parameters": {"hash": spec.hash_alg},
                }
            )

    # STRICT GUARD: NEVER infer TLS 1.3 key exchange or authentication from cipher suite name!
    if not is_tls13:
        if spec.key_exchange and spec.key_exchange != "TLS13-KEX":
            items.append(
                {
                    "function": "key_exchange",
                    "algorithm": spec.key_exchange,
                    "claim_type": claim_type.value,
                    "protocol_version": protocol_version,
                    "parameters": {"derived_from_tls12_suite": spec.iana_name},
                }
            )
        if spec.authentication and spec.authentication != "TLS13-AUTH":
            items.append(
                {
                    "function": "host_authentication",
                    "algorithm": spec.authentication,
                    "claim_type": claim_type.value,
                    "protocol_version": protocol_version,
                    "parameters": {"derived_from_tls12_suite": spec.iana_name},
                }
            )

    return items


from .engine import build_observations  # noqa: E402
from .normalized_schema import (  # noqa: E402
    NormalizedCryptoComponent,
    NormalizedCryptoImplementation,
    NormalizedCryptoObservation,
    compute_network_aware_asset_id,
    compute_service_id,
    normalize_and_separate_telemetry,
)

__all__ = [
    "NormalizedCryptoComponent",
    "NormalizedCryptoImplementation",
    "NormalizedCryptoObservation",
    "ObservationClaimType",
    "ObservationRecord",
    "build_observations",
    "compute_network_aware_asset_id",
    "compute_service_id",
    "decompose_tls_cipher_suite",
    "make_logical_endpoint_id",
    "normalize_and_separate_telemetry",
]
