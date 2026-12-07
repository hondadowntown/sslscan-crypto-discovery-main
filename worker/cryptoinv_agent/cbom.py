"""CycloneDX 1.7 CBOM builder (direct from normalized observations) & full offline validator (Prompt 17)."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from .cbom_validator import (
    quarantine_invalid_cbom,
    validate_cbom_17,
    validate_cbom_full,
    validate_cbom_semantic_and_integrity,
)
from .engine import build_cyclonedx_cbom


def estimate_classical_security_strength_bits(algorithm: str, key_length_bits: int | None = None) -> int | None:
    """Distinguish classical security strength (NIST SP 800-57) from raw key length."""
    alg = (algorithm or "").upper()
    kl = key_length_bits
    if "RSA" in alg or "DH" in alg:
        if kl is None:
            if "1024" in alg:
                kl = 1024
            elif "2048" in alg:
                kl = 2048
            elif "3072" in alg:
                kl = 3072
            elif "4096" in alg:
                kl = 4096
        if kl is None:
            return None
        if kl < 1024:
            return 0
        if kl < 2048:
            return 80
        if kl < 3072:
            return 112
        if kl < 7680:
            return 128 if kl < 4096 else 152
        return 192
    if any(k in alg for k in ("ECDSA", "ECDH", "X25519", "ED25519", "P-256", "P-384", "P-521")):
        if "25519" in alg or "256" in alg:
            return 128
        if "384" in alg:
            return 192
        if "521" in alg or "448" in alg:
            return 224 if "448" in alg else 256
        return (kl // 2) if kl else None
    if "3DES" in alg:
        return 112
    if "DES" in alg:
        return 56
    if "AES-256" in alg or "CHACHA20" in alg:
        return 256
    if "AES-192" in alg:
        return 192
    if "AES-128" in alg:
        return 128
    if "ML-KEM-512" in alg or "ML-DSA-44" in alg:
        return 128
    if "ML-KEM-768" in alg or "ML-DSA-65" in alg:
        return 192
    if "ML-KEM-1024" in alg or "ML-DSA-87" in alg:
        return 256
    return None


def build_cbom_from_normalized_observations(
    normalized_telemetry: dict[str, Any],
    *,
    scanner_version: str = "2.1.0",
) -> dict[str, Any]:
    """Build a CycloneDX 1.7 CBOM directly from normalized observations.

    Guardrails:
    - Never invents components from empty observations.
    - Never labels unverified services as `tls`.
    - Explicitly separates `key_length_bits` from `classicalSecurityLevel` (security strength).
    """
    observations = list(normalized_telemetry.get("observations") or [])
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    components: list[dict[str, Any]] = []
    services: list[dict[str, Any]] = []
    dependencies: list[dict[str, Any]] = []

    if not observations:
        return {
            "bomFormat": "CycloneDX",
            "specVersion": "1.7",
            "serialNumber": f"urn:uuid:{uuid.uuid4()}",
            "version": 1,
            "metadata": {
                "timestamp": ts,
                "tools": {"components": [{"type": "application", "name": "zeno-cryptoinv-agent", "version": scanner_version}]},
            },
            "components": [],
            "services": [],
            "dependencies": [],
        }

    comp_map: dict[str, dict[str, Any]] = {}
    svc_map: dict[str, dict[str, Any]] = {}
    dep_edges: dict[str, set[str]] = {}

    for obs in observations:
        comp_id = str(obs["component_id"])
        svc_id = str(obs["service_id"])
        alg = str(obs["algorithm"])
        kl = obs.get("key_length")
        strength = estimate_classical_security_strength_bits(alg, kl)
        proto = str(obs.get("protocol") or "unknown").lower()
        verif = str(obs.get("verification") or "unverified").lower()
        ep_str = f"{obs.get('ip') or obs.get('sni')}:{obs.get('port', 0)}"

        if comp_id not in comp_map:
            alg_props: dict[str, Any] = {"primitive": "other"}
            if strength is not None:
                alg_props["classicalSecurityLevel"] = strength
            props = [
                {"name": "zeno:purpose", "value": str(obs.get("purpose") or "other")},
                {"name": "zeno:claim_type", "value": str(obs.get("claim_type") or "unverified")},
                {"name": "zeno:collector", "value": f"{obs.get('collector')}:{obs.get('collector_version')}"},
            ]
            if kl is not None:
                props.append({"name": "zeno:key_length_bits", "value": str(kl)})
            if obs.get("evidence_reference"):
                props.append({"name": "zeno:evidence_ref", "value": str(obs["evidence_reference"])})
            comp_map[comp_id] = {
                "type": "cryptographic-asset",
                "bom-ref": comp_id,
                "name": alg,
                "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": alg_props},
                "evidence": {"occurrences": [{"location": ep_str}]},
                "properties": props,
            }
        else:
            occs = comp_map[comp_id]["evidence"]["occurrences"]
            if not any(o.get("location") == ep_str for o in occs):
                occs.append({"location": ep_str})

        if svc_id not in svc_map:
            # Never label unverified services as TLS!
            svc_label = proto if verif != "unverified" else "unverified"
            svc_map[svc_id] = {
                "bom-ref": svc_id,
                "name": f"{svc_label}://{ep_str}",
                "endpoints": [f"{svc_label}://{ep_str}"],
                "properties": [
                    {"name": "zeno:verification", "value": verif},
                    {"name": "zeno:network_zone", "value": str(obs.get("network_zone") or "default")},
                ],
            }

        dep_edges.setdefault(svc_id, set()).add(comp_id)

    components = list(comp_map.values())
    services = list(svc_map.values())
    dependencies = [{"ref": k, "dependsOn": sorted(v)} for k, v in dep_edges.items()]

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": ts,
            "tools": {"components": [{"type": "application", "name": "zeno-cryptoinv-agent", "version": scanner_version}]},
        },
        "components": components,
        "services": services,
        "dependencies": dependencies,
    }


__all__ = [
    "build_cbom_from_normalized_observations",
    "build_cyclonedx_cbom",
    "estimate_classical_security_strength_bits",
    "quarantine_invalid_cbom",
    "validate_cbom_17",
    "validate_cbom_full",
    "validate_cbom_semantic_and_integrity",
]
