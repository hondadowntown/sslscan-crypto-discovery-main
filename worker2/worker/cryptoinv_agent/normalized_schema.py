"""Unified Normalized Cryptographic Telemetry Schema Across All Collectors (Prompt 16).

Enforces:
- Single normalized schema with all required hierarchy IDs, network/protocol attributes,
  claim type, discovery method, collector/version, timestamp, confidence, verification,
  evidence reference, and limitations.
- Strict separation of `components`, `implementations`, and `observations`.
- Network-aware identity (`organization_id + network_zone + target`) — NEVER IP alone.
- Preserves every distinct endpoint & claim observation with full historical provenance.
"""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


def _sha16(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


def compute_network_aware_asset_id(organization_id: str, network_zone: str, host_or_ip: str) -> str:
    """Network-aware canonical asset ID — never relies on IP alone."""
    basis = f"{(organization_id or 'org-default').strip().lower()}::{(network_zone or 'default').strip().lower()}::{host_or_ip.strip().lower()}"
    return f"ast-{_sha16(basis)}"


def compute_service_id(asset_id: str, transport: str, port: int, protocol: str) -> str:
    basis = f"{asset_id}::{(transport or 'tcp').lower()}::{int(port)}::{(protocol or 'unknown').lower()}"
    return f"svc-{_sha16(basis)}"


class NormalizedCryptoComponent(BaseModel):
    model_config = ConfigDict(extra="ignore")

    component_id: str
    algorithm: str
    purpose: str
    key_length: int | None = None
    parameters: dict[str, Any] = Field(default_factory=dict)


class NormalizedCryptoImplementation(BaseModel):
    model_config = ConfigDict(extra="ignore")

    implementation_id: str
    component_id: str
    asset_id: str
    service_id: str
    protocol: str
    protocol_version: str | None = None
    cipher_suite: str | None = None
    purpose: str
    algorithm: str


class NormalizedCryptoObservation(BaseModel):
    model_config = ConfigDict(extra="ignore")

    # Hierarchy & Provenance IDs
    organization_id: str = "org-default"
    application_id: str = "unassigned"
    environment: str = "unknown"
    infrastructure_scope: str = "default"
    network_zone: str = "default"
    scanner_id: str = "cryptoinv-agent"
    job_id: str = ""
    run_id: str = ""
    asset_id: str
    service_id: str
    observation_id: str
    component_id: str
    implementation_id: str

    # Endpoint & Protocol Attributes
    ip: str = ""
    port: int = 0
    transport: str = "tcp"
    protocol: str = "unknown"
    protocol_version: str | None = None
    sni: str = ""

    # Cryptographic Attributes
    algorithm: str
    purpose: str
    parameters: dict[str, Any] = Field(default_factory=dict)
    key_length: int | None = None
    cipher_suite: str | None = None

    # Epistemic & Evidence Attribution
    claim_type: str = "unverified"  # offered | negotiated | certificate_present | configured | inferred | unverified
    discovery_method: str = "network_probe"
    collector: str = "unknown"
    collector_version: str = "unknown"
    timestamp: str = ""
    confidence: float = Field(default=0.8, ge=0.0, le=1.0)
    verification: str = "observed"  # verified | observed | inferred | unverified
    evidence_reference: str = ""
    limitations: str = ""


def normalize_and_separate_telemetry(
    raw_items: list[dict[str, Any]],
    *,
    organization_id: str = "org-default",
    application_id: str = "unassigned",
    environment: str = "unknown",
    infrastructure_scope: str = "default",
    network_zone: str = "default",
    scanner_id: str = "cryptoinv-agent",
    job_id: str = "",
    run_id: str = "",
) -> dict[str, Any]:
    """Normalize observations from any collector and separate components, implementations & observations.

    Distinct (endpoint, sni, protocol_version, claim_type, algorithm, purpose, run_id) observations
    are ALWAYS preserved so historical provenance and offered-vs-negotiated distinctions are never lost.
    """
    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    components_by_id: dict[str, NormalizedCryptoComponent] = {}
    implementations_by_id: dict[str, NormalizedCryptoImplementation] = {}
    observations: list[NormalizedCryptoObservation] = []

    for idx, item in enumerate(raw_items):
        org_id = str(item.get("organization_id") or organization_id)
        zone = str(item.get("network_zone") or network_zone)
        ip = str(item.get("ip") or item.get("address") or "").strip()
        port = int(item.get("port") or 0)
        transport = str(item.get("transport") or "tcp").lower()
        protocol = str(item.get("protocol") or "unknown").lower()
        proto_ver = item.get("protocol_version")
        sni = str(item.get("sni") or "")
        alg = str(item.get("algorithm") or "unknown").strip()
        purpose = str(item.get("purpose") or item.get("function") or "other").strip()
        params = dict(item.get("parameters") or {})
        key_len = item.get("key_length") or params.get("key_size_bits") or params.get("bits")
        if key_len is not None:
            try:
                key_len = int(key_len)
            except (TypeError, ValueError):
                key_len = None
        cipher_suite = item.get("cipher_suite")
        claim_type = str(item.get("claim_type") or "unverified")
        collector = str(item.get("collector") or item.get("tool") or "unknown")
        collector_ver = str(item.get("collector_version") or item.get("tool_version") or "unknown")
        ts = str(item.get("timestamp") or now_utc)
        r_id = str(item.get("run_id") or run_id or job_id or "run-default")

        asset_id = compute_network_aware_asset_id(org_id, zone, ip or sni or f"unknown-{idx}")
        service_id = compute_service_id(asset_id, transport, port, protocol)
        comp_id = f"cmp-{_sha16(f'{alg.lower()}|{purpose.lower()}|{key_len}')}"
        pv_s = str(proto_ver or "")
        cs_s = str(cipher_suite or "")
        impl_id = f"imp-{_sha16(f'{comp_id}|{service_id}|{pv_s}|{cs_s}')}"
        obs_id = f"obs-{_sha16(f'{r_id}|{impl_id}|{sni.lower()}|{claim_type}|{collector}|{ts}|{idx}')}"

        if comp_id not in components_by_id:
            components_by_id[comp_id] = NormalizedCryptoComponent(
                component_id=comp_id,
                algorithm=alg,
                purpose=purpose,
                key_length=key_len,
                parameters=params,
            )

        if impl_id not in implementations_by_id:
            implementations_by_id[impl_id] = NormalizedCryptoImplementation(
                implementation_id=impl_id,
                component_id=comp_id,
                asset_id=asset_id,
                service_id=service_id,
                protocol=protocol,
                protocol_version=proto_ver,
                cipher_suite=cipher_suite,
                purpose=purpose,
                algorithm=alg,
            )

        observations.append(
            NormalizedCryptoObservation(
                organization_id=org_id,
                application_id=str(item.get("application_id") or application_id),
                environment=str(item.get("environment") or environment),
                infrastructure_scope=str(item.get("infrastructure_scope") or infrastructure_scope),
                network_zone=zone,
                scanner_id=str(item.get("scanner_id") or scanner_id),
                job_id=str(item.get("job_id") or job_id),
                run_id=r_id,
                asset_id=asset_id,
                service_id=service_id,
                observation_id=obs_id,
                component_id=comp_id,
                implementation_id=impl_id,
                ip=ip,
                port=port,
                transport=transport,
                protocol=protocol,
                protocol_version=proto_ver,
                sni=sni,
                algorithm=alg,
                purpose=purpose,
                parameters=params,
                key_length=key_len,
                cipher_suite=cipher_suite,
                claim_type=claim_type,
                discovery_method=str(item.get("discovery_method") or "network_probe"),
                collector=collector,
                collector_version=collector_ver,
                timestamp=ts,
                confidence=float(item.get("confidence", 0.85)),
                verification=str(item.get("verification") or "observed"),
                evidence_reference=str(item.get("evidence_reference") or ""),
                limitations=str(item.get("limitations") or ""),
            )
        )

    return {
        "schema_version": "2.0.0",
        "components": [c.model_dump() for c in components_by_id.values()],
        "implementations": [i.model_dump() for i in implementations_by_id.values()],
        "observations": [o.model_dump() for o in observations],
        "counts": {
            "unique_components": len(components_by_id),
            "unique_implementations": len(implementations_by_id),
            "total_observations": len(observations),
        },
    }
