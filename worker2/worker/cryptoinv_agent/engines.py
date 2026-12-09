"""Seven Independent Enterprise Discovery Engines Registry & Distributed Reconciliation (Scanner Items 1, 2, 5, 9).

Organizes the Scanner into 7 independent, explicitly authorized discovery engines:
  1. infrastructure       — Host reachability, bounded IPv4/IPv6/zone discovery, 25-category profiling
  2. network_cryptography — 23-protocol matrix, TLS/STARTTLS/SSH/DB/SMB/RDP/SNMPv3/VPN
  3. post_quantum         — ML-KEM/ML-DSA/SLH-DSA/hybrids, standardized vs legacy vs experimental
  4. authenticated        — 11 least-privilege read-only host/DB/storage/backup/virt/K8s adapters
  5. cloud                — AWS/Azure/GCP/OCI/Alibaba/Local KSA/Private/Custom cloud adapters
  6. software             — 10 artifact types (libraries, deps, source, packages, containers, SBOM/CBOM)
  7. key_management       — Read-only PKI, CA hierarchies, KMS & HSM metadata & relationships

Shared capability across applicable engines:
  - `certificates` (DER SHA-256, SPKI SHA-256, PROV-CERT-* separation, UTC date checks, dedup & key reuse)
"""

from __future__ import annotations

try:
    from enum import StrEnum
except ImportError:
    from enum import Enum

    class StrEnum(str, Enum):  # type: ignore[no-redef]
        pass

from typing import Any

from .artifact_inspector import ArtifactType, ArtifactUsageState, inspect_artifact_path
from .certificates import (
    build_certificate_record,
    compute_verified_fingerprints,
    deduplicate_certificates_and_detect_key_reuse,
)
from .cloud_adapters import CLOUD_PROVIDER_CATALOG, discover_cloud_provider, normalize_cloud_resource_crypto
from .db_adapters import SUPPORTED_DB_ENGINES, assess_database_crypto, build_db_probe_plan
from .fingerprint import build_infrastructure_profile
from .infra_protocol_adapters import (
    enforce_non_intrusive_and_window_policy,
    parse_rdp_crypto_metadata,
    parse_smb_crypto_metadata,
    parse_snmpv3_crypto_metadata,
    parse_vpn_ipsec_ike_metadata,
)
from .normalized_schema import compute_network_aware_asset_id
from .pki_kms_hsm import build_pki_kms_hsm_inventory
from .pqc_discovery import PqcObservationState, build_pqc_discovery_record, classify_pqc_identifier
from .protocol_matrix import DEFAULT_PROTOCOL_COLLECTOR_MATRIX, verify_service_protocol
from .readonly_adapters import READONLY_ADAPTER_CATALOG, run_readonly_adapter
from .runner import COLLECTOR_QUALIFICATION_CATALOG, detect_external_tools


class IndependentEvidenceState(StrEnum):
    """Independent evidence states maintained across all 7 engines (Scanner Item 7)."""

    INSTALLED_SUPPORT = "installed_support"
    CONFIGURED_CAPABILITY = "configured_capability"
    ADVERTISED_CAPABILITY = "advertised_capability"
    SUCCESSFUL_NEGOTIATION = "successful_negotiation"
    CERTIFICATE_OBSERVATION = "certificate_observation"
    UNSUPPORTED_CHECK = "unsupported_check"
    UNASSESSED_MECHANISM = "unassessed_mechanism"


DISCOVERY_ENGINES_REGISTRY: dict[str, dict[str, Any]] = {
    "infrastructure": {
        "name": "Infrastructure Discovery Engine",
        "requires_separate_authorization": False,
        "uses_shared_certificate_capability": False,
        "profiles": ["discover", "standard", "full", "conservative_ot", "comprehensive"],
        "entry_points": ["expand_targets", "classify_host_and_service_reachability", "build_infrastructure_profile"],
    },
    "network_cryptography": {
        "name": "Network Cryptography Discovery Engine",
        "requires_separate_authorization": False,
        "uses_shared_certificate_capability": True,
        "profiles": ["tls", "ssh", "standard", "full", "network_cryptography", "conservative_ot", "comprehensive"],
        "entry_points": ["verify_service_protocol", "decompose_tls_cipher_suite", "assess_database_crypto", "parse_smb_crypto_metadata"],
    },
    "post_quantum": {
        "name": "Post-Quantum Cryptography (PQC) Discovery Engine",
        "requires_separate_authorization": False,
        "uses_shared_certificate_capability": True,
        "profiles": ["tls", "ssh", "full", "pqc", "comprehensive"],
        "entry_points": ["classify_pqc_identifier", "build_pqc_discovery_record"],
    },
    "authenticated": {
        "name": "Authenticated Read-Only Discovery Engine",
        "requires_separate_authorization": True,
        "uses_shared_certificate_capability": True,
        "profiles": ["authenticated", "comprehensive"],
        "entry_points": ["run_readonly_adapter"],
    },
    "cloud": {
        "name": "Cloud & Custom-Cloud Discovery Engine",
        "requires_separate_authorization": True,
        "uses_shared_certificate_capability": True,
        "profiles": ["cloud", "comprehensive"],
        "entry_points": ["discover_cloud_provider", "normalize_cloud_resource_crypto"],
    },
    "software": {
        "name": "Software & Artifact Cryptography Discovery Engine",
        "requires_separate_authorization": True,
        "uses_shared_certificate_capability": True,
        "profiles": ["software", "comprehensive"],
        "entry_points": ["inspect_artifact_path"],
    },
    "key_management": {
        "name": "Key Management (PKI / KMS / HSM) Discovery Engine",
        "requires_separate_authorization": True,
        "uses_shared_certificate_capability": True,
        "profiles": ["key_management", "comprehensive"],
        "entry_points": ["build_pki_kms_hsm_inventory"],
    },
}


def build_collector_capability_register(detected: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    """Build complete Collector Capability Register (Scanner Item 5):
    protocol support, tool version, permissions, supported checks, limitations & validation status.
    """
    caps = detected if detected is not None else detect_external_tools()
    proto_map: dict[str, list[str]] = {}
    for proto, spec in DEFAULT_PROTOCOL_COLLECTOR_MATRIX.items():
        for c in spec.get("collectors") or []:
            tool_key = str(c).split(":", 1)[0]
            proto_map.setdefault(tool_key, []).append(proto)

    register: list[dict[str, Any]] = []
    for name, spec in COLLECTOR_QUALIFICATION_CATALOG.items():
        det = caps.get(name)
        available = bool(det and det.available)
        version = det.version if det else None
        status = det.status if det else "unsupported"
        validation_status = "validated" if available else ("version_unqualified" if status == "version_unqualified" else "unsupported")
        register.append({
            "collector": name,
            "category": spec.get("category", "unknown"),
            "protocols_supported": sorted(set(proto_map.get(name, []))),
            "tool_version": version,
            "min_version_required": spec.get("min_version"),
            "permissions_required": "read_only_network" if spec.get("category", "").startswith("network") or spec.get("category") == "pqc_client" else "separately_authorized_least_privilege_readonly",
            "supported_checks": list(spec.get("dependencies") or []) or [spec.get("category", "metadata")],
            "license_spdx": spec.get("license_spdx", "Unknown"),
            "commercial_redistribution": spec.get("commercial_redistribution", "external_process_only"),
            "limitations": spec.get("notes", ""),
            "validation_status": validation_status,
            "available": available,
        })
    return register


def reconcile_distributed_scanner_assets(scanner_batches: list[dict[str, Any]]) -> dict[str, Any]:
    """Reconcile assets discovered by multiple distributed scanners assigned to one application assessment (Scanner Item 9).

    Uses network-aware identity (`org_id::network_zone::target`) so overlapping RFC1918 IPs in
    different zones stay distinct, while duplicate observations of the same asset in the same zone
    by multiple scanners merge cleanly preserving scanner provenance.
    """
    merged: dict[str, dict[str, Any]] = {}
    scanner_ids: set[str] = set()

    for batch in scanner_batches:
        sid = str(batch.get("scanner_id") or "unknown-scanner")
        scanner_ids.add(sid)
        org_id = str(batch.get("organization_id") or "org-default")
        zone = str(batch.get("network_zone") or "default")
        for asset in batch.get("assets") or []:
            target = str(asset.get("ip") or asset.get("target") or asset.get("host") or "").strip()
            if not target:
                continue
            az = str(asset.get("network_zone") or zone)
            aid = compute_network_aware_asset_id(org_id, az, target)
            if aid not in merged:
                merged[aid] = {
                    "asset_id": aid,
                    "organization_id": org_id,
                    "network_zone": az,
                    "target": target,
                    "open_ports": sorted(set(asset.get("open_ports") or [])),
                    "observed_by_scanners": [sid],
                    "services": list(asset.get("services") or []),
                }
            else:
                rec = merged[aid]
                rec["open_ports"] = sorted(set(rec["open_ports"]) | set(asset.get("open_ports") or []))
                if sid not in rec["observed_by_scanners"]:
                    rec["observed_by_scanners"].append(sid)
                rec["services"].extend(asset.get("services") or [])

    return {
        "scanners_contributing": sorted(scanner_ids),
        "reconciled_asset_count": len(merged),
        "assets": list(merged.values()),
    }


SEVEN_ENGINE_EXECUTION_ORDER: tuple[dict[str, Any], ...] = (
    {
        "step": "01",
        "id": "infrastructure",
        "title": "01 — Infrastructure Discovery Engine",
        "subtitle": "Physical, virtual, network, cloud and service identification",
        "requires_separate_authorization": False,
    },
    {
        "step": "02",
        "id": "network_cryptography",
        "title": "02 — Network Cryptographic Discovery Engine",
        "subtitle": "TLS, SSH, certificates, databases, VPN and enterprise protocols",
        "requires_separate_authorization": False,
    },
    {
        "step": "03",
        "id": "post_quantum",
        "title": "03 — Post-Quantum Discovery Engine",
        "subtitle": "PQC algorithms, hybrid capabilities and negotiation evidence",
        "requires_separate_authorization": False,
    },
    {
        "step": "04",
        "id": "authenticated",
        "title": "04 — Authenticated Discovery Engine",
        "subtitle": "Host, database, network, storage and backup configurations",
        "requires_separate_authorization": True,
    },
    {
        "step": "05",
        "id": "cloud",
        "title": "05 — Cloud Cryptographic Discovery Engine",
        "subtitle": "Cloud resources, managed services and encryption configurations",
        "requires_separate_authorization": True,
    },
    {
        "step": "06",
        "id": "software",
        "title": "06 — Software Cryptographic Discovery Engine",
        "subtitle": "Source code, libraries, binaries, packages and containers",
        "requires_separate_authorization": True,
    },
    {
        "step": "07",
        "id": "key_management",
        "title": "07 — Key Management Discovery Engine",
        "subtitle": "PKI, certificate authorities, KMS, HSM and key lifecycle metadata",
        "requires_separate_authorization": True,
    },
)


def run_seven_engine_pipeline(
    *,
    requested_engines: list[str] | None = None,
    authorized_engines: set[str] | None = None,
    handlers: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Execute the 7 enterprise discovery engines strictly step-by-step in order 01 -> 07."""
    import time

    req_set = set(requested_engines) if requested_engines is not None else {e["id"] for e in SEVEN_ENGINE_EXECUTION_ORDER}
    auth_set = set(authorized_engines or set()) | {"infrastructure", "network_cryptography", "post_quantum"}
    fn_map = handlers or {}
    stages: list[dict[str, Any]] = []

    for eng in SEVEN_ENGINE_EXECUTION_ORDER:
        eid = eng["id"]
        t0 = time.monotonic()
        if eid not in req_set:
            stages.append({
                "step": eng["step"],
                "engine_id": eid,
                "title": eng["title"],
                "subtitle": eng["subtitle"],
                "status": "not_requested",
                "duration_ms": 0.0,
                "result": None,
            })
            continue
        if eng["requires_separate_authorization"] and eid not in auth_set:
            stages.append({
                "step": eng["step"],
                "engine_id": eid,
                "title": eng["title"],
                "subtitle": eng["subtitle"],
                "status": "skipped_not_authorized",
                "duration_ms": 0.0,
                "result": None,
                "limitation": f"{eng['title']} requires separate explicit customer authorization.",
            })
            continue

        handler = fn_map.get(eid)
        if callable(handler):
            try:
                out = handler()
                stages.append({
                    "step": eng["step"],
                    "engine_id": eid,
                    "title": eng["title"],
                    "subtitle": eng["subtitle"],
                    "status": "completed",
                    "duration_ms": round((time.monotonic() - t0) * 1000.0, 2),
                    "result": out,
                })
            except Exception as exc:
                stages.append({
                    "step": eng["step"],
                    "engine_id": eid,
                    "title": eng["title"],
                    "subtitle": eng["subtitle"],
                    "status": "failed",
                    "duration_ms": round((time.monotonic() - t0) * 1000.0, 2),
                    "result": None,
                    "error": str(exc),
                })
        else:
            stages.append({
                "step": eng["step"],
                "engine_id": eid,
                "title": eng["title"],
                "subtitle": eng["subtitle"],
                "status": "ready_no_inputs",
                "duration_ms": round((time.monotonic() - t0) * 1000.0, 2),
                "result": None,
            })

    return {
        "pipeline_order": [e["step"] + ":" + e["id"] for e in SEVEN_ENGINE_EXECUTION_ORDER],
        "completed_count": sum(1 for s in stages if s["status"] == "completed"),
        "stages": stages,
    }


__all__ = [
    "ArtifactType",
    "ArtifactUsageState",
    "CLOUD_PROVIDER_CATALOG",
    "DISCOVERY_ENGINES_REGISTRY",
    "IndependentEvidenceState",
    "PqcObservationState",
    "READONLY_ADAPTER_CATALOG",
    "SEVEN_ENGINE_EXECUTION_ORDER",
    "SUPPORTED_DB_ENGINES",
    "assess_database_crypto",
    "build_certificate_record",
    "build_collector_capability_register",
    "build_db_probe_plan",
    "build_infrastructure_profile",
    "build_pki_kms_hsm_inventory",
    "build_pqc_discovery_record",
    "classify_pqc_identifier",
    "compute_verified_fingerprints",
    "deduplicate_certificates_and_detect_key_reuse",
    "discover_cloud_provider",
    "enforce_non_intrusive_and_window_policy",
    "inspect_artifact_path",
    "normalize_cloud_resource_crypto",
    "parse_rdp_crypto_metadata",
    "parse_smb_crypto_metadata",
    "parse_snmpv3_crypto_metadata",
    "parse_vpn_ipsec_ike_metadata",
    "reconcile_distributed_scanner_assets",
    "run_readonly_adapter",
    "run_seven_engine_pipeline",
    "verify_service_protocol",
]
