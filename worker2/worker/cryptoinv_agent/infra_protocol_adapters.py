"""Non-Intrusive Enterprise Infrastructure Protocol Adapters & OT/IoT/CCTV Window Guard (Prompt 9).

Covers:
- SMB protocol dialects, signing, and encryption capability/configuration
- RDP security layers (Standard RDP, TLS, CredSSP/NLA) and certificates
- Management TLS/SSH interfaces
- SNMPv3 security mechanisms (authPriv / authNoPriv / noAuthNoPriv, auth & priv algorithms)
- VPN / IPsec / IKE encryption, PRF/integrity, DH group, and authentication metadata
- Conservative customer-approved profiles and maintenance windows for OT, CCTV, IoT & critical infrastructure
- Hard block against exploitation, brute-force, DoS, or configuration modification
"""

from __future__ import annotations

import re
from typing import Any

SENSITIVE_INFRA_CATEGORIES: frozenset[str] = frozenset({
    "ot",
    "cctv",
    "iot",
    "critical_infrastructure",
    "hsm",
})

_FORBIDDEN_INTRUSIVE_RE = re.compile(
    r"(?:--script[=\s].*(?:exploit|brute|dos|intrusive|fuzzer|vuln)|--aggressive|\b-A\b|\bsnmp-brute\b|\bsmb-os-discovery-write\b|\bset-config\b|\bmodify\b)",
    re.I,
)


def parse_smb_crypto_metadata(raw: dict[str, Any], *, source: str = "nmap_smb2") -> dict[str, Any]:
    """Normalize SMB dialect, signing, and encryption capability/configuration."""
    dialects = [str(d) for d in (raw.get("dialects") or [])]
    signing_enabled = bool(raw.get("signing_enabled", False))
    signing_required = bool(raw.get("signing_required", False))
    enc_supported = bool(raw.get("encryption_supported", False)) or any("3." in d for d in dialects)
    enc_required = bool(raw.get("encryption_required", False))
    ciphers = [str(c) for c in (raw.get("ciphers") or [])]
    return {
        "protocol": "smb",
        "source": source,
        "dialects": dialects,
        "signing": {"enabled": signing_enabled, "required": signing_required},
        "encryption": {"supported": enc_supported, "required": enc_required, "ciphers": ciphers},
        "read_only_non_intrusive": True,
    }


def parse_rdp_crypto_metadata(raw: dict[str, Any], *, source: str = "nmap_rdp_enum") -> dict[str, Any]:
    """Normalize RDP security layers (Standard RDP, TLS, CredSSP/NLA) and server certificates."""
    layers = [str(l) for l in (raw.get("security_layers") or [])]
    return {
        "protocol": "rdp",
        "source": source,
        "security_layers": layers,
        "nla_credssp_supported": any("credssp" in l.lower() or "nla" in l.lower() for l in layers),
        "tls_layer_supported": any("tls" in l.lower() or "ssl" in l.lower() for l in layers),
        "standard_rdp_security_allowed": any("rdp" in l.lower() and "standard" in l.lower() for l in layers),
        "certificates": list(raw.get("certificates") or []),
        "read_only_non_intrusive": True,
    }


def parse_snmpv3_crypto_metadata(raw: dict[str, Any], *, source: str = "authorized_config") -> dict[str, Any]:
    """Normalize SNMPv3 USM/TSM security level, authentication, and privacy algorithms."""
    return {
        "protocol": "snmp",
        "snmp_version": str(raw.get("snmp_version") or "SNMPv3"),
        "source": source,
        "security_model": str(raw.get("security_model") or "USM"),
        "security_level": str(raw.get("security_level") or "unknown"),  # authPriv | authNoPriv | noAuthNoPriv
        "auth_protocol": raw.get("auth_protocol"),  # e.g. SHA-256, SHA-1, MD5
        "priv_protocol": raw.get("priv_protocol"),  # e.g. AES-256, AES-128, DES
        "read_only_non_intrusive": True,
    }


def parse_vpn_ipsec_ike_metadata(raw: dict[str, Any], *, source: str = "ike_probe_or_config") -> dict[str, Any]:
    """Normalize VPN / IPsec / IKEv1 / IKEv2 / OpenVPN encryption and authentication metadata."""
    return {
        "protocol": str(raw.get("protocol") or "IKEv2"),
        "source": source,
        "encryption_algorithms": [str(a) for a in (raw.get("encryption_algorithms") or [])],
        "integrity_prf_algorithms": [str(a) for a in (raw.get("integrity_prf_algorithms") or [])],
        "dh_groups": [str(g) for g in (raw.get("dh_groups") or [])],
        "authentication_methods": [str(m) for m in (raw.get("authentication_methods") or [])],
        "pqc_ppk_or_ikev2_hybrid": bool(raw.get("pqc_ppk_or_ikev2_hybrid", False)),
        "read_only_non_intrusive": True,
    }


def enforce_non_intrusive_and_window_policy(
    *,
    infrastructure_category: str,
    profile: str,
    customer_approved_window: bool = False,
    within_maintenance_window: bool = False,
    proposed_argv: list[str] | None = None,
) -> dict[str, Any]:
    """Hard safety gate: blocks exploitation/config-modification and enforces conservative windows on OT/CCTV/IoT."""
    cmd_str = " ".join(proposed_argv or [])
    if cmd_str and _FORBIDDEN_INTRUSIVE_RE.search(cmd_str):
        return {
            "allowed": False,
            "status": "blocked_intrusive_command",
            "reason": "Exploitation, brute-force, DoS, or configuration-modification flags are strictly prohibited.",
        }

    cat = (infrastructure_category or "unknown").strip().lower()
    if cat in SENSITIVE_INFRA_CATEGORIES:
        if not customer_approved_window or not within_maintenance_window:
            return {
                "allowed": False,
                "status": "deferred_outside_approved_window",
                "reason": f"Category '{cat}' requires a customer-approved maintenance window before active probing.",
            }
        if profile != "conservative_ot":
            return {
                "allowed": False,
                "status": "requires_conservative_profile",
                "reason": f"Category '{cat}' must use the 'conservative_ot' profile (max_rate<=1.0/s, concurrency=1).",
            }
        return {
            "allowed": True,
            "status": "approved_conservative_window",
            "enforced_limits": {"rate_per_second": 1.0, "per_target_concurrency": 1, "read_only": True},
        }

    return {"allowed": True, "status": "allowed", "enforced_limits": {"read_only": True}}
