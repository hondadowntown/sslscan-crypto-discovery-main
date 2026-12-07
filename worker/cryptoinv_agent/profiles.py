"""Declarative scan profile definitions (discover, tls, ssh, full, standard).

Operators select profiles by name only; tool argument templates are immutable and
cannot be edited through the API.
"""

from __future__ import annotations

from dataclasses import dataclass

from .models import ScanProfile


@dataclass(frozen=True)
class CheckSpec:
    check: str
    tool: str
    arg_template: tuple[str, ...]
    timeout_seconds: int


@dataclass(frozen=True)
class ProfileSpec:
    name: ScanProfile
    description: str
    expected_coverage_statement: str
    checks: tuple[CheckSpec, ...]


TLS_CORE_CHECKS: tuple[CheckSpec, ...] = (
    CheckSpec(
        check="sslscan_tls_enum",
        tool="sslscan",
        arg_template=("--no-colour", "--show-certificate", "--show-sigs", "--show-groups", "{host}:{port}"),
        timeout_seconds=60,
    ),
    CheckSpec(
        check="openssl_tls_handshake",
        tool="openssl",
        arg_template=("s_client", "-connect", "{host}:{port}", "-servername", "{sni}", "-showcerts", "-brief"),
        timeout_seconds=30,
    ),
    CheckSpec(
        check="nmap_service_and_crypto",
        tool="nmap",
        arg_template=("-Pn", "-sT", "-sV", "--version-light", "-p", "{port}", "--script", "ssl-cert,ssl-enum-ciphers", "{host}"),
        timeout_seconds=60,
    ),
    CheckSpec(
        check="testssl_deep_tls",
        tool="testssl.sh",
        arg_template=("--quiet", "--color", "0", "--fast", "--jsonfile", "{out_json}", "{host}:{port}"),
        timeout_seconds=60,
    ),
    CheckSpec(
        check="pqcscan_hybrid_probe",
        tool="pqcscan",
        arg_template=("tls", "{host}:{port}", "--json"),
        timeout_seconds=30,
    ),
)

SSH_CORE_CHECKS: tuple[CheckSpec, ...] = (
    CheckSpec(
        check="ssh_audit_kex_hostkey",
        tool="ssh-audit",
        arg_template=("-j", "-p", "{port}", "{host}"),
        timeout_seconds=30,
    ),
    CheckSpec(
        check="pqcscan_ssh_kex_probe",
        tool="pqcscan",
        arg_template=("ssh", "{host}:{port}", "--json"),
        timeout_seconds=30,
    ),
    CheckSpec(
        check="nmap_service_and_crypto",
        tool="nmap",
        arg_template=("-Pn", "-sT", "-sV", "--version-light", "-p", "{port}", "--script", "ssh2-enum-algos", "{host}"),
        timeout_seconds=60,
    ),
)

PROFILE_DEFINITIONS: dict[ScanProfile, ProfileSpec] = {
    ScanProfile.DISCOVER: ProfileSpec(
        name=ScanProfile.DISCOVER,
        description="Liveness probing and service/asset typing only; no cryptographic handshakes.",
        expected_coverage_statement="Covers TCP liveness and port-based asset typing only; no cryptographic algorithms are assessed.",
        checks=(),
    ),
    ScanProfile.TLS: ProfileSpec(
        name=ScanProfile.TLS,
        description="Liveness, typing, and full TLS/STARTTLS/PQC cryptographic checks.",
        expected_coverage_statement="Covers TLS/STARTTLS protocols, ciphers, certificates, negotiation evidence, and PQC hybrid support on live TLS endpoints.",
        checks=TLS_CORE_CHECKS,
    ),
    ScanProfile.SSH: ProfileSpec(
        name=ScanProfile.SSH,
        description="Liveness, typing, and SSH KEX/host-key/cipher/MAC/PQC checks.",
        expected_coverage_statement="Covers SSH key exchange, host keys, symmetric ciphers, MACs, and PQC KEX support on live SSH endpoints.",
        checks=SSH_CORE_CHECKS,
    ),
    ScanProfile.STANDARD: ProfileSpec(
        name=ScanProfile.STANDARD,
        description="Standard unauthenticated TLS and SSH cryptographic discovery.",
        expected_coverage_statement="Covers standard TLS (sslscan, openssl, nmap) and SSH (ssh-audit, nmap) cryptographic enumeration.",
        checks=TLS_CORE_CHECKS[:3] + SSH_CORE_CHECKS[:1],
    ),
    ScanProfile.FULL: ProfileSpec(
        name=ScanProfile.FULL,
        description="Liveness, typing, then all matching TLS, SSH, and PQC cryptographic checks.",
        expected_coverage_statement="Covers all matching TLS/STARTTLS, SSH, PQC hybrid, and optional artifact CBOM checks across all live in-scope targets.",
        checks=TLS_CORE_CHECKS + SSH_CORE_CHECKS,
    ),
    ScanProfile.CONSERVATIVE_OT: ProfileSpec(
        name=ScanProfile.CONSERVATIVE_OT,
        description="Ultra-low-rate, strictly read-only, non-intrusive profile for OT, CCTV, IoT, and critical infrastructure within customer-approved maintenance windows.",
        expected_coverage_statement="Covers passive/read-only TLS handshake or authorized configuration metadata only; zero aggressive probes, zero exploitation, zero config modification.",
        checks=(TLS_CORE_CHECKS[1],),
    ),
}
