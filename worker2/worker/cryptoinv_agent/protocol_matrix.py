"""Configurable Protocol-Aware Collector Matrix & Active Protocol Verification.

Covers 23 enterprise protocols:
  HTTP, HTTPS, Direct TLS, SSH, SMTP/STARTTLS, IMAP, POP3, FTP/FTPS, LDAP/LDAPS,
  SMB, RDP, MySQL/MariaDB, SQL Server (MSSQL), Oracle, PostgreSQL, MongoDB,
  Redis, SNMP, IPsec/IKE, OpenVPN, Kafka, AMQP, MQTT.

Rules enforced:
- Verify protocols from banners, TLS handshakes, or service probes — never assume solely from port numbers.
- Never run generic direct-TLS discovery against every open port.
- Strictly distinguish: `open_port`, `identified_service`, `confirmed_cryptographic_service`, `unassessed_service`.
"""

from __future__ import annotations

import copy
import re
import socket
from typing import Any

from .models import ServiceDiscoveryState, ServiceInstanceRecord

DEFAULT_PROTOCOL_COLLECTOR_MATRIX: dict[str, dict[str, Any]] = {
    "http": {
        "default_ports": [80, 8080, 8000],
        "transport": "tcp",
        "crypto_mode": "plaintext",
        "generic_tls_allowed": False,
        "starttls_flag": None,
        "collectors": ["nmap"],
        "limitations": "Plaintext HTTP service; generic TLS probing not applicable unless upgraded to HTTPS.",
    },
    "https": {
        "default_ports": [443, 8443, 9443, 4443, 6443],
        "transport": "tcp",
        "crypto_mode": "direct_tls",
        "generic_tls_allowed": True,
        "starttls_flag": None,
        "collectors": ["sslscan", "openssl", "testssl.sh", "pqcscan", "nmap"],
    },
    "direct_tls": {
        "default_ports": [465, 636, 990, 993, 995, 5671, 6379, 8883, 9093],
        "transport": "tcp",
        "crypto_mode": "direct_tls",
        "generic_tls_allowed": True,
        "starttls_flag": None,
        "collectors": ["sslscan", "openssl", "testssl.sh", "pqcscan", "nmap"],
    },
    "ssh": {
        "default_ports": [22, 2222],
        "transport": "tcp",
        "crypto_mode": "ssh",
        "generic_tls_allowed": False,
        "starttls_flag": None,
        "collectors": ["ssh-audit", "pqcscan", "nmap"],
    },
    "smtp_starttls": {
        "default_ports": [25, 587],
        "transport": "tcp",
        "crypto_mode": "starttls",
        "generic_tls_allowed": False,
        "starttls_flag": "smtp",
        "collectors": ["sslscan:starttls=smtp", "openssl:starttls=smtp", "testssl.sh:starttls=smtp", "nmap"],
    },
    "imap": {
        "default_ports": [143, 993],
        "transport": "tcp",
        "crypto_mode": "starttls_or_direct_tls",
        "generic_tls_allowed": False,
        "starttls_flag": "imap",
        "collectors": ["sslscan:starttls=imap", "openssl:starttls=imap", "nmap"],
    },
    "pop3": {
        "default_ports": [110, 995],
        "transport": "tcp",
        "crypto_mode": "starttls_or_direct_tls",
        "generic_tls_allowed": False,
        "starttls_flag": "pop3",
        "collectors": ["sslscan:starttls=pop3", "openssl:starttls=pop3", "nmap"],
    },
    "ftp_ftps": {
        "default_ports": [21, 990],
        "transport": "tcp",
        "crypto_mode": "starttls_or_direct_tls",
        "generic_tls_allowed": False,
        "starttls_flag": "ftp",
        "collectors": ["sslscan:starttls=ftp", "openssl:starttls=ftp", "nmap"],
    },
    "ldap_ldaps": {
        "default_ports": [389, 636],
        "transport": "tcp",
        "crypto_mode": "starttls_or_direct_tls",
        "generic_tls_allowed": False,
        "starttls_flag": "ldap",
        "collectors": ["sslscan:starttls=ldap", "openssl:starttls=ldap", "nmap"],
    },
    "smb": {
        "default_ports": [445],
        "transport": "tcp",
        "crypto_mode": "native_protocol",
        "generic_tls_allowed": False,
        "starttls_flag": None,
        "collectors": ["nmap:smb2-security-mode,smb2-capabilities"],
        "limitations": "SMB uses native SMB3 encryption/signing negotiation; generic TLS probing does not apply.",
    },
    "rdp": {
        "default_ports": [3389],
        "transport": "tcp",
        "crypto_mode": "starttls",
        "generic_tls_allowed": False,
        "starttls_flag": "rdp",
        "collectors": ["sslscan:rdp", "nmap:rdp-enum-encryption"],
    },
    "mysql_mariadb": {
        "default_ports": [3306],
        "transport": "tcp",
        "crypto_mode": "starttls",
        "generic_tls_allowed": False,
        "starttls_flag": "mysql",
        "collectors": ["sslscan:starttls=mysql", "openssl:starttls=mysql", "nmap:mysql-info"],
    },
    "mssql": {
        "default_ports": [1433],
        "transport": "tcp",
        "crypto_mode": "native_protocol",
        "generic_tls_allowed": False,
        "starttls_flag": None,
        "collectors": ["nmap:ms-sql-info,ssl-cert"],
        "limitations": "TDS Pre-Login encapsulates TLS; requires TDS-aware probe rather than raw TLS.",
    },
    "oracle": {
        "default_ports": [1521, 2484],
        "transport": "tcp",
        "crypto_mode": "native_protocol",
        "generic_tls_allowed": False,
        "starttls_flag": None,
        "collectors": ["nmap:oracle-tns-version"],
        "limitations": "Oracle TNS/TCPS requires TNS-aware or TCPS-verified collector.",
    },
    "postgresql": {
        "default_ports": [5432],
        "transport": "tcp",
        "crypto_mode": "starttls",
        "generic_tls_allowed": False,
        "starttls_flag": "postgres",
        "collectors": ["sslscan:starttls=postgres", "openssl:starttls=postgres", "nmap:ssl-enum-ciphers"],
    },
    "mongodb": {
        "default_ports": [27017],
        "transport": "tcp",
        "crypto_mode": "direct_tls_optional",
        "generic_tls_allowed": False,
        "starttls_flag": None,
        "collectors": ["nmap:mongodb-info", "openssl:if_tls_verified"],
    },
    "redis": {
        "default_ports": [6379],
        "transport": "tcp",
        "crypto_mode": "direct_tls_optional",
        "generic_tls_allowed": False,
        "starttls_flag": None,
        "collectors": ["nmap:redis-info", "openssl:if_tls_verified"],
    },
    "snmp": {
        "default_ports": [161],
        "transport": "udp",
        "crypto_mode": "native_protocol",
        "generic_tls_allowed": False,
        "starttls_flag": None,
        "collectors": ["nmap:snmp-info"],
        "limitations": "SNMPv3 USM/TSM runs over UDP; generic TCP TLS discovery does not apply.",
    },
    "ipsec_ike": {
        "default_ports": [500, 4500],
        "transport": "udp",
        "crypto_mode": "native_protocol",
        "generic_tls_allowed": False,
        "starttls_flag": None,
        "collectors": ["ike-scan", "nmap:ike-version"],
        "limitations": "IPsec/IKEv1/IKEv2 uses UDP ISAKMP; generic TCP TLS discovery does not apply.",
    },
    "openvpn": {
        "default_ports": [1194],
        "transport": "udp",
        "crypto_mode": "native_protocol",
        "generic_tls_allowed": False,
        "starttls_flag": None,
        "collectors": ["nmap:openvpn-info"],
        "limitations": "OpenVPN control channel requires OpenVPN-aware probe.",
    },
    "kafka": {
        "default_ports": [9092, 9093],
        "transport": "tcp",
        "crypto_mode": "direct_tls_optional",
        "generic_tls_allowed": False,
        "starttls_flag": None,
        "collectors": ["openssl:if_tls_verified", "sslscan:if_tls_verified", "nmap"],
    },
    "amqp": {
        "default_ports": [5672, 5671],
        "transport": "tcp",
        "crypto_mode": "direct_tls_optional",
        "generic_tls_allowed": False,
        "starttls_flag": None,
        "collectors": ["openssl:if_tls_verified", "sslscan:if_tls_verified", "nmap:amqp-info"],
    },
    "mqtt": {
        "default_ports": [1883, 8883],
        "transport": "tcp",
        "crypto_mode": "direct_tls_optional",
        "generic_tls_allowed": False,
        "starttls_flag": None,
        "collectors": ["openssl:if_tls_verified", "sslscan:if_tls_verified", "nmap:mqtt-subscribe"],
    },
}

_BANNER_SIGNATURES: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"^SSH-\d\.\d-", re.I), "ssh"),
    (re.compile(r"^220[ -].*(?:ESMTP|SMTP|Postfix|Exim|Sendmail|Microsoft ESMTP)", re.I), "smtp_starttls"),
    (re.compile(r"^\*\s+OK.*IMAP", re.I), "imap"),
    (re.compile(r"^\+OK\b", re.I), "pop3"),
    (re.compile(r"^220[ -].*(?:FTP|vsFTPd|ProFTPD|FileZilla|Pure-FTPd)", re.I), "ftp_ftps"),
    (re.compile(r"^HTTP/\d\.\d\s+\d{3}", re.I), "http"),
    (re.compile(r"(?:mysql|mariadb)", re.I), "mysql_mariadb"),
    (re.compile(r"^\-ERR|^\+PONG|\bredis\b", re.I), "redis"),
    (re.compile(r"^AMQP\x00", re.I), "amqp"),
)

_NMAP_SERVICE_ALIASES: dict[str, str] = {
    "http": "http",
    "https": "https",
    "ssl/http": "https",
    "http-proxy": "http",
    "ssh": "ssh",
    "smtp": "smtp_starttls",
    "smtps": "direct_tls",
    "imap": "imap",
    "imaps": "direct_tls",
    "pop3": "pop3",
    "pop3s": "direct_tls",
    "ftp": "ftp_ftps",
    "ftps": "direct_tls",
    "ldap": "ldap_ldaps",
    "ldaps": "direct_tls",
    "microsoft-ds": "smb",
    "netbios-ssn": "smb",
    "ms-wbt-server": "rdp",
    "mysql": "mysql_mariadb",
    "mariadb": "mysql_mariadb",
    "ms-sql-s": "mssql",
    "oracle-tns": "oracle",
    "postgresql": "postgresql",
    "mongodb": "mongodb",
    "redis": "redis",
    "snmp": "snmp",
    "isakmp": "ipsec_ike",
    "openvpn": "openvpn",
    "kafka": "kafka",
    "amqp": "amqp",
    "mqtt": "mqtt",
}


def get_protocol_matrix(overrides: dict[str, dict[str, Any]] | None = None) -> dict[str, dict[str, Any]]:
    """Return a deep copy of the configurable protocol-aware collector matrix with optional overrides."""
    matrix = copy.deepcopy(DEFAULT_PROTOCOL_COLLECTOR_MATRIX)
    if overrides:
        for proto, cfg in overrides.items():
            if proto in matrix and isinstance(cfg, dict):
                matrix[proto].update(cfg)
            elif isinstance(cfg, dict):
                matrix[proto] = dict(cfg)
    return matrix


def port_hint_protocol(port: int, matrix: dict[str, dict[str, Any]] | None = None) -> str:
    """Return an unverified port-based hint only (never treated as verified protocol!)."""
    m = matrix or DEFAULT_PROTOCOL_COLLECTOR_MATRIX
    for proto, spec in m.items():
        if port in (spec.get("default_ports") or []):
            return proto
    return "unknown"


def grab_banner_safe(host: str, port: int, timeout: float = 1.5) -> str:
    """Non-intrusive passive banner read (short timeout, capped at 512 bytes)."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            data = sock.recv(512)
            return data.decode("utf-8", errors="replace").strip()
    except Exception:
        return ""


def verify_service_protocol(
    port: int,
    *,
    transport: str = "tcp",
    banner: str = "",
    tls_handshake_verified: bool = False,
    nmap_service_name: str = "",
    crypto_evidence_observed: bool = False,
    matrix: dict[str, dict[str, Any]] | None = None,
) -> ServiceInstanceRecord:
    """Verify service protocol from real evidence rather than assuming from port numbers.

    Strictly distinguishes:
    - `open_port`: Port is open, but protocol has NOT been verified by banner/handshake/probe.
    - `identified_service`: Protocol verified (e.g. HTTP, SMB, SNMP), but no cryptographic handshake confirmed.
    - `confirmed_cryptographic_service`: Cryptographic protocol/handshake verified (TLS, SSH, STARTTLS, etc.).
    - `unassessed_service`: Identified service whose applicable crypto collector was not run or unsupported.
    """
    m = matrix or DEFAULT_PROTOCOL_COLLECTOR_MATRIX
    hint = port_hint_protocol(port, m)
    verified = "unknown"
    method = "unverified"

    # 1. Explicit TLS handshake confirmation
    if tls_handshake_verified:
        verified = "https" if (nmap_service_name.lower() in ("https", "ssl/http", "http") or port in (443, 8443, 9443)) else "direct_tls"
        method = "tls_handshake"

    # 2. Banner signature match
    if verified == "unknown" and banner:
        for rx, proto_name in _BANNER_SIGNATURES:
            if rx.search(banner):
                verified = proto_name
                method = "banner"
                break

    # 3. Nmap -sV verified service name
    if verified == "unknown" and nmap_service_name:
        mapped = _NMAP_SERVICE_ALIASES.get(nmap_service_name.strip().lower())
        if mapped:
            verified = mapped
            method = "nmap_service_probe"

    spec = m.get(verified, {})
    generic_tls_allowed = bool(spec.get("generic_tls_allowed", False)) or tls_handshake_verified
    collectors = list(spec.get("collectors") or []) if verified != "unknown" else ["nmap"]
    crypto_mode = str(spec.get("crypto_mode") or "unknown")
    starttls_flag = spec.get("starttls_flag")
    limitations = str(spec.get("limitations") or "")

    # Determine strict 4-state ServiceDiscoveryState
    if verified == "unknown":
        state = ServiceDiscoveryState.OPEN_PORT
        limitations = limitations or "Port open, protocol unverified; generic TLS discovery withheld."
    elif crypto_evidence_observed or tls_handshake_verified or (verified == "ssh" and method in ("banner", "nmap_service_probe")):
        state = ServiceDiscoveryState.CONFIRMED_CRYPTOGRAPHIC_SERVICE
    elif crypto_mode in ("plaintext",):
        state = ServiceDiscoveryState.IDENTIFIED_SERVICE
    else:
        state = ServiceDiscoveryState.IDENTIFIED_SERVICE if method != "unverified" else ServiceDiscoveryState.UNASSESSED_SERVICE

    return ServiceInstanceRecord(
        port=port,
        transport=transport,
        assumed_protocol_hint=hint,
        verified_protocol=verified,
        verification_method=method,
        service_state=state,
        crypto_mode=crypto_mode,
        generic_tls_allowed=generic_tls_allowed,
        starttls_flag=starttls_flag,
        collectors_planned=collectors,
        banner_excerpt=banner[:200],
        limitations=limitations,
    )
