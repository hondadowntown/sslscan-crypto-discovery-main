from __future__ import annotations

import socket
import ssl
from typing import Literal

from pydantic import BaseModel

AssetType = Literal[
    "tls_endpoint",
    "ssh_server",
    "starttls_service",
    "database_tls",
    "unknown_service",
]


class FingerprintResult(BaseModel):
    address: str
    port: int
    asset_type: AssetType
    protocol: str
    confidence: Literal["high", "medium", "low"]
    evidence: str


def _probe_ssh_banner(address: str, port: int, timeout_sec: float = 2.5) -> str | None:
    try:
        with socket.create_connection((address, port), timeout=timeout_sec) as sock:
            sock.settimeout(timeout_sec)
            data = sock.recv(256)
            text = data.decode("utf-8", errors="replace").strip()
            if text.startswith("SSH-"):
                return text
    except OSError:
        return None
    return None


def _probe_tls_handshake(address: str, port: int, sni: str | None = None, timeout_sec: float = 3.0) -> str | None:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((address, port), timeout=timeout_sec) as raw:
            with ctx.wrap_socket(raw, server_hostname=sni or address) as tls_sock:
                return f"{tls_sock.version()} cipher={tls_sock.cipher()}"
    except (OSError, ssl.SSLError):
        return None


def classify_endpoint(
    address: str,
    port: int,
    port_protocol_map: dict[str, str],
    *,
    sni: str | None = None,
    active_probe: bool = True,
) -> FingerprintResult:
    if active_probe:
        ssh_banner = _probe_ssh_banner(address, port)
        if ssh_banner:
            return FingerprintResult(
                address=address,
                port=port,
                asset_type="ssh_server",
                protocol="ssh",
                confidence="high",
                evidence=f"SSH banner: {ssh_banner}",
            )

        tls_info = _probe_tls_handshake(address, port, sni=sni)
        if tls_info:
            mapped = port_protocol_map.get(str(port), "tls")
            if mapped == "database_tls":
                return FingerprintResult(
                    address=address,
                    port=port,
                    asset_type="database_tls",
                    protocol="database_tls",
                    confidence="high",
                    evidence=f"TLS handshake on DB port: {tls_info}",
                )
            return FingerprintResult(
                address=address,
                port=port,
                asset_type="tls_endpoint",
                protocol=mapped,
                confidence="high",
                evidence=f"TLS handshake: {tls_info}",
            )

    mapped_fallback = port_protocol_map.get(str(port))
    if mapped_fallback == "ssh":
        return FingerprintResult(address=address, port=port, asset_type="ssh_server", protocol="ssh", confidence="medium", evidence="port_protocol_map")
    if mapped_fallback and mapped_fallback.startswith("starttls"):
        return FingerprintResult(address=address, port=port, asset_type="starttls_service", protocol=mapped_fallback, confidence="medium", evidence="port_protocol_map")
    if mapped_fallback == "database_tls":
        return FingerprintResult(address=address, port=port, asset_type="database_tls", protocol=mapped_fallback, confidence="medium", evidence="port_protocol_map")
    if mapped_fallback in ("https", "tls"):
        return FingerprintResult(address=address, port=port, asset_type="tls_endpoint", protocol=mapped_fallback, confidence="medium", evidence="port_protocol_map")

    return FingerprintResult(
        address=address,
        port=port,
        asset_type="unknown_service",
        protocol="unknown",
        confidence="low",
        evidence="No protocol banner or TLS handshake detected",
    )
