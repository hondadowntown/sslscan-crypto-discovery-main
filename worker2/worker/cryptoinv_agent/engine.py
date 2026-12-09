"""Core Cryptographic Discovery Collector Engine (CBOM 1.7 + Raw Evidence, File/API Sink)."""

from __future__ import annotations

import concurrent.futures
import csv
import hashlib
import ipaddress
import json
import os
import random
import re
import shutil
import socket
import threading
import time
import urllib.error
import urllib.request
import uuid
import zipfile
from pathlib import Path
from typing import Any

from . import SCHEMA_VERSION, __version__
from .adapters import (
    run_cbomkit_theia_check,
    run_nmap_check,
    run_openssl_check,
    run_pqcscan_check,
    run_ssh_audit_check,
    run_sslscan_check,
    run_testssl_check,
)
from .cbom_builder import EndpointInput, build_canonical_cbom, utc_now_iso
from .cbom_validator import validate_cbom_17
from .config import AgentConfig, check_target_in_scope, load_targets_yaml
from .profiles import PROFILE_DEFINITIONS
from .models import (
    AssetEvidence,
    AssetInput,
    CheckStatus,
    CoverageSummary,
    HostReachabilityState,
    JobRecord,
    JobStatus,
    LivenessProbeResult,
    ObservationRecord,
    OutputSink,
    ScanProfile,
    ScanRequest,
    ToolCapability,
    ToolCheckResult,
    parse_ip_range,
)
from .runner import detect_external_tools
from .storage import SQLiteJobStore, utc_now

_CANCEL_LOCK = threading.Lock()
_CANCEL_EVENTS: dict[str, threading.Event] = {}


def request_job_cancel(job_id: str, store: SQLiteJobStore) -> bool:
    """Signal a running or queued job to cancel and persist cancelled status."""
    rec = store.get(job_id)
    if not rec:
        return False
    with _CANCEL_LOCK:
        ev = _CANCEL_EVENTS.get(job_id)
        if ev is not None:
            ev.set()
    if rec.status in (JobStatus.QUEUED, JobStatus.RUNNING):
        store.update(job_id, status=JobStatus.CANCELLED.value, completed_at=utc_now())
    return True


def _get_cancel_event(job_id: str) -> threading.Event:
    with _CANCEL_LOCK:
        ev = _CANCEL_EVENTS.get(job_id)
        if ev is None:
            ev = threading.Event()
            _CANCEL_EVENTS[job_id] = ev
        return ev


def _clear_cancel_event(job_id: str) -> None:
    with _CANCEL_LOCK:
        _CANCEL_EVENTS.pop(job_id, None)

COMMON_PROBE_PORTS: tuple[int, ...] = (443, 8443, 9443, 22, 25, 465, 587, 993, 995, 636, 3306, 5432, 3389, 80, 8080)
TLS_PORTS: frozenset[int] = frozenset({443, 8443, 9443, 4443, 6443, 465, 993, 995, 636, 5671, 8883, 9093})
SSH_PORTS: frozenset[int] = frozenset({22, 2222})

PRIVATE_KEY_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----", re.IGNORECASE)
SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)(authorization\s*[:=]\s*bearer\s+)[A-Za-z0-9._\-]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(password|passwd|secret|token|api_key|preshared_key)\s*[:=]\s*['\"]?[^\s'\",}]+"), r"\1=[REDACTED]"),
)


TOOL_UPSTREAM_URLS: dict[str, str] = {
    "nmap": "https://github.com/nmap/nmap",
    "testssl.sh": "https://github.com/testssl/testssl.sh",
    "ssh-audit": "https://github.com/jtesta/ssh-audit",
    "pqcscan": "https://github.com/anvilsecure/pqcutils",
    "cbomkit-theia": "https://github.com/cbomkit/cbomkit-theia",
    "openssl": "https://github.com/openssl/openssl",
    "sslscan": "https://github.com/rbsec/sslscan",
}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class PrivateKeyLeakError(RuntimeError):
    """Raised when private-key material is detected in an outbound payload."""


def assert_no_private_key_leak(obj: Any) -> None:
    raw = json.dumps(obj, default=str)
    if PRIVATE_KEY_RE.search(raw):
        raise PrivateKeyLeakError("Private-key header detected in outbound payload; delivery rejected.")


def sanitize_json(obj: Any) -> Any:
    raw = json.dumps(obj, default=str)
    out = PRIVATE_KEY_RE.sub("[REDACTED_PRIVATE_KEY_HEADER]", raw)
    for pat, repl in SECRET_PATTERNS:
        out = pat.sub(repl, out)
    return json.loads(out)


def compute_zone_scoped_asset_id(organization_id: str, network_zone: str, target: str) -> str:
    """Deterministic tenant + network-zone scoped asset identity (prevents overlapping RFC1918 collisions)."""
    key = f"{(organization_id or 'org-default').strip().lower()}::{(network_zone or 'default').strip().lower()}::{target.strip().lower()}"
    return f"ast-{sha256_bytes(key.encode('utf-8'))[:16]}"


def parse_asset_string(raw: str) -> AssetInput:
    text = raw.strip()
    # Bracketed IPv6 with optional port: [2001:db8::1]:443 or [2001:db8::1]
    if text.startswith("[") and "]" in text:
        host_part, rest = text[1:].split("]", 1)
        if rest.startswith(":") and rest[1:].isdigit():
            return AssetInput(target=host_part, port=int(rest[1:]))
        return AssetInput(target=host_part, port=0)
    # Single host:port (not CIDR, not IPv6 with multiple colons)
    if "/" not in text and "," not in text and ";" not in text and text.count(":") == 1:
        host, port_s = text.rsplit(":", 1)
        if port_s.isdigit():
            return AssetInput(target=host, port=int(port_s))
    return AssetInput(target=text, port=0)


def load_assets_file(path: Path) -> list[AssetInput]:
    if not path.exists():
        raise FileNotFoundError(f"Asset input file not found: {path}")
    suffix = path.suffix.lower()
    raw_text = path.read_text(encoding="utf-8").strip()
    if not raw_text:
        return []
    if suffix in (".yaml", ".yml"):
        return load_targets_yaml(path).assets
    if suffix == ".json":
        parsed = json.loads(raw_text)
        entries = parsed.get("assets", []) if isinstance(parsed, dict) else parsed
        if not isinstance(entries, list):
            raise ValueError("JSON input must be a list or {'assets': [...]}")
        return [
            parse_asset_string(e) if isinstance(e, str) else AssetInput.model_validate(e)
            for e in entries
        ]
    if suffix == ".csv":
        out: list[AssetInput] = []
        with path.open("r", encoding="utf-8", newline="") as f:
            for row in csv.DictReader(f):
                target = (row.get("target") or row.get("host") or row.get("ip") or "").strip()
                if not target:
                    continue
                port = int(row["port"]) if (row.get("port") or "").strip().isdigit() else 0
                out.append(
                    AssetInput(
                        target=target,
                        port=port,
                        asset_name=(row.get("asset_name") or row.get("name") or "").strip(),
                        asset_type_hint=(row.get("asset_type") or "auto-detect").strip(),
                    )
                )
        return out
    return [
        parse_asset_string(line)
        for line in raw_text.splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]


def probe_tcp_detailed(host: str, port: int, timeout: float = 1.5) -> LivenessProbeResult:
    t0 = time.monotonic()
    probed_at = utc_now()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            latency = round((time.monotonic() - t0) * 1000.0, 2)
            return LivenessProbeResult(port=port, status="live", latency_ms=latency, probed_at=probed_at)
    except socket.gaierror:
        return LivenessProbeResult(port=port, status="dns_failed", latency_ms=round((time.monotonic() - t0) * 1000.0, 2), probed_at=probed_at)
    except ConnectionRefusedError:
        return LivenessProbeResult(port=port, status="closed", latency_ms=round((time.monotonic() - t0) * 1000.0, 2), probed_at=probed_at)
    except TimeoutError:
        return LivenessProbeResult(port=port, status="filtered", latency_ms=round((time.monotonic() - t0) * 1000.0, 2), probed_at=probed_at)
    except OSError:
        return LivenessProbeResult(port=port, status="unreachable", latency_ms=round((time.monotonic() - t0) * 1000.0, 2), probed_at=probed_at)


def discover_live_ports_detailed(host: str, explicit_port: int, timeout: float = 1.5) -> tuple[list[int], list[LivenessProbeResult]]:
    if explicit_port > 0:
        res = probe_tcp_detailed(host, explicit_port, timeout=min(timeout, 3.0))
        return ([explicit_port] if res.status == "live" else []), [res]
    probes: list[LivenessProbeResult] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(COMMON_PROBE_PORTS)) as pool:
        futs = [pool.submit(probe_tcp_detailed, host, p, min(timeout, 1.5)) for p in COMMON_PROBE_PORTS]
        for fut in futs:
            probes.append(fut.result())
    probes.sort(key=lambda r: r.port)
    open_ports = [r.port for r in probes if r.status == "live"]
    return open_ports, probes


def classify_asset_type(
    target_port: int,
    port_protocol_map: dict[int, str],
) -> tuple[str, float, str]:
    mapped = port_protocol_map.get(target_port)
    if mapped:
        conf = 0.95 if target_port in (22, 443) else 0.85
        return mapped, conf, f"port_protocol_map:{target_port}->{mapped}"
    return "unknown_service", 0.3, f"unmapped_port:{target_port}"


def build_observations(
    job_id: str,
    evidences: list[AssetEvidence],
    tools: dict[str, ToolCapability],
) -> list[ObservationRecord]:
    """Convert parsed tool outputs into typed ObservationRecord entries per endpoint, protocol version & handshake."""
    from .parsers import decompose_tls_cipher_suite, make_logical_endpoint_id
    from .models import ObservationClaimType

    obs: list[ObservationRecord] = []
    ts = utc_now()

    def _add(
        ev: AssetEvidence,
        chk: ToolCheckResult,
        fn: str,
        claim_type: str,
        algorithm: str,
        params: dict[str, Any],
        locator: str,
        *,
        protocol_version: str | None = None,
        handshake_id: str | None = None,
    ) -> None:
        tcap = tools.get(chk.tool)
        logical_ep = make_logical_endpoint_id(ev.input_target, ev.port, ev.sni)
        oid = sha256_bytes(
            f"{job_id}:{logical_ep}:{protocol_version or ''}:{handshake_id or ''}:{chk.tool}:{fn}:{claim_type}:{algorithm}:{locator}".encode()
        )[:16]
        obs.append(
            ObservationRecord(
                observation_id=f"OBS-{oid}",
                source_asset_id=ev.source_asset_id or ev.zone_scoped_asset_id or ev.resolved_name or ev.input_target,
                logical_endpoint_id=logical_ep,
                endpoint={
                    "address": ev.input_target,
                    "port": ev.port,
                    "protocol": "ssh" if ev.asset_type == "ssh_server" else "tls",
                    "sni": ev.sni or ev.input_target,
                    "network_zone": ev.network_zone,
                },
                protocol_version=protocol_version,
                handshake_id=handshake_id,
                function=fn,
                claim_type=claim_type,
                algorithm=algorithm,
                parameters=params,
                evidence={
                    "tool": chk.tool,
                    "version": chk.tool_version or (tcap.version if tcap else None),
                    "file": chk.raw_evidence_file,
                    "locator": locator,
                    "source_timestamp": ts,
                },
                limitations="Network protocol-level observation only; does not establish backend or at-rest cryptography.",
            )
        )

    for ev in evidences:
        if not ev.live:
            continue
        for chk_idx, chk in enumerate(ev.checks, start=1):
            if chk.status != CheckStatus.OK:
                continue
            p = chk.parsed
            hs_id = f"{job_id}:{ev.input_target}:{ev.port}:{chk.tool}:{chk_idx}"
            if chk.tool == "sslscan":
                seen_protos: set[str] = set()
                for c in p.get("ciphers") or []:
                    cname = c.get("cipher")
                    sslver = str(c.get("sslversion") or "").strip() or None
                    if sslver and sslver not in seen_protos:
                        seen_protos.add(sslver)
                        _add(ev, chk, "protocol_version", ObservationClaimType.OFFERED.value, sslver, {}, f"protocol:{sslver}", protocol_version=sslver, handshake_id=hs_id)
                    if cname:
                        for part in decompose_tls_cipher_suite(str(cname), protocol_version=sslver, claim_type=ObservationClaimType.OFFERED):
                            _add(
                                ev,
                                chk,
                                part["function"],
                                part["claim_type"],
                                part["algorithm"],
                                {**part.get("parameters", {}), "bits": c.get("bits"), "status": c.get("status")},
                                f"cipher:{cname}:{part['function']}",
                                protocol_version=sslver,
                                handshake_id=hs_id,
                            )
                for g in p.get("groups") or []:
                    if g.get("name"):
                        _add(
                            ev,
                            chk,
                            "key_exchange",
                            ObservationClaimType.OFFERED.value,
                            str(g["name"]),
                            {"bits": g.get("bits"), "type": "named_group"},
                            f"group:{g.get('name')}",
                            protocol_version=g.get("sslversion"),
                            handshake_id=hs_id,
                        )
                for sig in p.get("signatures") or []:
                    sig_name = sig.get("name") if isinstance(sig, dict) else str(sig)
                    if sig_name:
                        _add(ev, chk, "signature", ObservationClaimType.OFFERED.value, sig_name, {}, f"signature:{sig_name}", handshake_id=hs_id)
                for ext in p.get("extensions") or []:
                    ext_name = ext.get("name") if isinstance(ext, dict) else str(ext)
                    if ext_name:
                        _add(ev, chk, "extension", ObservationClaimType.OFFERED.value, ext_name, ext if isinstance(ext, dict) else {}, f"extension:{ext_name}", handshake_id=hs_id)
                for cert_idx, cert in enumerate(p.get("certificates") or []):
                    chain_pos = "leaf" if cert_idx == 0 else f"chain_{cert_idx}"
                    if cert.get("pk_algorithm"):
                        _add(
                            ev,
                            chk,
                            "certificate_public_key",
                            ObservationClaimType.CERTIFICATE_PRESENT.value,
                            str(cert["pk_algorithm"]),
                            {
                                "bits": cert.get("pk_bits"),
                                "curve": cert.get("pk_curve"),
                                "subject": cert.get("subject"),
                                "issuer": cert.get("issuer"),
                                "chain_position": chain_pos,
                            },
                            f"certificate[{cert_idx}].public_key",
                            handshake_id=hs_id,
                        )
                    if cert.get("signature_algorithm"):
                        _add(
                            ev,
                            chk,
                            "certificate_signature",
                            ObservationClaimType.CERTIFICATE_PRESENT.value,
                            str(cert["signature_algorithm"]),
                            {"issuer": cert.get("issuer"), "chain_position": chain_pos},
                            f"certificate[{cert_idx}].signature",
                            handshake_id=hs_id,
                        )
            elif chk.tool == "openssl":
                neg_proto = str(p.get("negotiated_protocol") or "").strip() or None
                if neg_proto:
                    _add(ev, chk, "protocol_version", ObservationClaimType.NEGOTIATED.value, neg_proto, {}, "openssl.protocol", protocol_version=neg_proto, handshake_id=hs_id)
                if p.get("negotiated_cipher"):
                    for part in decompose_tls_cipher_suite(str(p["negotiated_cipher"]), protocol_version=neg_proto, claim_type=ObservationClaimType.NEGOTIATED):
                        _add(
                            ev,
                            chk,
                            part["function"],
                            part["claim_type"],
                            part["algorithm"],
                            part.get("parameters", {}),
                            f"openssl.ciphersuite:{part['function']}",
                            protocol_version=neg_proto,
                            handshake_id=hs_id,
                        )
                if p.get("server_temp_key"):
                    _add(ev, chk, "key_exchange", ObservationClaimType.NEGOTIATED.value, str(p["server_temp_key"]), {}, "openssl.server_temp_key", protocol_version=neg_proto, handshake_id=hs_id)
                if p.get("peer_signature_type"):
                    _add(ev, chk, "host_authentication", ObservationClaimType.NEGOTIATED.value, str(p["peer_signature_type"]), {}, "openssl.peer_signature", protocol_version=neg_proto, handshake_id=hs_id)
                if p.get("alpn"):
                    _add(ev, chk, "extension", ObservationClaimType.NEGOTIATED.value, f"ALPN:{p['alpn']}", {"alpn": p["alpn"]}, "openssl.alpn", protocol_version=neg_proto, handshake_id=hs_id)
            elif chk.tool == "ssh-audit":
                ssh_ver = str(p.get("protocol_version") or "SSH-2.0")
                _add(
                    ev, chk, "protocol_version", ObservationClaimType.OFFERED.value, ssh_ver,
                    {"banner": p.get("banner"), "authentication_attempted": False, "user_keys_inferred_from_host_keys": False},
                    "ssh.protocol", protocol_version=ssh_ver, handshake_id=hs_id,
                )
                fp_list = p.get("fingerprints") or []
                fp_by_alg = {
                    str(f.get("hostkey") or ""): f.get("hash")
                    for f in fp_list if isinstance(f, dict) and f.get("hostkey")
                }
                for kex in p.get("kex") or []:
                    name = kex.get("algorithm") if isinstance(kex, dict) else str(kex)
                    if name:
                        is_hybrid = any(tok in name.lower() for tok in ("mlkem", "sntrup", "kyber", "frodo", "ntru"))
                        _add(
                            ev, chk, "key_exchange", ObservationClaimType.OFFERED.value, name,
                            {"mechanism_class": "hybrid_pqc" if is_hybrid else "classical"},
                            f"ssh.kex:{name}", protocol_version=ssh_ver, handshake_id=hs_id,
                        )
                neg = p.get("negotiated") or {}
                if isinstance(neg, dict) and neg.get("kex"):
                    nk = str(neg["kex"])
                    is_hybrid = any(tok in nk.lower() for tok in ("mlkem", "sntrup", "kyber", "frodo", "ntru"))
                    _add(
                        ev, chk, "key_exchange", ObservationClaimType.NEGOTIATED.value, nk,
                        {"mechanism_class": "hybrid_pqc" if is_hybrid else "classical"},
                        f"ssh.negotiated_kex:{nk}", protocol_version=ssh_ver, handshake_id=hs_id,
                    )
                for hk in p.get("key") or []:
                    if isinstance(hk, dict):
                        name = str(hk.get("algorithm") or "")
                        keysize = hk.get("keysize")
                    else:
                        name = str(hk)
                        keysize = None
                    if name:
                        _add(
                            ev, chk, "host_authentication", ObservationClaimType.OFFERED.value, name,
                            {
                                "key_size_bits": keysize,
                                "fingerprint": fp_by_alg.get(name),
                                "key_scope": "host_key_only",
                                "user_keys_inferred": False,
                            },
                            f"ssh.key:{name}", protocol_version=ssh_ver, handshake_id=hs_id,
                        )
                for enc in p.get("enc") or []:
                    name = enc.get("algorithm") if isinstance(enc, dict) else str(enc)
                    if name:
                        _add(ev, chk, "symmetric", ObservationClaimType.OFFERED.value, name, {}, f"ssh.enc:{name}", protocol_version=ssh_ver, handshake_id=hs_id)
                for mac in p.get("mac") or []:
                    name = mac.get("algorithm") if isinstance(mac, dict) else str(mac)
                    if name:
                        _add(ev, chk, "mac", ObservationClaimType.OFFERED.value, name, {}, f"ssh.mac:{name}", protocol_version=ssh_ver, handshake_id=hs_id)
    return obs


def classify_host_and_service_reachability(
    probes: list[LivenessProbeResult],
    resolved_ips: list[str],
    *,
    explicit_port: int = 0,
    is_ip_literal: bool = False,
) -> tuple[HostReachabilityState, str, bool]:
    """Strictly separate host reachability from service availability.

    Returns (host_reachability, service_availability, host_is_live).
    A TCP RST (`closed`) proves the host IS reachable; a failed port connection must NEVER
    classify the entire host as offline.
    """
    if not probes:
        if not is_ip_literal and not resolved_ips:
            return HostReachabilityState.DNS_FAILED, "dns_failed", False
        return HostReachabilityState.NOT_ASSESSED, "not_assessed", False

    statuses = {p.status for p in probes}
    if statuses == {"dns_failed"} or (not is_ip_literal and not resolved_ips and "dns_failed" in statuses):
        return HostReachabilityState.DNS_FAILED, "dns_failed", False

    if "live" in statuses:
        return HostReachabilityState.LIVE, "available", True

    # TCP RST (ConnectionRefusedError) means host IP stack actively responded -> host IS live!
    if "closed" in statuses:
        svc_state = "port_closed" if explicit_port > 0 else "no_open_probed_ports"
        return HostReachabilityState.LIVE, svc_state, True

    if statuses == {"filtered"}:
        return HostReachabilityState.FILTERED, "filtered", False

    if "unreachable" in statuses:
        return HostReachabilityState.UNREACHABLE, "unreachable", False

    return HostReachabilityState.NOT_RESPONDING, "not_responding", False


def expand_targets(
    assets: list[AssetInput],
    max_subnet_hosts: int = 256,
    *,
    max_ipv6_hosts: int = 64,
    max_addresses: int = 1024,
) -> list[AssetInput]:
    """Expand individual IPs, FQDNs, IPv4/IPv6 ranges, IPv4 subnets, bounded IPv6 subnets, and combined targets.

    Deduplicates per (organization_id, network_zone, target, port) so overlapping private IPs
    across different network zones or clouds are preserved as distinct assets.
    """
    expanded: list[AssetInput] = []
    seen: set[tuple[str, str, str, int]] = set()

    def _emit(base: AssetInput, resolved_target: str) -> bool:
        if len(expanded) >= max_addresses:
            return False
        key = (
            (base.organization_id or "org-default").lower(),
            (base.network_zone or "default").lower(),
            resolved_target.lower(),
            base.port,
        )
        if key in seen:
            return True
        seen.add(key)
        expanded.append(
            base.model_copy(
                update={
                    "target": resolved_target,
                    "asset_name": base.asset_name or resolved_target,
                }
            )
        )
        return True

    for item in assets:
        if len(expanded) >= max_addresses:
            break
        parts = [p.strip() for p in re.split(r"[,;]+", item.target) if p.strip()]
        for part in parts:
            if len(expanded) >= max_addresses:
                break
            bare = part[1:-1] if (part.startswith("[") and part.endswith("]")) else part
            # CIDR expansion (IPv4 or bounded IPv6)
            if "/" in bare:
                net = ipaddress.ip_network(bare, strict=False)
                cap = max_ipv6_hosts if net.version == 6 else max_subnet_hosts
                # Single-host CIDR (/32 or /128)
                if net.num_addresses == 1:
                    _emit(item, str(net.network_address))
                    continue
                for idx, ip in enumerate(net.hosts()):
                    if idx >= cap or not _emit(item, str(ip)):
                        break
                continue
            # IP range expansion (IPv4 or bounded IPv6)
            rng = parse_ip_range(bare)
            if rng is not None:
                start_ip, end_ip = rng
                cap = max_ipv6_hosts if start_ip.version == 6 else max_subnet_hosts
                cur = int(start_ip)
                end_int = int(end_ip)
                count = 0
                while cur <= end_int and count < cap:
                    addr = ipaddress.ip_address(cur)
                    if not _emit(item, str(addr)):
                        break
                    cur += 1
                    count += 1
                continue
            # Single IP or FQDN
            _emit(item, bare)
    return expanded


def identify_asset_type(open_ports: list[int], hostname: str, hint: str = "auto-detect") -> str:
    ports = set(open_ports)
    name_l = hostname.lower()
    if ports & {3306, 5432, 1433}:
        return "Database"
    if 636 in ports:
        return "Directory Server"
    if ports & {25, 465, 587, 993, 995}:
        return "Mail Server"
    if 3389 in ports and not (ports & {443, 80, 8443}):
        return "Windows Server"
    if any(k in name_l for k in ("lb-", "proxy", "gateway", "cloudflare", "akamai")):
        return "Load Balancer"
    if ports & {443, 8443, 9443, 80, 8080}:
        return "Web Server"
    if ports & SSH_PORTS:
        return "Linux / SSH Host"
    if hint and hint.lower() != "auto-detect":
        return hint
    return "Network Host"


def resolve_hostname(host: str) -> str:
    try:
        ipaddress.ip_address(host)
        name, _, _ = socket.gethostbyaddr(host)
        return name
    except Exception:
        return host


def resolve_target_ips(host: str) -> list[str]:
    try:
        ipaddress.ip_address(host)
        return [host]
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        ips = sorted({str(info[4][0]) for info in infos if info[4]})
        return ips
    except OSError:
        return []


class ConnectionRateLimiter:
    """Thread-safe pacing limiter enforcing max N new connections per second."""

    def __init__(self, rate_per_second: float) -> None:
        self._min_interval = 1.0 / max(rate_per_second, 0.1)
        self._lock = threading.Lock()
        self._last = 0.0

    def acquire(self, cancel_event: threading.Event | None = None) -> None:
        with self._lock:
            now = time.monotonic()
            wait = self._min_interval - (now - self._last)
            if wait > 0 and (cancel_event is None or not cancel_event.is_set()):
                time.sleep(wait)
            self._last = time.monotonic()


def plan_dry_run_checks(
    asset: AssetInput,
    tools: dict[str, ToolCapability],
    profile: ScanProfile,
    timeout: int,
) -> list[ToolCheckResult]:
    """Build planned checks and exact tool argv lists without sending any network probes."""
    port = asset.port if asset.port > 0 else 443
    planned: list[ToolCheckResult] = []
    if profile == ScanProfile.DISCOVER:
        return planned

    def _entry(check_name: str, tool_name: str, args_tail: list[str]) -> ToolCheckResult:
        cap = tools.get(tool_name)
        if not cap or not cap.available or not cap.path:
            return ToolCheckResult(
                check=check_name,
                tool=tool_name,
                status=CheckStatus.UNSUPPORTED,
                parsed={"planned_argv": [tool_name, *args_tail]},
            )
        return ToolCheckResult(
            check=check_name,
            tool=tool_name,
            status=CheckStatus.SKIPPED,
            parsed={"planned_argv": [cap.path, *args_tail]},
        )

    if port in SSH_PORTS:
        planned.append(_entry("ssh_audit_kex_hostkey", "ssh-audit", ["-j", "-p", str(port), asset.target]))
        planned.append(_entry("nmap_service_and_crypto", "nmap", ["-Pn", "-sT", "-sV", "-p", str(port), asset.target]))
    else:
        planned.append(_entry("sslscan_tls_enum", "sslscan", ["--no-colour", "--show-certificate", f"--timeout={min(timeout, 20)}", f"{asset.target}:{port}"]))
        planned.append(_entry("openssl_tls_handshake", "openssl", ["s_client", "-connect", f"{asset.target}:{port}", "-servername", asset.sni or asset.target, "-showcerts", "-brief"]))
        planned.append(_entry("nmap_service_and_crypto", "nmap", ["-Pn", "-sT", "-sV", "-p", str(port), "--script", "ssl-cert,ssl-enum-ciphers", asset.target]))
        if profile == ScanProfile.FULL:
            planned.append(_entry("testssl_deep_tls", "testssl.sh", ["--quiet", "--color", "0", "--fast", f"{asset.target}:{port}"]))
            planned.append(_entry("pqcscan_hybrid_probe", "pqcscan", ["tls", f"{asset.target}:{port}", "--json"]))
    if asset.artifact_path:
        planned.append(_entry("cbomkit_theia_artifact_cbom", "cbomkit-theia", ["dir", asset.artifact_path]))
    return planned


def build_cyclonedx_cbom(
    job_id: str,
    asset_evidences: list[AssetEvidence],
    tools: dict[str, ToolCapability],
    *,
    request: ScanRequest | None = None,
    scan_timestamp: str | None = None,
) -> dict[str, Any]:
    """Build a consolidated CycloneDX 1.7 CBOM from collected cryptographic evidence."""
    ts = scan_timestamp or utc_now_iso()
    network_id = (
        request.location.location_id
        if request is not None and request.location and request.location.location_id
        else "default"
    )
    target_scope = (
        request.engagement_id or request.client_id or f"scan-{job_id}"
        if request is not None
        else f"scan-{job_id}"
    )

    endpoints: list[EndpointInput] = []
    for ev in asset_evidences:
        if not ev.live:
            continue
        ciphers: list[dict[str, Any]] = []
        groups: list[dict[str, Any]] = []
        certs: list[dict[str, Any]] = []
        tool_name = "sslscan"
        tool_ver = "unknown"
        raw_file: str | None = None

        for chk in ev.checks:
            if chk.status != CheckStatus.OK:
                continue
            p = chk.parsed
            tcap = tools.get(chk.tool)
            if chk.tool == "sslscan":
                tool_name = "sslscan"
                tool_ver = (tcap.version if tcap and tcap.version else "unknown")
                raw_file = chk.raw_evidence_file
                certs.extend(p.get("certificates") or [])
                ciphers.extend(p.get("ciphers") or [])
                groups.extend(p.get("groups") or [])
            elif chk.tool == "openssl" and p.get("negotiated_cipher"):
                ciphers.append({
                    "cipher": str(p["negotiated_cipher"]),
                    "sslversion": str(p.get("negotiated_protocol") or "TLSv1.2"),
                    "status": "preferred",
                })

        endpoints.append(
            EndpointInput(
                address=ev.input_target,
                port=ev.port if ev.port > 0 else 443,
                protocol="ssh" if ev.asset_type == "ssh_server" else "tls",
                hostname=ev.resolved_name or ev.input_target,
                sni=ev.sni or None,
                asset_category=ev.asset_type or "unknown",
                asset_category_confidence=ev.asset_type_confidence,
                asset_category_rule=getattr(ev, "asset_type_reason", None) or "port_protocol_map",
                ciphers=ciphers,
                groups=groups,
                certificates=certs,
                tool_name=tool_name,
                tool_version=tool_ver,
                raw_evidence_file=raw_file,
            )
        )

    tool_list = [
        {"name": t.name, "version": t.version or "installed"}
        for t in tools.values()
        if t.available
    ]
    built = build_canonical_cbom(
        job_id=job_id,
        target_scope=target_scope,
        endpoints=endpoints,
        tools=tool_list,
        scan_timestamp=ts,
        scanner_id="cryptoinv-agent",
        network_id=network_id,
        authorisation_ref=(request.authorisation_ref if request is not None else ""),
        scan_profile=(request.profile.value if request is not None else "standard"),
    )
    return built.cbom


def _atomic_write_json(path: Path, data: Any) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = json.dumps(data, indent=2, default=str).encode("utf-8")
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_bytes(raw)
    os.replace(tmp, path)
    return sha256_bytes(raw)


def _resolve_sink_secret(explicit_token: str, token_env: str, token_file: str) -> str:
    if explicit_token:
        return explicit_token
    if token_env and os.environ.get(token_env):
        return os.environ[token_env].strip()
    if token_file:
        p = Path(token_file)
        if p.exists() and p.is_file():
            return p.read_text(encoding="utf-8").strip()
    return ""


def _prune_old_bundles(out_root: Path, retention_days: int) -> None:
    if retention_days <= 0 or not out_root.exists():
        return
    cutoff = time.time() - (retention_days * 86400)
    for child in out_root.iterdir():
        if child.name == "dead-letter":
            continue
        try:
            if child.stat().st_mtime < cutoff:
                if child.is_dir():
                    shutil.rmtree(child, ignore_errors=True)
                elif child.is_file() and child.suffix == ".zip":
                    child.unlink(missing_ok=True)
        except OSError:
            pass


def _zip_bundle_dir(bundle_dir: Path) -> Path:
    zip_path = bundle_dir.with_suffix(".zip")
    tmp_zip = bundle_dir.with_suffix(".zip.tmp")
    with zipfile.ZipFile(tmp_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for fpath in sorted(bundle_dir.rglob("*")):
            if fpath.is_file():
                zf.write(fpath, arcname=str(fpath.relative_to(bundle_dir)))
    os.replace(tmp_zip, zip_path)
    return zip_path


def _deliver_api(
    job_id: str,
    sink_url: str,
    sink_token: str,
    payload: dict[str, Any],
    *,
    bundle_hash: str,
    method: str = "POST",
    max_retries: int = 3,
    base_backoff: float = 0.5,
    dead_letter_dir: Path | None = None,
    timeout: float = 30.0,
) -> tuple[str, str | None]:
    if not sink_url:
        return "skipped", "No sink_url configured for API delivery"
    assert_no_private_key_leak(payload)
    http_method = "PUT" if method.upper() == "PUT" else "POST"
    clean = sanitize_json(payload)
    raw = json.dumps(clean, default=str).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": f"cryptoinv-agent/{__version__}",
        "X-Schema-Version": SCHEMA_VERSION,
        "Idempotency-Key": bundle_hash,
    }
    if sink_token:
        headers["Authorization"] = f"Bearer {sink_token}"

    last_err = ""
    for attempt in range(max_retries + 1):
        req = urllib.request.Request(sink_url, data=raw, headers=headers, method=http_method)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                _ = resp.read()
                return f"delivered ({resp.status})", None
        except urllib.error.HTTPError as err:
            body = err.read().decode("utf-8", errors="replace")[:400]
            last_err = f"HTTP {err.code}: {body}"
            if 400 <= err.code < 500 and err.code != 429:
                break
        except Exception as exc:
            last_err = str(exc)

        if attempt < max_retries:
            delay = (base_backoff * (2 ** attempt)) + random.uniform(0.0, base_backoff * 0.5)
            time.sleep(delay)

    if dead_letter_dir is not None:
        dead_letter_dir.mkdir(parents=True, exist_ok=True)
        _atomic_write_json(
            dead_letter_dir / f"{job_id}.json",
            {
                "job_id": job_id,
                "sink_url": sink_url,
                "method": http_method,
                "idempotency_key": bundle_hash,
                "error": last_err,
                "failed_at": utc_now(),
                "payload": clean,
            },
        )
        return "dead_lettered", last_err
    return "failed", last_err


def execute_scan_job(
    store: SQLiteJobStore,
    job_id: str,
    request: ScanRequest,
    *,
    default_output_dir: Path,
    tools: dict[str, ToolCapability] | None = None,
    config: AgentConfig | None = None,
) -> JobRecord:
    """Run the full collector pipeline for a job and persist CBOM + raw evidence."""
    cfg = config or AgentConfig()
    tools = tools if tools is not None else detect_external_tools()
    started_at = utc_now()
    store.update(job_id, status=JobStatus.RUNNING.value, started_at=started_at)

    out_root = Path(request.output_dir) if request.output_dir else default_output_dir
    bundle_dir = out_root / job_id
    cbom_dir = bundle_dir / "cbom"
    raw_dir = bundle_dir / "evidence"
    context_dir = bundle_dir / "context"
    logs_dir = bundle_dir / "logs"
    for d in (cbom_dir, raw_dir, context_dir, logs_dir):
        d.mkdir(parents=True, exist_ok=True)

    run_log_lines: list[str] = []

    def _log_json(event: str, target_id: str = "", **details: Any) -> None:
        entry = {
            "ts": utc_now(),
            "run_id": job_id,
            "target_id": target_id or None,
            "event": event,
            **details,
        }
        line = json.dumps(entry, default=str)
        line = PRIVATE_KEY_RE.sub("[REDACTED_PRIVATE_KEY_HEADER]", line)
        for pat, repl in SECRET_PATTERNS:
            line = pat.sub(repl, line)
        run_log_lines.append(line)

    _log_json("run_started", profile=request.profile.value, dry_run=request.dry_run, assets=len(request.assets))

    raw_expanded = expand_targets(
        request.assets,
        max_subnet_hosts=min(cfg.limits.max_addresses_per_job, 1024),
        max_ipv6_hosts=cfg.limits.max_ipv6_addresses_per_cidr,
        max_addresses=cfg.limits.max_addresses_per_job,
    )
    asset_cap = min(cfg.limits.max_targets_per_job, cfg.limits.max_assets_per_job)
    expanded = raw_expanded[:asset_cap]
    evidences: list[AssetEvidence] = []
    coverage = CoverageSummary(
        total_input_assets=len(expanded),
        limit_truncated_addresses=max(0, len(raw_expanded) - len(expanded)),
    )
    cancel_ev = _get_cancel_event(job_id)
    limiter = ConnectionRateLimiter(cfg.limits.rate_per_second)
    check_timeout = float(min(request.timeout, cfg.limits.per_check_timeout))
    target_budget = float(cfg.limits.per_target_timeout)
    job_t0 = time.monotonic()
    job_duration_limit = float(cfg.limits.max_job_duration_seconds)
    was_cancelled = False

    try:
        for idx, asset in enumerate(expanded, start=1):
            net_zone = asset.network_zone or (request.location.network_zone if request.location else "") or (request.location.zone if request.location else "") or "default"
            dep_model = asset.deployment_model or (request.location.deployment_model if request.location else "on_premises")
            cloud_prov = asset.cloud_provider or (request.location.cloud_provider if request.location else "")
            zone_asset_id = compute_zone_scoped_asset_id(asset.organization_id, net_zone, asset.target)

            if cancel_ev.is_set():
                was_cancelled = True
                break

            if (time.monotonic() - job_t0) >= job_duration_limit:
                coverage.not_assessed += 1
                _log_json("target_duration_limit_exceeded", target_id=zone_asset_id, status="not_assessed")
                evidences.append(
                    AssetEvidence(
                        input_target=asset.target,
                        source_asset_id=asset.source_asset_id,
                        zone_scoped_asset_id=zone_asset_id,
                        organization_id=asset.organization_id,
                        network_zone=net_zone,
                        deployment_model=dep_model,
                        cloud_provider=cloud_prov,
                        port=asset.port,
                        live=False,
                        host_reachability=HostReachabilityState.NOT_ASSESSED,
                        service_availability="not_assessed",
                        resolved_name=asset.target,
                        asset_type="NotAssessed",
                        status="not_assessed",
                        error=f"Exceeded max_job_duration_seconds ({cfg.limits.max_job_duration_seconds}s)",
                    )
                )
                continue

            resolved_ips = resolve_target_ips(asset.target) if not request.dry_run else []
            scope_status, scope_reason = check_target_in_scope(
                asset.target,
                resolved_ips,
                allow_cidrs=cfg.allow_cidrs,
                allow_domain_suffixes=cfg.allow_domain_suffixes,
                exclusions=request.exclusions,
            )
            if scope_status in ("excluded", "out_of_scope"):
                if scope_status == "excluded":
                    coverage.excluded += 1
                    reach_state = HostReachabilityState.EXCLUDED
                else:
                    coverage.out_of_scope += 1
                    reach_state = HostReachabilityState.OUT_OF_SCOPE
                _log_json("target_skipped", target_id=asset.source_asset_id or zone_asset_id, status=scope_status, reason=scope_reason)
                evidences.append(
                    AssetEvidence(
                        input_target=asset.target,
                        source_asset_id=asset.source_asset_id,
                        zone_scoped_asset_id=zone_asset_id,
                        organization_id=asset.organization_id,
                        network_zone=net_zone,
                        deployment_model=dep_model,
                        cloud_provider=cloud_prov,
                        port=asset.port,
                        live=False,
                        host_reachability=reach_state,
                        service_availability=scope_status,
                        resolved_ips=resolved_ips,
                        resolved_name=asset.target,
                        asset_type="Excluded" if scope_status == "excluded" else "OutOfScope",
                        status=scope_status,
                        error=scope_reason,
                    )
                )
                continue

            if request.dry_run:
                planned = plan_dry_run_checks(asset, tools, request.profile, int(check_timeout))
                evidences.append(
                    AssetEvidence(
                        input_target=asset.target,
                        source_asset_id=asset.source_asset_id,
                        zone_scoped_asset_id=zone_asset_id,
                        organization_id=asset.organization_id,
                        network_zone=net_zone,
                        deployment_model=dep_model,
                        cloud_provider=cloud_prov,
                        port=asset.port,
                        live=False,
                        host_reachability=HostReachabilityState.NOT_ASSESSED,
                        service_availability="not_assessed",
                        resolved_name=asset.target,
                        asset_type=asset.asset_type_hint,
                        checks=planned,
                        status="dry_run_planned",
                    )
                )
                continue

            target_t0 = time.monotonic()
            limiter.acquire(cancel_ev)
            prefix = f"asset-{idx:03d}"
            try:
                ipaddress.ip_address(asset.target)
                is_ip_lit = True
            except ValueError:
                is_ip_lit = False

            open_ports, liveness_probes = discover_live_ports_detailed(asset.target, asset.port, timeout=min(check_timeout, 2.0))
            open_ports = open_ports[: cfg.limits.max_services_per_asset]
            host_reach, svc_avail, host_is_live = classify_host_and_service_reachability(
                liveness_probes,
                resolved_ips,
                explicit_port=asset.port,
                is_ip_literal=is_ip_lit,
            )

            if not open_ports:
                if host_reach == HostReachabilityState.DNS_FAILED:
                    coverage.dns_failed += 1
                    coverage.not_live += 1
                    ev_status = "dns_failed"
                elif host_reach == HostReachabilityState.FILTERED:
                    coverage.filtered += 1
                    coverage.not_live += 1
                    ev_status = "filtered"
                elif host_reach == HostReachabilityState.UNREACHABLE:
                    coverage.unreachable += 1
                    coverage.not_live += 1
                    ev_status = "unreachable"
                elif host_reach == HostReachabilityState.LIVE:
                    # Host responded (e.g., TCP RST on requested port) — retain discovered asset without marking host offline!
                    coverage.live_assets += 1
                    coverage.assets_without_crypto_services += 1
                    ev_status = "live_no_crypto_service"
                else:
                    coverage.not_responding += 1
                    coverage.not_live += 1
                    ev_status = "not_responding"

                _log_json("target_reachability", target_id=zone_asset_id, host_reachability=host_reach.value, service_availability=svc_avail)
                evidences.append(
                    AssetEvidence(
                        input_target=asset.target,
                        source_asset_id=asset.source_asset_id,
                        zone_scoped_asset_id=zone_asset_id,
                        organization_id=asset.organization_id,
                        network_zone=net_zone,
                        deployment_model=dep_model,
                        cloud_provider=cloud_prov,
                        sni=asset.sni,
                        port=asset.port,
                        live=host_is_live,
                        host_reachability=host_reach,
                        service_availability=svc_avail,
                        has_crypto_services=False,
                        resolved_ips=resolved_ips,
                        liveness=liveness_probes,
                        resolved_name=resolve_hostname(asset.target) if host_is_live else asset.target,
                        asset_type="Network Host" if host_is_live else "unknown_service",
                        open_ports=[],
                        status=ev_status,
                    )
                )
                continue

            coverage.live_assets += 1
            resolved = resolve_hostname(asset.target)
            target_port = asset.port if asset.port > 0 else (
                next((p for p in open_ports if p in TLS_PORTS), open_ports[0])
            )
            asset_type, confidence, type_evidence = classify_asset_type(target_port, cfg.port_protocol_map)

            checks: list[ToolCheckResult] = []
            no_supported = False
            if request.profile != ScanProfile.DISCOVER:
                def _within_budget() -> bool:
                    return not cancel_ev.is_set() and (time.monotonic() - target_t0) < target_budget

                if asset_type == "ssh_server" and request.profile in (ScanProfile.SSH, ScanProfile.STANDARD, ScanProfile.FULL):
                    if _within_budget():
                        limiter.acquire(cancel_ev)
                        checks.append(
                            run_ssh_audit_check(
                                asset.target, target_port, tools, raw_dir, prefix,
                                timeout=check_timeout, max_output_bytes=request.max_output_bytes, cancel_event=cancel_ev,
                            )
                        )
                    if request.profile in (ScanProfile.SSH, ScanProfile.FULL) and _within_budget():
                        limiter.acquire(cancel_ev)
                        checks.append(
                            run_pqcscan_check(
                                asset.target, target_port, tools, raw_dir, prefix,
                                mode="ssh", timeout=check_timeout, max_output_bytes=request.max_output_bytes, cancel_event=cancel_ev,
                            )
                        )
                    if _within_budget():
                        limiter.acquire(cancel_ev)
                        checks.append(
                            run_nmap_check(
                                asset.target, target_port, tools, raw_dir, prefix,
                                timeout=check_timeout, max_output_bytes=request.max_output_bytes, cancel_event=cancel_ev,
                            )
                        )
                elif asset_type in ("tls_endpoint", "starttls_service", "database_tls", "rdp_service", "mq_tls") and request.profile in (ScanProfile.TLS, ScanProfile.STANDARD, ScanProfile.FULL):
                    if _within_budget():
                        limiter.acquire(cancel_ev)
                        checks.append(
                            run_sslscan_check(
                                asset.target, target_port, tools, raw_dir, prefix,
                                timeout=check_timeout, max_output_bytes=request.max_output_bytes, cancel_event=cancel_ev,
                            )
                        )
                    if _within_budget():
                        limiter.acquire(cancel_ev)
                        checks.append(
                            run_openssl_check(
                                asset.target, target_port, tools, raw_dir, prefix,
                                timeout=check_timeout, max_output_bytes=request.max_output_bytes, cancel_event=cancel_ev,
                            )
                        )
                    if _within_budget():
                        limiter.acquire(cancel_ev)
                        checks.append(
                            run_nmap_check(
                                asset.target, target_port, tools, raw_dir, prefix,
                                timeout=check_timeout, max_output_bytes=request.max_output_bytes, cancel_event=cancel_ev,
                            )
                        )
                    if request.profile in (ScanProfile.TLS, ScanProfile.FULL) and _within_budget():
                        limiter.acquire(cancel_ev)
                        checks.append(
                            run_testssl_check(
                                asset.target, target_port, tools, raw_dir, prefix,
                                timeout=check_timeout, max_output_bytes=request.max_output_bytes, cancel_event=cancel_ev,
                            )
                        )
                    if request.profile in (ScanProfile.TLS, ScanProfile.FULL) and _within_budget():
                        limiter.acquire(cancel_ev)
                        checks.append(
                            run_pqcscan_check(
                                asset.target, target_port, tools, raw_dir, prefix,
                                mode="tls", timeout=check_timeout, max_output_bytes=request.max_output_bytes, cancel_event=cancel_ev,
                            )
                        )
                else:
                    no_supported = True

            if asset.artifact_path and not cancel_ev.is_set():
                checks.append(
                    run_cbomkit_theia_check(
                        asset.artifact_path, tools, raw_dir, prefix,
                        timeout=check_timeout, max_output_bytes=request.max_output_bytes, cancel_event=cancel_ev,
                    )
                )

            if cancel_ev.is_set():
                was_cancelled = True

            coverage.attempted_checks += len(checks)
            coverage.completed_checks += sum(1 for c in checks if c.status == CheckStatus.OK)
            coverage.timed_out_checks += sum(1 for c in checks if c.status == CheckStatus.TIMEOUT)
            coverage.unsupported_checks += sum(1 for c in checks if c.status == CheckStatus.UNSUPPORTED)
            any_ok = any(c.status == CheckStatus.OK for c in checks) or request.profile == ScanProfile.DISCOVER or no_supported
            if any_ok:
                coverage.scanned_assets += 1
            else:
                coverage.failed_assets += 1
            _log_json("target_completed", target_id=asset.source_asset_id or f"{asset.target}:{target_port}", asset_type=asset_type, checks=len(checks), ok=any_ok)

            for c in checks:
                if not c.tool_version:
                    tcap = tools.get(c.tool)
                    c.tool_version = tcap.version if (tcap and tcap.version) else None

            has_crypto = any(
                c.status == CheckStatus.OK and c.tool in ("sslscan", "openssl", "testssl.sh", "ssh-audit", "pqcscan", "cbomkit-theia")
                for c in checks
            )
            if not has_crypto:
                coverage.assets_without_crypto_services += 1

            from .fingerprint import build_infrastructure_profile
            from .protocol_matrix import get_protocol_matrix, verify_service_protocol

            proto_matrix = get_protocol_matrix(cfg.protocol_collector_matrix_overrides)
            nmap_svcs = {}
            for c in checks:
                if c.tool == "nmap" and c.status == CheckStatus.OK:
                    for s in (c.parsed or {}).get("services") or []:
                        if s.get("port"):
                            nmap_svcs[int(s["port"])] = str(s.get("name") or "")
            ssh_banner = next(
                (str((c.parsed or {}).get("banner") or "") for c in checks if c.tool == "ssh-audit" and c.status == CheckStatus.OK),
                "",
            )
            tls_ok = any(
                c.tool in ("sslscan", "openssl", "testssl.sh") and c.status == CheckStatus.OK
                for c in checks
            )
            service_records = []
            for p in open_ports:
                is_primary = p == target_port
                svc_rec = verify_service_protocol(
                    p,
                    banner=ssh_banner if is_primary else "",
                    tls_handshake_verified=(tls_ok and is_primary and asset_type in ("tls_endpoint", "mq_tls")),
                    nmap_service_name=nmap_svcs.get(p, ""),
                    crypto_evidence_observed=(has_crypto and is_primary),
                    matrix=proto_matrix,
                )
                if is_primary:
                    svc_rec.collectors_executed = [c.tool for c in checks if c.status == CheckStatus.OK]
                service_records.append(svc_rec)

            infra_profile = build_infrastructure_profile(
                input_target=asset.target,
                resolved_ips=resolved_ips,
                resolved_name=resolved,
                open_ports=open_ports,
                checks=checks,
                deployment_model=dep_model,
                cloud_provider=cloud_prov,
                port_protocol_map=cfg.port_protocol_map,
            )

            evidences.append(
                AssetEvidence(
                    input_target=asset.target,
                    source_asset_id=asset.source_asset_id,
                    zone_scoped_asset_id=zone_asset_id,
                    organization_id=asset.organization_id,
                    network_zone=net_zone,
                    deployment_model=dep_model,
                    cloud_provider=cloud_prov,
                    sni=asset.sni,
                    port=target_port,
                    live=True,
                    host_reachability=HostReachabilityState.LIVE,
                    service_availability="available" if has_crypto else "no_crypto_service",
                    has_crypto_services=has_crypto,
                    resolved_ips=resolved_ips,
                    liveness=liveness_probes,
                    resolved_name=resolved,
                    asset_type=asset_type,
                    asset_type_confidence=confidence,
                    asset_type_evidence=type_evidence,
                    open_ports=open_ports,
                    services=service_records,
                    infrastructure_profile=infra_profile,
                    checks=checks,
                    status="no_supported_check" if no_supported else ("scanned" if any_ok else "no_crypto_captured"),
                )
            )
            if was_cancelled:
                break
    finally:
        _clear_cancel_event(job_id)

    cbom_doc = sanitize_json(build_cyclonedx_cbom(job_id, evidences, tools, request=request))
    cbom_schema_errors = validate_cbom_17(cbom_doc)
    cbom_valid = len(cbom_schema_errors) == 0
    observations_list = sanitize_json([o.model_dump() for o in build_observations(job_id, evidences, tools)])
    coverage_doc = coverage.model_dump()
    loc_dump = request.location.model_dump() if request.location else None
    evidence_doc = sanitize_json({
        "schema_version": SCHEMA_VERSION,
        "agent_version": __version__,
        "job_id": job_id,
        "authorisation_ref": request.authorisation_ref,
        "client_id": request.client_id,
        "engagement_id": request.engagement_id,
        "location": loc_dump,
        "started_at": started_at,
        "completed_at": utc_now(),
        "tools": {k: v.model_dump() for k, v in tools.items()},
        "coverage": coverage_doc,
        "assets": [e.model_dump() for e in evidences],
    })

    cbom_path = cbom_dir / "run.cdx.json"
    observations_path = context_dir / "observations.json"
    coverage_path = context_dir / "coverage.json"
    evidence_path = raw_dir / "evidence.json"
    log_path = logs_dir / "redacted-run.log"
    manifest_path = bundle_dir / "manifest.json"
    checksums_path = bundle_dir / "checksums.sha256"

    redacted_log = PRIVATE_KEY_RE.sub("[REDACTED_PRIVATE_KEY_HEADER]", "\n".join(run_log_lines) + "\n")
    for pat, repl in SECRET_PATTERNS:
        redacted_log = pat.sub(repl, redacted_log)
    log_bytes = redacted_log.encode("utf-8")
    log_path.write_bytes(log_bytes)

    checksums: dict[str, str] = {
        "context/observations.json": _atomic_write_json(observations_path, observations_list),
        "context/coverage.json": _atomic_write_json(coverage_path, coverage_doc),
        "evidence/evidence.json": _atomic_write_json(evidence_path, evidence_doc),
        "logs/redacted-run.log": sha256_bytes(log_bytes),
    }

    if cbom_valid:
        checksums["cbom/run.cdx.json"] = _atomic_write_json(cbom_path, cbom_doc)
        # Also write per-target CBOMs for live endpoints
        for ev in evidences:
            if not ev.live:
                continue
            safe_slug = re.sub(r"[^A-Za-z0-9._-]+", "_", f"{ev.input_target}_{ev.port}")
            per_cbom = sanitize_json(build_cyclonedx_cbom(job_id, [ev], tools, request=request))
            if not validate_cbom_17(per_cbom):
                checksums[f"cbom/{safe_slug}.cdx.json"] = _atomic_write_json(cbom_dir / f"{safe_slug}.cdx.json", per_cbom)
    else:
        quarantine_dir = bundle_dir / "quarantine"
        checksums["quarantine/cbom-invalid.json"] = _atomic_write_json(quarantine_dir / "cbom-invalid.json", cbom_doc)
        checksums["quarantine/diagnostics.json"] = _atomic_write_json(quarantine_dir / "diagnostics.json", {"errors": cbom_schema_errors})

    for raw_file in sorted(raw_dir.glob("*")):
        if raw_file.is_file() and raw_file.name != "evidence.json":
            checksums[f"evidence/{raw_file.name}"] = sha256_bytes(raw_file.read_bytes())

    if was_cancelled:
        final_status = JobStatus.CANCELLED
    elif request.dry_run:
        final_status = JobStatus.SUCCEEDED
    elif coverage.failed_assets > 0 and coverage.scanned_assets > 0:
        final_status = JobStatus.PARTIAL
    elif coverage.failed_assets > 0 and coverage.scanned_assets == 0:
        final_status = JobStatus.FAILED
    else:
        final_status = JobStatus.SUCCEEDED

    profile_spec = PROFILE_DEFINITIONS[request.profile]
    manifest: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "agent_version": __version__,
        "cbom_spec_version": "1.7",
        "cbom_schema_valid": cbom_valid,
        "cbom_quarantined": not cbom_valid,
        "cbom_schema_errors": cbom_schema_errors[:20],
        "observations_count": len(observations_list),
        "job_id": job_id,
        "status": final_status.value,
        "profile": request.profile.value,
        "expected_coverage_statement": profile_spec.expected_coverage_statement,
        "dry_run": request.dry_run,
        "authorisation_ref": request.authorisation_ref,
        "client_id": request.client_id,
        "engagement_id": request.engagement_id,
        "location": loc_dump,
        "created_at": utc_now(),
        "sink": request.sink.value,
        "tools": {
            name: {
                "status": cap.status,
                "version": cap.version,
                "path": cap.path,
                "upstream": TOOL_UPSTREAM_URLS.get(name, ""),
            }
            for name, cap in tools.items()
        },
        "coverage": coverage_doc,
        "files": sorted(checksums.keys()),
    }
    checksums["manifest.json"] = _atomic_write_json(manifest_path, manifest)
    checksum_lines = [f"{digest}  {name}" for name, digest in sorted(checksums.items())]
    checksums_bytes = ("\n".join(checksum_lines) + "\n").encode("utf-8")
    checksums_path.write_bytes(checksums_bytes)
    bundle_hash = sha256_bytes(checksums_bytes)

    zip_path: Path | None = None
    if cfg.file_sink.zip_bundle:
        zip_path = _zip_bundle_dir(bundle_dir)

    delivery_status = "quarantined_invalid_cbom" if not cbom_valid else "written_to_file"
    delivery_error: str | None = None
    if cbom_valid and not was_cancelled and not request.dry_run and request.sink in (OutputSink.API, OutputSink.BOTH):
        resolved_token = _resolve_sink_secret(
            request.sink_token, cfg.api_sink.token_env, cfg.api_sink.token_file
        )
        dl_dir = Path(cfg.api_sink.dead_letter_dir) if cfg.api_sink.dead_letter_dir else (out_root / "dead-letter")
        delivery_status, delivery_error = _deliver_api(
            job_id,
            request.sink_url,
            resolved_token,
            {"manifest": manifest, "cbom": cbom_doc, "observations": observations_list, "coverage": coverage_doc, "evidence": evidence_doc},
            bundle_hash=bundle_hash,
            method=cfg.api_sink.method,
            max_retries=cfg.api_sink.max_retries,
            base_backoff=cfg.api_sink.base_backoff_seconds,
            dead_letter_dir=dl_dir,
        )
        manifest["delivery_status"] = delivery_status
        manifest["delivery_error"] = delivery_error
        manifest["bundle_hash"] = bundle_hash
        _atomic_write_json(manifest_path, manifest)

    _prune_old_bundles(out_root, cfg.file_sink.retention_days)

    summary = {
        "coverage": coverage_doc,
        "cbom_components": len(cbom_doc.get("components") or []),
        "bundle_dir": str(bundle_dir),
        "bundle_hash": bundle_hash,
        "zip_path": str(zip_path) if zip_path else None,
        "delivery_status": delivery_status,
        "delivery_error": delivery_error,
    }
    store.update(
        job_id,
        status=final_status.value,
        completed_at=utc_now(),
        live_assets=coverage.live_assets,
        scanned_assets=coverage.scanned_assets,
        failed_assets=coverage.failed_assets,
        delivery_status=delivery_status,
        delivery_error=delivery_error,
        cbom_path=str(cbom_path),
        evidence_path=str(evidence_path),
        summary_json=json.dumps(summary),
    )
    rec = store.get(job_id)
    assert rec is not None
    return rec
