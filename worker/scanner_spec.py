"""Zeno Quantum Clarity — Enterprise Scanner Spec v2.0 Core Modules.

Provides:
- Startup external tool detection & capability matrix (sslscan, openssl, nmap, ssh-audit, testssl.sh, pqcscan, cbom-lens)
- Declarative scan selection matrix (asset_type -> ordered checks)
- Strict target validation (blocks option injection / invalid hosts)
- Outbound secret & private-key redaction / quarantine guard
- Typed observations builder (advertised / negotiated / present_in_certificate)
- CycloneDX 1.7 CBOM generator
- Atomic stage-by-stage RunBundle writer (01-accepted.json .. 09-delivery.json, events.ndjson, manifest.json, checksums.sha256)
- Offline disk spool & idempotent replay queue
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "2.0"

TARGET_SAFE_RE = re.compile(r"^(?!-)[A-Za-z0-9._:/\[\]-]{1,253}$")
PRIVATE_KEY_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----", re.IGNORECASE)
SECRET_PATTERNS = [
    (re.compile(r"(?i)(authorization\s*[:=]\s*bearer\s+)[A-Za-z0-9._\-]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(password|passwd|secret|token|api_key|preshared_key)\s*[:=]\s*['\"]?[^\s'\",}]+"), r"\1=[REDACTED]"),
]

# Declarative Scan Selection Matrix (asset_type -> ordered checks)
SCAN_MATRIX: dict[str, list[dict[str, Any]]] = {
    "tls_endpoint": [
        {"check": "tls_cipher_and_cert", "tool": "sslscan", "required": True},
        {"check": "openssl_negotiation", "tool": "openssl", "required": False},
        {"check": "nmap_ssl_scripts", "tool": "nmap", "required": False},
        {"check": "testssl_deep", "tool": "testssl.sh", "required": False},
        {"check": "pqc_tls_probe", "tool": "pqcscan", "required": False},
    ],
    # STARTTLS ports are probed with openssl s_client -starttls (one handshake per TLS version), not sslscan.
    "starttls_service": [
        {"check": "openssl_starttls", "tool": "openssl", "required": True},
        {"check": "testssl_starttls", "tool": "testssl.sh", "required": False},
    ],
    "database_tls": [
        {"check": "openssl_db_starttls", "tool": "openssl", "required": True},
    ],
    # SQL Server: TDS PRELOGIN and TLS wrapped in TDS, read by the worker itself.
    "mssql_service": [
        {"check": "tds_prelogin_tls", "tool": "built-in", "required": True},
    ],
    "ssh_server": [
        {"check": "ssh_kexinit_algorithms", "tool": "built-in", "required": True},
        {"check": "ssh_audit_kex_hostkey", "tool": "ssh-audit", "required": False},
        {"check": "pqc_ssh_probe", "tool": "pqcscan", "required": False},
        {"check": "nmap_ssh_algos", "tool": "nmap", "required": False},
    ],
    "rdp_service": [
        {"check": "rdp_tls_probe", "tool": "sslscan", "required": True},
        {"check": "nmap_rdp_enum", "tool": "nmap", "required": False},
    ],
    "http_plain": [],
    "unknown_service": [
        {"check": "hidden_tls_probe", "tool": "sslscan", "required": True},
    ],
}

PORT_TO_SERVICE_TYPE: dict[int, str] = {
    443: "tls_endpoint",
    8443: "tls_endpoint",
    9443: "tls_endpoint",
    4443: "tls_endpoint",
    6443: "tls_endpoint",
    10443: "tls_endpoint",
    636: "tls_endpoint",
    9093: "tls_endpoint",
    5671: "tls_endpoint",
    8883: "tls_endpoint",
    25: "starttls_service",
    587: "starttls_service",
    110: "starttls_service",
    143: "starttls_service",
    21: "starttls_service",
    389: "starttls_service",
    465: "tls_endpoint",
    993: "tls_endpoint",
    995: "tls_endpoint",
    5432: "database_tls",
    3306: "database_tls",
    1433: "mssql_service",
    22: "ssh_server",
    2222: "ssh_server",
    3389: "rdp_service",
    80: "http_plain",
    8080: "http_plain",
}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def idempotency_key(job_id: str, endpoint: str, payload: Any) -> str:
    raw = json.dumps({"job_id": job_id, "endpoint": endpoint, "payload": payload}, sort_keys=True, default=str).encode("utf-8")
    return sha256_bytes(raw)


def validate_target_string(target: str) -> str:
    t = str(target or "").strip()
    if not t or t.startswith("-") or not TARGET_SAFE_RE.match(t):
        raise ValueError(f"Unsafe or invalid target rejected: {target!r}")
    if ".." in t or ";" in t or "|" in t or "&" in t or "$" in t or "`" in t:
        raise ValueError(f"Disallowed characters in target: {target!r}")
    return t


def redact_text(text: str) -> tuple[str, bool]:
    """Redact secrets/tokens and detect private-key material."""
    has_private_key = bool(PRIVATE_KEY_RE.search(text or ""))
    out = text or ""
    if has_private_key:
        out = PRIVATE_KEY_RE.sub("[REDACTED_PRIVATE_KEY_HEADER]", out)
    for pattern, repl in SECRET_PATTERNS:
        out = pattern.sub(repl, out)
    return out, has_private_key


def sanitize_payload(obj: Any) -> tuple[Any, bool]:
    raw = json.dumps(obj, default=str)
    redacted, hit_key = redact_text(raw)
    return json.loads(redacted), hit_key


_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
_VERSION_RE = re.compile(r"\d+\.\d+")


def _probe_tool_version(binary: str, args: list[str]) -> str | None:
    path = shutil.which(binary)
    if not path:
        return None
    try:
        proc = subprocess.run([path, *args], capture_output=True, text=True, errors="replace", timeout=8)
        out = _ANSI_ESCAPE_RE.sub("", proc.stdout or proc.stderr or "")
        lines = [ln.strip(" \t#") for ln in out.splitlines() if ln.strip(" \t#")]
        # Banners (testssl.sh, ssh-audit) start with decoration: take the first line that names a version.
        first_line = next((ln for ln in lines if _VERSION_RE.search(ln)), lines[0] if lines else "installed")
        return " ".join(first_line.split())[:120]
    except Exception:
        return "installed"


# Tools worker.py actually runs during a scan. The others may be installed (and are reported),
# but no check is executed with them, so the scan plan must not say they were queued.
WORKER_EXECUTED_TOOLS = {"sslscan", "openssl"}
WORKER_FALLBACK_TOOLS = {"ssh-audit"}  # only when the built-in SSH KEXINIT read fails


def detect_tools() -> dict[str, dict[str, Any]]:
    specs = [
        ("sslscan", ["--version"]),
        ("openssl", ["version"]),
        ("nmap", ["--version"]),
        ("ssh-audit", ["--version"]),
        ("testssl.sh", ["--version"]),
        ("pqcscan", ["--version"]),
        ("cbom-lens", ["version"]),
    ]
    tools: dict[str, dict[str, Any]] = {}
    for name, args in specs:
        ver = _probe_tool_version(name, args)
        tools[name] = {
            "available": ver is not None,
            "status": "available" if ver is not None else "unsupported",
            "version": ver,
            "path": shutil.which(name),
            "used_by_worker": "yes" if name in WORKER_EXECUTED_TOOLS else ("fallback" if name in WORKER_FALLBACK_TOOLS else "no"),
        }
    return tools


def classify_port_service(port: int) -> str:
    return PORT_TO_SERVICE_TYPE.get(port, "unknown_service")


def plan_checks_for_port(port: int, tools: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    svc_type = classify_port_service(port)
    planned = []
    for row in SCAN_MATRIX.get(svc_type, []):
        tool_name = row["tool"]
        avail = tool_name == "built-in" or bool(tools.get(tool_name, {}).get("available"))
        if not avail:
            status = "unsupported"
        elif tool_name == "built-in" or tool_name in WORKER_EXECUTED_TOOLS:
            status = "queued"
        elif tool_name in WORKER_FALLBACK_TOOLS:
            status = "fallback_only"
        else:
            status = "not_run"  # installed, but this worker has no check that runs it
        planned.append({
            "service_type": svc_type,
            "check": row["check"],
            "tool": tool_name,
            "tool_version": tools.get(tool_name, {}).get("version"),
            "status": status,
        })
    return planned


def distinct_certificates(certs: list[dict[str, Any]] | None) -> list[dict[str, Any]]:
    """sslscan reports each certificate twice (type="full" and type="short"); keep one copy per certificate."""
    certs = list(certs or [])
    full = [c for c in certs if str(c.get("type") or "").lower() != "short"]
    return full or certs


def tls_port_views(entry: dict[str, Any], fallback_port: int) -> list[dict[str, Any]]:
    """One view per TLS port: {port, ciphers, groups, certificates}. Uses the worker's per-port evidence, so each
    port keeps its own crypto; results without per_port (an explicit single-port scan) give one view at fallback_port."""
    per_port = entry.get("per_port") if isinstance(entry.get("per_port"), dict) else {}
    views: list[dict[str, Any]] = []
    for p, pp in sorted(per_port.items(), key=lambda kv: int(kv[0]) if str(kv[0]).isdigit() else 0):
        if not str(p).isdigit() or not isinstance(pp, dict):
            continue
        if pp.get("ciphers") or pp.get("groups") or pp.get("certificates") or any(x.get("enabled") for x in pp.get("protocols") or []):
            views.append({"port": int(p), "ciphers": pp.get("ciphers") or [], "groups": pp.get("groups") or [],
                          "certificates": pp.get("certificates") or []})
    if views:
        return views
    if entry.get("ciphers") or entry.get("groups") or entry.get("certificates"):
        return [{"port": int(fallback_port), "ciphers": entry.get("ciphers") or [], "groups": entry.get("groups") or [],
                 "certificates": entry.get("certificates") or []}]
    return []


def _subnet_hosts(parsed: dict[str, Any]) -> list[dict[str, Any]]:
    return [h for h in parsed.get("discovered_hosts") or []
            if isinstance(h, dict) and str(h.get("host") or h.get("ip") or "") and "/" not in str(h.get("host") or h.get("ip"))]


def _key_alg_name(raw: Any) -> str:
    name = str(raw or "").strip()
    low = name.lower()
    if low in ("rsaencryption", "rsassapss", "rsa"):
        return "RSA"
    if low in ("id-ecpublickey", "ec", "ecc", "ecdsa"):
        return "EC"
    if low in ("dsaencryption", "dsa"):
        return "DSA"
    return name


def _cipher_primitive(name: str) -> str:
    low = name.lower()
    if "gcm" in low or "chacha20" in low or "ccm" in low:
        return "ae"
    if "rc4" in low or "arcfour" in low:
        return "stream-cipher"
    return "block-cipher"


_CONFIG_LIMITATION = "Read from configuration over a read-only login: shows what is configured, not what a client negotiated."


def crypto_records(parsed: dict[str, Any]) -> list[dict[str, Any]]:
    """Algorithms and keys found by the asset-type checks (JWKS, DNSSEC, IKE, SQL Server) and by the read-only
    logins (Linux, Windows, network device), as flat records for the observations and the CBOM."""
    from urllib.parse import urlparse

    host = str((parsed.get("target") or {}).get("host") or "")
    if not host or "/" in host:
        return []
    recs: list[dict[str, Any]] = []

    def add(port: Any, protocol: str, function: str, algorithm: Any, primitive: str, claim: str, locator: str, tool: str,
            params: dict[str, Any] | None = None, key_size: Any = None, limitation: str | None = None) -> None:
        algorithm = str(algorithm or "").strip()
        if not algorithm:
            return
        recs.append({"address": host, "port": int(port or 0), "protocol": protocol, "function": function, "algorithm": algorithm,
                     "primitive": primitive, "claim_type": claim, "locator": locator, "tool": tool,
                     "params": {k: v for k, v in (params or {}).items() if v is not None},
                     "key_size": int(key_size) if str(key_size or "").isdigit() else None, "limitation": limitation})

    def vpn_records(vpn: dict[str, Any], port: Any, protocol: str, tool: str) -> None:
        for name in vpn.get("encryption") or []:
            add(port, protocol, "ike_encryption", name, _cipher_primitive(name), "configured", f"vpn:encr:{name}", tool, limitation=_CONFIG_LIMITATION)
        for name in vpn.get("integrity") or []:
            add(port, protocol, "ike_integrity", name, "mac", "configured", f"vpn:integ:{name}", tool, limitation=_CONFIG_LIMITATION)
        for g, name in zip(vpn.get("dh_groups") or [], vpn.get("dh_names") or [f"DH group {g}" for g in vpn.get("dh_groups") or []]):
            add(port, protocol, "ike_key_exchange", name, "key-agree", "configured", f"vpn:dh:{g}", tool, {"dh_group": g}, limitation=_CONFIG_LIMITATION)

    for it in (parsed.get("type_checks") or {}).get("items") or []:
        if it.get("check") == "jwks":
            src = str(it.get("source") or "")
            u = urlparse(src)
            jport = u.port or (80 if u.scheme == "http" else 443)
            for k in it.get("keys") or []:
                kty = str(k.get("kty") or "")
                alg = k.get("alg") or kty
                prim = "mac" if kty.lower() == "oct" or str(alg).upper().startswith("HS") else "signature"
                add(jport, "https", "jwt_signing_key", alg, prim, "published", f"jwks:{k.get('kid') or alg}", "jwks",
                    {"kty": kty or None, "key_bits": k.get("bits"), "curve": k.get("curve"), "kid": k.get("kid"),
                     "quantum_vulnerable": k.get("quantum_vulnerable"), "source": src}, key_size=k.get("bits"),
                    limitation="Public signing key published by the endpoint; does not show where the private key is kept.")
        elif it.get("check") == "dnssec" and it.get("keys"):
            zone = str(it.get("zone") or "")
            for k in it["keys"]:
                add(53, "dns", "dnssec_signing_key", k.get("algorithm"), "signature", "published", f"dnssec:{zone}:{k.get('role')}",
                    "dnskey-query", {"zone": zone, "role": k.get("role"), "key_bits": k.get("bits"),
                                     "quantum_vulnerable": k.get("quantum_vulnerable")}, key_size=k.get("bits"))

    ike = parsed.get("ike_probe") if isinstance(parsed.get("ike_probe"), dict) else {}
    if ike.get("status") == "answered":
        pref = ike.get("preferred") or {}
        enc = pref.get("encryption")
        if enc:
            add(500, "ike", "ike_encryption", enc, _cipher_primitive(enc), "negotiated", f"ike:encr:{enc}", "ike-probe")
        if pref.get("prf"):
            add(500, "ike", "ike_prf", f"PRF-HMAC-{pref['prf']}", "kdf", "negotiated", f"ike:prf:{pref['prf']}", "ike-probe")
        if pref.get("integrity"):
            add(500, "ike", "ike_integrity", f"HMAC-{pref['integrity']}", "mac", "negotiated", f"ike:integ:{pref['integrity']}", "ike-probe")
        if pref.get("dh"):
            add(500, "ike", "ike_key_exchange", pref.get("dh_name") or f"DH group {pref['dh']}", "key-agree", "negotiated",
                f"ike:dh:{pref['dh']}", "ike-probe", {"dh_group": pref.get("dh")})
        if ike.get("pqc"):
            add(500, "ike", "ike_key_exchange", ike.get("pqc_kem") or "ML-KEM", "kem", "negotiated", "ike:addke", "ike-probe",
                {"hybrid_pqc": True, "rfc": "9370"})
        for label in ike.get("accepted_weak") or []:
            m = re.match(r"DH group (\d+) \(([^)]+)\)", label)
            if m:
                add(500, "ike", "ike_key_exchange", m.group(2), "key-agree", "accepted", f"ike:weak:dh:{m.group(1)}", "ike-probe",
                    {"dh_group": int(m.group(1)), "weak": True})
            elif label in ("3DES", "DES"):
                add(500, "ike", "ike_encryption", label, "block-cipher", "accepted", f"ike:weak:{label}", "ike-probe", {"weak": True})
            elif label.endswith("integrity / PRF"):
                h = label.split()[0]
                add(500, "ike", "ike_integrity", f"HMAC-{h}", "mac", "accepted", f"ike:weak:{h}", "ike-probe", {"weak": True})

    for m in parsed.get("mssql_probe") or []:
        if not isinstance(m, dict) or m.get("status") != "answered":
            continue
        mport = m.get("port") or 1433
        if m.get("cipher"):
            add(mport, "tds", "cipher", m["cipher"], _cipher_primitive(m["cipher"]), "negotiated", f"tds:cipher:{m['cipher']}",
                "tds-probe", {"tls_versions": m.get("tls_versions_accepted"), "encryption": m.get("encryption")})
        cert = m.get("certificate") or {}
        if cert.get("key_algorithm"):
            add(mport, "tds", "certificate_public_key", _key_alg_name(cert["key_algorithm"]), "signature", "present_in_certificate",
                "tds:certificate.public_key", "tds-probe", {"key_bits": cert.get("bits"), "subject": cert.get("subject")}, key_size=cert.get("bits"))
        if cert.get("signature"):
            add(mport, "tds", "certificate_signature", cert["signature"], "signature", "present_in_certificate",
                "tds:certificate.signature", "tds-probe", {"issuer": cert.get("issuer"), "not_valid_after": cert.get("not_after")})

    inv = parsed.get("host_inventory") if isinstance(parsed.get("host_inventory"), dict) else {}
    if inv.get("status") == "ok":
        lport = inv.get("port") or 22
        tool = "windows-inventory" if inv.get("platform") == "windows" else "ssh-inventory"
        for k in inv.get("host_keys") or []:
            add(lport, "host-config", "ssh_host_key", k.get("type"), "signature", "configured", f"hostkey:{k.get('fingerprint')}", tool,
                {"key_bits": k.get("bits")}, key_size=k.get("bits"), limitation=_CONFIG_LIMITATION)
        for c in inv.get("certificates") or []:
            path = c.get("path") or c.get("thumbprint") or "certificate"
            add(lport, "host-config", "certificate_public_key", _key_alg_name(c.get("key_algorithm")), "signature", "present_in_certificate",
                f"file:{path}", tool, {"key_bits": c.get("bits"), "not_valid_after": c.get("not_after")}, key_size=c.get("bits"),
                limitation=_CONFIG_LIMITATION)
            if c.get("signature"):
                add(lport, "host-config", "certificate_signature", c["signature"], "signature", "present_in_certificate",
                    f"file:{path}:signature", tool, limitation=_CONFIG_LIMITATION)
        for name in inv.get("cipher_suites") or []:
            add(lport, "host-config", "cipher", name, _cipher_primitive(name), "configured", f"schannel:cipher:{name}", tool,
                limitation=_CONFIG_LIMITATION)
        for name in inv.get("curves") or []:
            prim = "kem" if "mlkem" in name.lower().replace("-", "") else "key-agree"
            add(lport, "host-config", "key_exchange", name, prim, "configured", f"schannel:curve:{name}", tool, limitation=_CONFIG_LIMITATION)
        if isinstance(inv.get("vpn"), dict):
            vpn_records(inv["vpn"], lport, "host-config", tool)

    dev = parsed.get("device_inventory") if isinstance(parsed.get("device_inventory"), dict) else {}
    if dev.get("status") == "ok":
        dport = dev.get("port") or 22
        if isinstance(dev.get("vpn"), dict):
            vpn_records(dev["vpn"], dport, "device-config", "device-inventory")
        for name in (dev.get("snmp") or {}).get("v3_weak") or []:
            add(dport, "device-config", "snmp_security", name, "block-cipher" if "DES" in name else "mac", "configured",
                f"snmp:v3:{name}", "device-inventory", {"weak": True}, limitation=_CONFIG_LIMITATION)
    return recs


def build_observations(scan_id: str, parsed: dict[str, Any], tools: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    """Build typed Observation records per Scanner Spec v2.0. Each TLS port keeps its own evidence."""
    target = parsed.get("target") or {}
    host = target.get("host", "")
    port = int(target.get("port") or 0)
    ts = utc_now()
    sslscan_ver = (tools.get("sslscan") or {}).get("version") or "unknown"
    obs: list[dict[str, Any]] = []

    def add_obs(fn: str, claim_type: str, alg: str, params: dict[str, Any], locator: str, *, ep_port: int | None = None,
                protocol: str = "tls", tool: str = "sslscan", tool_version: str | None = None, ep_host: str | None = None,
                limitation: str | None = None) -> None:
        p = port if ep_port is None else ep_port
        h = host if ep_host is None else ep_host
        oid = sha256_bytes(f"{scan_id}:{h}:{p}:{protocol}:{fn}:{claim_type}:{alg}:{locator}".encode())[:16]
        obs.append({
            "observation_id": f"OBS-{oid}",
            "source_asset_id": parsed.get("actual_asset_name") or h,
            "endpoint": {"address": h, "port": p, "protocol": protocol},
            "function": fn,
            "claim_type": claim_type,
            "algorithm": alg,
            "parameters": params,
            "evidence": {
                "tool": tool,
                "version": sslscan_ver if tool_version is None else tool_version,
                "locator": locator,
                "source_timestamp": ts,
            },
            "limitations": limitation or f"Network {protocol.upper()} observation; does not establish backend or at-rest encryption.",
        })

    hosts = _subnet_hosts(parsed)
    sources = [(str(h.get("host") or h.get("ip")), h, int((h.get("tls_ports") or [0])[0] or 0)) for h in hosts] if hosts else \
        [(host, parsed, port if port > 0 else int((parsed.get("tls_ports") or [port])[0] or 0))]

    ssh_fields = (("kex", "ssh_key_exchange"), ("host_key", "ssh_host_key"), ("encryption", "ssh_cipher"), ("mac", "ssh_mac"))
    for src_host, entry, fallback in sources:
        for view in tls_port_views(entry, fallback):
            vp = view["port"]
            for g in view["groups"]:
                name = g.get("name")
                if name:
                    is_hybrid = any(k in name.upper() for k in ("MLKEM", "ML-KEM", "KYBER", "HYBRID"))
                    add_obs("key_exchange", "advertised", name, {"bits": g.get("bits"), "hybrid_pqc": is_hybrid},
                            f"group:{name}", ep_port=vp, ep_host=src_host)
            for c in view["ciphers"]:
                cname = c.get("cipher")
                if cname:
                    add_obs("cipher", "advertised", cname,
                            {"tls_version": c.get("sslversion"), "bits": c.get("bits"), "strength": c.get("strength")},
                            f"cipher:{c.get('sslversion')}:{cname}", ep_port=vp, ep_host=src_host)
            for cert in distinct_certificates(view["certificates"]):
                # parse_scan_xml emits public_key_algorithm / public_key_bits; older payloads used pk_algorithm / pk_bits.
                pk_alg = cert.get("public_key_algorithm") or cert.get("pk_algorithm")
                pk_bits = cert.get("public_key_bits") or cert.get("pk_bits")
                if pk_alg:
                    add_obs("certificate_public_key", "present_in_certificate", str(pk_alg),
                            {"key_bits": pk_bits, "subject": cert.get("subject")}, "certificate.public_key", ep_port=vp, ep_host=src_host)
                if cert.get("signature_algorithm"):
                    add_obs("certificate_signature", "present_in_certificate", str(cert.get("signature_algorithm")),
                            {"issuer": cert.get("issuer"), "not_valid_after": cert.get("not_valid_after")},
                            "certificate.signature", ep_port=vp, ep_host=src_host)

        # SSH algorithms the server offered in SSH_MSG_KEXINIT, per SSH port.
        for sport, algos in sorted((entry.get("ssh_algorithms") or {}).items()):
            if not isinstance(algos, dict):
                continue
            ssh_tool = str(algos.get("tool") or "ssh-kexinit")
            ssh_ver = (tools.get(ssh_tool) or {}).get("version") or "built-in"
            for field_name, fn in ssh_fields:
                for name in algos.get(field_name) or []:
                    if not name or str(name).lower() == "none":
                        continue
                    params = {"hybrid_pqc": any(k in str(name).lower() for k in ("mlkem", "sntrup", "kyber"))} if field_name == "kex" else {}
                    add_obs(fn, "advertised", str(name), params, f"ssh:{field_name}:{name}",
                            ep_port=int(sport), protocol="ssh", tool=ssh_tool, tool_version=ssh_ver, ep_host=src_host)

    for r in crypto_records(parsed):
        add_obs(r["function"], r["claim_type"], r["algorithm"], r["params"], r["locator"], ep_port=r["port"], protocol=r["protocol"],
                tool=r["tool"], tool_version="built-in", ep_host=r["address"], limitation=r.get("limitation"))

    return obs


def build_cbom_17(scan_id: str, parsed: dict[str, Any], *, tools: dict[str, dict[str, Any]] | None = None, scan_timestamp: str | None = None, network_id: str = "default") -> dict[str, Any]:
    """Generate a CycloneDX 1.7 CBOM JSON document from scan observations via canonical builder."""
    from cryptoinv_agent.cbom_builder import EndpointInput, build_canonical_cbom, utc_now_iso

    ts = scan_timestamp or utc_now_iso()
    target = parsed.get("target") or {}
    raw_host = str(target.get("host") or parsed.get("subnet") or "unknown")
    raw_port = int(target.get("port") or 0)
    discovered_hosts = parsed.get("discovered_hosts") or []

    tool_list: list[dict[str, str]] = []
    if tools:
        for tname, tinfo in tools.items():
            if tinfo.get("available"):
                tool_list.append({"name": tname, "version": str(tinfo.get("version") or "installed")})
    if not tool_list:
        tool_list.append({"name": "sslscan", "version": "2.1.5"})

    sslscan_ver = next((t["version"] for t in tool_list if t["name"] == "sslscan"), "unknown")

    endpoints: list[EndpointInput] = []
    if discovered_hosts:
        for h in discovered_hosts:
            ip = str(h.get("host") or h.get("ip") or "")
            if not ip or "/" in ip:
                continue
            tls_ports = [int(p.get("port") if isinstance(p, dict) else p) for p in h.get("tls_ports") or []]
            open_ports = h.get("open_ports") or []
            host_ssh = h.get("ssh_algorithms") or {}
            for sport, salgos in sorted(host_ssh.items()):
                endpoints.append(EndpointInput(address=ip, port=int(sport), protocol="ssh", hostname=h.get("hostname") or ip,
                                               ssh_algorithms=salgos if isinstance(salgos, dict) else {},
                                               tool_name=str((salgos or {}).get("tool") or "ssh-kexinit"), tool_version="built-in"))
            views = tls_port_views(h, tls_ports[0] if tls_ports else 0)
            for v in views:
                endpoints.append(EndpointInput(address=ip, port=v["port"], protocol="tls", hostname=h.get("hostname") or ip,
                                               ciphers=v["ciphers"], groups=v["groups"], certificates=v["certificates"],
                                               tool_name="sslscan", tool_version=sslscan_ver))
            seen = {v["port"] for v in views}
            for p in tls_ports:
                if p not in seen:
                    endpoints.append(EndpointInput(address=ip, port=p, protocol="tls", hostname=h.get("hostname") or ip,
                                                   tool_name="sslscan", tool_version=sslscan_ver))
            if not tls_ports and not host_ssh:
                port_num = int(open_ports[0]) if open_ports else 0
                endpoints.append(EndpointInput(address=ip, port=port_num, protocol="http" if port_num in (80, 8080) else "unknown",
                                               hostname=h.get("hostname") or ip, tool_name="sslscan", tool_version=sslscan_ver))
    elif "/" not in raw_host:
        ssh_by_port = {int(p): a for p, a in (parsed.get("ssh_algorithms") or {}).items() if isinstance(a, dict)}
        default_port = raw_port if raw_port > 0 and raw_port not in ssh_by_port else next(iter(parsed.get("tls_ports") or []), 443)
        views = tls_port_views(parsed, int(default_port))
        for v in views:
            endpoints.append(EndpointInput(address=raw_host, port=v["port"], protocol="tls", hostname=raw_host,
                                           ciphers=v["ciphers"], groups=v["groups"], certificates=v["certificates"],
                                           tool_name="sslscan", tool_version=sslscan_ver))
        if not views and not ssh_by_port:
            endpoints.append(EndpointInput(address=raw_host, port=int(default_port), protocol="tls", hostname=raw_host,
                                           tool_name="sslscan", tool_version=sslscan_ver))
        for sport, salgos in sorted(ssh_by_port.items()):
            endpoints.append(EndpointInput(address=raw_host, port=sport, protocol="ssh", hostname=raw_host, ssh_algorithms=salgos,
                                           tool_name=str(salgos.get("tool") or "ssh-kexinit"), tool_version="built-in"))

    # Algorithms and keys from the asset-type checks and logins, one CBOM service per address / port / protocol.
    grouped: dict[tuple[str, int, str], list[dict[str, Any]]] = {}
    for r in crypto_records(parsed):
        grouped.setdefault((r["address"], r["port"], r["protocol"]), []).append(r)
    for (addr, rport, proto), recs in sorted(grouped.items()):
        endpoints.append(EndpointInput(address=addr, port=rport, protocol=proto, hostname=addr, extra_algorithms=recs,
                                       tool_name=recs[0]["tool"], tool_version="built-in"))

    built = build_canonical_cbom(
        job_id=scan_id,
        target_scope=raw_host,
        endpoints=endpoints,
        tools=tool_list,
        scan_timestamp=ts,
        scanner_id="cryptoinv-agent",
        network_id=network_id,
    )
    return built.cbom


def atomic_write_json(path: Path, data: Any) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    sanitized, _ = sanitize_payload(data)
    raw = (json.dumps(sanitized, indent=2, default=str) + "\n").encode("utf-8")
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_bytes(raw)
    os.replace(tmp, path)
    return sha256_bytes(raw)


class RunBundle:
    """Manages stage-by-stage files, events.ndjson, CBOM, manifest, and SHA-256 checksums."""

    def __init__(self, base_dir: Path, job_id: str) -> None:
        self.job_id = job_id
        self.run_id = f"RUN-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{job_id}"
        self.root = base_dir / "runs" / self.run_id
        self.stages_dir = self.root / "stages"
        self.cbom_dir = self.root / "cbom"
        self.context_dir = self.root / "context"
        self.quarantine_dir = self.root / "quarantine"
        self.events_path = self.stages_dir / "events.ndjson"
        self.checksums: dict[str, str] = {}
        self.stages_dir.mkdir(parents=True, exist_ok=True)
        self.cbom_dir.mkdir(parents=True, exist_ok=True)
        self.context_dir.mkdir(parents=True, exist_ok=True)

    def emit_event(self, stage: str, event_type: str, status: str, details: dict[str, Any] | None = None) -> dict[str, Any]:
        ev = {
            "event_id": str(uuid.uuid4()),
            "schema_version": SCHEMA_VERSION,
            "job_id": self.job_id,
            "run_id": self.run_id,
            "stage": stage,
            "type": event_type,
            "timestamp": utc_now(),
            "status": status,
            "details": details or {},
        }
        sanitized, _ = sanitize_payload(ev)
        with self.events_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(sanitized, default=str) + "\n")
        return sanitized

    def write_stage(self, filename: str, stage_name: str, payload: dict[str, Any]) -> None:
        doc = {
            "schema_version": SCHEMA_VERSION,
            "job_id": self.job_id,
            "run_id": self.run_id,
            "stage": stage_name,
            "generated_at": utc_now(),
            **payload,
        }
        rel = f"stages/{filename}"
        self.checksums[rel] = atomic_write_json(self.stages_dir / filename, doc)

    def finalize(self, status: str, tools: dict[str, Any], coverage: dict[str, Any], observations: list[dict[str, Any]], cbom_doc: dict[str, Any] | None) -> dict[str, Any]:
        self.checksums["context/observations.json"] = atomic_write_json(self.context_dir / "observations.json", observations)
        self.checksums["context/coverage.json"] = atomic_write_json(self.context_dir / "coverage.json", coverage)
        if cbom_doc is not None:
            self.checksums["cbom/run.cdx.json"] = atomic_write_json(self.cbom_dir / "run.cdx.json", cbom_doc)

        if self.events_path.exists():
            self.checksums["stages/events.ndjson"] = sha256_bytes(self.events_path.read_bytes())

        manifest = {
            "schema_version": SCHEMA_VERSION,
            "job_id": self.job_id,
            "run_id": self.run_id,
            "status": status,
            "generated_at": utc_now(),
            "tools": tools,
            "coverage": coverage,
            "files": self.checksums,
        }
        self.checksums["manifest.json"] = atomic_write_json(self.root / "manifest.json", manifest)

        lines = [f"{digest}  {rel}" for rel, digest in sorted(self.checksums.items())]
        (self.root / "checksums.sha256").write_text("\n".join(lines) + "\n", encoding="utf-8")
        return manifest


def spool_request(spool_dir: Path, endpoint: str, payload: dict[str, Any], idem_key: str) -> Path:
    spool_dir.mkdir(parents=True, exist_ok=True)
    fname = f"{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%f')}-{idem_key[:12]}.json"
    out = spool_dir / fname
    atomic_write_json(out, {"endpoint": endpoint, "idempotency_key": idem_key, "payload": payload, "spooled_at": utc_now()})
    return out


def list_spooled_requests(spool_dir: Path) -> list[Path]:
    if not spool_dir.exists():
        return []
    return sorted(spool_dir.glob("*.json"))
