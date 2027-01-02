"""Self-contained Remote Python Worker Agent for ZENO / SSLScan Discovery.

Runs on a machine with Docker (sslscan-local:2.2.3), polls the Node.js + MySQL
API for queued scan jobs, executes Docker SSLScan, parses XML, evaluates
classical and post-quantum (PQC) cryptographic risks, and posts results back.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import ipaddress
import importlib.util
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

from cloud_check import scan_aws
from code_scan import list_folders, scan_folder
from db_check import DEFAULT_PORTS as DB_DEFAULT_PORTS, engine_of as db_engine_of, engines_for as db_engines_for, run_db_check
from scanner_spec import (
    SCHEMA_VERSION,
    RunBundle,
    build_cbom_17,
    build_observations,
    distinct_certificates,
    detect_tools,
    idempotency_key,
    list_spooled_requests,
    plan_checks_for_port,
    sanitize_payload,
    spool_request,
    validate_target_string,
)

WORKER_DIR = Path(__file__).resolve().parent
WORKSPACE = WORKER_DIR.parent
SCAN_DIR = WORKER_DIR / "scans"
SPOOL_DIR = SCAN_DIR / "spool"
LOG_FILE = SCAN_DIR / "worker.log"
IMAGE = os.environ.get("SSLSCAN_IMAGE", "sslscan-local:2.2.3")
CODE_ROOT = Path(os.environ.get("CODE_ROOT") or Path(__file__).resolve().parent / "code")
WEAK_CIPHER_STRENGTHS = ("null", "anonymous", "weak", "medium")


def log_worker(worker_id: str, event: str, message: str, payload: dict | None = None, level: str = "INFO") -> None:
    ts = now_iso()
    line = f"[{ts}] [{level}] [{worker_id}] [{event}] {message}"
    if payload is not None:
        try:
            line += f" | payload={json.dumps(payload, default=str)}"
        except Exception:
            pass
    stream = sys.stderr if level == "ERROR" else sys.stdout
    print(line, file=stream, flush=True)
    try:
        SCAN_DIR.mkdir(parents=True, exist_ok=True)
        with LOG_FILE.open("a", encoding="utf-8") as f:
            f.write(line + "\n")
    except Exception:
        pass


def load_env_file(env_path: Path) -> None:
    if not env_path.exists():
        return
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


load_env_file(WORKER_DIR / ".env")


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def api_request(
    base_url: str,
    path: str,
    token: str,
    *,
    method: str = "GET",
    payload: dict | None = None,
    timeout: int = 30,
    extra_headers: dict[str, str] | None = None,
) -> dict:
    clean_base = base_url.rstrip("/")
    clean_path = path[4:] if clean_base.endswith("/api") and path.startswith("/api/") else path
    url = f"{clean_base}{clean_path}"
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json",
        "User-Agent": "Zeno-Scanner-Worker/2.0",
        "X-Schema-Version": SCHEMA_VERSION,
    }
    if extra_headers:
        headers.update(extra_headers)
    if data is not None:
        headers["Content-Type"] = "application/json"

    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8")
            return json.loads(raw) if raw else {}
    except urllib.error.HTTPError as err:
        body = err.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"API {method} {path} failed ({err.code}): {body}") from err


# The server takes request bodies up to 15 MB. A bigger result (a large subnet with full
# certificate chains) is sent as 2 MB pieces of its JSON text to /api/worker/results/chunk;
# the server joins them, checks the sha256 and handles them like one /api/worker/results call.
RESULT_CHUNK_THRESHOLD = 8 * 1024 * 1024
RESULT_CHUNK_SIZE = 2 * 1024 * 1024


def deliver_results(base_url: str, token: str, payload: dict, idem: str, *, timeout: int = 60) -> dict:
    body = json.dumps(payload)
    if len(body) <= RESULT_CHUNK_THRESHOLD:
        return api_request(base_url, "/api/worker/results", token, method="POST", payload=payload,
                           timeout=timeout, extra_headers={"Idempotency-Key": idem})
    digest = hashlib.sha256(body.encode("utf-8")).hexdigest()
    pieces = [body[i:i + RESULT_CHUNK_SIZE] for i in range(0, len(body), RESULT_CHUNK_SIZE)]
    receipt: dict = {}
    for index, piece in enumerate(pieces):
        receipt = api_request(
            base_url,
            "/api/worker/results/chunk",
            token,
            method="POST",
            payload={
                "scan_id": payload.get("scan_id"),
                "worker_id": payload.get("worker_id"),
                "domain": "transport",
                "upload_id": idem,
                "chunk_index": index,
                "total_chunks": len(pieces),
                "sha256": digest,
                "data": piece,
            },
            timeout=timeout,
            extra_headers={"Idempotency-Key": f"{idem}:{index}"},
        )
    return receipt  # the last piece answers with the normal results receipt


def check_docker() -> tuple[bool, str | None]:
    local_bin = shutil.which("sslscan")
    cmd = [local_bin, "--version"] if local_bin else ["docker", "run", "--rm", "--pull=never", IMAGE, "--version"]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=10,
        )
        if proc.returncode == 0:
            # sslscan --version prints ANSI colour codes and tabs; send a clean single-line version.
            clean = re.sub(r"\x1b\[[0-9;]*m", "", proc.stdout or "")
            return True, " | ".join(ln.strip() for ln in clean.splitlines() if ln.strip())
        return False, None
    except Exception:
        return False, None


def _merge_full_and_short_certs(certs: list[dict]) -> list[dict]:
    """sslscan emits each certificate twice: type="full" (PEM, serial, key details) and type="short"
    (self-signed / expired flags, SANs). Merge each pair into one record so flags aren't lost and
    the certificate isn't counted twice."""
    full = [c for c in certs if str(c.get("type") or "").lower() == "full"]
    short = [c for c in certs if str(c.get("type") or "").lower() == "short"]
    if not full or not short:
        return certs
    if len(full) != len(short):
        # --show-certificates prints the whole chain as "full" records but only the leaf as "short".
        if len(short) != 1:
            return certs
        short = short + [{}] * (len(full) - 1)
    merged = []
    for f, s in zip(full, short):
        m = dict(f)
        for key, value in s.items():
            if key == "type":
                continue
            if key in ("self_signed", "expired", "not_yet_valid"):
                m[key] = bool(f.get(key)) or bool(value)
            elif key == "signature_algorithm" and value:
                m[key] = value  # short form is the clean OpenSSL name
            elif not m.get(key) and value:
                m[key] = value
        merged.append(m)
    others = [c for c in certs if str(c.get("type") or "").lower() not in ("full", "short")]
    return merged + others


def parse_scan_xml(xml_path: Path, scan_id: str) -> dict:
    raw = xml_path.read_text(encoding="utf-8", errors="replace").strip()
    if not raw:
        raise ValueError("SSLScan produced an empty XML report (target unreachable, filtered, or not speaking TLS).")
    if "<ssltest" in raw and "</document>" not in raw:
        if "</ssltest>" not in raw:
            raw += "\n </ssltest>"
        raw += "\n</document>"
    root = ET.fromstring(raw)
    test = root.find(".//ssltest")
    if test is None:
        err_node = root.find(".//error")
        if err_node is not None and (err_node.text or "").strip():
            raise ValueError(f"SSLScan error: {err_node.text.strip()}")
        raise ValueError("SSLScan XML does not contain an ssltest element (target may be unreachable).")

    protocols = [
        {"type": n.get("type"), "version": n.get("version"), "enabled": n.get("enabled") == "1"}
        for n in root.findall(".//protocol")
    ]
    ciphers = [
        {k: n.get(k) for k in ("status", "sslversion", "cipher", "bits", "strength", "curve", "dhebits")}
        for n in root.findall(".//cipher")
    ]
    groups = [
        {k: n.get(k) for k in ("sslversion", "name", "bits", "strength")}
        for n in root.findall(".//group")
    ]
    signatures = [
        {k: n.get(k) for k in ("sslversion", "name", "id")}
        for n in root.findall(".//connection-signature-algorithm")
    ]
    certificates = []
    for cert in root.findall(".//certificate"):
        pk = cert.find("pk")
        pem_blob = (cert.findtext("certificate-blob") or "").strip()
        alt_raw = (cert.findtext("altnames") or "").strip()
        sans_list = [
            s.replace("DNS:", "").replace("IP Address:", "").strip()
            for s in alt_raw.split(",")
            if s.strip()
        ] if alt_raw else []
        sig_raw = (cert.findtext("signature-algorithm") or "").strip()
        if sig_raw.lower().startswith("signature algorithm:"):
            sig_raw = sig_raw.split(":", 1)[1].strip()
        certificates.append({
            "type": cert.get("type"),
            "subject": (cert.findtext("subject") or "").strip(),
            "issuer": (cert.findtext("issuer") or "").strip(),
            "serial": (cert.findtext("serial") or "").strip() or None,
            "sans": sans_list,
            "pem": pem_blob or None,
            "signature_algorithm": sig_raw,
            "public_key_algorithm": pk.get("type") if pk is not None else None,
            "public_key_bits": int(pk.get("bits")) if pk is not None and (pk.get("bits") or "").isdigit() else None,
            "self_signed": (cert.findtext("self-signed") or "").strip().lower() == "true",
            "expired": (cert.findtext("expired") or "").strip().lower() == "true",
            "not_yet_valid": (cert.findtext("not-yet-valid") or "").strip().lower() == "true",
            "not_valid_before": cert.findtext("not-valid-before"),
            "not_valid_after": cert.findtext("not-valid-after"),
        })
    certificates = _merge_full_and_short_certs(certificates)
    # Position in the chain the server sent: 0 = the server's own (leaf) certificate.
    for pos, cert in enumerate(c for c in certificates if str(c.get("type") or "").lower() == "full"):
        cert["chain_position"] = pos

    hybrid_names = ("MLKEM", "KYBER", "BIKE", "HQC", "FRODO", "NTRU")
    for group in groups:
        name = group.get("name") or ""
        group["classification"] = "hybrid" if any(item in name.upper() for item in hybrid_names) else "classical"
        group["confidence"] = "high" if group.get("name") else "low"

    findings = []
    if any(item["enabled"] and item["version"] in ("2.0", "3.0", "1.0", "1.1") for item in protocols):
        findings.append({"severity": "high", "message": "Deprecated SSL/TLS protocol version is enabled."})
    # Heartbleed, renegotiation and compression results that sslscan reports in the same XML.
    weak: dict = {}
    hb = sorted({n.get("sslversion") or "?" for n in root.findall(".//heartbleed") if n.get("vulnerable") == "1"})
    if root.find(".//heartbleed") is not None:
        weak["heartbleed_vulnerable"] = hb
    reneg = root.find(".//renegotiation")
    if reneg is not None:
        weak["renegotiation"] = {"supported": reneg.get("supported") == "1", "secure": reneg.get("secure") == "1"}
    comp = root.find(".//compression")
    if comp is not None:
        weak["compression"] = comp.get("supported") == "1"
    if hb:
        findings.append({"severity": "critical", "message": f"Heartbleed (CVE-2014-0160): the server leaks memory ({', '.join(hb)})."})
    if weak.get("renegotiation", {}).get("supported") and not weak["renegotiation"]["secure"]:
        findings.append({"severity": "high", "message": "Insecure TLS renegotiation is supported (CVE-2009-3555)."})
    if weak.get("compression"):
        findings.append({"severity": "medium", "message": "TLS compression is enabled (CRIME, CVE-2012-4929)."})
    if any((item.get("strength") or "").lower() in WEAK_CIPHER_STRENGTHS for item in ciphers):
        findings.append({"severity": "medium", "message": "SSLScan reported NULL, anonymous, weak or medium-strength cipher suites."})

    return {
        "target": {
            "host": test.get("host"),
            "sni": test.get("sniname"),
            "port": int(test.get("port", "443")),
        },
        "scanner_version": root.get("version"),
        "protocols": protocols,
        "ciphers": ciphers,
        "groups": groups,
        "signature_algorithms": signatures,
        "tls_weaknesses": {str(int(test.get("port", "443"))): weak} if weak else {},
        "certificates": certificates,
        "findings": findings,
        "hybrid_groups": [item["name"] for item in groups if item["classification"] == "hybrid"],
        "source_scan_id": scan_id,
    }


def build_crypto_summary(parsed: dict) -> dict:
    protocols = parsed.get("protocols", [])
    ciphers = parsed.get("ciphers", [])
    groups = parsed.get("groups", [])
    signatures = parsed.get("signature_algorithms", [])
    certs = parsed.get("certificates", [])
    cert = certs[0] if certs else {}

    tls_enabled = [f"TLS {p['version']}" for p in protocols if p.get("enabled") and str(p.get("type", "")).lower() == "tls"]
    ssl_enabled = [f"SSL {p['version']}" for p in protocols if p.get("enabled") and str(p.get("type", "")).lower() == "ssl"]
    accepted_ciphers = [c for c in ciphers if (c.get("status") or "").lower() in ("accepted", "preferred")]
    cipher_names = [c["cipher"] for c in accepted_ciphers if c.get("cipher")]

    algos = set()
    hashes = set()
    kex = set()
    key_lengths = set()
    weak = set()

    for c in accepted_ciphers:
        name = (c.get("cipher") or "").upper()
        bits = c.get("bits")
        if bits:
            key_lengths.add(str(bits))
        for a in ("AES", "CHACHA20", "CAMELLIA", "ARIA", "3DES", "DES", "RC4"):
            if a in name:
                algos.add(a)
        for h in ("SHA512", "SHA384", "SHA256", "SHA1", "SHA", "MD5"):
            if h in name:
                hashes.add(h.replace("SHA", "SHA-") if h in ("SHA512", "SHA384", "SHA256", "SHA1") else h)
                break
        for k in ("ECDHE", "DHE", "RSA", "PSK"):
            if k in name:
                kex.add(k)
        if (c.get("strength") or "").lower() in WEAK_CIPHER_STRENGTHS or any(w in name for w in ("RC4", "DES", "MD5", "NULL", "EXPORT", "ANON", "ADH")):
            weak.add(c.get("cipher") or "Weak cipher")

    for g in groups:
        if g.get("name"):
            kex.add(g["name"])

    if cert.get("public_key_algorithm"):
        algos.add(cert["public_key_algorithm"])
    if cert.get("public_key_bits"):
        key_lengths.add(str(cert["public_key_bits"]))

    sig_algos = sorted({s["name"] for s in signatures if s.get("name")})
    if not sig_algos and cert.get("signature_algorithm"):
        sig_algos = [cert["signature_algorithm"]]

    if any(p.get("enabled") and p.get("version") in ("2.0", "3.0", "1.0", "1.1") for p in protocols):
        weak.update([f"{p['type'].upper()} {p['version']}" for p in protocols if p.get("enabled") and p.get("version") in ("2.0", "3.0", "1.0", "1.1")])

    sig_str = (cert.get("signature_algorithm") or "").upper()
    if "SHA1" in sig_str:
        weak.add("SHA-1")
    if "MD5" in sig_str:
        weak.add("MD5")

    enc_enabled = bool(tls_enabled or ssl_enabled or accepted_ciphers)
    return {
        "encryption_enabled": "Yes" if enc_enabled else "No",
        "encryption_type": "Symmetric / Asymmetric / Hashing" if enc_enabled else "None",
        "cryptographic_algorithm": ", ".join(sorted(algos)) or "N/A",
        "key_length": ", ".join(sorted(key_lengths, key=lambda x: int(x) if x.isdigit() else 0)) or "N/A",
        "hashing_algorithm": ", ".join(sorted(hashes)) or "N/A",
        "encryption_at_rest": "N/A (Network TLS Scan)",
        "encryption_in_transit": "Enabled" if enc_enabled else "Disabled",
        "tls_version": ", ".join(tls_enabled) if tls_enabled else "Disabled",
        "ssl_version": ", ".join(ssl_enabled) if ssl_enabled else "Disabled",
        "ssh_version": "N/A (TLS/SSL Port)",
        "cipher_suites": ", ".join(cipher_names[:12]) + (f" (+{len(cipher_names) - 12} more)" if len(cipher_names) > 12 else "") if cipher_names else "None",
        "key_exchange_algorithm": ", ".join(sorted(kex)) or "N/A",
        "digital_signature_algorithm": ", ".join(sig_algos[:6]) or "N/A",
        "certificate_installed": "Yes" if certs else "No",
        "certificate_issuer": cert.get("issuer") or "N/A",
        "certificate_expiry_date": cert.get("not_valid_after") or "N/A",
        "certificate_signature_algorithm": cert.get("signature_algorithm") or "N/A",
        "certificate_key_length": f"{cert['public_key_bits']} bits ({cert.get('public_key_algorithm') or 'Key'})" if cert.get("public_key_bits") else "N/A",
        "weak_algorithms_detected": ", ".join(sorted(weak)) if weak else "None",
        "self_signed_certificate": "Yes" if cert.get("self_signed") else ("No" if certs else "N/A"),
    }


def _impact_from_context(context: dict | None) -> int:
    ctx = context or {}
    crit = str(ctx.get("application_criticality") or ctx.get("criticality") or "Unknown").strip().lower()
    base = {"critical": 5, "high": 4, "medium": 3, "low": 2}.get(crit, 3)

    classification = str(ctx.get("data_classification") or "Unknown").strip().lower()
    if "highly confidential" in classification:
        base = max(base, 5)
    elif "confidential" in classification:
        base = max(base, 4)
    elif "public" in classification and crit == "unknown":
        base = 2

    return base


def _hndl_likelihood_from_context(context: dict | None) -> int:
    ctx = context or {}
    period = str(ctx.get("confidentiality_period") or "Unknown").strip().lower()
    if "more than 20" in period or "10–20" in period or "10-20" in period:
        return 5
    if "5–10" in period or "5-10" in period:
        return 4
    if "1–5" in period or "1-5" in period:
        return 3
    if "less than 1" in period:
        return 2
    return 4


def _severity_from_score(impact: int, likelihood: int) -> str:
    score = impact * likelihood
    if score >= 16:
        return "Critical"
    if score >= 10:
        return "High"
    if score >= 5:
        return "Medium"
    return "Low"


SSH_WEAK_MARKERS = {
    "kex": ("sha1", "group1-", "group-exchange-sha1", "rsa1024"),
    "host_key": ("ssh-dss", "ssh-rsa", "(1024-bit)"),  # "ssh-rsa" = RSA with SHA-1 signatures (rsa-sha2-* are fine)
    "encryption": ("cbc", "3des", "arcfour", "blowfish", "cast128", "none"),
    "mac": ("md5", "-96", "umac-64", "hmac-sha1", "none"),  # hmac-sha1 also covers -96 and -etm variants
}


def _evaluate_ssh_risks(parsed: dict, context: dict | None, impact: int) -> list[dict]:
    risks = []
    for port, algos in sorted((parsed.get("ssh_algorithms") or {}).items()):
        weak = []
        for field, markers in SSH_WEAK_MARKERS.items():
            for name in algos.get(field) or []:
                if any(m in name.lower() for m in markers):
                    weak.append(name)
        if weak:
            likelihood = 4
            risks.append({
                "rule_id": "SSH-WEAK-ALGORITHMS",
                "component": f"SSH:{port} " + ", ".join(sorted(set(weak))[:6]),
                "severity": _severity_from_score(impact, likelihood),
                "channel": "Classical",
                "impact": impact,
                "likelihood": likelihood,
                "title": f"SSH on port {port} offers {len(set(weak))} weak algorithm(s): {', '.join(sorted(set(weak))[:6])}",
            })
        if algos.get("kex") and not algos.get("pqc_hybrid_kex"):
            likelihood = _hndl_likelihood_from_context(context)
            risks.append({
                "rule_id": "SSH-NO-PQC-KEX",
                "component": f"SSH:{port} Key Exchange",
                "severity": _severity_from_score(impact, likelihood),
                "channel": "Quantum",
                "impact": impact,
                "likelihood": likelihood,
                "title": f"SSH on port {port} offers no post-quantum hybrid KEX (e.g. mlkem768x25519-sha256 / sntrup761x25519-sha512).",
            })
    return risks


def _evaluate_type_risks(parsed: dict, impact: int) -> list[dict]:
    """Risks from the checks run for the host's type (STARTTLS, JWT signing keys, DNSSEC)."""
    risks = []
    for it in (parsed.get("type_checks") or {}).get("items") or []:
        if it.get("status") != "risk":
            continue
        summary = str(it.get("summary") or "")
        check = it.get("check")
        if it.get("rule_id"):
            rule, channel, likelihood = it["rule_id"], it.get("channel") or "Classical", int(it.get("likelihood") or 3)
        elif check == "starttls":
            rule, channel, likelihood = "STARTTLS-NOT-OFFERED", "Classical", 5
        elif check == "jwks" and "symmetric secret" in summary:
            rule, channel, likelihood = "JWKS-SECRET-EXPOSED", "Classical", 5
        elif check == "jwks":
            rule, channel, likelihood = "JWT-SIGNING-NOT-PQC", "Quantum", 3
        elif check == "dnssec" and "not DNSSEC-signed" in summary:
            rule, channel, likelihood = "DNSSEC-UNSIGNED", "Classical", 3
        elif check == "dnssec":
            rule, channel, likelihood = "DNSSEC-NOT-PQC", "Quantum", 2
        else:
            continue
        risks.append({
            "rule_id": rule,
            "component": str(it.get("title") or check)[:255],
            "severity": _severity_from_score(impact, likelihood),
            "channel": channel,
            "impact": impact,
            "likelihood": likelihood,
            "title": summary[:500],
        })
    return risks


def evaluate_risks(parsed: dict, context: dict | None, context_revision: int) -> dict:
    impact = _impact_from_context(context)
    risks = _evaluate_ssh_risks(parsed, context, impact) + _evaluate_type_risks(parsed, impact)
    has_tls = bool(
        any(p.get("enabled") for p in parsed.get("protocols", []))
        or parsed.get("ciphers")
        or parsed.get("certificates")
    )
    if not has_tls:
        # No TLS service was observed: TLS/PQC-TLS rules would only produce false findings.
        return {
            "rule_version": "2.0",
            "context_revision": context_revision,
            "quantum_risk_context": {
                "application_criticality": (context or {}).get("application_criticality") or "Unknown",
                "data_classification": (context or {}).get("data_classification") or "Unknown",
                "confidentiality_period": (context or {}).get("confidentiality_period") or "Unknown",
            },
            "assessed_at": now_iso(),
            "risks": risks,
        }

    # A subnet result lists the same version once per host: keep each version once.
    deprecated_protos = sorted({
        f"{p['type']} {p['version']}"
        for p in parsed.get("protocols", [])
        if p.get("enabled") and p.get("version") in ("2.0", "3.0", "1.0", "1.1")
    })
    if deprecated_protos:
        likelihood = 4
        risks.append({
            "rule_id": "TLS-DEPRECATED-PROTOCOL",
            "component": ", ".join(deprecated_protos),
            "severity": _severity_from_score(impact, likelihood),
            "channel": "Classical",
            "impact": impact,
            "likelihood": likelihood,
            "title": f"Deprecated protocol(s) enabled: {', '.join(deprecated_protos)}",
        })

    tls13_enabled = any(
        p.get("enabled") and p.get("version") == "1.3"
        for p in parsed.get("protocols", [])
    )
    if not tls13_enabled:
        likelihood = 3
        risks.append({
            "rule_id": "TLS-1.3-MISSING",
            "component": "TLS 1.3",
            "severity": _severity_from_score(impact, likelihood),
            "channel": "Classical",
            "impact": impact,
            "likelihood": likelihood,
            "title": "TLS 1.3 is not enabled on this endpoint.",
        })

    # Heartbleed / insecure renegotiation / compression, per port ("port" or "host:port" in subnet results).
    weak_by_port = parsed.get("tls_weaknesses") if isinstance(parsed.get("tls_weaknesses"), dict) else {}
    hb_ports = sorted(p for p, w in weak_by_port.items() if (w or {}).get("heartbleed_vulnerable"))
    reneg_ports = sorted(p for p, w in weak_by_port.items()
                         if ((w or {}).get("renegotiation") or {}).get("supported") and not ((w or {}).get("renegotiation") or {}).get("secure"))
    comp_ports = sorted(p for p, w in weak_by_port.items() if (w or {}).get("compression"))
    for rule_id, ports, likelihood, title in (
        ("TLS-HEARTBLEED", hb_ports, 5, "Heartbleed (CVE-2014-0160): the TLS server leaks process memory, including private keys."),
        ("TLS-INSECURE-RENEGOTIATION", reneg_ports, 3, "Insecure TLS renegotiation is supported (CVE-2009-3555)."),
        ("TLS-COMPRESSION", comp_ports, 3, "TLS compression is enabled, which allows the CRIME attack (CVE-2012-4929)."),
    ):
        if ports:
            risks.append({
                "rule_id": rule_id,
                "component": "port " + ", ".join(ports),
                "severity": _severity_from_score(impact, likelihood),
                "channel": "Classical",
                "impact": impact,
                "likelihood": likelihood,
                "title": title,
            })

    # sslscan strength values: null / anonymous / weak / medium / acceptable / strong (NULL and anonymous suites are the worst).
    weak_ciphers = [
        c.get("cipher")
        for c in parsed.get("ciphers", [])
        if (c.get("strength") or "").lower() in WEAK_CIPHER_STRENGTHS
    ]
    if weak_ciphers:
        likelihood = 4 if any((c.get("strength") or "").lower() in ("weak", "null", "anonymous") for c in parsed.get("ciphers", [])) else 3
        risks.append({
            "rule_id": "TLS-WEAK-CIPHERS",
            "component": ", ".join(weak_ciphers[:5]),
            "severity": _severity_from_score(impact, likelihood),
            "channel": "Classical",
            "impact": impact,
            "likelihood": likelihood,
            "title": f"{len(weak_ciphers)} weak or medium-strength cipher suite(s) accepted.",
        })

    for cert in distinct_certificates(parsed.get("certificates")):
        if cert.get("expired") or cert.get("not_yet_valid"):
            likelihood = 5 if cert.get("expired") else 4
            risks.append({
                "rule_id": "CERT-EXPIRED" if cert.get("expired") else "CERT-NOT-YET-VALID",
                "component": cert.get("subject") or "certificate",
                "severity": _severity_from_score(impact, likelihood),
                "channel": "Classical",
                "impact": impact,
                "likelihood": likelihood,
                "title": (
                    f"Server certificate expired on {cert.get('not_valid_after')}."
                    if cert.get("expired")
                    else f"Server certificate is not valid until {cert.get('not_valid_before')}."
                ),
            })
        if cert.get("self_signed"):
            likelihood = 3
            risks.append({
                "rule_id": "CERT-SELF-SIGNED",
                "component": cert.get("subject") or "certificate",
                "severity": _severity_from_score(impact, likelihood),
                "channel": "Classical",
                "impact": impact,
                "likelihood": likelihood,
                "title": "Server presents a self-signed certificate.",
            })
        sig_alg = (cert.get("signature_algorithm") or "").lower()
        if "sha1" in sig_alg or "md5" in sig_alg:
            likelihood = 5
            risks.append({
                "rule_id": "CERT-WEAK-SIGNATURE",
                "component": cert.get("signature_algorithm") or "certificate",
                "severity": _severity_from_score(impact, likelihood),
                "channel": "Classical",
                "impact": impact,
                "likelihood": likelihood,
                "title": f"Weak certificate signature algorithm: {cert.get('signature_algorithm')}",
            })
        bits = cert.get("public_key_bits")
        alg = (cert.get("public_key_algorithm") or "").upper()
        if alg == "RSA" and bits is not None and bits < 2048:
            likelihood = 4
            risks.append({
                "rule_id": "CERT-SHORT-RSA-KEY",
                "component": f"RSA {bits}-bit",
                "severity": _severity_from_score(impact, likelihood),
                "channel": "Classical",
                "impact": impact,
                "likelihood": likelihood,
                "title": f"RSA public key is shorter than 2048 bits ({bits} bits).",
            })

    if not parsed.get("hybrid_groups"):
        likelihood = _hndl_likelihood_from_context(context)
        ctx = context or {}
        period = ctx.get("confidentiality_period") or "Unknown"
        classification = ctx.get("data_classification") or "Unknown"
        crit = ctx.get("application_criticality") or ctx.get("criticality") or "Unknown"
        risks.append({
            "rule_id": "PQC-NO-HYBRID-KEX",
            "component": "Key Exchange",
            "severity": _severity_from_score(impact, likelihood),
            "channel": "Quantum",
            "impact": impact,
            "likelihood": likelihood,
            "title": (
                f"No post-quantum or hybrid key-exchange group (e.g. ML-KEM) detected "
                f"(HNDL exposure; Criticality={crit}, Classification={classification}, Period={period})."
            ),
        })

    return {
        "rule_version": "2.0",
        "context_revision": context_revision,
        "quantum_risk_context": {
            "application_criticality": (context or {}).get("application_criticality") or "Unknown",
            "data_classification": (context or {}).get("data_classification") or "Unknown",
            "confidentiality_period": (context or {}).get("confidentiality_period") or "Unknown",
        },
        "assessed_at": now_iso(),
        "risks": risks,
    }


def run_docker_scan(scan_id: str, request: dict) -> tuple[dict, str, int, float]:
    SCAN_DIR.mkdir(parents=True, exist_ok=True)
    xml_path = SCAN_DIR / f"{scan_id}.xml"
    if xml_path.exists():
        xml_path.unlink()

    timeout = int(request.get("timeout", 10))
    connect_timeout = min(timeout, 5)
    # RDP speaks X.224 before TLS; sslscan sends that preamble with --rdp.
    rdp = bool(request.get("rdp")) or int(request.get("port") or 0) in RDP_PORTS
    local_bin = shutil.which("sslscan")
    if local_bin:
        args = [
            local_bin,
            "--no-colour", f"--timeout={timeout}", f"--connect-timeout={connect_timeout}",
        ]
        if request.get("certificate", True):
            args.append("--show-certificates")
        if rdp:
            args.append("--rdp")
        if request.get("groups", True):
            args.append("--all-groups")
        if request.get("signatures", True):
            args.append("--show-sigs")
        if request.get("starttls"):
            args.append(f"--starttls-{request['starttls']}")
        args += [f"--xml={xml_path}", f"{request['host']}:{request['port']}"]
    else:
        container_name = f"sslscan-{scan_id}"
        subprocess.run(["docker", "rm", "-f", container_name], capture_output=True, text=True)
        args = [
            "docker", "run", "--rm", "--name", container_name,
            "--add-host", "host.docker.internal:host-gateway",
            "-v", f"{SCAN_DIR.resolve()}:/results",
            IMAGE,
            "--no-colour", f"--timeout={timeout}", f"--connect-timeout={connect_timeout}",
        ]
        if request.get("certificate", True):
            args.append("--show-certificates")
        if rdp:
            args.append("--rdp")
        if request.get("groups", True):
            args.append("--all-groups")
        if request.get("signatures", True):
            args.append("--show-sigs")
        if request.get("starttls"):
            args.append(f"--starttls-{request['starttls']}")
        args += [f"--xml=/results/{scan_id}.xml", f"{request['host']}:{request['port']}"]

    started = time.monotonic()
    process_timeout = max(timeout + 300, 360)
    try:
        completed = subprocess.run(
            args,
            cwd=WORKSPACE,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=process_timeout,
        )
    except subprocess.TimeoutExpired:
        duration = round(time.monotonic() - started, 2)
        if not local_bin:
            # Killing the docker CLI does not stop the container; remove it so it doesn't keep scanning.
            subprocess.run(["docker", "rm", "-f", f"sslscan-{scan_id}"], capture_output=True, text=True)
        if xml_path.exists():
            try:
                raw_xml = xml_path.read_text(encoding="utf-8", errors="replace")
                parsed = parse_scan_xml(xml_path, scan_id)
                if parsed.get("protocols") or parsed.get("ciphers"):
                    parsed["partial_scan"] = True
                    parsed["findings"].append({
                        "severity": "medium",
                        "message": f"SSLScan timed out after {process_timeout}s; partial TLS evidence recovered.",
                    })
                    parsed["crypto_summary"] = build_crypto_summary(parsed)
                    return parsed, raw_xml, 124, duration
            except Exception:
                pass
        raise RuntimeError(f"Docker SSLScan timed out after {process_timeout} seconds without usable TLS evidence.")

    duration = round(time.monotonic() - started, 2)

    if completed.returncode != 0 or not xml_path.exists():
        diagnostic = (completed.stderr or completed.stdout or "SSLScan failed.").strip()
        raise RuntimeError(f"Docker SSLScan exited with {completed.returncode}: {diagnostic[-800:]}")

    raw_xml = xml_path.read_text(encoding="utf-8", errors="replace")
    parsed = parse_scan_xml(xml_path, scan_id)
    # The raw openssl probes speak TLS from the first byte; a STARTTLS or RDP port would not answer them.
    if request.get("groups", True) and not request.get("starttls") and not rdp:
        _augment_pqc_groups_openssl(parsed, str(request["host"]), int(request["port"]), min(timeout, 5))
    if not request.get("starttls") and not rdp:
        _recover_tls13_openssl(parsed, str(request["host"]), int(request["port"]), min(timeout, 5),
                               want_certificate=bool(request.get("certificate", True)))
    for cert in parsed.get("certificates") or []:
        _refine_certificate_key(cert)
    if rdp:
        parsed["preamble"] = "rdp"
    if request.get("certificate", True) and request.get("chain_check", True):
        check_certificate_chain(parsed)
    parsed["crypto_summary"] = build_crypto_summary(parsed)
    return parsed, raw_xml, completed.returncode, duration


def _confirm_tls13(parsed: dict, brief_output: str) -> None:
    """Record TLS 1.3 (and the negotiated suite) proven by a completed OpenSSL handshake.

    sslscan cannot negotiate ML-KEM-only or ML-DSA servers and reports TLS 1.3 as disabled for them."""
    protocols = parsed.setdefault("protocols", [])
    entry = next((p for p in protocols if str(p.get("type")) == "tls" and str(p.get("version")) == "1.3"), None)
    if entry is None:
        protocols.append({"type": "tls", "version": "1.3", "enabled": True})
    else:
        entry["enabled"] = True
    ciphers = parsed.setdefault("ciphers", [])
    match = re.search(r"^Ciphersuite:\s*(TLS_\S+)", brief_output, re.MULTILINE)
    if match and not any(c.get("sslversion") == "TLSv1.3" for c in ciphers):
        name = match.group(1)
        ciphers.append({"status": "accepted", "sslversion": "TLSv1.3", "cipher": name,
                        "bits": "128" if "_128_" in name else "256", "strength": "strong", "curve": None, "dhebits": None})


def _recover_tls13_openssl(parsed: dict, host: str, port: int, timeout: int = 5, want_certificate: bool = True) -> None:
    """When sslscan found no enabled protocol, or no certificate on a TLS server, retry with OpenSSL's defaults."""
    openssl_bin = shutil.which("openssl")
    if not openssl_bin or not host or port <= 0:
        return
    has_protocol = any(p.get("enabled") for p in parsed.get("protocols") or [])
    needs_cert = want_certificate and not parsed.get("certificates")
    if has_protocol and not needs_cert:
        return
    base = [openssl_bin, "s_client", "-connect", f"{host}:{port}", "-servername", host]
    groups = ["-groups", "X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024:MLKEM768:MLKEM1024:MLKEM512:X25519:P-256:P-384:P-521"]

    def run(extra: list[str]) -> str:
        try:
            proc = subprocess.run(base + extra, input="", capture_output=True, text=True, errors="replace", timeout=max(3, timeout))
            return f"{proc.stdout}\n{proc.stderr}"
        except Exception:
            return ""

    if not has_protocol:
        brief = run(["-tls1_3", "-brief", *groups])
        if "CONNECTION ESTABLISHED" not in brief or "Protocol version: TLSv1.3" not in brief:
            return
        _confirm_tls13(parsed, brief)
    if not needs_cert:
        return
    match = re.search(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", run(groups), re.DOTALL)
    if not match:
        return
    pem = match.group(0)
    try:
        info = subprocess.run([openssl_bin, "x509", "-noout", "-subject", "-issuer", "-serial", "-dates", "-nameopt", "compat"],
                              input=pem, capture_output=True, text=True, errors="replace", timeout=5).stdout
    except Exception:
        return
    fields = dict(line.split("=", 1) for line in info.splitlines() if "=" in line)
    subject, issuer = fields.get("subject", "").strip(), fields.get("issuer", "").strip()
    cert = {
        "type": "full", "subject": subject, "issuer": issuer, "serial": fields.get("serial") or None, "sans": [],
        "pem": pem, "signature_algorithm": "", "public_key_algorithm": None, "public_key_bits": None,
        "self_signed": bool(subject) and subject == issuer, "expired": False, "not_yet_valid": False,
        "not_valid_before": fields.get("notBefore"), "not_valid_after": fields.get("notAfter"),
    }
    parsed.setdefault("certificates", []).append(cert)


def _refine_certificate_key(cert: dict) -> None:
    """Read the key type/size from the certificate itself. sslscan reports EC keys by security strength
    (P-256 as 128) and does not know ML-DSA / SLH-DSA keys at all."""
    pem, openssl_bin = cert.get("pem"), shutil.which("openssl")
    if not pem or not openssl_bin:
        return
    try:
        text = subprocess.run([openssl_bin, "x509", "-noout", "-text"], input=pem, capture_output=True,
                              text=True, errors="replace", timeout=5).stdout
    except Exception:
        return
    alg = re.search(r"Public Key Algorithm:\s*(\S+)", text)
    if not alg:
        return
    name = {"id-ecPublicKey": "EC", "rsaEncryption": "RSA", "rsassaPss": "RSA", "dsaEncryption": "DSA"}.get(alg.group(1), alg.group(1))
    bits = re.search(r"Public-Key:\s*\((\d+) bit", text)
    cert["public_key_algorithm"] = name.upper() if name.upper().startswith(("ML-DSA", "SLH-DSA")) else name
    cert["public_key_bits"] = int(bits.group(1)) if bits else None
    if not cert.get("signature_algorithm"):
        sig = re.search(r"Signature Algorithm:\s*(\S+)", text)
        cert["signature_algorithm"] = sig.group(1) if sig else ""


RDP_PROTOCOLS = {0: "Standard RDP Security", 1: "TLS", 2: "CredSSP (NLA) over TLS", 4: "RDSTLS", 8: "CredSSP (NLA) over TLS, early user authorization"}
RDP_FAILURES = {1: "the server requires TLS", 2: "the server does not allow TLS", 3: "the server has no certificate for TLS",
                4: "inconsistent flags", 5: "the server requires CredSSP (NLA)", 6: "the server requires TLS with a client certificate"}


def probe_rdp_security(host: str, port: int, timeout: float = 5.0) -> dict:
    """Ask an RDP server which security layer it picks (X.224 Connection Request with an RDP negotiation
    request offering TLS, CredSSP and CredSSP-EX). No login: the connection is closed after the answer."""
    req = bytes([3, 0, 0, 19, 14, 0xE0, 0, 0, 0, 0, 0, 1, 0, 8, 0, 0x0B, 0, 0, 0])
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(req)
            data = b""
            while len(data) < 4 or len(data) < int.from_bytes(data[2:4], "big"):
                chunk = sock.recv(256)
                if not chunk:
                    break
                data += chunk
                if len(data) > 512:
                    break
    except (OSError, socket.timeout) as exc:
        return {"status": "error", "summary": f"negotiation failed: {str(exc)[:120]}"}
    if len(data) < 11 or data[0] != 3 or data[5] & 0xF0 != 0xD0:
        return {"status": "error", "summary": "the port did not answer like an RDP server"}
    neg = data[11:19]
    if len(neg) < 8:
        # A server too old for RDP negotiation only offers Standard RDP Security.
        return {"status": "no_tls", "selected": RDP_PROTOCOLS[0],
                "summary": "only Standard RDP Security is offered (no TLS; RC4-based legacy encryption)"}
    kind, value = neg[0], int.from_bytes(neg[4:8], "little")
    if kind == 2:
        name = RDP_PROTOCOLS.get(value, f"protocol 0x{value:x}")
        if value == 0:
            return {"status": "no_tls", "selected": name,
                    "summary": "only Standard RDP Security is offered (no TLS; RC4-based legacy encryption)"}
        return {"status": "tls", "selected": name, "nla": value in (2, 8),
                "summary": f"the server picks {name}" + ("" if value in (2, 8) else "; Network Level Authentication is not required")}
    if kind == 3:
        reason = RDP_FAILURES.get(value, f"failure code {value}")
        if value == 2:
            return {"status": "no_tls", "selected": RDP_PROTOCOLS[0], "summary": f"{reason}: only Standard RDP Security (RC4-based legacy encryption)"}
        return {"status": "error", "summary": f"negotiation refused: {reason}"}
    return {"status": "error", "summary": f"unexpected negotiation answer (type {kind})"}


SYSTEM_CA_FILE = "/etc/ssl/certs/ca-certificates.crt"
_CHAIN_CACHE: dict = {}
_CHAIN_CACHE_LOCK = threading.Lock()


def _openssl(args: list[str], stdin: str | None = None, timeout: int = 10) -> tuple[int, str]:
    openssl_bin = shutil.which("openssl")
    if not openssl_bin:
        return 127, "openssl not found"
    try:
        proc = subprocess.run([openssl_bin, *args], input=stdin, capture_output=True, text=True, errors="replace", timeout=timeout)
        return proc.returncode, f"{proc.stdout}\n{proc.stderr}"
    except subprocess.TimeoutExpired:
        return 124, "timed out"
    except Exception as exc:  # pragma: no cover - defensive
        return 1, str(exc)


def _fetch_http(url: str, limit: int = 10 * 1024 * 1024, timeout: float = 8.0) -> bytes:
    if not re.match(r"^http://", url, re.IGNORECASE):
        raise ValueError("only http:// CRL locations are fetched")
    req = urllib.request.Request(url, headers={"User-Agent": "zeno-scanner-revocation-check"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        body = resp.read(limit + 1)
    if len(body) > limit:
        raise ValueError("CRL larger than 10 MB")
    return body


def check_certificate_chain(parsed: dict, timeout: int = 8) -> None:
    """Check the chain the server sent and the leaf's revocation status, without any login:
    - chain: `openssl verify` against the system trust store, using the intermediates the server sent;
    - OCSP: ask the responder named in the leaf (AIA), signed answer checked against the chain;
    - CRL: download the list named in the leaf (CDP), check its signature and look for the leaf serial.
    The result is stored on the leaf certificate and as parsed["chain_check"]. One check per chain per worker run."""
    certs = [c for c in parsed.get("certificates") or [] if c.get("pem")]
    if not certs:
        return
    certs.sort(key=lambda c: c.get("chain_position", 0))
    leaf, chain = certs[0], certs[1:]
    # Same leaf on another server may come with a different chain, so the chain is part of the key.
    key = hashlib.sha256("".join(c["pem"] for c in certs).encode()).hexdigest()
    with _CHAIN_CACHE_LOCK:
        cached = _CHAIN_CACHE.get(key)
    if cached is None:
        cached = _chain_check_uncached(leaf, chain, timeout)
        with _CHAIN_CACHE_LOCK:
            _CHAIN_CACHE[key] = cached
    leaf["chain_check"] = cached
    parsed["chain_check"] = cached


def _chain_check_uncached(leaf: dict, chain: list[dict], timeout: int) -> dict:
    import tempfile
    out: dict = {"chain_length": 1 + len(chain), "checked_at": now_iso()}
    with tempfile.TemporaryDirectory(prefix="zq-chain-") as tmp:
        leaf_f, chain_f, iss_f = os.path.join(tmp, "leaf.pem"), os.path.join(tmp, "chain.pem"), os.path.join(tmp, "issuer.pem")
        bundle_f = os.path.join(tmp, "bundle.pem")
        Path(leaf_f).write_text(leaf["pem"].strip() + "\n")
        Path(chain_f).write_text("".join(c["pem"].strip() + "\n" for c in chain))

        # Chain: trusted by the system store?
        args = ["verify", "-CAfile", SYSTEM_CA_FILE]
        if chain:
            args += ["-untrusted", chain_f]
        rc, text = _openssl(args + [leaf_f], timeout=timeout)
        if rc == 0 and re.search(r":\s*OK\s*$", text.strip().splitlines()[0] if text.strip() else ""):
            out["trusted"] = True
        else:
            out["trusted"] = False
            m = re.search(r"error \d+ at \d+ depth lookup:\s*(.+)", text)
            out["verify_error"] = (m.group(1).strip() if m else text.strip().splitlines()[-1] if text.strip() else "verify failed")[:160]

        # The issuer of the leaf: the next certificate the server sent whose subject matches.
        issuer = next((c for c in chain if (c.get("subject") or "").strip() == (leaf.get("issuer") or "").strip()), chain[0] if chain else None)
        if issuer:
            Path(iss_f).write_text(issuer["pem"].strip() + "\n")
        sys_ca = Path(SYSTEM_CA_FILE).read_text(errors="replace") if Path(SYSTEM_CA_FILE).exists() else ""
        Path(bundle_f).write_text(sys_ca + "".join(c["pem"].strip() + "\n" for c in chain))

        _, serial_txt = _openssl(["x509", "-noout", "-serial", "-in", leaf_f])
        serial = (re.search(r"serial=([0-9A-Fa-f]+)", serial_txt) or [None, ""])[1].upper().lstrip("0")

        # OCSP
        _, ocsp_txt = _openssl(["x509", "-noout", "-ocsp_uri", "-in", leaf_f])
        ocsp_url = next((l.strip() for l in ocsp_txt.splitlines() if l.strip().lower().startswith("http")), None)
        if not ocsp_url:
            out["ocsp"] = {"status": "not_listed"}
        elif not issuer:
            out["ocsp"] = {"status": "not_checked", "url": ocsp_url, "error": "the server did not send the issuing certificate"}
        else:
            base = ["ocsp", "-issuer", iss_f, "-cert", leaf_f, "-url", ocsp_url, "-no_nonce", "-timeout", str(timeout)]
            rc, text = _openssl(base + ["-CAfile", bundle_f, "-partial_chain"], timeout=timeout + 4)
            verified = rc == 0 and "Response verify OK" in text
            if not verified:
                rc, text = _openssl(base + ["-noverify"], timeout=timeout + 4)
            m = re.search(r"leaf\.pem:\s*(good|revoked|unknown)", text)
            if m:
                out["ocsp"] = {"status": m.group(1), "url": ocsp_url, "response_verified": verified}
                r = re.search(r"Revocation Time:\s*(.+)", text)
                if r:
                    out["ocsp"]["revoked_at"] = r.group(1).strip()
            else:
                last = [l for l in text.strip().splitlines() if l.strip()]
                out["ocsp"] = {"status": "error", "url": ocsp_url, "error": (last[-1] if last else "no answer")[:160]}

        # CRL
        _, cdp_txt = _openssl(["x509", "-noout", "-ext", "crlDistributionPoints", "-in", leaf_f])
        crl_url = next(iter(re.findall(r"URI:(http://\S+)", cdp_txt, re.IGNORECASE)), None)
        if not crl_url:
            out["crl"] = {"status": "not_listed"}
        else:
            try:
                body = _fetch_http(crl_url, timeout=float(timeout))
                crl_f = os.path.join(tmp, "list.crl")
                Path(crl_f).write_bytes(body)
                form = "PEM" if body.lstrip().startswith(b"-----BEGIN") else "DER"
                rc, text = _openssl(["crl", "-inform", form, "-in", crl_f, "-noout", "-text"], timeout=timeout)
                if rc != 0:
                    out["crl"] = {"status": "error", "url": crl_url, "error": "the CRL could not be read"}
                else:
                    sig_ok = False
                    if issuer:
                        rc2, t2 = _openssl(["crl", "-inform", form, "-in", crl_f, "-noout", "-CAfile", iss_f], timeout=timeout)
                        sig_ok = rc2 == 0 and "verify OK" in t2
                    listed = {s.upper().lstrip("0") for s in re.findall(r"Serial Number:\s*([0-9A-Fa-f]+)", text)}
                    nxt = re.search(r"Next Update:\s*(.+)", text)
                    stale = False
                    if nxt:
                        try:
                            stale = datetime.strptime(nxt.group(1).strip(), "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc) < datetime.now(timezone.utc)
                        except ValueError:
                            pass
                    out["crl"] = {"status": "revoked" if serial and serial in listed else "good", "url": crl_url,
                                  "signature_verified": sig_ok, "stale": stale, "entries": len(listed)}
            except Exception as exc:
                out["crl"] = {"status": "error", "url": crl_url, "error": str(exc)[:160]}

    out["revocation"] = revocation_summary(out.get("ocsp", {}), out.get("crl", {}))
    return out


def revocation_summary(ocsp: dict, crl: dict) -> str:
    """One status from the OCSP and CRL results. "good" needs a signed answer we could check;
    an unverified "good" stays "unknown". Any source saying revoked wins."""
    if "revoked" in (ocsp.get("status"), crl.get("status")):
        return "revoked"
    if (ocsp.get("status") == "good" and ocsp.get("response_verified")) or (crl.get("status") == "good" and crl.get("signature_verified")):
        return "good"
    if ocsp.get("status") == crl.get("status") == "not_listed":
        return "not_listed"
    return "unknown"


OPENSSL_STARTTLS = {"smtp": "smtp", "pop3": "pop3", "imap": "imap", "ftp": "ftp", "xmpp": "xmpp",
                    "ldap": "ldap", "mysql": "mysql", "psql": "postgres"}


def probe_starttls_openssl(host: str, port: int, proto: str, timeout: int = 10) -> dict | None:
    """STARTTLS service (SMTP, IMAP, POP3, LDAP, FTP, MySQL, PostgreSQL): one OpenSSL handshake per TLS version,
    one for ML-KEM and one for the certificate. sslscan's full cipher sweep re-runs the plain-text upgrade for
    every probe and takes many minutes on such ports, so the negotiated suite per version is recorded instead.
    Returns None when the server answers but does not offer STARTTLS; raises when it cannot be reached."""
    openssl_bin = shutil.which("openssl")
    if not openssl_bin:
        raise RuntimeError("openssl is not available on the scanner for the STARTTLS probe.")
    base = [openssl_bin, "s_client", "-connect", f"{host}:{port}", "-servername", host,
            "-starttls", OPENSSL_STARTTLS.get(proto, proto)]

    def run(extra: list[str]) -> str:
        try:
            p = subprocess.run(base + extra, input="", capture_output=True, text=True, errors="replace", timeout=timeout)
            return f"{p.stdout}\n{p.stderr}"
        except subprocess.TimeoutExpired:
            return "TIMEOUT"
        except Exception as exc:
            return f"ERROR {exc}"

    protocols, ciphers, groups, hybrid = [], [], [], []
    first_out = ""
    for ver, flag, extra in (("1.3", "-tls1_3", []), ("1.2", "-tls1_2", []),
                             ("1.1", "-tls1_1", ["-cipher", "DEFAULT:@SECLEVEL=0"]),
                             ("1.0", "-tls1", ["-cipher", "DEFAULT:@SECLEVEL=0"])):
        out = run([flag, "-brief", *extra])
        first_out = first_out or out
        ok = "CONNECTION ESTABLISHED" in out
        protocols.append({"type": "tls", "version": ver, "enabled": ok})
        if not ok:
            continue
        m = re.search(r"Ciphersuite:\s*(\S+)", out)
        if m:
            ciphers.append({"status": "accepted", "sslversion": f"TLSv{ver}", "cipher": m.group(1),
                            "bits": None, "strength": None, "curve": None, "dhebits": None})
        g = re.search(r"Negotiated TLS1\.3 group:\s*(\S+)", out)
        if g:
            groups.append({"sslversion": f"TLSv{ver}", "name": g.group(1), "bits": None, "strength": None})

    if not any(p["enabled"] for p in protocols):
        low = first_out.lower()
        if first_out == "TIMEOUT" or "connect:" in low or "connection refused" in low:
            raise RuntimeError(f"STARTTLS probe could not connect to {host}:{port}.")
        if "didn't find starttls" in low or "starttls not supported" in low or "not support starttls" in low:
            return None
        lines = [ln.strip() for ln in first_out.splitlines() if ln.strip()]
        raise RuntimeError(f"STARTTLS handshake failed on {host}:{port}: {(lines[-1] if lines else 'no response')[:160]}")

    if any(p["enabled"] and p["version"] == "1.3" for p in protocols):
        out = run(["-tls1_3", "-brief", "-groups", "X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024:MLKEM768"])
        g = re.search(r"Negotiated TLS1\.3 group:\s*(\S+)", out)
        if g and "mlkem" in g.group(1).lower():
            hybrid.append(g.group(1))
            if g.group(1) not in {x["name"] for x in groups}:
                groups.append({"sslversion": "TLSv1.3", "name": g.group(1), "bits": None, "strength": None})
    for grp in groups:
        grp["classification"] = "hybrid" if "MLKEM" in str(grp["name"]).upper() else "classical"
        grp["confidence"] = "high"

    certificates = []
    match = re.search(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", run([]), re.DOTALL)
    if match:
        pem = match.group(0)
        try:
            info = subprocess.run([openssl_bin, "x509", "-noout", "-subject", "-issuer", "-serial", "-dates", "-nameopt", "compat"],
                                  input=pem, capture_output=True, text=True, errors="replace", timeout=5).stdout
            fields = dict(line.split("=", 1) for line in info.splitlines() if "=" in line)
            subject, issuer = fields.get("subject", "").strip(), fields.get("issuer", "").strip()
            cert = {
                "type": "full", "subject": subject, "issuer": issuer, "serial": fields.get("serial") or None, "sans": [],
                "pem": pem, "signature_algorithm": "", "public_key_algorithm": None, "public_key_bits": None,
                "self_signed": bool(subject) and subject == issuer, "expired": False, "not_yet_valid": False,
                "not_valid_before": fields.get("notBefore"), "not_valid_after": fields.get("notAfter"),
            }
            _refine_certificate_key(cert)
            certificates.append(cert)
        except Exception:
            pass

    findings = []
    if any(p["enabled"] and p["version"] in ("1.0", "1.1") for p in protocols):
        findings.append({"severity": "high", "message": f"Deprecated TLS version is enabled on {proto.upper()} STARTTLS port {port}."})
    return {"protocols": protocols, "ciphers": ciphers, "groups": groups, "hybrid_groups": hybrid,
            "certificates": certificates, "findings": findings}


def _augment_pqc_groups_openssl(parsed: dict, host: str, port: int, timeout: int = 4) -> None:
    """Use OpenSSL 3.5+ s_client to actively verify NIST FIPS 203 ML-KEM / hybrid TLS 1.3 key exchange."""
    openssl_bin = shutil.which("openssl")
    if not openssl_bin or not host or port <= 0:
        return
    candidates = [
        ("X25519MLKEM768", "hybrid", "256"),
        ("SecP256r1MLKEM768", "hybrid", "256"),
        ("SecP384r1MLKEM1024", "hybrid", "256"),
        ("MLKEM512", "pqc", "128"),
        ("MLKEM768", "pqc", "192"),
        ("MLKEM1024", "pqc", "256"),
    ]
    existing_names = {str(g.get("name") or "").lower() for g in (parsed.get("groups") or [])}
    hybrid_list = list(parsed.get("hybrid_groups") or [])
    # One handshake offering every PQC group; if the server accepts none, skip the per-group probes.
    try:
        proc = subprocess.run(
            [openssl_bin, "s_client", "-connect", f"{host}:{port}", "-servername", host,
             "-groups", ":".join(c[0] for c in candidates), "-tls1_3", "-brief"],
            input="", capture_output=True, text=True, errors="replace", timeout=max(3, timeout),
        )
        if "mlkem" not in f"{proc.stdout}\n{proc.stderr}".lower():
            parsed["hybrid_groups"] = hybrid_list
            return
    except subprocess.TimeoutExpired:
        pass
    except Exception:
        return
    for grp_name, grp_class, bits in candidates:
        if grp_name.lower() in existing_names:
            continue
        try:
            proc = subprocess.run(
                [
                    openssl_bin,
                    "s_client",
                    "-connect",
                    f"{host}:{port}",
                    "-servername",
                    host,
                    "-groups",
                    grp_name,
                    "-tls1_3",
                    "-brief",
                ],
                input="",
                capture_output=True,
                text=True,
                errors="replace",
                timeout=max(3, timeout),
            )
            out = f"{proc.stdout}\n{proc.stderr}"
            for line in out.splitlines():
                low = line.strip().lower()
                if ("negotiated tls1.3 group:" in low or "server temp key:" in low or "peer temp key:" in low) and grp_name.lower() in low:
                    parsed.setdefault("groups", []).append({
                        "sslversion": "TLSv1.3",
                        "name": grp_name,
                        "bits": bits,
                        "strength": "strong",
                        "classification": grp_class,
                        "confidence": "high",
                    })
                    existing_names.add(grp_name.lower())
                    _confirm_tls13(parsed, out)
                    if grp_name not in hybrid_list:
                        hybrid_list.append(grp_name)
                    break
        except Exception:
            continue
    parsed["hybrid_groups"] = hybrid_list


def cbom_to_parsed(cbom_doc: dict, scan_id: str, request: dict) -> dict:
    host = request.get("host") or "local-filesystem"
    port = int(request.get("port") or 0)
    certificates = []
    ciphers = []
    groups = []
    findings = []

    for comp in cbom_doc.get("components") or []:
        if comp.get("type") != "cryptographic-asset":
            continue
        cp = comp.get("cryptoProperties") or {}
        asset_type = cp.get("assetType")
        name = comp.get("name") or "unknown"

        if asset_type == "certificate":
            cert_props = cp.get("certificateProperties") or {}
            certificates.append({
                "subject": cert_props.get("subjectName") or name,
                "issuer": cert_props.get("issuerName") or "",
                "not_valid_before": cert_props.get("notValidBefore") or "",
                "not_valid_after": cert_props.get("notValidAfter") or "",
                "signature_algorithm": cert_props.get("signatureAlgorithmRef") or "",
                "pk_algorithm": "",
                "pk_bits": 0,
            })
        elif asset_type == "algorithm":
            alg_props = cp.get("algorithmProperties") or {}
            prim = alg_props.get("primitive") or "other"
            fam = alg_props.get("algorithmFamily") or ""
            curve = alg_props.get("ellipticCurve") or ""
            bits = int(alg_props.get("parameterSetIdentifier") or 0) if str(alg_props.get("parameterSetIdentifier") or "").isdigit() else 0
            if prim in ("kem", "key-agree") or any(k in name.upper() for k in ("ML-KEM", "KYBER", "X25519", "SECP")):
                groups.append({"name": name, "bits": bits, "sslversion": "CBOM-Lens", "curve": curve, "family": fam})
            else:
                ciphers.append({
                    "status": "discovered",
                    "sslversion": "CBOM-Lens",
                    "cipher": name,
                    "bits": bits,
                    "strength": "strong" if fam in ("ML-KEM", "ML-DSA", "SLH-DSA", "AES") else "acceptable",
                    "kex_curve": curve or None,
                    "family": fam or None,
                })
        elif asset_type == "related-crypto-material":
            findings.append({
                "severity": "high",
                "message": f"Cryptographic key/secret material discovered by CBOM-Lens: {name}",
            })

    parsed = {
        "scan_id": scan_id,
        "target": {"host": host, "port": port},
        "protocols": [],
        "ciphers": ciphers,
        "groups": groups,
        "hybrid_groups": [g["name"] for g in groups if any(k in g["name"].upper() for k in ("ML-KEM", "ML-DSA", "SLH-DSA", "KYBER"))],
        "certificates": certificates,
        "findings": findings,
        "cbom_document": cbom_doc,
    }
    parsed["crypto_summary"] = build_crypto_summary(parsed)
    return parsed


def run_cbom_lens_scan(scan_id: str, request: dict) -> tuple[dict, str, int, float]:
    SCAN_DIR.mkdir(parents=True, exist_ok=True)
    cfg_path = SCAN_DIR / f"cbom-lens-{scan_id}.yaml"
    cbom_ver = "1.6" if request.get("cbom_version") == "1.6" else "1.7"
    fs_paths = [str(p) for p in (request.get("fs_paths") or []) if str(p).strip()]
    images = [str(i) for i in (request.get("container_images") or []) if str(i).strip()]

    if not fs_paths and not images:
        host_val = str(request.get("host") or "").strip()
        if host_val and host_val != "local-filesystem":
            fs_paths = [host_val]

    lines = [
        "version: 0",
        "service:",
        "  mode: manual",
        "  log: stderr",
        "cbom:",
        f'  version: "{cbom_ver}"',
        "filesystem:",
        f"  enabled: {'true' if fs_paths else 'false'}",
    ]
    if fs_paths:
        lines.append("  paths:")
        for p in fs_paths:
            lines.append(f'    - "{p}"')

    lines.append("containers:")
    lines.append(f"  enabled: {'true' if images else 'false'}")
    if images:
        lines.append("  config:")
        lines.append("    - type: docker")
        lines.append("      images:")
        for img in images:
            lines.append(f'        - "{img}"')

    cfg_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    cbom_bin = shutil.which("cbom-lens")
    if cbom_bin:
        cmd = [cbom_bin, "run", "--config", str(cfg_path)]
    elif shutil.which("docker"):
        cmd = [
            "docker", "run", "--rm",
            "-v", f"{SCAN_DIR}:/scans:ro",
            "cbom-lens:local",
            "run", "--config", f"/scans/{cfg_path.name}",
        ]
    else:
        raise RuntimeError("Neither cbom-lens binary nor Docker is available to run CBOM-Lens scan.")

    started = time.monotonic()
    completed = subprocess.run(cmd, cwd=WORKSPACE, capture_output=True, text=True, errors="replace", timeout=180)
    duration = round(time.monotonic() - started, 2)
    if completed.returncode != 0:
        diagnostic = (completed.stderr or completed.stdout or "cbom-lens failed.").strip()
        raise RuntimeError(f"cbom-lens exited with {completed.returncode}: {diagnostic[-800:]}")

    cbom_doc = json.loads(completed.stdout)
    parsed = cbom_to_parsed(cbom_doc, scan_id, request)
    return parsed, completed.stdout, completed.returncode, duration


COMMON_SCAN_PORTS = [
    443, 8443, 9443, 4443, 6443, 10443,
    8080, 8000, 8010, 8888, 9000, 9090,
    80, 22, 21, 25, 465, 587, 993, 995,
    636, 3389, 5432, 3306, 1433, 6379, 27017,
    1194, 1723, 5696,
    53, 853, 990, 902, 5061, 5671, 8883, 9093, 4840,
]


def discover_open_ports(host: str, timeout: float = 1.5, ports: list[int] | None = None) -> list[int]:
    def probe(port: int) -> int | None:
        try:
            with socket.create_connection((host, port), timeout=timeout):
                return port
        except OSError:
            return None

    open_ports: list[int] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=20) as ex:
        for res in ex.map(probe, ports or COMMON_SCAN_PORTS):
            if res is not None:
                open_ports.append(res)
    return open_ports


NON_TLS_SKIP_PORTS = {80, 22, 21, 445, 139, 135, 53, 1723, 5672, 9092, 1883, 554, 23, 5900, 5985}
# Ports that start in plain text and upgrade with STARTTLS: port -> sslscan --starttls-<protocol>.
STARTTLS_PORTS = {25: "smtp", 587: "smtp", 110: "pop3", 143: "imap", 389: "ldap", 3268: "ldap",
                  21: "ftp", 3306: "mysql", 5432: "psql", 5222: "xmpp"}
SSH_PORTS = {22, 2222}
RDP_PORTS = {3389}
HTTP_PLAIN_PORTS = {80}
HTTP_ALT_PORTS = {8080, 8000, 8008, 8010, 8888, 9000, 9090}
SSH_PQC_KEX_MARKERS = ("mlkem", "sntrup", "kyber")


def grab_ssh_banner(host: str, port: int, timeout: float = 3.0) -> str | None:
    """Read the SSH identification string (RFC 4253 §4.2) the server sends on connect."""
    data = b""
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            # Servers may send other lines before the identification string; stop at the first complete "SSH-" line.
            while len(data) <= 4096 and not any(ln.startswith(b"SSH-") for ln in data.split(b"\n")[:-1]):
                chunk = sock.recv(512)
                if not chunk:
                    break
                data += chunk
    except OSError:
        if not data:
            return None
    for line in data.decode("utf-8", errors="replace").splitlines():
        if line.startswith("SSH-"):
            return line.strip()[:255]
    return None


def grab_http_banner(host: str, port: int, timeout: float = 3.0) -> dict | None:
    """Send a plain HTTP HEAD request; returns the status line and Server header if the port speaks cleartext HTTP."""
    req = (
        f"HEAD / HTTP/1.0\r\nHost: {host}\r\nUser-Agent: Zeno-Scanner-Worker/2.0\r\nConnection: close\r\n\r\n"
    ).encode("ascii", errors="ignore")
    data = b""
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(req)
            while b"\r\n\r\n" not in data and len(data) < 16384:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                data += chunk
    except OSError:
        if not data:
            return None
    text = data.decode("iso-8859-1", errors="replace")
    lines = text.split("\r\n") if "\r\n" in text else text.split("\n")
    if not lines or not lines[0].startswith("HTTP/"):
        return None
    parts = lines[0].split(" ", 2)
    banner: dict = {
        "status_line": lines[0][:160],
        "status_code": int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else None,
        "server": None,
        "location": None,
    }
    for line in lines[1:]:
        if not line:
            break
        key, _, value = line.partition(":")
        key_l = key.strip().lower()
        if key_l == "server":
            banner["server"] = value.strip()[:200] or None
        elif key_l == "location":
            banner["location"] = value.strip()[:300] or None
    banner["redirects_to_https"] = bool(banner["location"] and banner["location"].lower().startswith("https://"))
    return banner


def _ssh_audit_names(items) -> list[str]:
    out = []
    for item in items or []:
        if isinstance(item, str):
            out.append(item)
        elif isinstance(item, dict) and item.get("algorithm"):
            name = str(item["algorithm"])
            if item.get("keysize"):
                name = f"{name} ({item['keysize']}-bit)"
            out.append(name)
    return out


def _ssh_algorithms_dict(tool: str, kex: list[str], host_key: list[str], enc: list[str], mac: list[str]) -> dict:
    return {
        "tool": tool,
        "kex": kex,
        "host_key": host_key,
        "encryption": enc,
        "mac": mac,
        "pqc_hybrid_kex": [k for k in kex if any(m in k.lower() for m in SSH_PQC_KEX_MARKERS)],
    }


def read_ssh_kexinit(host: str, port: int, timeout: float = 5.0) -> tuple[str | None, dict | None]:
    """One connection: exchange identification strings and read the server's SSH_MSG_KEXINIT (RFC 4253 §7.1),
    which lists every KEX / host-key / cipher / MAC algorithm in cleartext before any key exchange happens.
    Returns (banner, algorithms)."""
    import struct

    buf = b""
    banner = None
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(b"SSH-2.0-ZenoScanner_2.0\r\n")
            deadline = time.monotonic() + timeout
            while banner is None and len(buf) < 8192 and time.monotonic() < deadline:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                buf += chunk
                while b"\n" in buf:
                    line, buf = buf.split(b"\n", 1)
                    if line.startswith(b"SSH-"):
                        banner = line.decode("utf-8", errors="replace").strip()[:255]
                        break
            if banner is None:
                return None, None
            while len(buf) < 5 and time.monotonic() < deadline:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                buf += chunk
            if len(buf) < 5:
                return banner, None
            packet_len = struct.unpack(">I", buf[:4])[0]
            if packet_len < 22 or packet_len > 35000:
                return banner, None
            while len(buf) < 4 + packet_len and time.monotonic() < deadline:
                chunk = sock.recv(8192)
                if not chunk:
                    break
                buf += chunk
    except OSError:
        return banner, None

    try:
        packet_len = struct.unpack(">I", buf[:4])[0]
        padding_len = buf[4]
        payload = buf[5:4 + packet_len - padding_len]
        if not payload or payload[0] != 20:  # SSH_MSG_KEXINIT
            return banner, None
        pos = 1 + 16  # message id + cookie
        lists = []
        for _ in range(10):
            n = struct.unpack(">I", payload[pos:pos + 4])[0]
            pos += 4
            raw = payload[pos:pos + n].decode("ascii", errors="replace")
            pos += n
            lists.append([x for x in raw.split(",") if x])
    except Exception:
        return banner, None
    kex = [k for k in lists[0] if not k.startswith(("ext-info-", "kex-strict-"))]  # protocol markers, not algorithms
    enc = list(dict.fromkeys(lists[2] + lists[3]))
    mac = list(dict.fromkeys(lists[4] + lists[5]))
    return banner, _ssh_algorithms_dict("ssh-kexinit", kex, lists[1], enc, mac)


def run_ssh_audit(host: str, port: int, timeout: int = 10) -> dict | None:
    """Fallback: enumerate SSH algorithms with ssh-audit (JSON). Slow (many connections), so only used
    when the single-connection KEXINIT read fails. The connection-rate (DHEat) test is always skipped."""
    binary = shutil.which("ssh-audit")
    if not binary:
        return None
    try:
        proc = subprocess.run(
            [binary, "-j", "--skip-rate-test", "-p", str(port), "-t", str(timeout), host],
            capture_output=True,
            text=True,
            errors="replace",
            stdin=subprocess.DEVNULL,
            timeout=120,
        )
        doc = json.loads(proc.stdout or "{}")
    except Exception:
        return None
    if not isinstance(doc, dict) or not (doc.get("kex") or doc.get("key")):
        return None
    return _ssh_algorithms_dict(
        "ssh-audit",
        _ssh_audit_names(doc.get("kex")),
        _ssh_audit_names(doc.get("key")),
        _ssh_audit_names(doc.get("enc")),
        _ssh_audit_names(doc.get("mac")),
    )


def new_port_accumulator() -> dict:
    return {
        "protocols": [], "ciphers": [], "groups": [], "hybrid": [], "certs": [], "findings": [],
        "xml": [], "tls_ports": [], "per_port": {}, "ssh_banners": {}, "ssh_algorithms": {}, "http_banners": {}, "starttls": {},
        "tls_weaknesses": {},
    }


def collect_port_evidence(acc: dict, host: str, port: int, request: dict, scan_key: str, worker_id: str) -> None:
    """Probe one open port with the right technique (SSH KEXINIT, TLS via sslscan, or plain HTTP banner)
    and merge the evidence into `acc`, keeping a per-port copy so each service keeps its own crypto."""
    raise_if_cancelled(f"{host}:{port}")
    if port in SSH_PORTS:
        banner, algos = read_ssh_kexinit(host, port)
        if not banner:
            banner = grab_ssh_banner(host, port)
        if not banner:
            log_worker(worker_id, "SSH_PROBE_EMPTY", f"{host}:{port} open but sent no SSH identification string")
            return
        acc["ssh_banners"][str(port)] = banner
        if not algos:
            algos = run_ssh_audit(host, port)
        if algos:
            acc["ssh_algorithms"][str(port)] = algos
        log_worker(worker_id, "SSH_PROBE_DONE", f"{host}:{port} -> {banner}" + (
            f" ({algos['tool']}: kex={len(algos['kex'])}, hostkeys={len(algos['host_key'])}, pqc={algos['pqc_hybrid_kex']})"
            if algos else " (banner only; algorithm enumeration unavailable)"))
        return

    if port in HTTP_PLAIN_PORTS:
        banner = grab_http_banner(host, port)
        if banner:
            acc["http_banners"][str(port)] = banner
            log_worker(worker_id, "HTTP_PROBE_DONE", f"{host}:{port} cleartext HTTP ({banner.get('status_line')}, server={banner.get('server')})")
        return

    rdp = port in RDP_PORTS
    if rdp:
        neg = probe_rdp_security(host, port)
        acc.setdefault("rdp", {})[str(port)] = neg
        log_worker(worker_id, "RDP_NEGOTIATION", f"{host}:{port} -> {neg.get('summary')}")
        if neg.get("status") == "no_tls":
            acc["findings"].append({"severity": "high", "message": f"RDP on port {port}: {neg.get('summary')}"})
            acc.setdefault("port_probes", {})[str(port)] = {"status": "failed_handshake", "error": f"RDP: {neg.get('summary')}"[:240]}
            return

    starttls = STARTTLS_PORTS.get(port)
    if port in NON_TLS_SKIP_PORTS and not starttls:
        log_worker(worker_id, "TLS_SCAN_SKIP", f"Skipping TLS scan on non-TLS port {host}:{port}")
        return

    log_worker(worker_id, "TLS_SCAN_START", f"Running SSLScan on {host}:{port}" + (f" (STARTTLS {starttls})" if starttls else ""))
    p_parsed, p_xml, p_dur, scan_error = None, "", 0, ""
    if starttls:
        t0 = time.monotonic()
        try:
            p_parsed = probe_starttls_openssl(host, port, starttls) or {"protocols": [], "ciphers": [], "certificates": []}
        except Exception as exc:
            scan_error = str(exc)[:240]
        p_dur = round(time.monotonic() - t0, 2)
    for attempt in range(0 if starttls else 3):
        try:
            p_parsed, p_xml, _rc, p_dur = run_docker_scan(
                scan_key,
                {**request, "host": host, "port": port, "timeout": min(int(request.get("timeout") or 5), 5),
                 **({"rdp": True} if rdp else {})},
            )
            scan_error = ""
            break
        except Exception as exc:
            scan_error = str(exc)
            # Discovery just found this port open, so a connect failure is usually a busy host or network: retry.
            if attempt < 2 and re.search(r"could not open a connection|timed out\)|reset by peer", scan_error, re.IGNORECASE):
                log_worker(worker_id, "TLS_SCAN_RETRY", f"{host}:{port} connection failed, retrying ({scan_error[:120]})")
                time.sleep(2 * (attempt + 1))
                continue
            log_worker(worker_id, "TLS_SCAN_SKIP", f"{host}:{port} no TLS service ({scan_error[:120]})")
            break

    has_tls = bool(p_parsed) and (
        any(pr.get("enabled") for pr in (p_parsed.get("protocols") or []))
        or p_parsed.get("ciphers")
        or p_parsed.get("certificates")
    )
    if starttls:
        acc["starttls"][str(port)] = {
            "protocol": starttls,
            "status": "tls" if has_tls else ("failed" if scan_error else "not_offered"),
            **({"error": scan_error[:200]} if scan_error and not has_tls else {}),
        }
    if has_tls:
        acc["tls_ports"].append(port)
        acc["protocols"].extend(p_parsed.get("protocols") or [])
        acc["ciphers"].extend(p_parsed.get("ciphers") or [])
        acc["groups"].extend(p_parsed.get("groups") or [])
        acc["hybrid"].extend(p_parsed.get("hybrid_groups") or [])
        acc["certs"].extend(p_parsed.get("certificates") or [])
        acc["findings"].extend(p_parsed.get("findings") or [])
        if (p_parsed.get("tls_weaknesses") or {}).get(str(port)):
            acc.setdefault("tls_weaknesses", {})[str(port)] = p_parsed["tls_weaknesses"][str(port)]
        acc["per_port"][str(port)] = {
            **({"starttls": starttls} if starttls else {}),
            **({"preamble": "rdp"} if rdp else {}),
            **({"chain_check": p_parsed["chain_check"]} if p_parsed.get("chain_check") else {}),
            "protocols": p_parsed.get("protocols") or [],
            "ciphers": p_parsed.get("ciphers") or [],
            "groups": p_parsed.get("groups") or [],
            "hybrid_groups": p_parsed.get("hybrid_groups") or [],
            "certificates": p_parsed.get("certificates") or [],
        }
        if p_xml:
            acc["xml"].append(p_xml)
        log_worker(worker_id, "TLS_SCAN_DONE", f"{host}:{port} completed in {p_dur}s (certs={len(p_parsed.get('certificates') or [])}, ciphers={len(p_parsed.get('ciphers') or [])})")
        return

    if p_parsed is not None:
        log_worker(worker_id, "TLS_SCAN_EMPTY", f"{host}:{port} responded without TLS evidence ({p_dur}s)")
    if port in HTTP_ALT_PORTS:
        banner = grab_http_banner(host, port)
        if banner:
            acc["http_banners"][str(port)] = banner
            log_worker(worker_id, "HTTP_PROBE_DONE", f"{host}:{port} cleartext HTTP ({banner.get('status_line')}, server={banner.get('server')})")
            return
    if scan_error:
        acc.setdefault("port_probes", {})[str(port)] = {"status": "failed_handshake", "error": scan_error[:240]}


def port_evidence_fields(acc: dict) -> dict:
    """Per-port / per-protocol evidence fields stored alongside the merged TLS result."""
    return {
        "per_port": acc["per_port"],
        "ssh_banners": acc["ssh_banners"],
        "ssh_algorithms": acc["ssh_algorithms"],
        "http_banners": acc["http_banners"],
        "port_probes": acc.get("port_probes", {}),
        "starttls": acc.get("starttls", {}),
        "tls_weaknesses": acc.get("tls_weaknesses", {}),
        "rdp": acc.get("rdp", {}),
    }


def run_auto_port_scan(scan_id: str, request: dict, worker_id: str = "worker") -> tuple[dict, str, int, float]:
    host = request["host"]
    started = time.monotonic()
    probe_ports = [int(p) for p in (request.get("probe_ports") or []) if str(p).isdigit() and 0 < int(p) < 65536][:40]
    port_list = probe_ports or COMMON_SCAN_PORTS
    label = f"{len(port_list)} {'selected' if probe_ports else 'common'} port(s)"
    log_worker(worker_id, "PORT_DISCOVERY_START", f"Probing {label} on {host}")
    open_ports = discover_open_ports(host, timeout=1.0, ports=port_list)
    log_worker(worker_id, "PORT_DISCOVERY_DONE", f"Found {len(open_ports)} open port(s) on {host}: {open_ports}")
    if not open_ports:
        raise RuntimeError(
            f"No open ports discovered on {host} (probed {label}: {', '.join(str(p) for p in port_list)})."
        )

    acc = new_port_accumulator()
    acc["findings"].append(
        {"severity": "info", "message": f"Open ports discovered on {host}: {', '.join(str(p) for p in open_ports)}"}
    )
    for port in open_ports:
        collect_port_evidence(acc, host, port, request, f"{scan_id}_{port}", worker_id)

    tls_ports = acc["tls_ports"]
    if not tls_ports and not acc["ssh_banners"]:
        acc["findings"].append({
            "severity": "medium",
            "message": f"Open ports found ({', '.join(str(p) for p in open_ports)}) on {host}, but no TLS/SSL or SSH service responded.",
        })

    primary_port = tls_ports[0] if tls_ports else 0
    parsed = {
        "scan_id": scan_id,
        "target": {"host": host, "port": primary_port},
        "discovered_open_ports": open_ports,
        "tls_ports": tls_ports,
        "protocols": acc["protocols"],
        "ciphers": acc["ciphers"],
        "groups": acc["groups"],
        "hybrid_groups": sorted(set(acc["hybrid"])),
        "certificates": acc["certs"],
        "findings": acc["findings"],
        **port_evidence_fields(acc),
    }
    parsed["crypto_summary"] = build_crypto_summary(parsed)
    duration = round(time.monotonic() - started, 2)
    return parsed, "\n".join(acc["xml"]), 0, duration


DNSSEC_ALGORITHMS = {
    1: ("RSA/MD5", "RSA"), 3: ("DSA/SHA-1", "DSA"), 5: ("RSA/SHA-1", "RSA"), 6: ("DSA-NSEC3-SHA1", "DSA"),
    7: ("RSA/SHA-1-NSEC3", "RSA"), 8: ("RSA/SHA-256", "RSA"), 10: ("RSA/SHA-512", "RSA"),
    13: ("ECDSA P-256/SHA-256", "ECDSA"), 14: ("ECDSA P-384/SHA-384", "ECDSA"), 15: ("Ed25519", "EdDSA"), 16: ("Ed448", "EdDSA"),
}


def _dns_skip_name(buf: bytes, pos: int) -> int:
    while pos < len(buf):
        length = buf[pos]
        if length == 0:
            return pos + 1
        if length & 0xC0 == 0xC0:
            return pos + 2
        pos += 1 + length
    raise ValueError("truncated DNS name")


def query_dnskey(server: str, zone: str, timeout: float = 4.0) -> dict:
    """Ask the target DNS server for the zone's DNSKEY records (EDNS0 with the DO bit) and report each key's
    algorithm and size. Plain DNS over UDP, falling back to TCP when the answer is truncated."""
    import random
    import struct

    zone = zone.strip().strip(".")
    qid = random.randint(0, 65535)
    qname = b"".join(bytes([len(p)]) + p.encode("idna") for p in zone.split(".") if p) + b"\x00"
    msg = (struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 1) + qname + struct.pack(">HH", 48, 1)
           + b"\x00" + struct.pack(">HHIH", 41, 4096, 0x00008000, 0))
    try:
        family, _t, _p, _c, addr = socket.getaddrinfo(server, 53, type=socket.SOCK_DGRAM)[0]
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.sendto(msg, addr)
            data = sock.recv(65535)
        if len(data) >= 4 and data[2] & 0x02:  # TC: truncated, ask again over TCP
            with socket.create_connection((server, 53), timeout=timeout) as tsock:
                tsock.settimeout(timeout)
                tsock.sendall(struct.pack(">H", len(msg)) + msg)
                head = tsock.recv(2)
                need = struct.unpack(">H", head)[0] if len(head) == 2 else 0
                data = b""
                while len(data) < need:
                    chunk = tsock.recv(need - len(data))
                    if not chunk:
                        break
                    data += chunk
    except OSError as exc:
        return {"status": "error", "zone": zone, "error": f"No DNS answer from {server}: {exc}"[:200]}

    try:
        _id, flags, qd, an, _ns, _ar = struct.unpack(">HHHHHH", data[:12])
        rcode = flags & 0x0F
        if rcode:
            names = {2: "SERVFAIL", 3: "NXDOMAIN", 5: "REFUSED"}
            return {"status": "error", "zone": zone, "error": f"Server answered {names.get(rcode, f'rcode {rcode}')} for {zone} DNSKEY."}
        pos = 12
        for _ in range(qd):
            pos = _dns_skip_name(data, pos) + 4
        keys = []
        for _ in range(an):
            pos = _dns_skip_name(data, pos)
            rtype, _cls, _ttl, rdlen = struct.unpack(">HHIH", data[pos:pos + 10])
            pos += 10
            rdata = data[pos:pos + rdlen]
            pos += rdlen
            if rtype != 48 or len(rdata) < 4:
                continue
            kflags, _proto, alg = struct.unpack(">HBB", rdata[:4])
            pub = rdata[4:]
            name, family_name = DNSSEC_ALGORITHMS.get(alg, (f"Algorithm {alg}", "Unknown"))
            bits = None
            if family_name == "RSA" and pub:
                exp_len, off = (pub[0], 1) if pub[0] else (struct.unpack(">H", pub[1:3])[0], 3)
                bits = int.from_bytes(pub[off + exp_len:], "big").bit_length()
            elif alg in (13, 15):
                bits = 256
            elif alg == 14:
                bits = 384
            elif alg == 16:
                bits = 456
            keys.append({
                "role": "KSK" if kflags & 0x0001 else "ZSK",
                "algorithm": name,
                "family": family_name,
                "bits": bits,
                "quantum_vulnerable": family_name in ("RSA", "DSA", "ECDSA", "EdDSA"),
            })
    except Exception as exc:
        return {"status": "error", "zone": zone, "error": f"Could not read the DNS answer: {exc}"[:200]}
    return {"status": "signed" if keys else "unsigned", "zone": zone, "keys": keys}


def _b64url_len_bits(value: str) -> int | None:
    import base64

    try:
        raw = base64.urlsafe_b64decode(str(value) + "=" * (-len(str(value)) % 4))
    except Exception:
        return None
    return int.from_bytes(raw, "big").bit_length() or None


def _jwk_summary(k: dict) -> dict:
    kty = str(k.get("kty") or "")
    crv = str(k.get("crv") or "")
    bits = None
    if kty == "RSA":
        bits = _b64url_len_bits(k.get("n") or "")
    elif kty == "EC":
        bits = {"P-256": 256, "P-384": 384, "P-521": 521, "secp256k1": 256}.get(crv)
    elif kty == "OKP":
        bits = {"Ed25519": 256, "X25519": 256, "Ed448": 456, "X448": 448}.get(crv)
    pq_safe = kty == "AKP" or str(k.get("alg") or "").upper().startswith(("ML-DSA", "SLH-DSA"))
    return {
        "kid": str(k.get("kid") or "")[:80] or None,
        "kty": kty or None,
        "alg": str(k.get("alg") or "")[:40] or None,
        "use": str(k.get("use") or "")[:20] or None,
        "curve": crv or None,
        "bits": bits,
        # A symmetric key in a public JWKS means the signing secret itself is exposed.
        "secret_exposed": kty == "oct" and bool(k.get("k")),
        "quantum_vulnerable": kty in ("RSA", "EC", "OKP") and not pq_safe,
    }


def fetch_jwks(host: str, jwks_url: str | None = None, timeout: float = 6.0) -> dict:
    """Read the public JWT signing keys an API gateway or identity provider publishes (JWKS / OIDC discovery)."""
    import ssl
    import urllib.request

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # only public keys are read; the TLS checks report the certificate itself

    def get_json(url: str):
        req = urllib.request.Request(url, headers={"User-Agent": "Zeno-Scanner-Worker/2.0", "Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            body = resp.read(512 * 1024 + 1)
        if len(body) > 512 * 1024:
            raise ValueError("response larger than 512 KB")
        return json.loads(body.decode("utf-8", errors="replace"))

    tried: list[str] = []
    last_error = ""
    queue = [jwks_url] if jwks_url else [f"https://{host}/.well-known/openid-configuration", f"https://{host}/.well-known/jwks.json"]
    signing_algs: list[str] = []
    while queue:
        url = str(queue.pop(0) or "").strip()
        if not url.lower().startswith(("https://", "http://")) or url in tried or len(tried) >= 4:
            continue
        tried.append(url)
        try:
            doc = get_json(url)
        except Exception as exc:
            last_error = str(exc)[:160]
            continue
        if not isinstance(doc, dict):
            continue
        if doc.get("jwks_uri"):
            signing_algs = [str(a) for a in (doc.get("id_token_signing_alg_values_supported") or [])][:10]
            queue.insert(0, str(doc["jwks_uri"]))
            continue
        keys = doc.get("keys")
        if isinstance(keys, list) and keys:
            return {"status": "found", "source": url, "signing_algs": signing_algs,
                    "keys": [_jwk_summary(k) for k in keys[:20] if isinstance(k, dict)]}
    return {"status": "not_found", "tried": tried, "error": last_error or None}


# ---------------------------------------------------------------------------
# SSH read-only host inventory
# Logins live only on the scanner machine, in config/credentials.json, e.g.
#   {"ssh-prod-readonly": {"username": "scanner", "key_file": "keys/id_ed25519"},
#    "ssh-lab":           {"username": "audit", "password_env": "SSH_LAB_PASSWORD", "port": 22}}
# The app only ever sees the login's name. Commands are read-only; private keys are never read.
# ---------------------------------------------------------------------------
CREDENTIALS_FILE = Path(os.environ.get("SCANNER_CREDENTIALS_FILE", str(WORKER_DIR / "config" / "credentials.json")))
KNOWN_HOSTS_FILE = SCAN_DIR / "ssh_known_hosts"


def load_ssh_credentials() -> dict:
    try:
        data = json.loads(CREDENTIALS_FILE.read_text(encoding="utf-8"))
    except Exception:
        return {}
    if not isinstance(data, dict):
        return {}
    return {str(k): v for k, v in data.items()
            if isinstance(v, dict) and str(v.get("type") or "ssh").lower() == "ssh" and v.get("username")}


def ssh_credential_names() -> list[str]:
    return sorted(load_ssh_credentials())[:50]


def load_db_credentials() -> dict:
    """Database logins from the same file: {"name": {"type": "mysql" | "postgresql", "username": ..., "password_env": ...}}."""
    try:
        data = json.loads(CREDENTIALS_FILE.read_text(encoding="utf-8"))
    except Exception:
        return {}
    if not isinstance(data, dict):
        return {}
    return {str(k): v for k, v in data.items()
            if isinstance(v, dict) and db_engine_of(v.get("type")) and v.get("username")}


def db_credential_names() -> list[str]:
    return sorted(load_db_credentials())[:50]


def load_cloud_credentials() -> dict:
    """AWS logins from the same file: {"name": {"type": "aws", "access_key_id": ..., "secret_access_key_env": ...}}."""
    try:
        data = json.loads(CREDENTIALS_FILE.read_text(encoding="utf-8"))
    except Exception:
        return {}
    if not isinstance(data, dict):
        return {}
    return {str(k): v for k, v in data.items()
            if isinstance(v, dict) and str(v.get("type") or "").lower() == "aws" and v.get("access_key_id")}


def cloud_account_names() -> list[str]:
    """Offered in the app only when the AWS library is installed."""
    return sorted(load_cloud_credentials())[:50] if importlib.util.find_spec("boto3") else []


def _db_login_items(host: str, params: dict, open_ports, worker_id: str) -> list[dict]:
    """Encryption settings read with a database login (typed in the scope form, or saved on this scanner)."""
    saved = str(params.get("db_credential") or "").strip()
    form = params.get("db_login_enc")
    if not saved and not isinstance(form, dict):
        return []

    def skipped(status: str, summary: str) -> list[dict]:
        return [{"check": "db_login", "title": f"Database login · {host}", "status": status, "summary": summary}]

    if isinstance(form, dict):
        try:
            cred = decrypt_form_login(form)
        except ValueError as exc:
            return skipped("unknown", str(exc))
        cred.pop("port", None)
        targets = db_engines_for(params.get("db_engine"), open_ports)
    else:
        cred = load_db_credentials().get(saved)
        if not cred:
            return skipped("unknown", f"No database login named '{saved}' is set up on this scanner.")
        engine = db_engine_of(cred.get("type"))
        targets = [(engine, DB_DEFAULT_PORTS[engine])]
        if not cred.get("password") and cred.get("password_env"):
            cred = {**cred, "password": os.environ.get(str(cred["password_env"]), "")}
    if not targets:
        return skipped("not_checked", "Choose the engine (PostgreSQL or MySQL / MariaDB) on this host so the scanner knows how to log in.")

    items: list[dict] = []
    for engine, default_port in targets:
        try:
            port = int(params.get("db_port") or cred.get("port") or default_port)
        except (TypeError, ValueError):
            port = default_port
        log_worker(worker_id, "TYPE_CHECK", f"Read-only {engine} settings check of {host}:{port}")
        items.extend(run_db_check(engine, host, port, cred, str(params.get("db_name") or "")))
    return items


SSH_INVENTORY_SCRIPT = r"""
echo "=== zq:begin"
echo "=== zq:os"; (. /etc/os-release 2>/dev/null; echo "$PRETTY_NAME"); uname -sr 2>/dev/null
echo "=== zq:openssl"; openssl version 2>/dev/null
echo "=== zq:ssh_version"; ssh -V 2>&1 | head -1
echo "=== zq:hostkeys"; for f in /etc/ssh/ssh_host_*_key.pub; do [ -r "$f" ] && ssh-keygen -lf "$f" 2>/dev/null; done
echo "=== zq:sshd_config"; grep -hiE '^[[:space:]]*(KexAlgorithms|Ciphers|MACs|HostKeyAlgorithms|PubkeyAcceptedAlgorithms)[[:space:]]' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null | head -20
echo "=== zq:crypto_policy"; (update-crypto-policies --show 2>/dev/null || head -1 /etc/crypto-policies/config 2>/dev/null) | head -1
echo "=== zq:openssl_cnf"; grep -hE '^[[:space:]]*(MinProtocol|CipherString|Groups|Ciphersuites)[[:space:]]*=' /etc/ssl/openssl.cnf /etc/pki/tls/openssl.cnf 2>/dev/null | head -10
echo "=== zq:packages"; (dpkg-query -W -f='${Package} ${Version}\n' openssl 'libssl[0-9]*' 'libgnutls[0-9]*' libnss3 2>/dev/null; rpm -q openssl openssl-libs gnutls nss 2>/dev/null | grep -v 'not installed') | head -20
echo "=== zq:webtls"; grep -rhsE '^[[:space:]]*(ssl_protocols|ssl_ciphers|ssl_ecdh_curve|SSLProtocol|SSLCipherSuite|ssl-default-bind-options|ssl-default-bind-ciphers)[[:space:]]' /etc/nginx /etc/apache2 /etc/httpd /etc/haproxy 2>/dev/null | sed 's/^[[:space:]]*//' | sort -u | head -20
echo "=== zq:certs"
for f in $(find /etc/nginx /etc/apache2 /etc/httpd /etc/haproxy /etc/letsencrypt/live /etc/pki/tls/certs /opt /srv -maxdepth 5 -type f \( -name '*.crt' -o -name '*.pem' -o -name '*.cer' \) 2>/dev/null | grep -viE 'key|ca-bundle|ca-certificates|cacert|chain' | head -30); do
  out=$(openssl x509 -in "$f" -noout -subject -enddate -text 2>/dev/null) || continue
  subj=$(printf '%s\n' "$out" | sed -n 's/^subject=//p' | head -1)
  end=$(printf '%s\n' "$out" | sed -n 's/^notAfter=//p' | head -1)
  alg=$(printf '%s\n' "$out" | sed -n 's/.*Public Key Algorithm: *//p' | head -1)
  bits=$(printf '%s\n' "$out" | sed -n 's/.*Public-Key: *(\([0-9]*\) bit).*/\1/p' | head -1)
  sig=$(printf '%s\n' "$out" | sed -n 's/.*Signature Algorithm: *//p' | head -1)
  printf '%s|%s|%s|%s|%s|%s\n' "$f" "$subj" "$alg" "$bits" "$sig" "$end"
done
echo "=== zq:vpn"
grep -rhsE '^[[:space:]]*(ike|esp|ah|proposals|esp_proposals|keyexchange|ikev2|phase2alg|pfs)[[:space:]]*=' /etc/ipsec.conf /etc/ipsec.d /etc/swanctl /etc/strongswan 2>/dev/null | grep -viE 'secret|psk|key[[:space:]]*=' | head -40
grep -rhsE '^[[:space:]]*(cipher|data-ciphers|data-ciphers-fallback|auth|tls-version-min|tls-cipher|tls-ciphersuites|ecdh-curve|dh)[[:space:]]' /etc/openvpn 2>/dev/null | head -30
echo "=== zq:sqlnet"
for f in $(find /u01 /u02 /opt /oracle /app /usr/lib/oracle /etc ${ORACLE_HOME:+"$ORACLE_HOME"} -maxdepth 7 -type f -name sqlnet.ora 2>/dev/null | sort -u | head -5); do [ -r "$f" ] || continue; echo "$f|#file"; grep -iE '^[[:space:]]*(SQLNET\.(ENCRYPTION|CRYPTO_CHECKSUM)[A-Z_]*|SQLNET\.ALLOW_WEAK_CRYPTO[A-Z_]*|SSL_VERSION|SSL_CIPHER_SUITES)[[:space:]]*=' "$f" 2>/dev/null | sed "s|^|$f\||"; done
echo "=== zq:disks"; lsblk -P -o NAME,KNAME,PKNAME,TYPE,FSTYPE,MOUNTPOINT 2>/dev/null | head -300
echo "=== zq:dm"; for f in /sys/block/dm-*/dm/uuid; do [ -r "$f" ] && printf '%s|%s\n' "$(cat "${f%uuid}name" 2>/dev/null)" "$(cat "$f")"; done
echo "=== zq:mssql"
if [ -r /var/opt/mssql/mssql.conf ]; then echo "mssql.conf|#present"; grep -iE '^[[:space:]]*(forceencryption|tlsprotocols|tlscert|tlsciphers)[[:space:]]*=' /var/opt/mssql/mssql.conf | sed 's/^/mssql.conf|/'; fi
echo "=== zq:end"
"""


# ---------------------------------------------------------------------------
# Logins typed in the scope form. The browser encrypts them with this scanner's public key
# (RSA-OAEP-256 wrapping an AES-256-CBC + HMAC-SHA256 key), so the app and its database only
# ever hold ciphertext. Only this scanner, with the private key below, can read them.
# ---------------------------------------------------------------------------
CRED_KEY_FILE = SCAN_DIR / "scanner_cred_key.pem"
_CRED_PUBLIC: tuple[str, str] | None = None


def cred_public_key() -> tuple[str, str] | None:
    """(public key PEM, key id). Creates the scanner's key pair on first use."""
    global _CRED_PUBLIC
    if _CRED_PUBLIC:
        return _CRED_PUBLIC
    import hashlib

    openssl_bin = shutil.which("openssl")
    if not openssl_bin:
        return None
    try:
        if not CRED_KEY_FILE.exists():
            CRED_KEY_FILE.parent.mkdir(parents=True, exist_ok=True)
            subprocess.run([openssl_bin, "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:3072",
                            "-out", str(CRED_KEY_FILE)], check=True, capture_output=True, timeout=120)
            try:
                os.chmod(CRED_KEY_FILE, 0o600)
            except OSError:
                pass
        pub = subprocess.run([openssl_bin, "pkey", "-in", str(CRED_KEY_FILE), "-pubout"],
                             check=True, capture_output=True, text=True, timeout=30).stdout.strip()
    except Exception:
        return None
    if "BEGIN PUBLIC KEY" not in pub:
        return None
    _CRED_PUBLIC = (pub, hashlib.sha256(pub.encode()).hexdigest()[:16])
    return _CRED_PUBLIC


def decrypt_form_login(blob: dict) -> dict:
    """Open a login the scope form encrypted for this scanner. Raises ValueError with a readable reason."""
    import base64
    import hashlib
    import hmac

    key = cred_public_key()
    if not key:
        raise ValueError("The scanner has no login key, so it cannot open logins saved in the form.")
    if str(blob.get("key_id")) != key[1]:
        raise ValueError("This login was saved for a different scanner. Enter it again in the scope.")
    try:
        ek, iv, ct, mac = (base64.b64decode(str(blob[k])) for k in ("ek", "iv", "ct", "mac"))
    except Exception:
        raise ValueError("The saved login is damaged. Enter it again in the scope.")
    openssl_bin = shutil.which("openssl")
    keys = subprocess.run([openssl_bin, "pkeyutl", "-decrypt", "-inkey", str(CRED_KEY_FILE),
                           "-pkeyopt", "rsa_padding_mode:oaep", "-pkeyopt", "rsa_oaep_md:sha256",
                           "-pkeyopt", "rsa_mgf1_md:sha256"], input=ek, capture_output=True, timeout=30).stdout
    if len(keys) != 64 or len(iv) != 16:
        raise ValueError("The saved login could not be opened by this scanner. Enter it again in the scope.")
    if not hmac.compare_digest(hmac.new(keys[32:], iv + ct, hashlib.sha256).digest(), mac):
        raise ValueError("The saved login failed its integrity check. Enter it again in the scope.")
    plain = subprocess.run([openssl_bin, "enc", "-d", "-aes-256-cbc", "-K", keys[:32].hex(), "-iv", iv.hex()],
                           input=ct, capture_output=True, timeout=30).stdout
    try:
        data = json.loads(plain.decode("utf-8"))
    except Exception:
        raise ValueError("The saved login could not be read. Enter it again in the scope.")
    if not isinstance(data, dict) or not data.get("username"):
        raise ValueError("The saved login has no username.")
    cred = {"username": str(data["username"]), "port": int(data.get("port") or 22)}
    if data.get("private_key"):
        cred["key_data"] = str(data["private_key"])
    elif data.get("password"):
        cred["password"] = str(data["password"])
    else:
        raise ValueError("The saved login has no password or private key.")
    return cred


def _ssh_error_kind(stderr: str) -> tuple[str, str]:
    low = stderr.lower()
    if "permission denied" in low or "authentication failed" in low:
        return "auth_failed", "The scanner could not log in: the username, key or password was refused."
    if "host identification has changed" in low or "host key verification failed" in low:
        return "host_key_changed", "The host's SSH key is different from the one seen before; login was stopped (possible interception)."
    if "connection refused" in low:
        return "unreachable", "SSH port refused the connection."
    if "timed out" in low or "no route" in low or "could not resolve" in low or "unreachable" in low:
        return "unreachable", "SSH port could not be reached."
    last = [ln for ln in stderr.splitlines() if ln.strip()]
    return "error", (last[-1] if last else "SSH login failed.")[:200]


def run_ssh_inventory(host: str, cred_name: str, timeout: int = 60, cred: dict | None = None) -> dict:
    """Log in with a read-only SSH login and collect the host's crypto configuration.
    cred: a login opened from the scope form; otherwise cred_name is looked up in the scanner's credentials file."""
    import tempfile

    cred = cred or load_ssh_credentials().get(cred_name)
    if not cred:
        return {"status": "no_credential", "error": f"No SSH login named '{cred_name}' is set up on this scanner."}
    login = _ssh_login_command(cred, cred_name, host, ["-T"])
    if "cmd" not in login:
        return login
    port = login["port"]
    try:
        proc = subprocess.run(login["cmd"] + ["sh -s"], input=SSH_INVENTORY_SCRIPT, capture_output=True, text=True,
                              errors="replace", timeout=timeout, env=login["env"])
    except subprocess.TimeoutExpired:
        return {"status": "error", "error": f"SSH inventory did not finish within {timeout}s."}
    finally:
        if login.get("tmp_key"):
            try:
                os.remove(login["tmp_key"])
            except OSError:
                pass

    if "=== zq:begin" not in proc.stdout:
        kind, msg = _ssh_error_kind(proc.stderr)
        return {"status": kind, "error": msg}

    sections: dict[str, list[str]] = {}
    current = None
    for line in proc.stdout.splitlines():
        if line.startswith("=== zq:"):
            current = line[7:].strip()
            sections[current] = []
        elif current and line.strip():
            sections[current].append(line.rstrip())

    inv: dict = {"status": "ok", "username": cred["username"], "port": port}
    os_lines = sections.get("os", [])
    inv["os"] = os_lines[0] if os_lines else None
    inv["kernel"] = os_lines[1] if len(os_lines) > 1 else None
    ossl = (sections.get("openssl") or [""])[0]
    m = re.search(r"OpenSSL\s+(\d+)\.(\d+)\.(\d+)", ossl)
    inv["openssl"] = {"version": f"OpenSSL {'.'.join(m.groups())}" if m else (ossl or None), "tuple": [int(x) for x in m.groups()] if m else None}
    sshv = (sections.get("ssh_version") or [""])[0]
    m = re.search(r"OpenSSH_(\d+)\.(\d+)", sshv)
    inv["openssh"] = {"version": (sshv.split(",")[0].split()[0] if sshv else None), "tuple": [int(m.group(1)), int(m.group(2))] if m else None}
    keys = []
    for line in sections.get("hostkeys", []):
        km = re.match(r"(\d+)\s+(\S+)\s+.*\((\w+)\)\s*$", line)
        if km:
            keys.append({"bits": int(km.group(1)), "fingerprint": km.group(2), "type": km.group(3).upper()})
    inv["host_keys"] = keys
    inv["sshd_config"] = sections.get("sshd_config", [])
    vpn_lines = sections.get("vpn", [])
    inv["vpn"] = analyze_vpn_crypto("\n".join(vpn_lines)) if vpn_lines else None
    inv["vpn_evidence"] = [redact_secrets(ln.strip())[:200] for ln in vpn_lines][:40]
    inv["sqlnet"] = sections.get("sqlnet", [])[:40]
    inv["mssql_config"] = sections.get("mssql", [])[:20]
    inv["crypto_policy"] = (sections.get("crypto_policy") or [None])[0]
    inv["openssl_config"] = sections.get("openssl_cnf", [])
    inv["packages"] = [ln for ln in sections.get("packages", []) if len(ln.split()) >= 2]  # dpkg lists unmatched names alone
    inv["web_tls"] = sections.get("webtls", [])
    certs = []
    for line in sections.get("certs", []):
        parts = line.split("|")
        if len(parts) >= 6:
            certs.append({"path": parts[0], "subject": parts[1], "key_algorithm": parts[2] or None,
                          "bits": int(parts[3]) if parts[3].isdigit() else None,
                          "signature": parts[4] or None, "not_after": parts[5] or None})
    inv["certificates"] = certs
    inv["disks"] = parse_linux_disks(sections.get("disks", []), sections.get("dm", []))
    return inv


# Disk encryption inside the operating system. Encryption by a hypervisor, storage array or cloud provider
# cannot be seen from inside the host, and the summaries say so.
_DISK_UNSEEN = "Encryption done by the hypervisor, storage array or cloud provider is not visible from inside the host."


def parse_linux_disks(lsblk: list[str], dm: list[str]) -> list[dict]:
    """Mounted filesystems from 'lsblk -P' rows, each marked encrypted when every path below it has a dm-crypt layer."""
    rows = [dict(re.findall(r'(\w+)="([^"]*)"', line)) for line in lsblk]
    nodes: dict[str, dict] = {}
    for r in rows:
        node = nodes.setdefault(r.get("KNAME") or r.get("NAME") or "", {**r, "parents": set()})
        if r.get("PKNAME"):
            node["parents"].add(r["PKNAME"])
    luks = {}
    for line in dm:
        name, _, uuid = line.partition("|")
        m = re.match(r"CRYPT-(LUKS\d|PLAIN|BITLK)", uuid)
        if m:
            luks[name] = m.group(1)

    def protection(key: str, seen: frozenset) -> str | None:
        node = nodes.get(key)
        if not node or key in seen:
            return None
        if node.get("TYPE") == "crypt":
            return luks.get(node.get("NAME") or "") or "dm-crypt"
        below = [protection(p, seen | {key}) for p in node["parents"]]
        return below[0] if below and all(below) else None

    mounts = []
    for key, node in nodes.items():
        where = node.get("MOUNTPOINT") or ""
        if (not where or node.get("TYPE") in ("loop", "rom") or (node.get("NAME") or "").startswith("zram")
                or node.get("FSTYPE") in ("squashfs", "iso9660")):
            continue
        how = protection(key, frozenset())
        mounts.append({"mount": "swap" if where == "[SWAP]" else where, "encrypted": bool(how), "method": how or ""})
    return sorted(mounts, key=lambda m: m["mount"])


def _disk_items(disks: list[dict]) -> list[dict]:
    """Linux: one check over all mounted filesystems. /boot is normally left unencrypted, so it is not a finding."""
    title = "Disk encryption (LUKS)"
    data = [d for d in disks or [] if d["mount"] != "/boot" and not d["mount"].startswith("/boot/")]
    if not data:
        return [{"check": "disk_encryption", "title": title, "status": "unknown",
                 "summary": "No mounted disks could be read (a container, or lsblk is not available)."}]
    plain = [d["mount"] for d in data if not d["encrypted"]]
    methods = sorted({d["method"] for d in data if d["encrypted"]})
    item = {"check": "disk_encryption", "title": title, "status": "risk" if plain else "ok",
            "details": [f"{d['mount']}: {d['method'] if d['encrypted'] else 'not encrypted'}" for d in disks][:40]}
    if plain:
        item["summary"] = (f"{len(plain)} of {len(data)} mounted filesystems are not encrypted by the operating system: "
                           f"{', '.join(plain[:8])}{' …' if len(plain) > 8 else ''}. {_DISK_UNSEEN}")
        item.update({"rule_id": "DISK-NOT-ENCRYPTED", "channel": "Classical", "likelihood": 2})
    else:
        item["summary"] = f"All {len(data)} mounted filesystems are encrypted ({', '.join(methods)})."
    return [item]


# System.Volume.BitLockerProtection, readable without admin rights.
_BITLOCKER = {"0": "cannot be encrypted", "1": "on", "2": "off", "3": "encrypting", "4": "decrypting",
              "5": "suspended", "6": "on (locked)"}


def _bitlocker_items(lines: list[str]) -> list[dict]:
    title = "Disk encryption (BitLocker)"
    drives = [(name, code.strip()) for name, _, code in (ln.partition("|") for ln in lines or [])]
    if not drives:
        return [{"check": "disk_encryption", "title": title, "status": "unknown", "summary": "No fixed drives were reported."}]
    details = [f"{name} BitLocker {_BITLOCKER.get(code, 'status not readable')}" for name, code in drives]
    off = [name for name, code in drives if code in ("2", "4", "5")]
    unread = [name for name, code in drives if code not in _BITLOCKER or code == "0"]
    item = {"check": "disk_encryption", "title": title, "details": details[:26]}
    if off:
        item.update({"status": "risk", "rule_id": "DISK-NOT-ENCRYPTED", "channel": "Classical", "likelihood": 2,
                     "summary": f"BitLocker is off or suspended on {', '.join(off)}. {_DISK_UNSEEN}"})
    elif unread:
        item.update({"status": "unknown", "summary": f"BitLocker status could not be read for {', '.join(unread)} with this login."})
    else:
        item.update({"status": "ok", "summary": f"BitLocker is on for {', '.join(name for name, _ in drives)}."})
    return [item]


def _cert_key_label(c: dict) -> str:
    alg = str(c.get("key_algorithm") or "").lower()
    name = "RSA" if "rsa" in alg else "EC" if "ec" in alg else (c.get("key_algorithm") or "?")
    return f"{name} {c.get('bits') or ''}".strip()


def _ssh_inventory_items(inv: dict, cred_name: str) -> list[dict]:
    """Turn the SSH inventory into checks shown on the scan, with a risk rule where something needs action."""
    if inv.get("status") != "ok":
        return [{"check": "ssh_login", "title": f"SSH login · {cred_name}", "status": "unknown",
                 "summary": inv.get("error") or "SSH login failed."}]
    items: list[dict] = [{"check": "ssh_login", "title": f"SSH login · {cred_name}", "status": "ok",
                          "summary": f"Logged in as {inv.get('username')} and read the host's crypto settings ({inv.get('os') or 'unknown OS'})."}]

    o = inv.get("openssl") or {}
    if o.get("tuple"):
        pqc = tuple(o["tuple"]) >= (3, 5, 0)
        item = {"check": "host_openssl", "title": "OpenSSL on the host", "status": "ok" if pqc else "risk",
                "summary": f"{o['version']}: " + ("supports ML-KEM (post-quantum key exchange)." if pqc
                                                  else "no ML-KEM support; post-quantum TLS needs OpenSSL 3.5 or later.")}
        if not pqc:
            item.update({"rule_id": "HOST-OPENSSL-NO-PQC", "channel": "Quantum", "likelihood": 3})
        if inv.get("packages"):
            item["details"] = inv["packages"]
        items.append(item)
    else:
        items.append({"check": "host_openssl", "title": "OpenSSL on the host", "status": "info",
                      "summary": "The openssl command was not found on the host."})

    s = inv.get("openssh") or {}
    keys = inv.get("host_keys") or []
    key_txt = ", ".join(f"{k['type']} {k['bits']}" for k in keys) or "none readable"
    weak = [k for k in keys if k["type"] == "DSA" or (k["type"] == "RSA" and k["bits"] < 2048)]
    if s.get("tuple") or keys:
        pq_kex = bool(s.get("tuple")) and tuple(s["tuple"]) >= (9, 0)
        summary = f"{s.get('version') or 'OpenSSH'}; host keys: {key_txt}. " + (
            "Post-quantum key exchange is available (sntrup761 / ML-KEM)." if pq_kex
            else "No post-quantum key exchange (needs OpenSSH 9.0+).")
        if weak:
            summary += " Weak host key(s): " + ", ".join(f"{k['type']} {k['bits']}" for k in weak) + "."
        item = {"check": "host_ssh", "title": "SSH on the host", "status": "risk" if (weak or not pq_kex) else "ok", "summary": summary}
        if weak:
            item.update({"rule_id": "HOST-SSH-WEAK-HOSTKEY", "channel": "Classical", "likelihood": 4})
        elif not pq_kex:
            item.update({"rule_id": "HOST-SSH-NO-PQC", "channel": "Quantum", "likelihood": 3})
        if inv.get("sshd_config"):
            item["details"] = inv["sshd_config"]
        items.append(item)

    certs = inv.get("certificates") or []
    if certs:
        now = datetime.now(timezone.utc)
        expired, weak_c = [], []
        for c in certs:
            try:
                end = datetime.strptime(" ".join(str(c.get("not_after") or "").split()), "%b %d %H:%M:%S %Y %Z")
                if end.replace(tzinfo=timezone.utc) < now:
                    expired.append(c)
            except ValueError:
                pass
            if ("rsa" in str(c.get("key_algorithm") or "").lower() and (c.get("bits") or 0) < 2048) \
                    or "sha1" in str(c.get("signature") or "").lower():
                weak_c.append(c)
        counts: dict[str, int] = {}
        for c in certs:
            counts[_cert_key_label(c)] = counts.get(_cert_key_label(c), 0) + 1
        summary = f"{len(certs)} certificate file(s): " + ", ".join(f"{n}× {a}" for a, n in sorted(counts.items())) + "."
        if expired:
            summary += f" {len(expired)} expired."
        if weak_c:
            summary += f" {len(weak_c)} with a weak key or SHA-1 signature."
        item = {"check": "host_certs", "title": "Certificates stored on the host",
                "status": "risk" if (expired or weak_c) else "info", "summary": summary,
                "details": [f"{c['path']} · {_cert_key_label(c)} · expires {c.get('not_after') or '?'}" for c in certs[:15]]}
        if expired or weak_c:
            item.update({"rule_id": "HOST-CERT-WEAK-OR-EXPIRED", "channel": "Classical", "likelihood": 4})
        items.append(item)

    web = inv.get("web_tls") or []
    if web:
        old = [ln for ln in web if re.search(r"(^|\s)(SSLv3|TLSv1|TLSv1\.1)(\s|;|$)", ln) and "-TLSv1" not in ln]
        item = {"check": "host_webtls", "title": "Web server TLS settings", "status": "risk" if old else "info",
                "summary": "Old TLS versions are allowed in the web server config." if old
                else f"{len(web)} TLS setting(s) found in nginx / Apache / HAProxy.", "details": web[:10]}
        if old:
            item.update({"rule_id": "HOST-WEB-OLD-TLS", "channel": "Classical", "likelihood": 4})
        items.append(item)

    policy = inv.get("crypto_policy")
    if policy or inv.get("openssl_config"):
        legacy = bool(policy and "LEGACY" in policy.upper())
        item = {"check": "host_policy", "title": "System crypto policy", "status": "risk" if legacy else "info",
                "summary": (f"Policy {policy}" if policy else "OpenSSL settings") + (": allows old algorithms." if legacy else "."),
                "details": inv.get("openssl_config") or []}
        if legacy:
            item.update({"rule_id": "HOST-LEGACY-CRYPTO-POLICY", "channel": "Classical", "likelihood": 3})
        items.append(item)
    items += _disk_items(inv.get("disks") or [])
    return items


# ---------------------------------------------------------------------------
# IKE (IPsec VPN) probe over UDP 500, no login needed. Sends IKE_SA_INIT / Main Mode offers and reads what the
# gateway accepts. Each accepted offer only leaves a half-open negotiation that the gateway drops by itself.
# ---------------------------------------------------------------------------
IKE_ENCR = {"DES": (2, None), "3DES": (3, None), "AES-CBC-128": (12, 128), "AES-CBC-256": (12, 256),
            "AES-GCM-128": (20, 128), "AES-GCM-256": (20, 256)}
IKE_PRF = {"MD5": 1, "SHA1": 2, "SHA2-256": 5, "SHA2-384": 6, "SHA2-512": 7}
IKE_INTEG = {"MD5": 1, "SHA1": 2, "SHA2-256": 12, "SHA2-384": 13, "SHA2-512": 14}
IKE_DH_NAMES = {1: "MODP-768", 2: "MODP-1024", 5: "MODP-1536", 14: "MODP-2048", 15: "MODP-3072", 16: "MODP-4096",
                17: "MODP-6144", 18: "MODP-8192", 19: "ECP-256", 20: "ECP-384", 21: "ECP-521",
                22: "MODP-1024/160", 23: "MODP-2048/224", 24: "MODP-2048/256", 31: "Curve25519", 32: "Curve448"}
IKE_DH_LEN = {1: 96, 2: 128, 5: 192, 14: 256, 15: 384, 16: 512, 19: 64, 20: 96, 21: 132, 31: 32}
IKE_WEAK_DH = {1, 2, 5, 22, 23, 24}
IKE_MLKEM = {35: "ML-KEM-512", 36: "ML-KEM-768", 37: "ML-KEM-1024"}  # Transform Type 6 (ADDKE1), RFC 9370
_IKE_ECP_CACHE: dict[int, bytes] = {}


def _ike_ke_data(group: int) -> bytes:
    """A public value of the right size for the group. ECP points must be real points, so openssl makes them."""
    import secrets

    curve = {19: "prime256v1", 20: "secp384r1", 21: "secp521r1"}.get(group)
    if curve:
        if group not in _IKE_ECP_CACHE:
            key = subprocess.run(["openssl", "ecparam", "-name", curve, "-genkey", "-noout"], capture_output=True, timeout=20).stdout
            der = subprocess.run(["openssl", "ec", "-pubout", "-outform", "DER"], input=key, capture_output=True, timeout=20).stdout
            n = IKE_DH_LEN[group]
            _IKE_ECP_CACHE[group] = der[-n:]  # DER ends with 04 || X || Y; IKE carries X || Y
        return _IKE_ECP_CACHE[group]
    n = IKE_DH_LEN.get(group, 256)
    data = bytearray(secrets.token_bytes(n))
    if group != 31:
        data[0] = (data[0] & 0x7F) | 0x01  # below the MODP prime (which starts 0xFFFF...) and above 1
    return bytes(data)


def _ike_transform(ttype: int, tid: int, keylen: int | None = None, last: bool = False) -> bytes:
    attrs = struct.pack("!HH", 0x800E, keylen) if keylen else b""
    return struct.pack("!BBHBBH", 0 if last else 3, 0, 8 + len(attrs), ttype, 0, tid) + attrs


def _ike_proposal(num: int, last: bool, encr: list[str], prf: list[str], integ: list[str], dh: list[int],
                  addke: list[int] | None = None) -> bytes:
    tf = [(1, *IKE_ENCR[e]) for e in encr] + [(2, IKE_PRF[p], None) for p in prf]
    tf += [(3, IKE_INTEG[i], None) for i in integ] + [(4, g, None) for g in dh] + [(6, k, None) for k in (addke or [])]
    body = b"".join(_ike_transform(t, i, k, last=(n == len(tf) - 1)) for n, (t, i, k) in enumerate(tf))
    return struct.pack("!BBHBBBB", 0 if last else 2, 0, 8 + len(body), num, 1, 0, len(tf)) + body


def _ike_payload(next_payload: int, body: bytes) -> bytes:
    return struct.pack("!BBH", next_payload, 0, 4 + len(body)) + body


def _ike_sa_init(spi: bytes, proposals: list[dict], ke_group: int, cookie: bytes | None = None) -> bytes:
    import secrets

    props = b"".join(_ike_proposal(n + 1, n == len(proposals) - 1, **p) for n, p in enumerate(proposals))
    body = _ike_payload(34, props)                                                    # SA -> KE
    body += _ike_payload(40, struct.pack("!HH", ke_group, 0) + _ike_ke_data(ke_group))  # KE -> Nonce
    body += _ike_payload(0, secrets.token_bytes(32))                                  # Nonce
    first = 33
    if cookie:
        body = _ike_payload(33, struct.pack("!BBH", 0, 0, 16390) + cookie) + body      # N(COOKIE) -> SA
        first = 41
    return spi + b"\x00" * 8 + struct.pack("!BBBBII", first, 0x20, 34, 0x08, 0, 28 + len(body)) + body


def _ike_parse(data: bytes, spi: bytes) -> dict | None:
    if len(data) < 28 or data[:8] != spi:
        return None
    nxt, version = data[16], data[17]
    out: dict = {"version": version >> 4, "notify": [], "chosen": None, "ke_group": None}
    pos = 28
    while nxt and pos + 4 <= len(data):
        ptype = nxt
        nxt, _, plen = struct.unpack("!BBH", data[pos:pos + 4])
        body = data[pos + 4:pos + plen]
        if plen < 4:
            break
        if ptype == 41 and len(body) >= 4:      # Notify
            spisize, ntype = body[1], struct.unpack("!H", body[2:4])[0]
            out["notify"].append((ntype, body[4 + spisize:]))
        elif ptype == 34 and len(body) >= 2:    # KE
            out["ke_group"] = struct.unpack("!H", body[:2])[0]
        elif ptype == 1 and out["version"] == 1:  # IKEv1 SA: the gateway accepted one of the suites
            out["chosen"] = []
        elif ptype == 33 and len(body) >= 8:    # SA: the one proposal the gateway chose
            n_tf, tpos, chosen = body[7], 8 + body[6], []
            for _ in range(n_tf):
                if tpos + 8 > len(body):
                    break
                _, _, tlen, ttype, _, tid = struct.unpack("!BBHBBH", body[tpos:tpos + 8])
                keylen = struct.unpack("!H", body[tpos + 10:tpos + 12])[0] if tlen >= 12 else None
                chosen.append((ttype, tid, keylen))
                tpos += max(tlen, 8)
            out["chosen"] = chosen
        pos += plen
    return out


def _ike_exchange(host: str, packet_fn, timeout: float = 2.5) -> dict | None:
    """Send one offer (re-sent once, and again with a cookie if the gateway asks) and return the parsed answer."""
    import secrets

    spi = secrets.token_bytes(8)
    cookie = None
    try:
        addr = socket.getaddrinfo(host, 500, type=socket.SOCK_DGRAM)[0]
    except OSError:
        return None
    with socket.socket(addr[0], socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        for _ in range(3):
            pkt = packet_fn(spi, cookie)
            for _try in range(2):
                try:
                    sock.sendto(pkt, addr[4])
                    data, _ = sock.recvfrom(65535)
                except (socket.timeout, OSError):
                    continue
                res = _ike_parse(data, spi)
                if res is None:
                    continue
                ck = next((d for t, d in res["notify"] if t == 16390), None)
                if ck and cookie is None:
                    cookie = ck
                    break
                return res
            else:
                return None
    return None


def _ike_chosen_label(chosen: list) -> dict:
    rev = lambda table, tid: next((k for k, v in table.items() if v == tid), str(tid))
    out: dict = {}
    for ttype, tid, keylen in chosen or []:
        if ttype == 1:
            name = next((k for k, (i, kl) in IKE_ENCR.items() if i == tid and (kl == keylen or kl is None)), f"ENCR {tid}")
            out["encryption"] = name
        elif ttype == 2:
            out["prf"] = rev(IKE_PRF, tid)
        elif ttype == 3:
            out["integrity"] = rev(IKE_INTEG, tid)
        elif ttype == 4:
            out["dh"] = tid
            out["dh_name"] = IKE_DH_NAMES.get(tid, f"DH group {tid}")
        elif ttype == 6:
            out["addke"] = IKE_MLKEM.get(tid, f"KE {tid}")
    return out


def _ikev1_main_mode(spi: bytes, _cookie) -> bytes:
    """IKEv1 Main Mode first message with four common suites (AES/3DES, SHA-1/SHA-256, PSK/RSA, group 2/14)."""
    suites = [(7, 256, 2, 1, 14), (7, 128, 2, 1, 2), (5, None, 2, 1, 2), (7, 256, 4, 3, 14)]
    tps = b""
    for n, (enc, kl, hsh, auth, grp) in enumerate(suites):
        attrs = struct.pack("!HH", 0x8001, enc) + (struct.pack("!HH", 0x800E, kl) if kl else b"")
        attrs += struct.pack("!HHHHHHHHHH", 0x8002, hsh, 0x8003, auth, 0x8004, grp, 0x800B, 1, 0x800C, 28800)
        body = struct.pack("!BBBB", n + 1, 1, 0, 0) + attrs
        tps += struct.pack("!BBH", 0 if n == len(suites) - 1 else 3, 0, 4 + len(body)) + body
    prop = struct.pack("!BBBB", 1, 1, 0, len(suites)) + tps
    prop = struct.pack("!BBH", 0, 0, 4 + len(prop)) + prop
    sa = struct.pack("!II", 1, 1) + prop
    sa = struct.pack("!BBH", 0, 0, 4 + len(sa)) + sa
    return spi + b"\x00" * 8 + struct.pack("!BBBBII", 1, 0x10, 2, 0, 0, 28 + len(sa)) + sa


def probe_ike(host: str) -> dict:
    """What the IPsec gateway on UDP 500 accepts. Returns {"status": "answered"|"no_answer", ...}."""
    modern = dict(encr=["AES-CBC-256", "AES-CBC-128"], prf=["SHA2-256", "SHA2-384", "SHA2-512", "SHA1"],
                  integ=["SHA2-256", "SHA2-384", "SHA2-512", "SHA1"], dh=[19, 20, 21, 31, 14, 15, 16])
    gcm = dict(encr=["AES-GCM-256", "AES-GCM-128"], prf=["SHA2-256", "SHA2-384", "SHA2-512", "SHA1"], integ=[], dh=[19, 20, 21, 31, 14, 15, 16])
    legacy = dict(encr=["AES-CBC-256", "AES-CBC-128", "3DES", "DES"], prf=["SHA2-256", "SHA1", "MD5"],
                  integ=["SHA2-256", "SHA1", "MD5"], dh=[14, 19, 20, 5, 2, 1])

    def offer(proposals, group):
        return lambda spi, ck: _ike_sa_init(spi, proposals, group, ck)

    def run(proposals, group):
        res = _ike_exchange(host, offer(proposals, group))
        # INVALID_KE_PAYLOAD: the gateway wants another group from the offer; send the KE again in that group.
        want = next((struct.unpack("!H", d[:2])[0] for t, d in (res or {}).get("notify", []) if t == 17 and len(d) >= 2), None)
        if want and want in IKE_DH_LEN and want != group:
            res = _ike_exchange(host, offer(proposals, want))
        return res

    out: dict = {"status": "no_answer", "accepted_weak": [], "rejected_weak": []}
    base = run([gcm, modern], 19)
    if base is None:
        v1 = _ike_exchange(host, _ikev1_main_mode)
        if v1 and v1.get("version") == 1:
            out.update(status="answered", ikev2=False, ikev1=True, ikev1_accepts=bool(v1.get("chosen") is not None))
        return out
    out["status"] = "answered"
    out["ikev2"] = True
    if base.get("chosen"):
        out["preferred"] = _ike_chosen_label(base["chosen"])
        ref = {"encr": [out["preferred"].get("encryption", "AES-CBC-256")], "prf": [out["preferred"].get("prf", "SHA2-256")],
               "integ": [out["preferred"]["integrity"]] if out["preferred"].get("integrity") else [], "dh": [out["preferred"].get("dh", 14)]}
    else:
        lg = run([legacy], 14)
        if not (lg and lg.get("chosen")):
            out["note"] = "The gateway answered but accepted none of the offered suites (it may accept only configured peers)."
            return out
        out["preferred"] = _ike_chosen_label(lg["chosen"])
        out["legacy_only"] = True
        ref = {"encr": [out["preferred"].get("encryption", "3DES")], "prf": [out["preferred"].get("prf", "SHA1")],
               "integ": [out["preferred"]["integrity"]] if out["preferred"].get("integrity") else [], "dh": [out["preferred"].get("dh", 2)]}
    if not ref["integ"] and not ref["encr"][0].startswith("AES-GCM"):
        ref["integ"] = ["SHA2-256"]
    cbc = dict(ref)
    if ref["encr"][0].startswith("AES-GCM"):
        cbc = {"encr": ["AES-CBC-256"], "prf": ref["prf"], "integ": ["SHA2-256", "SHA1"], "dh": ref["dh"]}

    tests = [(f"DH group {g} ({IKE_DH_NAMES[g]})", {**ref, "dh": [g]}, g) for g in (1, 2, 5)]
    tests += [(name, {**cbc, "encr": [name]}, cbc["dh"][0]) for name in ("3DES", "DES")]
    tests += [(f"{h} integrity / PRF", {**cbc, "prf": [h], "integ": [h]}, cbc["dh"][0]) for h in ("MD5", "SHA1")]
    for label, prop, group in tests:
        res = _ike_exchange(host, offer([prop], group))
        if res and res.get("chosen"):
            out["accepted_weak"].append(label)
        elif res is not None:
            out["rejected_weak"].append(label)

    pq = _ike_exchange(host, offer([{**ref, "addke": [36, 37, 35]}, ref], ref["dh"][0]))
    out["pqc"] = bool(pq and any(t == 6 for t, _, _ in (pq.get("chosen") or [])))
    if out["pqc"]:
        out["pqc_kem"] = next((IKE_MLKEM.get(tid, f"KE {tid}") for t, tid, _ in pq["chosen"] if t == 6), None)
    out["pqc_tested"] = pq is not None
    v1 = _ike_exchange(host, _ikev1_main_mode)
    out["ikev1"] = bool(v1 and v1.get("version") == 1)
    out["ikev1_accepts"] = bool(v1 and v1.get("chosen") is not None)
    return out


def _ike_probe_items(host: str, res: dict) -> list[dict]:
    if res.get("status") != "answered":
        return [{"check": "ike", "title": "IKE / IPsec · UDP 500", "status": "not_checked",
                 "summary": "No IKE answer on UDP 500: IPsec is not enabled, or the gateway only answers configured peers / "
                            "filters this scanner's address. Add a read-only login to read the VPN configuration."}]
    items = []
    p = res.get("preferred") or {}
    desc = ", ".join(x for x in [p.get("encryption"), p.get("integrity") and f"integrity {p['integrity']}",
                                  p.get("prf") and f"PRF {p['prf']}", p.get("dh") and f"DH {IKE_DH_NAMES.get(p['dh'], p['dh'])}"] if x)
    if res.get("ikev2"):
        weak = res.get("accepted_weak") or []
        summary = (f"IKEv2 answers. Chose {desc}." if desc else "IKEv2 answers.") + (
            f" Also accepts weak: {', '.join(weak)}." if weak else " Rejected DES, 3DES, MD5, SHA-1 and DH groups 1/2/5 when offered alone.")
        if res.get("note"):
            summary = f"IKEv2 answers. {res['note']}"
        item = {"check": "ike", "title": "IKEv2 proposals · UDP 500", "status": "risk" if weak else "ok", "summary": summary,
                "details": [f"accepted: {w}" for w in weak] + [f"rejected: {w}" for w in res.get("rejected_weak") or []]}
        if weak:
            item.update({"rule_id": "IKE-WEAK-ACCEPTED", "channel": "Classical", "likelihood": 4})
        items.append(item)
        if res.get("pqc_tested") and not res.get("note"):
            pq = {"check": "ike_pqc", "title": "IKEv2 post-quantum key exchange", "status": "ok" if res.get("pqc") else "risk",
                  "summary": "Accepts ML-KEM as an additional key exchange (RFC 9370): quantum-safe." if res.get("pqc")
                  else "No ML-KEM additional key exchange (RFC 9370): VPN traffic recorded today can be decrypted by a future quantum computer."}
            if not res.get("pqc"):
                pq.update({"rule_id": "IKE-NO-PQC", "channel": "Quantum", "likelihood": 3})
            items.append(pq)
    if res.get("ikev1"):
        items.append({"check": "ike", "title": "IKEv1 · UDP 500", "status": "risk",
                      "summary": "IKEv1 is enabled" + (" and accepted a Main Mode offer" if res.get("ikev1_accepts") else "")
                                 + ". IKEv1 is deprecated (RFC 9395); move peers to IKEv2.",
                      "rule_id": "IKEV1-ENABLED", "channel": "Classical", "likelihood": 3})
    elif res.get("ikev2"):
        items.append({"check": "ike", "title": "IKEv1 · UDP 500", "status": "ok", "summary": "IKEv1 did not answer."})
    return items


# ---------------------------------------------------------------------------
# Network devices (router / switch, firewall, VPN gateway) with a read-only login: run the vendor's own
# read-only "show" commands over SSH and read the IKE / IPsec, SNMP and firmware facts from the output.
# Secrets in the output (pre-shared keys, passwords, communities) are hidden before anything is kept.
# ---------------------------------------------------------------------------
DEVICE_VENDORS: dict[str, dict] = {
    "Cisco IOS / IOS-XE": {
        "setup": ["terminal length 0", "terminal width 0"],
        "commands": [("version", "show version"), ("ike", "show crypto isakmp policy"), ("ike", "show crypto ikev2 proposal"),
                     ("ike", "show crypto ikev2 policy"), ("ipsec", "show crypto ipsec transform-set"),
                     ("ipsec", "show crypto ipsec profile"), ("snmp", "show snmp user")],
        "version": r"Cisco IOS.*?Version\s+([\w.()-]+)",
    },
    "Cisco ASA": {
        "setup": ["terminal pager 0"],
        "commands": [("version", "show version"), ("ike", "show running-config crypto ikev1"), ("ike", "show running-config crypto ikev2"),
                     ("ipsec", "show running-config crypto ipsec"), ("snmp", "show running-config snmp-server")],
        "version": r"Adaptive Security Appliance Software Version\s+([\w.()-]+)",
    },
    "FortiGate (FortiOS)": {
        "setup": [],
        "commands": [("version", "get system status"), ("ike", "show full-configuration vpn ipsec phase1-interface"),
                     ("ike", "show full-configuration vpn ipsec phase1"), ("ipsec", "show full-configuration vpn ipsec phase2-interface"),
                     ("ipsec", "show full-configuration vpn ipsec phase2"), ("snmp", "show full-configuration system snmp user"),
                     ("snmp", "show full-configuration system snmp community")],
        "version": r"Version:\s*(.+)",
    },
    "Palo Alto (PAN-OS)": {
        "setup": ["set cli pager off", "set cli config-output-format set"],
        "commands": [("version", "show system info"), ("ike", "show config running | match ike-crypto-profiles"),
                     ("ike", "show config running | match \"ike gateway\""), ("ipsec", "show config running | match ipsec-crypto-profiles"),
                     ("snmp", "show config running | match snmp")],
        "version": r"sw-version:\s*(\S+)",
    },
    "Juniper (Junos)": {
        "setup": ["set cli screen-length 0", "set cli screen-width 0"],
        "commands": [("version", "show version"), ("ike", "show configuration security ike | display set"),
                     ("ipsec", "show configuration security ipsec | display set"), ("snmp", "show configuration snmp | display set")],
        "version": r"Junos:\s*(\S+)",
    },
    "MikroTik (RouterOS)": {
        "setup": [],
        "user_suffix": "+ct",  # no colours, no terminal detection
        "commands": [("version", "/system resource print"), ("ike", "/ip ipsec profile print detail without-paging"),
                     ("ike", "/ip ipsec peer print detail without-paging"), ("ipsec", "/ip ipsec proposal print detail without-paging"),
                     ("snmp", "/snmp print"), ("snmp", "/snmp community print detail without-paging")],
        "version": r"version:\s*(.+)",
    },
}
DEVICE_OS_CHOICES = set(DEVICE_VENDORS) | {"Linux"}

_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|\x1b[()][A-Z0-9]|\x07")
_MORE_RE = re.compile(r"(?i)(--\s*more\s*--|<--- more --->|press any key to continue)[^\n]*$")
_DENIED_RE = re.compile(r"(?im)^\s*(%\s*invalid|%\s*authorization failed|%\s*unknown command|%\s*incomplete|unknown action|"
                        r"command fail|invalid (input|syntax|command)|syntax error|error:\s*(unknown|permission|access|invalid)|"
                        r"bad command|no such (item|command)|access denied|permission denied|not allowed|unknown command)")
# Everything after one of these words, to the end of the line, is hidden.
_SECRET_RE = re.compile(r"(?i)\b(psksecret|pre-shared-key|pre-shared|psk|secret|password|passwd|key-string|private-key|"
                        r"auth-password|priv-password|encryption-password|authentication-key|privacy-key|ascii-text|"
                        r"hexadecimal|encrypted-password|passphrase|auth-pwd|priv-pwd|community|crypto isakmp key)\b[^\n]*")


def redact_secrets(text: str) -> str:
    text = _SECRET_RE.sub(lambda m: f"{m.group(1)} <hidden>", text)
    return re.sub(r"\$9\$\S+|\bENC\s+\S+", "<hidden>", text)


def _term_clean(raw: bytes) -> str:
    text = _ANSI_RE.sub("", raw.decode("utf-8", "replace")).replace("\r", "")
    while "\b" in text:
        text = re.sub(r"[^\n\b]\b", "", text, count=1) if re.search(r"[^\n\b]\b", text) else text.replace("\b", "")
    return re.sub(r"(?i)--\s*more\s*--|<--- more --->", "", text)


def _ssh_login_command(cred: dict, cred_name: str, host: str, extra: list[str], user_suffix: str = "") -> dict:
    """ssh command line for a login (key or password). Returns {"cmd", "env", "tmp_key"} or {"status", "error"}."""
    import tempfile

    ssh_bin = shutil.which("ssh")
    if not ssh_bin:
        return {"status": "error", "error": "The SSH client is not installed on the scanner."}
    KNOWN_HOSTS_FILE.parent.mkdir(parents=True, exist_ok=True)
    port = int(cred.get("port") or 22)
    args = [ssh_bin, *extra, "-p", str(port),
            "-o", "StrictHostKeyChecking=accept-new", "-o", f"UserKnownHostsFile={KNOWN_HOSTS_FILE}",
            "-o", "ConnectTimeout=10", "-o", "LogLevel=ERROR", "-o", "NumberOfPasswordPrompts=1"]
    env = dict(os.environ)
    prefix: list[str] = []
    tmp_key = None
    if cred.get("key_file") or cred.get("key_data"):
        if cred.get("key_data"):
            key_bytes = (str(cred["key_data"]).strip().replace("\r\n", "\n") + "\n").encode()
        else:
            key_path = Path(str(cred["key_file"]))
            if not key_path.is_absolute():
                key_path = CREDENTIALS_FILE.parent / key_path
            try:
                key_bytes = key_path.read_bytes()
            except OSError:
                return {"status": "no_credential", "error": f"Key file for login '{cred_name}' was not found on the scanner."}
        # ssh refuses keys readable by others; a key mounted from Windows has open permissions, so use a private copy.
        fd, tmp_key = tempfile.mkstemp(prefix="zq-key-")
        with os.fdopen(fd, "wb") as fh:
            fh.write(key_bytes)
        os.chmod(tmp_key, 0o600)
        args += ["-i", tmp_key, "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes", "-o", "PasswordAuthentication=no"]
    else:
        password = os.environ.get(str(cred.get("password_env"))) if cred.get("password_env") else cred.get("password")
        if not password:
            return {"status": "no_credential", "error": f"Login '{cred_name}' has no key_file or password on the scanner."}
        sshpass_bin = shutil.which("sshpass")
        if not sshpass_bin:
            return {"status": "error", "error": "sshpass is not installed on the scanner (needed for password logins)."}
        env["SSHPASS"] = str(password)
        prefix = [sshpass_bin, "-e"]
        args += ["-o", "PubkeyAuthentication=no", "-o", "PreferredAuthentications=password,keyboard-interactive"]
    args.append(f"{cred['username']}{user_suffix}@{host}")
    return {"cmd": prefix + args, "env": env, "tmp_key": tmp_key, "port": port}


def _device_session(host: str, cred: dict, cred_name: str, vendor: dict, total_timeout: int = 180) -> dict:
    """Interactive read-only CLI session: wait for the prompt, run each command, page through --More--."""
    import select

    login = _ssh_login_command(cred, cred_name, host, ["-tt"], vendor.get("user_suffix", ""))
    if "cmd" not in login:
        return login
    deadline = time.monotonic() + total_timeout
    proc = subprocess.Popen(login["cmd"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=login["env"])
    fd = proc.stdout.fileno()
    os.set_blocking(fd, False)
    buf = bytearray()

    def send(text: str) -> None:
        try:
            proc.stdin.write(text.encode())
            proc.stdin.flush()
        except (BrokenPipeError, OSError):
            pass

    def pump(limit: float, done, idle: float = 0.0) -> bool:
        end = min(time.monotonic() + limit, deadline)
        last = time.monotonic()
        while time.monotonic() < end:
            ready, _, _ = select.select([fd], [], [], 0.3)
            if ready:
                try:
                    chunk = os.read(fd, 65536)
                except BlockingIOError:
                    chunk = b""
                if not chunk and proc.poll() is not None:
                    return False
                buf.extend(chunk)
                last = time.monotonic()
                tail = _ANSI_RE.sub("", buf[-200:].decode("utf-8", "replace")).replace("\r", "")
                if _MORE_RE.search(tail):
                    send(" ")
            elif proc.poll() is not None:
                return False
            if done(_term_clean(bytes(buf))) and time.monotonic() - last >= idle:
                return True
        return False

    prompt_re = re.compile(r"(?m)^(.{1,80}?[>#$%])\s*$")
    out: dict = {"outputs": [], "denied": []}
    try:
        ok = pump(30, lambda t: bool(t.strip()) and bool(prompt_re.search(t.rstrip("\n").splitlines()[-1] if t.strip() else "")), idle=1.5)
        text = _term_clean(bytes(buf))
        if not ok:
            kind, msg = _ssh_error_kind(text)
            return {"status": kind, "error": msg if kind != "error" or not text.strip() else
                    "Logged in, but no command prompt appeared. Check the Device OS chosen for this host."}
        prompt = text.rstrip("\n").splitlines()[-1].strip()
        for cmd in vendor.get("setup", []):
            buf.clear()
            send(cmd + "\n")
            pump(10, lambda t: t.rstrip().endswith(prompt) and len(t.strip()) > len(prompt))
        for section, cmd in vendor["commands"]:
            if time.monotonic() > deadline:
                break
            buf.clear()
            send(cmd + "\n")
            pump(45, lambda t: t.rstrip().endswith(prompt) and len(t.strip()) > len(cmd), idle=0.4)
            lines = _term_clean(bytes(buf)).splitlines()
            body = "\n".join(ln for ln in lines[1:] if ln.strip() and ln.strip() != prompt)
            if _DENIED_RE.search(body):
                out["denied"].append(cmd)
                body = ""
            out["outputs"].append({"section": section, "command": cmd, "text": body})
        send("exit\n")
    finally:
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
        if login.get("tmp_key"):
            try:
                os.remove(login["tmp_key"])
            except OSError:
                pass
    out["status"] = "ok"
    out["port"] = login["port"]
    return out


_DH_NAME_TO_GROUP = {"modp768": 1, "modp1024": 2, "modp1536": 5, "modp2048": 14, "modp3072": 15, "modp4096": 16,
                     "modp6144": 17, "modp8192": 18, "ecp256": 19, "ecp384": 20, "ecp521": 21, "curve25519": 31,
                     "x25519": 31, "curve448": 32, "x448": 32}


def analyze_vpn_crypto(text: str) -> dict:
    """Algorithms named in IKE / IPsec configuration text (any vendor). Only what is written in the text is reported."""
    t = text.lower()
    enc = set()
    if re.search(r"3des|des3|triple[- ]des|des-ede3|three key triple", t):
        enc.add("3DES")
    if re.search(r"(?<![\w-])des(?!-ede|\w)|data encryption standard \(56", t):
        enc.add("DES")
    for bits in sorted(set(re.findall(r"aes[-_ ]?(?:cbc[-_ ]?)?(128|192|256)(?![-_]?gcm)|advanced encryption standard \((128|192|256)", t)), key=str):
        b = next(x for x in bits if x)
        enc.add(f"AES-{b}")
    for b in set(re.findall(r"aes[-_]?(128|256)[-_]?gcm|gcm[-_]?(?:16[-_]?)?(128|256)", t)):
        enc.add(f"AES-GCM-{next(x for x in b if x)}")
    if "chacha20" in t:
        enc.add("ChaCha20")
    integ = set()
    if re.search(r"(?<![\w])md5|message digest 5", t):
        integ.add("MD5")
    if re.search(r"sha-?1(?!\d)|hmac-sha1|(?<![\w-])sha(?![\w-])|secure hash standard(?! 2)", t):
        integ.add("SHA-1")
    for b in set(re.findall(r"sha-?2?-?(256|384|512)|secure hash standard 2 \((256|384|512)", t)):
        integ.add(f"SHA-{next(x for x in b if x)}")
    dh = set()
    for nums in re.findall(r"(?:dh-?group|dhgrp|pfs-?group|diffie-hellman group:?\s*#?|(?<![\w-])group)\s*[:=]?\s*\[?\s*((?:\d{1,2}(?:[\s,\]]+|$))+)", t):
        dh.update(int(n) for n in re.findall(r"\d{1,2}", nums))
    for name, g in _DH_NAME_TO_GROUP.items():
        if name in t:
            dh.add(g)
    dh &= set(IKE_DH_NAMES)
    ikev1 = bool(re.search(r"protection suite of priority|crypto ikev1 enable|set ike-version 1\b|"
                           r"protocol version (ikev1|ikev2-preferred)|version v1-only|exchange-mode=(main|aggressive)|"
                           r"keyexchange\s*=\s*ikev1", t))
    gateways = set(re.findall(r"set security ike gateway (\S+)", t))
    if gateways and gateways - set(re.findall(r"set security ike gateway (\S+) version v2-only", t)):
        ikev1 = True  # Junos gateways are IKEv1 unless set to v2-only
    aggressive = bool(re.search(r"(?<!no )(?<!disable )aggressive(?!-mode disable)", t))
    pqc = bool(re.search(r"ml-?kem|kyber|(?<![\w-])ppk(?![\w])|post-?quantum|additional-key-exchange|addke\d", t))
    return {"encryption": sorted(enc), "integrity": sorted(integ), "dh_groups": sorted(dh),
            "dh_names": [IKE_DH_NAMES[g] for g in sorted(dh)], "ikev1": ikev1,
            "aggressive": aggressive, "pqc": pqc}


def _vpn_crypto_items(title: str, cfg: dict, source: str) -> list[dict]:
    items = []
    weak = [e for e in cfg["encryption"] if e in ("DES", "3DES")] + [h for h in cfg["integrity"] if h in ("MD5", "SHA-1")]
    weak += [f"DH {g} ({IKE_DH_NAMES[g]})" for g in cfg["dh_groups"] if g in IKE_WEAK_DH]
    parts = []
    if cfg["encryption"]:
        parts.append("encryption " + ", ".join(cfg["encryption"]))
    if cfg["integrity"]:
        parts.append("integrity " + ", ".join(cfg["integrity"]))
    if cfg["dh_groups"]:
        parts.append("DH " + ", ".join(f"{g}" for g in cfg["dh_groups"]))
    summary = ("Configured: " + "; ".join(parts) + ".") if parts else "No algorithms found in the configuration."
    if weak:
        summary += f" Weak: {', '.join(weak)}."
    it = {"check": "vpn_config", "title": title, "status": "risk" if weak else "ok", "summary": summary, "source": source}
    if weak:
        it.update({"rule_id": "VPN-CONFIG-WEAK-ALGORITHMS", "channel": "Classical", "likelihood": 4})
    items.append(it)
    if cfg["ikev1"]:
        items.append({"check": "vpn_config", "title": f"{title} · IKE version", "status": "risk", "source": source,
                      "summary": "IKEv1 is configured" + (" with Aggressive Mode (exposes the PSK hash)" if cfg["aggressive"] else "")
                                 + ". Move tunnels to IKEv2.",
                      "rule_id": "VPN-CONFIG-IKEV1", "channel": "Classical", "likelihood": 4 if cfg["aggressive"] else 3})
    pq = {"check": "vpn_config", "title": f"{title} · post-quantum", "status": "ok" if cfg["pqc"] else "risk", "source": source,
          "summary": "ML-KEM / PPK is configured: quantum-safe key exchange." if cfg["pqc"]
          else "No ML-KEM additional key exchange or PPK configured: tunnels are not quantum-safe."}
    if not cfg["pqc"]:
        pq.update({"rule_id": "VPN-CONFIG-NO-PQC", "channel": "Quantum", "likelihood": 3})
    items.append(pq)
    return items


def run_device_inventory(host: str, cred: dict, cred_name: str, device_os: str) -> dict:
    vendor = DEVICE_VENDORS[device_os]
    sess = _device_session(host, cred, cred_name, vendor)
    if sess.get("status") != "ok":
        return {"status": sess.get("status"), "error": sess.get("error"), "device_os": device_os}
    by = {}
    for o in sess["outputs"]:
        by.setdefault(o["section"], []).append(o["text"])
    joined = {k: "\n".join(v) for k, v in by.items()}
    m = re.search(vendor["version"], joined.get("version", ""))
    inv = {"status": "ok", "device_os": device_os, "username": cred["username"], "port": sess["port"],
           "firmware": m.group(1).strip()[:80] if m else None, "denied": sess["denied"]}
    vpn_text = joined.get("ike", "") + "\n" + joined.get("ipsec", "")
    inv["vpn_present"] = bool(vpn_text.strip())
    inv["vpn"] = analyze_vpn_crypto(vpn_text) if vpn_text.strip() else None
    snmp = joined.get("snmp", "")
    sl = snmp.lower()
    inv["snmp"] = {
        "v3_weak": sorted({x for x, pat in (("MD5", r"md5"), ("SHA-1", r"(?<![\w-])sha(?:-?1)?(?![\w\d-])"), ("DES", r"(?<![\w-])des(?![\w-])|3des"))
                           if re.search(pat, sl)}),
        "v1_v2c": bool(re.search(r"(?m)^\s*snmp-server community|^set snmp community|\bv2c\b|config system snmp community\s*\n\s*edit|"
                                 r"^\s*\d+\s+[\w*]*\s*name=", sl)) and "enabled: no" not in sl,
    } if snmp.strip() else None
    # Keep only redacted lines that name algorithms, so the scan record holds no secrets and no full configs.
    keep = re.compile(r"(?i)aes|des|sha|md5|group|dh|ike|version|encryption|hash|integrity|prf|pfs|lifetime|mode|proposal|snmp|ppk|ml-?kem")
    inv["evidence"] = [redact_secrets(ln.strip())[:200] for ln in vpn_text.splitlines() + snmp.splitlines() if keep.search(ln)][:60]
    return inv


def _device_inventory_items(inv: dict, cred_name: str) -> list[dict]:
    title = f"Device login · {inv.get('device_os')} · {cred_name}"
    if inv.get("status") != "ok":
        return [{"check": "device_login", "title": title, "status": "unknown", "summary": inv.get("error") or "Login failed."}]
    items = [{"check": "device_login", "title": title, "status": "info",
              "summary": f"Logged in read-only. Firmware {inv.get('firmware') or 'not reported'}."
                         + (f" {len(inv['denied'])} command(s) were not allowed for this account." if inv.get("denied") else ""),
              "details": [f"not allowed: {c}" for c in inv.get("denied") or []]}]
    if inv.get("vpn"):
        vitems = _vpn_crypto_items("IKE / IPsec configuration", inv["vpn"], "device configuration")
        vitems[0]["details"] = inv.get("evidence") or []
        items += vitems
    else:
        items.append({"check": "vpn_config", "title": "IKE / IPsec configuration", "status": "info",
                      "summary": "No IKE / IPsec configuration was returned (none configured, or the commands were not allowed)."})
    sn = inv.get("snmp")
    if sn is not None:
        weak = (["SNMP v1/v2c (community strings in clear text)"] if sn["v1_v2c"] else []) + \
               ([f"SNMPv3 with {', '.join(sn['v3_weak'])}"] if sn["v3_weak"] else [])
        it = {"check": "snmp", "title": "SNMP", "status": "risk" if weak else "ok",
              "summary": ("Weak: " + "; ".join(weak) + ".") if weak else "No SNMP v1/v2c and no MD5 / SHA-1 / DES in SNMPv3 users."}
        if weak:
            it.update({"rule_id": "DEVICE-SNMP-WEAK", "channel": "Classical", "likelihood": 3})
        items.append(it)
    return items


# ---------------------------------------------------------------------------
# Windows hosts with a read-only login over Windows' own OpenSSH Server. A PowerShell script is sent on stdin
# ("-Command -" mode, one statement per line) and only reads: registry values, the certificate store (public part),
# TLS cipher suite / curve lists. It writes nothing and never touches private keys.
# ---------------------------------------------------------------------------
WINDOWS_INVENTORY_SCRIPT = r"""$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
Write-Output '=== zq:begin'
Write-Output '=== zq:os'
$o = Get-CimInstance Win32_OperatingSystem; Write-Output ($o.Caption + '|' + $o.Version + '|' + $o.BuildNumber)
Write-Output '=== zq:schannel'
foreach ($p in 'SSL 2.0','SSL 3.0','TLS 1.0','TLS 1.1','TLS 1.2','TLS 1.3') { foreach ($r in 'Server','Client') { $v = Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\$p\$r"; if ($v) { Write-Output ($p + '|' + $r + '|' + $v.Enabled + '|' + $v.DisabledByDefault) } } }
Write-Output '=== zq:ciphersuites'
$cs = Get-TlsCipherSuite; if ($cs) { $cs | ForEach-Object { Write-Output $_.Name } } else { $f = (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Cryptography\Configuration\SSL\00010002').Functions; if ($f) { ($f -split ',') | ForEach-Object { Write-Output $_ } } }
Write-Output '=== zq:curves'
Get-TlsEccCurve | ForEach-Object { Write-Output $_ }
Write-Output '=== zq:certs'
Get-ChildItem Cert:\LocalMachine\My | ForEach-Object { $c = $_; $b = ''; try { $b = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($c).KeySize } catch {}; if (-not $b) { try { $b = [Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPublicKey($c).KeySize } catch {} }; Write-Output ($c.Subject + '|' + $c.PublicKey.Oid.FriendlyName + '|' + $b + '|' + $c.SignatureAlgorithm.FriendlyName + '|' + $c.NotAfter.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') + '|' + $c.Thumbprint) }
Write-Output '=== zq:iis'
Import-Module WebAdministration; Get-ChildItem IIS:\SslBindings | ForEach-Object { Write-Output ($_.IPAddress.ToString() + '|' + $_.Port + '|' + $_.Host + '|' + $_.Thumbprint) }
Write-Output '=== zq:dotnet'
foreach ($k in 'HKLM:\SOFTWARE\Microsoft\.NETFramework\v4.0.30319','HKLM:\SOFTWARE\WOW6432Node\Microsoft\.NETFramework\v4.0.30319') { $v = Get-ItemProperty -Path $k; Write-Output ($k + '|' + $v.SchUseStrongCrypto + '|' + $v.SystemDefaultTlsVersions) }
Write-Output '=== zq:rdp'
$v = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'; if ($v) { Write-Output ('' + $v.SecurityLayer + '|' + $v.MinEncryptionLevel + '|' + $v.UserAuthentication) }
Write-Output '=== zq:disks'
$sh = New-Object -ComObject Shell.Application
[System.IO.DriveInfo]::GetDrives() | Where-Object { $_.DriveType -eq 'Fixed' } | ForEach-Object { Write-Output ($_.Name.Substring(0,2) + '|' + $sh.NameSpace($_.Name).Self.ExtendedProperty('System.Volume.BitLockerProtection')) }
Write-Output '=== zq:mssql'
$n = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\Instance Names\SQL'; if ($n) { $n.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object { $id = $_.Value; $b = "HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\$id"; $s = Get-ItemProperty "$b\MSSQLServer\SuperSocketNetLib"; $v = (Get-ItemProperty "$b\Setup").Version; Write-Output ($_.Name + '|' + $id + '|' + $v + '|' + $s.ForceEncryption + '|' + $s.ForceStrict + '|' + $s.Certificate) } }
Write-Output '=== zq:sqlnet'
$homes = @(); Get-ChildItem 'HKLM:\SOFTWARE\ORACLE' | Where-Object { $_.PSChildName -like 'KEY_*' } | ForEach-Object { $homes += (Get-ItemProperty $_.PSPath).ORACLE_HOME }; if ($env:TNS_ADMIN) { $homes += $env:TNS_ADMIN }; foreach ($h in ($homes | Where-Object { $_ } | Select-Object -Unique)) { foreach ($f in @("$h\network\admin\sqlnet.ora", "$h\sqlnet.ora")) { if (Test-Path $f) { Write-Output ($f + '|#file'); Select-String -Path $f -Pattern '^\s*(SQLNET\.(ENCRYPTION|CRYPTO_CHECKSUM)\w*|SQLNET\.ALLOW_WEAK_CRYPTO\w*|SSL_VERSION|SSL_CIPHER_SUITES)\s*=' | ForEach-Object { Write-Output ($f + '|' + $_.Line) } } } }
Write-Output '=== zq:end'

"""

# NULL suites are left out: Windows lists them, but uses them only if an application asks for no encryption.
_WIN_WEAK_SUITE = re.compile(r"(?i)rc4|3des|_des_|export|_md5")


def run_windows_inventory(host: str, cred: dict, cred_name: str, timeout: int = 90) -> dict:
    login = _ssh_login_command(cred, cred_name, host, ["-T"])
    if "cmd" not in login:
        return login
    try:
        proc = subprocess.run(login["cmd"] + ["powershell -NoProfile -NonInteractive -NoLogo -Command -"],
                              input=WINDOWS_INVENTORY_SCRIPT, capture_output=True, text=True, errors="replace",
                              timeout=timeout, env=login["env"])
    except subprocess.TimeoutExpired:
        return {"status": "error", "error": f"Windows inventory did not finish within {timeout}s."}
    finally:
        if login.get("tmp_key"):
            try:
                os.remove(login["tmp_key"])
            except OSError:
                pass
    if "=== zq:begin" not in proc.stdout:
        kind, msg = _ssh_error_kind(proc.stderr)
        if kind == "error" and not proc.stderr.strip():
            msg = "Logged in, but PowerShell did not run. Check that the host is Windows with OpenSSH Server."
        return {"status": kind, "error": msg}
    sections: dict[str, list[str]] = {}
    current = None
    for line in proc.stdout.replace("\r", "").splitlines():
        if line.startswith("=== zq:"):
            current = line[7:].strip()
            sections[current] = []
        elif current and line.strip():
            sections[current].append(line.strip())
    inv: dict = {"status": "ok", "username": cred["username"], "port": login["port"], "platform": "windows"}
    osl = (sections.get("os") or [""])[0].split("|")
    inv["os"] = osl[0] or None
    inv["build"] = osl[2] if len(osl) > 2 else None
    proto = {}
    for line in sections.get("schannel", []):
        p = line.split("|")
        if len(p) >= 4:
            proto.setdefault(p[0], {})[p[1].lower()] = {"enabled": p[2] or None, "disabled_by_default": p[3] or None}
    inv["schannel"] = proto
    inv["cipher_suites"] = sections.get("ciphersuites", [])[:120]
    inv["curves"] = sections.get("curves", [])[:40]
    certs = []
    for line in sections.get("certs", []):
        p = line.split("|")
        if len(p) >= 6:
            expired = None
            try:
                expired = datetime.strptime(p[4], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc) < datetime.now(timezone.utc)
            except ValueError:
                pass
            certs.append({"path": p[0][:120], "key_algorithm": p[1], "bits": int(p[2]) if p[2].isdigit() else None,
                          "signature": p[3], "not_after": p[4], "expired": expired, "thumbprint": p[5][:40]})
    inv["certificates"] = certs
    inv["iis_bindings"] = sections.get("iis", [])[:30]
    inv["dotnet"] = sections.get("dotnet", [])
    rdp = (sections.get("rdp") or [""])[0].split("|")
    inv["rdp"] = {"security_layer": rdp[0] or None, "min_encryption": rdp[1] if len(rdp) > 1 else None} if rdp[0] else None
    inv["sqlnet"] = sections.get("sqlnet", [])[:40]
    inv["mssql_config"] = sections.get("mssql", [])[:20]
    inv["disks"] = sections.get("disks", [])[:26]
    return inv


def _windows_inventory_items(inv: dict, cred_name: str) -> list[dict]:
    title = f"Windows login · {cred_name}"
    if inv.get("status") != "ok":
        return [{"check": "ssh_login", "title": title, "status": "unknown", "summary": inv.get("error") or "Login failed."}]
    items = [{"check": "ssh_login", "title": title, "status": "ok",
              "summary": f"Logged in as {inv.get('username')} and read {inv.get('os') or 'Windows'}" + (f" (build {inv['build']})" if inv.get("build") else "") + "."}]

    # SChannel: explicit registry settings only. A missing key means the Windows default for this version applies;
    # what the server really offers is in the TLS results of the network scan.
    old_on, explicit = [], []
    for p, roles in sorted((inv.get("schannel") or {}).items()):
        srv = roles.get("server") or {}
        if srv.get("enabled") is not None or srv.get("disabled_by_default") is not None:
            on = srv.get("enabled") not in ("0", None) and srv.get("disabled_by_default") != "1"
            explicit.append(f"{p} {'on' if on else 'off'}")
            if on and p in ("SSL 2.0", "SSL 3.0", "TLS 1.0", "TLS 1.1"):
                old_on.append(p)
    it = {"check": "win_schannel", "title": "SChannel protocols (registry)", "status": "risk" if old_on else "info",
          "summary": ("Server side set to: " + ", ".join(explicit) + "." if explicit else
                      "No protocol is set in the registry, so the Windows default applies. The TLS results of the network scan show what is actually offered.")
                     + (f" Old protocols switched on: {', '.join(old_on)}." if old_on else "")}
    if old_on:
        it.update({"rule_id": "WIN-SCHANNEL-OLD-PROTOCOL", "channel": "Classical", "likelihood": 4})
    items.append(it)

    suites = inv.get("cipher_suites") or []
    if suites:
        weak = [s for s in suites if _WIN_WEAK_SUITE.search(s)]
        it = {"check": "win_ciphers", "title": "TLS cipher suites (order)", "status": "risk" if weak else "ok",
              "summary": f"{len(suites)} cipher suites enabled." + (f" Weak: {', '.join(weak[:6])}." if weak else " No RC4, DES, 3DES, EXPORT or MD5 suites.")
                         + (" NULL suites are listed but only used if an application asks for no encryption." if any("_NULL_" in x.upper() for x in suites) else ""),
              "details": suites[:25]}
        if weak:
            it.update({"rule_id": "WIN-WEAK-CIPHER-SUITES", "channel": "Classical", "likelihood": 4})
        items.append(it)
    curves = inv.get("curves") or []
    if curves:
        pq = [c for c in curves if re.search(r"(?i)ml-?kem|kyber", c)]
        it = {"check": "win_curves", "title": "TLS key-exchange groups", "status": "ok" if pq else "risk",
              "summary": f"Enabled: {', '.join(curves[:8])}." + (" Includes ML-KEM (post-quantum)." if pq else " No ML-KEM group: TLS key exchange is not quantum-safe."),
              "details": curves}
        if not pq:
            it.update({"rule_id": "WIN-TLS-NO-PQC", "channel": "Quantum", "likelihood": 3})
        items.append(it)

    certs = inv.get("certificates") or []
    if certs:
        expired = [c for c in certs if c.get("expired")]
        weak_c = [c for c in certs if ("rsa" in str(c.get("key_algorithm")).lower() and (c.get("bits") or 4096) < 2048)
                  or re.search(r"(?i)sha1|md5", str(c.get("signature")))]
        counts: dict[str, int] = {}
        for c in certs:
            counts[_cert_key_label(c)] = counts.get(_cert_key_label(c), 0) + 1
        summary = f"{len(certs)} certificate(s) in LocalMachine\\My: " + ", ".join(f"{n}× {a}" for a, n in sorted(counts.items())) + "."
        if expired:
            summary += f" {len(expired)} expired."
        if weak_c:
            summary += f" {len(weak_c)} with a weak key or SHA-1 / MD5 signature."
        it = {"check": "host_certs", "title": "Certificates in the Windows store", "status": "risk" if (expired or weak_c) else "info",
              "summary": summary, "details": [f"{c['path']} · {_cert_key_label(c)} · {c.get('signature')} · expires {c.get('not_after')}" for c in certs[:15]]}
        if expired or weak_c:
            it.update({"rule_id": "HOST-CERT-WEAK-OR-EXPIRED", "channel": "Classical", "likelihood": 4})
        items.append(it)
    if inv.get("iis_bindings"):
        items.append({"check": "win_iis", "title": "IIS HTTPS bindings", "status": "info",
                      "summary": f"{len(inv['iis_bindings'])} HTTPS binding(s) (address | port | host name | certificate thumbprint).",
                      "details": inv["iis_bindings"]})

    dn = inv.get("dotnet") or []
    if dn:
        # A line is "path|SchUseStrongCrypto|SystemDefaultTlsVersions"; either value 1 means .NET uses strong TLS.
        weak_dn = [ln for ln in dn if ln.split("|")[1:2] != ["1"] and ln.split("|")[2:3] != ["1"]]
        it = {"check": "win_dotnet", "title": ".NET Framework TLS", "status": "risk" if weak_dn else "ok",
              "summary": "SchUseStrongCrypto / SystemDefaultTlsVersions not set: older .NET apps may still use TLS 1.0." if weak_dn
              else ".NET apps use the system TLS settings (strong crypto on)."}
        if weak_dn:
            it.update({"rule_id": "WIN-DOTNET-WEAK-TLS", "channel": "Classical", "likelihood": 2})
        items.append(it)
    rdp = inv.get("rdp")
    if rdp and rdp.get("security_layer") is not None:
        layer = {"0": "RDP security (no TLS)", "1": "Negotiate", "2": "TLS"}.get(str(rdp["security_layer"]), str(rdp["security_layer"]))
        it = {"check": "win_rdp", "title": "Remote Desktop security layer", "status": "risk" if str(rdp["security_layer"]) == "0" else "ok",
              "summary": f"Security layer: {layer}."}
        if str(rdp["security_layer"]) == "0":
            it.update({"rule_id": "WIN-RDP-NO-TLS", "channel": "Classical", "likelihood": 4})
        items.append(it)
    items += _bitlocker_items(inv.get("disks") or [])
    return items


# ---------------------------------------------------------------------------
# Databases. SQL Server: TDS PRELOGIN tells whether the server supports / requires encryption, then a TLS handshake
# carried inside TDS packets gives the TLS version, cipher and certificate (no login). Oracle: sqlnet.ora (read over
# the host login) gives Native Network Encryption settings. Nothing is sent that logs in to the database.
# ---------------------------------------------------------------------------
MSSQL_ENCRYPT = {0: "off", 1: "on", 2: "not supported", 3: "required"}


def _tds_packet(ptype: int, payload: bytes, packet_id: int = 1) -> bytes:
    return struct.pack("!BBHHBB", ptype, 0x01, 8 + len(payload), 0, packet_id, 0) + payload


def _tds_read(sock: socket.socket) -> tuple[int, bytes]:
    """One TDS message (all packets up to end-of-message)."""
    data, ptype = b"", 0
    while True:
        hdr = b""
        while len(hdr) < 8:
            chunk = sock.recv(8 - len(hdr))
            if not chunk:
                raise ConnectionError("closed")
            hdr += chunk
        ptype, status, length = hdr[0], hdr[1], struct.unpack("!H", hdr[2:4])[0]
        body = b""
        while len(body) < length - 8:
            chunk = sock.recv(length - 8 - len(body))
            if not chunk:
                raise ConnectionError("closed")
            body += chunk
        data += body
        if status & 0x01:
            return ptype, data


def _prelogin_payload(encrypt: int) -> bytes:
    opts = [(0x00, b"\x00" * 6), (0x01, bytes([encrypt])), (0x02, b"\x00"), (0x03, b"\x00" * 4), (0x04, b"\x00")]
    head_len = 5 * len(opts) + 1
    head, data = b"", b""
    for token, value in opts:
        head += struct.pack("!BHH", token, head_len + len(data), len(value))
        data += value
    return head + b"\xff" + data


def _prelogin_parse(body: bytes) -> dict:
    out, pos = {}, 0
    while pos < len(body) and body[pos] != 0xFF and pos + 5 <= len(body):
        token, off, ln = struct.unpack("!BHH", body[pos:pos + 5])
        val = body[off:off + ln]
        if token == 0x00 and len(val) >= 4:
            out["version"] = f"{val[0]}.{val[1]}.{struct.unpack('!H', val[2:4])[0]}"
        elif token == 0x01 and val:
            out["encryption"] = MSSQL_ENCRYPT.get(val[0], str(val[0]))
        pos += 5
    return out


def _tls_ctx(version=None):
    import ssl

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.set_ciphers("ALL:@SECLEVEL=0")
    except ssl.SSLError:
        pass
    if version is not None:
        ctx.minimum_version = version
        ctx.maximum_version = version
    return ctx


def _tds_tls_handshake(host: str, port: int, version=None, timeout: float = 6.0) -> dict | None:
    """PRELOGIN, then a TLS handshake wrapped in TDS PRELOGIN packets (TDS 7.x). Returns TLS facts or None."""
    import ssl

    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(_tds_packet(0x12, _prelogin_payload(1)))
        _, body = _tds_read(sock)
        pre = _prelogin_parse(body)
        if pre.get("encryption") == "not supported":
            return {"prelogin": pre, "tls": None}
        inc, out = ssl.MemoryBIO(), ssl.MemoryBIO()
        tls = _tls_ctx(version).wrap_bio(inc, out, server_hostname=None)
        pid = 1
        for _ in range(12):
            try:
                tls.do_handshake()
                break
            except ssl.SSLWantReadError:
                pass
            pending = out.read()
            if pending:
                pid += 1
                sock.sendall(_tds_packet(0x12, pending, pid & 0xFF))
            _, data = _tds_read(sock)
            inc.write(data)
        else:
            return None
        pending = out.read()
        if pending:  # client Finished etc.
            sock.sendall(_tds_packet(0x12, pending, (pid + 1) & 0xFF))
        return {"prelogin": pre, "tls": {"version": tls.version(), "cipher": (tls.cipher() or [None])[0],
                                         "cert_der": tls.getpeercert(binary_form=True)}}


def _cert_facts_from_der(der: bytes | None) -> dict | None:
    if not der:
        return None
    try:
        txt = subprocess.run(["openssl", "x509", "-inform", "DER", "-noout", "-subject", "-issuer", "-enddate", "-text"],
                             input=der, capture_output=True, timeout=15).stdout.decode("utf-8", "replace")
    except (OSError, subprocess.TimeoutExpired):
        return None
    get = lambda pat: (re.search(pat, txt, re.M).group(1).strip() if re.search(pat, txt, re.M) else None)
    end = get(r"^notAfter=(.+)$")
    expired = None
    try:
        expired = datetime.strptime(end, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc) < datetime.now(timezone.utc) if end else None
    except ValueError:
        pass
    bits = get(r"Public-Key:\s*\((\d+) bit\)")
    subject, issuer = get(r"^subject=(.+)$"), get(r"^issuer=(.+)$")
    return {"subject": subject, "issuer": issuer, "key_algorithm": get(r"Public Key Algorithm:\s*(\S+)"),
            "bits": int(bits) if bits else None, "signature": get(r"Signature Algorithm:\s*(\S+)"), "not_after": end,
            "expired": expired, "self_signed": bool(subject and subject == issuer),
            "sql_fallback": bool(subject and "SSL_Self_Signed_Fallback" in subject)}


def sql_browser_instances(host: str, timeout: float = 2.0) -> list[dict]:
    """SQL Server Browser (UDP 1434): instance names, versions and TCP ports."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout)
            s.sendto(b"\x02", (socket.gethostbyname(host), 1434))
            data, _ = s.recvfrom(65535)
    except OSError:
        return []
    text = data[3:].decode("ascii", "replace")
    out = []
    for block in text.split(";;"):
        f = block.split(";")
        kv = {f[i].lower(): f[i + 1] for i in range(0, len(f) - 1, 2)}
        if kv.get("instancename"):
            out.append({"instance": kv["instancename"], "version": kv.get("version"),
                        "port": int(kv["tcp"]) if str(kv.get("tcp", "")).isdigit() else None})
    return out


def probe_mssql(host: str, port: int) -> dict:
    import ssl

    res: dict = {"port": port, "status": "no_answer"}
    try:
        with socket.create_connection((host, port), timeout=5) as sock:
            sock.settimeout(5)
            sock.sendall(_tds_packet(0x12, _prelogin_payload(0)))  # client says "off": the answer shows what the server enforces
            _, body = _tds_read(sock)
        res.update(status="answered", **_prelogin_parse(body))
    except (OSError, ConnectionError, struct.error):
        # SQL Server 2022 strict mode (TDS 8): TLS comes first, before any TDS packet.
        try:
            ctx = _tls_ctx()
            ctx.set_alpn_protocols(["tds/8.0"])
            with socket.create_connection((host, port), timeout=5) as raw, ctx.wrap_socket(raw) as tls:
                res.update(status="answered", strict=True, encryption="strict (TDS 8)",
                           tls_versions_accepted=[tls.version()], cipher=(tls.cipher() or [None])[0],
                           certificate=_cert_facts_from_der(tls.getpeercert(binary_form=True)))
        except (OSError, ssl.SSLError):
            pass
        return res
    if res.get("encryption") == "not supported":
        return res
    accepted, first = [], None
    for name, ver in (("TLS 1.0", ssl.TLSVersion.TLSv1), ("TLS 1.1", ssl.TLSVersion.TLSv1_1), ("TLS 1.2", ssl.TLSVersion.TLSv1_2)):
        try:
            hs = _tds_tls_handshake(host, port, ver)
        except (OSError, ConnectionError, ssl.SSLError, struct.error, ValueError):
            hs = None
        if hs and hs.get("tls"):
            accepted.append(name)
            first = first or hs["tls"]
    res["tls_versions_accepted"] = accepted
    if first:
        res["cipher"] = first.get("cipher")
        res["certificate"] = _cert_facts_from_der(first.get("cert_der"))
    return res


def _mssql_items(res: dict) -> list[dict]:
    port = res.get("port")
    title = f"SQL Server encryption · port {port}" + (f" ({res['instance']})" if res.get("instance") else "")
    if res.get("status") != "answered":
        return [{"check": "mssql", "title": title, "status": "unknown", "summary": "No TDS answer on this port."}]
    items = []
    enc = res.get("encryption")
    ver = f"SQL Server {res['version']}. " if res.get("version") else ""
    if enc == "not supported":
        items.append({"check": "mssql", "title": title, "status": "risk", "summary": ver + "Encryption is not supported: logins and data travel in clear text.",
                      "rule_id": "MSSQL-NO-ENCRYPTION", "channel": "Classical", "likelihood": 5})
        return items
    if enc == "off":
        items.append({"check": "mssql", "title": title, "status": "risk",
                      "summary": ver + "Encryption is available but not forced: only the login is encrypted unless the client asks for more.",
                      "rule_id": "MSSQL-ENCRYPTION-NOT-FORCED", "channel": "Classical", "likelihood": 3})
    else:
        items.append({"check": "mssql", "title": title, "status": "ok", "summary": ver + f"Encryption {enc}."})
    acc = res.get("tls_versions_accepted") or []
    if acc:
        old = [v for v in acc if v in ("TLS 1.0", "TLS 1.1")]
        it = {"check": "mssql_tls", "title": f"SQL Server TLS · port {port}", "status": "risk" if old else "ok",
              "summary": f"Accepts {', '.join(acc)}" + (f"; cipher {res['cipher']}" if res.get("cipher") else "") + "."
                         + (" Old TLS versions should be switched off." if old else "")}
        if old:
            it.update({"rule_id": "MSSQL-OLD-TLS", "channel": "Classical", "likelihood": 4})
        items.append(it)
    c = res.get("certificate")
    if c:
        weak = (("rsa" in str(c.get("key_algorithm")).lower() and (c.get("bits") or 4096) < 2048)
                or re.search(r"(?i)sha1|md5", str(c.get("signature"))) or c.get("expired"))
        notes = []
        if c.get("sql_fallback"):
            notes.append("SQL Server's own self-signed fallback certificate (no certificate was installed)")
        elif c.get("self_signed"):
            notes.append("Self-signed")
        if c.get("expired"):
            notes.append("Expired")
        it = {"check": "mssql_cert", "title": f"SQL Server certificate · port {port}",
              "status": "risk" if (weak or c.get("sql_fallback")) else "info",
              "summary": f"{_cert_key_label(c)}, {c.get('signature')}, expires {c.get('not_after')}." + (f" {'; '.join(notes)}." if notes else "")}
        if weak or c.get("sql_fallback"):
            it.update({"rule_id": "MSSQL-WEAK-CERT", "channel": "Classical", "likelihood": 3})
        items.append(it)
    return items


_ORA_WEAK = re.compile(r"(?i)\b(des40|des|3des112|3des168|rc4_\d+|md5|sha1)\b")


def analyze_sqlnet(lines: list[str]) -> dict:
    """lines: 'path|PARAMETER = value' from sqlnet.ora files. Oracle defaults apply when a parameter is not set."""
    cfg: dict = {"files": sorted({ln.split("|", 1)[0] for ln in lines if "|" in ln})}
    for ln in lines:
        m = re.match(r"[^|]*\|\s*([A-Z_.]+)\s*=\s*\(?\s*([^)#]*)", ln.strip(), re.I)
        if m:
            cfg[m.group(1).upper()] = m.group(2).strip().strip("()").strip()
    return cfg


def _oracle_items(cfg: dict) -> list[dict]:
    files = ", ".join(cfg.get("files") or []) or "sqlnet.ora"
    enc = (cfg.get("SQLNET.ENCRYPTION_SERVER") or "ACCEPTED").upper()
    chk = (cfg.get("SQLNET.CRYPTO_CHECKSUM_SERVER") or "ACCEPTED").upper()
    types = cfg.get("SQLNET.ENCRYPTION_TYPES_SERVER") or ""
    ctypes = cfg.get("SQLNET.CRYPTO_CHECKSUM_TYPES_SERVER") or ""
    tcps = cfg.get("SSL_VERSION") or ""
    items = []
    it = {"check": "oracle_nne", "title": "Oracle network encryption (sqlnet.ora)", "status": "ok" if enc == "REQUIRED" else "risk", "source": files,
          "summary": f"SQLNET.ENCRYPTION_SERVER = {enc}" + ("" if cfg.get("SQLNET.ENCRYPTION_SERVER") else " (not set, Oracle default)") + ". "
                     + ("Every connection must be encrypted." if enc == "REQUIRED" else
                        "Connections are encrypted only if the client asks; set it to REQUIRED (or use TCPS).")}
    if enc != "REQUIRED":
        it.update({"rule_id": "ORACLE-NNE-NOT-REQUIRED", "channel": "Classical", "likelihood": 4 if enc == "REJECTED" else 3})
    items.append(it)
    weak = sorted(set(m.upper() for m in _ORA_WEAK.findall(types + " " + ctypes)))
    weak_allowed = str(cfg.get("SQLNET.ALLOW_WEAK_CRYPTO") or "").upper() == "TRUE" or str(cfg.get("SQLNET.ALLOW_WEAK_CRYPTO_CLIENTS") or "").upper() == "TRUE"
    if types or ctypes or weak_allowed:
        desc = "; ".join(x for x in [types and f"encryption {types}", ctypes and f"checksum {ctypes}", f"checksum server {chk}"] if x)
        it = {"check": "oracle_nne", "title": "Oracle network encryption algorithms", "status": "risk" if (weak or weak_allowed) else "ok", "source": files,
              "summary": f"{desc}." + (f" Weak: {', '.join(weak)}." if weak else "") + (" Weak crypto is allowed (ALLOW_WEAK_CRYPTO = TRUE)." if weak_allowed else "")}
        if weak or weak_allowed:
            it.update({"rule_id": "ORACLE-NNE-WEAK-ALGORITHMS", "channel": "Classical", "likelihood": 4})
        items.append(it)
    if tcps:
        old = re.search(r"1\.0|1\.1|\b3\.0", tcps)
        it = {"check": "oracle_tcps", "title": "Oracle TCPS (TLS)", "status": "risk" if old else "ok", "source": files,
              "summary": f"SSL_VERSION = {tcps}." + (" Allows old TLS versions." if old else "")}
        if old:
            it.update({"rule_id": "ORACLE-TCPS-OLD-TLS", "channel": "Classical", "likelihood": 4})
        items.append(it)
    return items


def _mssql_config_items(lines: list[str], certs: list[dict]) -> list[dict]:
    """lines: 'instance|id|version|ForceEncryption|ForceStrict|thumbprint' (Windows registry) or 'mssql.conf|key = value' (Linux)."""
    items = []
    by_thumb = {str(c.get("thumbprint") or "").upper(): c for c in certs or []}
    for ln in lines:
        p = ln.split("|")
        if p[0] == "mssql.conf":
            continue
        if len(p) < 6:
            continue
        inst, _, ver, force, strict, thumb = p[:6]
        c = by_thumb.get(thumb.strip().upper())
        on = force.strip() == "1" or strict.strip() == "1"
        cert_txt = (f" Certificate: {_cert_key_label(c)}, expires {c.get('not_after')}." if c else
                    " No certificate is set, so SQL Server uses its self-signed fallback." if not thumb.strip() else
                    f" Certificate thumbprint {thumb[:12]}…")
        it = {"check": "mssql_config", "title": f"SQL Server instance {inst} (registry)", "status": "ok" if on else "risk",
              "summary": (f"Version {ver}. " if ver else "") + ("Force Strict Encryption on." if strict.strip() == "1" else
                         "Force Encryption on." if on else "Force Encryption is off: clients may connect without encryption.") + cert_txt}
        if not on:
            it.update({"rule_id": "MSSQL-ENCRYPTION-NOT-FORCED", "channel": "Classical", "likelihood": 3})
        items.append(it)
    conf = {}
    for ln in lines:
        if ln.startswith("mssql.conf|"):
            m = re.match(r"mssql\.conf\|\s*(\w+)\s*=\s*(.+)", ln)
            if m:
                conf[m.group(1).lower()] = m.group(2).strip()
    if conf or any(ln.startswith("mssql.conf|") for ln in lines):
        on = conf.get("forceencryption") == "1"
        protos = conf.get("tlsprotocols", "")
        old = re.search(r"1\.0|1\.1", protos)
        it = {"check": "mssql_config", "title": "SQL Server on Linux (mssql.conf)", "status": "ok" if on and not old else "risk",
              "summary": ("forceencryption = 1." if on else "forceencryption is not set to 1: clients may connect without encryption.")
                         + (f" tlsprotocols = {protos}." if protos else "") + (f" tlscert = {conf['tlscert']}." if conf.get("tlscert") else "")}
        if not on:
            it.update({"rule_id": "MSSQL-ENCRYPTION-NOT-FORCED", "channel": "Classical", "likelihood": 3})
        elif old:
            it.update({"rule_id": "MSSQL-OLD-TLS", "channel": "Classical", "likelihood": 4})
        items.append(it)
    return items


def _database_config_items(inv: dict) -> list[dict]:
    if inv.get("status") != "ok":
        return []
    items = _mssql_config_items(inv.get("mssql_config") or [], inv.get("certificates") or [])
    if inv.get("sqlnet"):
        items += _oracle_items(analyze_sqlnet(inv["sqlnet"]))
    return items


def run_type_checks(host: str, asset_type: str, parsed: dict, request: dict, worker_id: str) -> dict:
    """Checks that depend on what the host is (its asset type), on top of the TLS/SSH scan every host gets."""
    params = request.get("type_params") if isinstance(request.get("type_params"), dict) else {}
    open_ports = {int(p) for p in (parsed.get("discovered_open_ports") or []) if str(p).isdigit()}
    t = (asset_type or "").lower()
    items: list[dict] = []
    findings = parsed.setdefault("findings", [])

    for port, st in sorted((parsed.get("starttls") or {}).items(), key=lambda kv: int(kv[0])):
        proto = str(st.get("protocol") or "").upper()
        if st.get("status") == "tls":
            versions = sorted({pr.get("version") for pr in ((parsed.get("per_port") or {}).get(port, {}).get("protocols") or []) if pr.get("enabled") and pr.get("version")})
            summary = f"STARTTLS offered" + (f" ({', '.join(versions)})" if versions else "")
            items.append({"check": "starttls", "title": f"{proto} STARTTLS · port {port}", "status": "ok", "summary": summary})
        elif st.get("status") == "not_offered":
            items.append({"check": "starttls", "title": f"{proto} STARTTLS · port {port}", "status": "risk",
                          "summary": "No STARTTLS: this service only talks in plain text."})
            findings.append({"severity": "high", "message": f"{proto} on port {port} does not offer STARTTLS; data is sent in plain text."})
        else:
            items.append({"check": "starttls", "title": f"{proto} STARTTLS · port {port}", "status": "unknown",
                          "summary": f"STARTTLS handshake did not complete. {st.get('error') or ''}".strip()})

    if "api gateway" in t or params.get("jwks_url"):
        log_worker(worker_id, "TYPE_CHECK", f"JWKS lookup for {host}")
        jw = fetch_jwks(host, params.get("jwks_url"))
        if jw["status"] == "found":
            keys = jw["keys"]
            desc = ", ".join(sorted({f"{k.get('alg') or k.get('kty')}{f' {k['bits']}-bit' if k.get('bits') else ''}" for k in keys}))
            vulnerable = [k for k in keys if k.get("quantum_vulnerable")]
            exposed = [k for k in keys if k.get("secret_exposed")]
            status = "risk" if (vulnerable or exposed) else "ok"
            summary = f"{len(keys)} JWT signing key(s): {desc}."
            if vulnerable:
                summary += " Classical signatures, not quantum-safe."
            if exposed:
                summary += " A symmetric secret key is published in the JWKS."
                findings.append({"severity": "critical", "message": f"JWKS at {jw['source']} publishes a symmetric (oct) signing secret."})
            if vulnerable:
                findings.append({"severity": "medium", "message": f"JWT signing keys at {jw['source']} use {desc}; these signatures are not quantum-safe."})
            items.append({"check": "jwks", "title": "JWT signing keys (JWKS)", "status": status, "summary": summary,
                          "source": jw["source"], "keys": keys, "signing_algs": jw.get("signing_algs") or []})
        else:
            items.append({"check": "jwks", "title": "JWT signing keys (JWKS)", "status": "unknown",
                          "summary": "No JWKS found" + (f" at {', '.join(jw.get('tried') or [])}" if jw.get("tried") else "") + ". Add the JWKS URL to the host to check it."})

    if "dns" in t:
        zone = str(params.get("dns_zone") or "").strip()
        if zone:
            log_worker(worker_id, "TYPE_CHECK", f"DNSSEC DNSKEY query for {zone} at {host}")
            dk = query_dnskey(host, zone)
            if dk["status"] == "signed":
                desc = ", ".join(sorted({f"{k['role']} {k['algorithm']}{f' {k['bits']}-bit' if k.get('bits') else ''}" for k in dk["keys"]}))
                items.append({"check": "dnssec", "title": f"DNSSEC · {zone}", "status": "risk", "keys": dk["keys"], "zone": zone,
                              "summary": f"Signed with {desc}. Classical signatures, not quantum-safe."})
                findings.append({"severity": "medium", "message": f"DNSSEC keys for {zone} ({desc}) are not quantum-safe."})
            elif dk["status"] == "unsigned":
                items.append({"check": "dnssec", "title": f"DNSSEC · {zone}", "status": "risk",
                              "summary": "Zone is not DNSSEC-signed: answers can be forged."})
                findings.append({"severity": "low", "message": f"Zone {zone} is not DNSSEC-signed on {host}."})
            else:
                items.append({"check": "dnssec", "title": f"DNSSEC · {zone}", "status": "unknown", "summary": dk.get("error") or "No answer."})
        else:
            items.append({"check": "dnssec", "title": "DNSSEC", "status": "not_checked", "summary": "Add the DNS zone (e.g. example.com) to the host to check its DNSSEC keys."})

    engine = str(params.get("db_engine") or "")
    if 1433 in open_ports or 1434 in open_ports or "sql server" in engine.lower() or ("database" in t and not engine):
        instances = sql_browser_instances(host)
        ports = {p for p in (1433,) if p in open_ports} | {i["port"] for i in instances if i.get("port")}
        if "sql server" in engine.lower():
            ports.add(1433)
        names = {i["port"]: i["instance"] for i in instances if i.get("port")}
        for port in sorted(ports):
            log_worker(worker_id, "TYPE_CHECK", f"SQL Server TDS probe of {host}:{port}")
            try:
                res = probe_mssql(host, port)
            except Exception as exc:  # a probe problem must not fail the scan
                res = {"port": port, "status": "error", "error": str(exc)}
            if names.get(port):
                res["instance"] = names[port]
            parsed.setdefault("mssql_probe", []).append({k: v for k, v in res.items() if k != "cert_der"})
            if res.get("status") == "answered" or port in open_ports:
                items.extend(_mssql_items(res))
    if 1521 in open_ports or "oracle" in engine.lower():
        items.append({"check": "limitation", "title": "Oracle Net · port 1521", "status": "not_checked",
                      "summary": "Oracle Native Network Encryption is negotiated inside TNS and is not probed from the network. "
                                 "Add a login to the database server to read sqlnet.ora. TLS (TCPS, often port 2484) is scanned like any TLS port."})
    items.extend(_db_login_items(host, params, open_ports, worker_id))
    network_device = any(k in t for k in ("vpn", "firewall", "router"))
    if network_device:
        log_worker(worker_id, "TYPE_CHECK", f"IKE probe of {host} on UDP 500")
        try:
            ike = probe_ike(host)
        except Exception as exc:  # a probe problem must not fail the scan
            ike = {"status": "error", "error": str(exc)}
        parsed["ike_probe"] = ike
        items.extend(_ike_probe_items(host, ike))
    if 4840 in open_ports or "ot / ics" in t:
        items.append({"check": "limitation", "title": "OPC UA security policy", "status": "not_checked",
                      "summary": "The OPC UA security policy (e.g. None, Basic256Sha256) is not probed yet."})

    cred_name = str(params.get("ssh_credential") or "").strip()
    form_cred = None
    if isinstance(params.get("ssh_login_enc"), dict):
        cred_name = f"{params.get('ssh_login_user') or 'login'} (saved in scope)"
        try:
            form_cred = decrypt_form_login(params["ssh_login_enc"])
        except ValueError as exc:
            items.append({"check": "ssh_login", "title": f"SSH login · {cred_name}", "status": "unknown", "summary": str(exc)})
            cred_name = ""
    device_os = str(params.get("device_os") or "").strip()
    if cred_name and network_device and device_os in DEVICE_VENDORS:
        cred = form_cred or load_ssh_credentials().get(cred_name)
        if not cred:
            items.append({"check": "device_login", "title": f"Device login · {cred_name}", "status": "unknown",
                          "summary": f"No SSH login named '{cred_name}' is set up on this scanner."})
        else:
            log_worker(worker_id, "DEVICE_INVENTORY_START", f"Read-only {device_os} inventory of {host} with login '{cred_name}'")
            inv = run_device_inventory(host, cred, cred_name, device_os)
            log_worker(worker_id, "DEVICE_INVENTORY_DONE", f"{host}: {inv.get('status')}" + (f" ({inv.get('error')})" if inv.get("error") else ""))
            parsed["device_inventory"] = inv
            items.extend(_device_inventory_items(inv, cred_name))
    elif cred_name and network_device and device_os != "Linux":
        items.append({"check": "device_login", "title": f"Device login · {cred_name}", "status": "not_checked",
                      "summary": "Choose the Device OS on this host (for example FortiGate or Cisco IOS) so the scanner knows which read-only commands to run."})
    elif cred_name and str(params.get("host_os") or "").lower() == "windows":
        cred = form_cred or load_ssh_credentials().get(cred_name)
        if not cred:
            items.append({"check": "ssh_login", "title": f"Windows login · {cred_name}", "status": "unknown",
                          "summary": f"No SSH login named '{cred_name}' is set up on this scanner."})
        else:
            log_worker(worker_id, "WINDOWS_INVENTORY_START", f"Read-only Windows inventory of {host} with login '{cred_name}'")
            inv = run_windows_inventory(host, cred, cred_name)
            log_worker(worker_id, "WINDOWS_INVENTORY_DONE", f"{host}: {inv.get('status')}" + (f" ({inv.get('error')})" if inv.get("error") else ""))
            parsed["host_inventory"] = inv
            items.extend(_windows_inventory_items(inv, cred_name))
            items.extend(_database_config_items(inv))
    elif cred_name:
        log_worker(worker_id, "SSH_INVENTORY_START", f"Read-only SSH inventory of {host} with login '{cred_name}'")
        inv = run_ssh_inventory(host, cred_name, cred=form_cred)
        log_worker(worker_id, "SSH_INVENTORY_DONE", f"{host}: {inv.get('status')}" + (f" ({inv.get('error')})" if inv.get("error") else ""))
        parsed["host_inventory"] = inv
        items.extend(_ssh_inventory_items(inv, cred_name))
        items.extend(_database_config_items(inv))
        if inv.get("vpn"):
            vitems = _vpn_crypto_items("VPN configuration on the host", inv["vpn"], "strongSwan / Libreswan / OpenVPN files")
            vitems[0]["details"] = inv.get("vpn_evidence") or []
            items.extend(vitems)

    return {"asset_type": asset_type, "items": items}


def run_non_tls_service_scan(scan_id: str, request: dict, worker_id: str = "worker") -> tuple[dict, str, int, float]:
    """Explicit SSH (22/2222), cleartext HTTP (80) or STARTTLS (25, 587, 143, 3306, 5432 ...) target. Plain sslscan
    cannot assess these, so the port is probed the way port discovery probes it (KEXINIT, HTTP banner, openssl -starttls)."""
    host = str(request["host"])
    port = int(request["port"])
    started = time.monotonic()
    acc = new_port_accumulator()
    collect_port_evidence(acc, host, port, request, f"{scan_id}_{port}", worker_id)
    starttls = acc["starttls"].get(str(port)) or {}
    if not (acc["ssh_banners"] or acc["http_banners"] or acc["tls_ports"] or starttls.get("status") == "not_offered"):
        if starttls.get("status") == "failed":
            raise RuntimeError(starttls.get("error") or f"STARTTLS probe of {host}:{port} failed.")
        raise RuntimeError(f"No SSH, HTTP or STARTTLS service responded on {host}:{port}.")
    parsed = {
        "scan_id": scan_id,
        "target": {"host": host, "port": port},
        "discovered_open_ports": [port],
        "tls_ports": acc["tls_ports"],
        "protocols": acc["protocols"],
        "ciphers": acc["ciphers"],
        "groups": acc["groups"],
        "hybrid_groups": sorted(set(acc["hybrid"])),
        "certificates": acc["certs"],
        "findings": acc["findings"],
        **port_evidence_fields(acc),
    }
    if acc["http_banners"]:
        parsed["findings"].append({"severity": "medium", "message": f"Port {port} serves cleartext HTTP (no transport encryption)."})
    parsed["crypto_summary"] = build_crypto_summary(parsed)
    return parsed, "", 0, round(time.monotonic() - started, 2)


# Subnet discovery runs in two steps so the extra ports cost little time:
#   1. SUBNET_PROBE_PORTS on every address: ports that show a host is there (TLS, web, SSH, databases,
#      Windows, mail, cameras, IoT web panels). An address that answers on none of them costs one timeout each.
#   2. SUBNET_EXTRA_PORTS only on the hosts step 1 (or the UDP check) found: more ports that can carry TLS,
#      STARTTLS or SSH. Closed ports on a live host answer at once, so this adds seconds, not minutes.
SUBNET_PROBE_PORTS = [443, 8443, 9443, 10443, 4443, 80, 8080, 8000, 8008, 8009, 5000, 7000, 22, 3389, 3306, 5432, 1433,
                      445, 135, 139, 25, 465, 587, 993, 995, 636, 53, 554, 1194, 1723]
SUBNET_EXTRA_PORTS = [8001, 8081, 8088, 8888, 9000, 9090, 9091, 9200, 5001, 7001, 7443, 6443, 5985, 5986, 2083, 2087, 10000,
                      1521, 2484, 27017, 6379, 5671, 8883, 9093, 110, 143, 389, 3268, 853, 990, 5061, 2222, 21, 23, 5900,
                      9010, 6666]
# Deep scans of the hosts found run this many at a time (sslscan per port is the slow part).
SUBNET_HOST_WORKERS = max(1, min(8, int(os.environ.get("SUBNET_HOST_WORKERS", "4") or 4)))


def parse_exclusions(values) -> list:
    """IPv4 addresses / CIDRs the subnet scan must skip (already validated by the server). Bad entries are ignored."""
    nets = []
    for v in values or []:
        try:
            nets.append(ipaddress.ip_network(str(v).strip(), strict=False))
        except ValueError:
            continue
    return nets


# --- UDP services in a subnet sweep: IKE (VPN, 500 and NAT-T 4500) and SNMPv3 (161). TCP connects cannot see them.
IKE_DETECT_PROPOSALS = [
    dict(encr=["AES-GCM-256", "AES-GCM-128"], prf=["SHA2-256", "SHA2-384", "SHA1"], integ=[], dh=[19, 20, 14]),
    dict(encr=["AES-CBC-256", "AES-CBC-128", "3DES"], prf=["SHA2-256", "SHA1"], integ=["SHA2-256", "SHA1"], dh=[19, 14, 2]),
]


def udp_ike_answers(host: str, port: int = 500, timeout: float = 1.5) -> bool:
    """One IKEv2 SA_INIT offer; True when the address answers with IKE (any answer: a choice, a cookie, a group request
    or NO_PROPOSAL_CHOSEN). On UDP 4500 the packet carries the 4-byte non-ESP marker (RFC 3948)."""
    import secrets

    spi = secrets.token_bytes(8)
    marker = b"\x00\x00\x00\x00" if port == 4500 else b""
    try:
        pkt = marker + _ike_sa_init(spi, IKE_DETECT_PROPOSALS, 19)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.connect((host, port))
            sock.send(pkt)
            data = sock.recv(65535)
    except (OSError, ValueError):
        return False
    if marker:
        if not data.startswith(marker):
            return False
        data = data[4:]
    return _ike_parse(data, spi) is not None


def _ber(tag: int, body: bytes) -> bytes:
    n = len(body)
    if n < 0x80:
        return bytes([tag, n]) + body
    ln = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(ln)]) + ln + body


def _ber_int(v: int) -> bytes:
    return _ber(0x02, v.to_bytes(max(1, (v.bit_length() + 8) // 8), "big", signed=True))


def _ber_items(data: bytes) -> list:
    """Top-level TLVs of a BER blob as (tag, value) pairs."""
    out, pos = [], 0
    while pos + 2 <= len(data):
        tag, ln = data[pos], data[pos + 1]
        pos += 2
        if ln & 0x80:
            k = ln & 0x7F
            ln = int.from_bytes(data[pos:pos + k], "big")
            pos += k
        out.append((tag, data[pos:pos + ln]))
        pos += ln
    return out


def udp_snmpv3_engine(host: str, timeout: float = 1.5) -> dict | None:
    """SNMPv3 engine discovery (RFC 3414 4): a request with no user and no keys. An SNMPv3 agent answers with a
    Report that names its engine ID. Nothing is read from the device and no community string is tried, so
    SNMPv1 / v2c-only agents are not seen."""
    import secrets

    msg_id = int.from_bytes(secrets.token_bytes(3), "big")
    usm = _ber(0x30, _ber(0x04, b"") + _ber_int(0) + _ber_int(0) + _ber(0x04, b"") + _ber(0x04, b"") + _ber(0x04, b""))
    pdu = _ber(0xA0, _ber_int(msg_id) + _ber_int(0) + _ber_int(0) + _ber(0x30, b""))
    msg = _ber(0x30, _ber_int(3)
               + _ber(0x30, _ber_int(msg_id) + _ber_int(65507) + _ber(0x04, b"\x04") + _ber_int(3))
               + _ber(0x04, usm)
               + _ber(0x30, _ber(0x04, b"") + _ber(0x04, b"") + pdu))
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.connect((host, 161))
            sock.send(msg)
            data = sock.recv(65535)
        top = _ber_items(data)
        if not top or top[0][0] != 0x30:
            return None
        parts = _ber_items(top[0][1])
        if len(parts) < 3 or parts[0] != (0x02, b"\x03"):
            return None
        usm_seq = _ber_items(parts[2][1])
        engine = _ber_items(usm_seq[0][1])[0][1] if usm_seq and usm_seq[0][0] == 0x30 else b""
        return {"version": 3, "engine_id": engine.hex() or None}
    except (OSError, ValueError, IndexError):
        return None


def probe_udp_services(host: str) -> dict:
    """Which of IKE 500, IKE 4500 and SNMPv3 161 answer on this address. Empty dict: none."""
    out: dict = {}
    ike = [p for p in (500, 4500) if udp_ike_answers(host, p)]
    if ike:
        out["ike"] = ike
    snmp = udp_snmpv3_engine(host)
    if snmp:
        out["snmp"] = snmp
    return out


def subnet_udp_items(ip: str, udp: dict, ike: dict | None) -> list[dict]:
    """Host-check items for the UDP services of one subnet host, titled with the host."""
    items = []
    if ike is not None:
        for it in _ike_probe_items(ip, ike):
            items.append({**it, "title": f"{ip} · {it['title']}"})
    elif udp.get("ike"):
        items.append({"check": "ike", "title": f"{ip} · IKE · UDP {', '.join(map(str, udp['ike']))}", "status": "not_checked",
                      "summary": "IKE answers only on NAT-T port 4500; the proposals are probed on UDP 500, so they were not listed."})
    if udp.get("snmp"):
        eng = udp["snmp"].get("engine_id")
        items.append({"check": "snmp", "title": f"{ip} · SNMPv3 · UDP 161", "status": "info",
                      "summary": "An SNMPv3 agent answers" + (f" (engine ID {eng})" if eng else "") + ". Its auth and privacy "
                                 "algorithms (for example MD5 / DES) are not visible from the network, and SNMPv1 / v2c were not "
                                 "tested because that needs a community string. Add a read-only login to read the SNMP configuration."})
    return items


def detect_asset_type(
    open_ports: list[int] | None = None,
    tls_ports: list[int] | None = None,
    certs: list[dict] | None = None,
    hostname: str = "",
) -> str:
    ports = set(open_ports or []) | set(tls_ports or [])
    name_l = str(hostname or "").lower()
    issuer_l = " ".join(str(c.get("issuer") or "").lower() for c in (certs or []))

    subject_l = " ".join(str(c.get("subject") or "").lower() for c in (certs or []))
    cert_l = issuer_l + " " + subject_l
    vpn_words = ("vpn", "anyconnect", "globalprotect", "openvpn", "wireguard", "ipsec")

    if ports & {3306, 5432, 1433, 6379, 27017}:
        return "Database"
    # VPN: OpenVPN (1194) / PPTP (1723) over TCP, or SSL-VPN named in host or certificate.
    # IPsec/IKE uses UDP 500/4500, which a TCP connect probe cannot see.
    if ports & {1194, 1723} or any(k in name_l or k in cert_l for k in vpn_words):
        return "VPN Gateway"
    if 5696 in ports or any(k in name_l for k in ("hsm", "kms", "pki", "vault")):
        return "PKI / HSM / KMS"
    if 6443 in ports:
        return "Container / Kubernetes"
    if ports & {902, 5989} or any(k in name_l for k in ("vcenter", "esxi", "vsphere", "hyperv", "hyper-v", "proxmox")):
        return "Virtualization"
    if ports & {9093, 5671, 8883} or any(k in name_l for k in ("kafka", "rabbit", "mqtt", "broker", "activemq")):
        return "Message Broker"
    if 4840 in ports or any(k in name_l for k in ("scada", "plc", "hmi", "opcua", "opc-ua")):
        return "OT / ICS / SCADA"
    if 5061 in ports or any(k in name_l for k in ("sip.", "sip-", "voip", "pbx", "cucm", "lync")):
        return "VoIP / Unified Comms"
    if 853 in ports or name_l.startswith(("ns1.", "ns2.", "dns")):
        return "DNS Server"
    if 990 in ports or any(k in name_l for k in ("sftp", "ftps", "mft", "filetransfer")):
        return "File Transfer (SFTP / FTPS)"
    if name_l.startswith(("atm", "pos.", "pos-")) or any(k in name_l for k in ("payment", "-atm", "-pos.", "-pos-")):
        return "Payment / POS / ATM"
    if 636 in ports or any(k in name_l for k in ("ldap", "adfs", "sso.", "idp.")):
        return "Directory / Identity"
    if ports & {25, 465, 587, 993, 995}:
        return "Mail Server"
    if 3389 in ports and not (ports & {443, 80, 8443}):
        return "Endpoint / Workstation"
    if 445 in ports and not (ports & {443, 80, 8443}):
        return "Storage / File Server"
    # API gateways: named in the host or the certificate subject (api.example.com, apigw, Kong, Apigee, WSO2, Tyk, APIM).
    if name_l.startswith(("api.", "api-")) or any(k in name_l or k in subject_l for k in ("apigw", "api-gw", "apigee", "kong", "wso2", "tyk", "apim", "cn=api.")):
        return "API Gateway"
    if any(k in name_l or k in issuer_l for k in ("cloudflare", "akamai", "fastly", "cloudfront", "elb", "lb-", "proxy", "haproxy")):
        return "Load Balancer / Proxy"
    if any(k in name_l for k in ("fw", "firewall", "paloalto", "forti")):
        return "Firewall"
    if any(k in name_l for k in ("router", "switch", "gw", "gateway", "cisco", "juniper")):
        return "Router / Switch"
    if any(k in name_l for k in ("cctv", "nvr", "dvr", "camera", "ipcam", "iot", "printer")):
        return "IoT / Camera"
    if ports & {443, 8443, 9443, 4443, 80, 8080, 8000}:
        return "Web / App Server"
    return "Server"


def resolve_actual_name(host: str, certs: list[dict] | None = None) -> str:
    # 1. Try TLS certificate Common Name (CN) if present
    for cert in certs or []:
        subj = str(cert.get("subject") or "").strip()
        if not subj:
            continue
        if "CN=" in subj:
            cn = subj.split("CN=", 1)[1].split(",", 1)[0].split("/", 1)[0].strip()
            if cn and cn != "*" and not cn.startswith("*."):
                return cn
        elif not any(ch in subj for ch in ("=", "/", ",")) and "." in subj:
            return subj

    # 2. Try reverse DNS lookup (PTR / local hostname)
    try:
        fqdn, _aliases, _addrs = socket.gethostbyaddr(host)
        if fqdn and fqdn.strip():
            return fqdn.strip().rstrip(".")
    except OSError:
        pass

    return host


def run_subnet_scan(scan_id: str, request: dict, worker_id: str = "worker") -> tuple[dict, str, int, float]:
    cidr = str(request["host"]).strip()
    started = time.monotonic()
    net = ipaddress.ip_network(cidr, strict=False)
    if net.num_addresses > 256:
        raise RuntimeError(f"Subnet {cidr} is too large ({net.num_addresses} addresses); maximum is /24.")

    all_ips = [str(ip) for ip in (net.hosts() if net.prefixlen <= 30 else net)]
    excluded_nets = parse_exclusions(request.get("exclusions"))
    host_ips = [ip for ip in all_ips if not any(ipaddress.ip_address(ip) in n for n in excluded_nets)]
    excluded_count = len(all_ips) - len(host_ips)
    log_worker(worker_id, "SUBNET_DISCOVERY_START",
               f"Probing {len(host_ips)} IPs across {cidr} on {len(SUBNET_PROBE_PORTS)} TCP ports and UDP 500/4500/161"
               + (f" ({excluded_count} excluded)" if excluded_count else ""))

    open_by_ip: dict[str, list[int]] = {}
    found_lock = threading.Lock()

    def probe_all(targets: list[tuple[str, int]], timeout: float) -> None:
        def probe_pair(pair: tuple[str, int]) -> tuple[str, int] | None:
            if CANCEL_EVENT.is_set():
                return None
            try:
                with socket.create_connection(pair, timeout=timeout):
                    return pair
            except OSError:
                return None

        # Keep this low: at 128 parallel probes a /24 lost more than half of its open ports.
        with concurrent.futures.ThreadPoolExecutor(max_workers=32) as ex:
            for res in ex.map(probe_pair, targets):
                if res is not None:
                    with found_lock:
                        if res[1] not in open_by_ip.setdefault(res[0], []):
                            open_by_ip[res[0]].append(res[1])

    # Step 1: the main ports on every address.
    t_step = time.monotonic()
    probe_all([(ip, p) for ip in host_ips for p in SUBNET_PROBE_PORTS], 1.0)
    raise_if_cancelled("port discovery")
    log_worker(worker_id, "SUBNET_STEP_TCP", f"{len(open_by_ip)} host(s) answered on the main ports ({round(time.monotonic() - t_step, 1)}s)")

    # UDP: VPN gateways (IKE) and SNMPv3 agents often have no TCP port open, so every address is asked.
    t_step = time.monotonic()
    udp_by_ip: dict[str, dict] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=32) as ex:
        for ip, res in zip(host_ips, ex.map(lambda ip: {} if CANCEL_EVENT.is_set() else probe_udp_services(ip), host_ips)):
            if res:
                udp_by_ip[ip] = res
    raise_if_cancelled("UDP discovery")
    log_worker(worker_id, "SUBNET_STEP_UDP", f"{len(udp_by_ip)} host(s) answered on UDP IKE / SNMPv3 ({round(time.monotonic() - t_step, 1)}s)")

    # Step 2: extra ports on the hosts found, and a slower second look at the main ports they did not answer
    # (slow devices miss the first pass).
    t_step = time.monotonic()
    live_ips = sorted(set(open_by_ip) | set(udp_by_ip), key=lambda x: ipaddress.ip_address(x))
    probe_all([(ip, p) for ip in live_ips for p in SUBNET_EXTRA_PORTS], 1.0)
    raise_if_cancelled("port discovery")
    probe_all([(ip, p) for ip in live_ips for p in SUBNET_PROBE_PORTS if p not in open_by_ip.get(ip, [])], 2.0)
    raise_if_cancelled("port discovery")
    log_worker(worker_id, "SUBNET_STEP_EXTRA", f"Extra and re-checked ports on {len(live_ips)} host(s) ({round(time.monotonic() - t_step, 1)}s)")

    live_map: list[tuple[str, list[int]]] = [(ip, sorted(open_by_ip.get(ip, []))) for ip in live_ips]
    disc_dur = round(time.monotonic() - started, 2)
    log_worker(worker_id, "SUBNET_DISCOVERY_DONE", f"Discovered {len(live_map)} live host(s) in {cidr} ({disc_dur}s)")
    for ip_str, open_p in live_map:
        log_worker(worker_id, "SUBNET_HOST_FOUND", f"Live host {ip_str} | open_ports={open_p}"
                   + (f" | udp={udp_by_ip[ip_str]}" if ip_str in udp_by_ip else ""))

    def scan_host(ip_str: str, open_p: list[int]) -> dict:
        """Deep scan of one host (runs in a pool, SUBNET_HOST_WORKERS at a time)."""
        acc = new_port_accumulator()
        acc["findings"].append(
            {"severity": "info", "message": f"Open ports discovered on {ip_str}: {', '.join(str(p) for p in open_p) or 'none (UDP only)'}"}
        )
        for p in open_p:
            collect_port_evidence(acc, ip_str, p, request, f"{scan_id}_{ip_str.replace('.', '_').replace(':', '_')}_{p}", worker_id)
        udp = udp_by_ip.get(ip_str, {})
        ike = None
        if 500 in (udp.get("ike") or []):
            raise_if_cancelled(f"{ip_str} IKE")
            log_worker(worker_id, "TYPE_CHECK", f"IKE probe of {ip_str} on UDP 500")
            try:
                ike = probe_ike(ip_str)
            except Exception as exc:  # a probe problem must not fail the scan
                ike = {"status": "error", "error": str(exc)}
        host_certs = acc["certs"]
        actual_name = resolve_actual_name(ip_str, host_certs)
        detected_type = detect_asset_type(open_p, acc["tls_ports"], host_certs, actual_name)
        if udp.get("ike"):
            detected_type = "VPN Gateway"            # it answered IKE: an IPsec endpoint
        elif udp.get("snmp") and not open_p:
            detected_type = "Router / Switch"        # SNMP only, no TCP service: most likely network equipment
        log_worker(worker_id, "HOST_TYPED", f"{ip_str} -> name='{actual_name}', type='{detected_type}', open={open_p}, tls={acc['tls_ports']}, ssh={list(acc['ssh_banners'])}, udp={udp or '-'}")
        return {"acc": acc, "name": actual_name, "type": detected_type, "udp": udp, "ike": ike,
                "items": subnet_udp_items(ip_str, udp, ike)}

    t_step = time.monotonic()
    host_results: dict[str, dict] = {}
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=SUBNET_HOST_WORKERS)
    try:
        futures = {pool.submit(scan_host, ip, ports): ip for ip, ports in live_map}
        for fut in concurrent.futures.as_completed(futures):
            host_results[futures[fut]] = fut.result()   # re-raises a cancel or an error from that host
    except BaseException:
        pool.shutdown(wait=True, cancel_futures=True)
        raise
    pool.shutdown(wait=True)
    log_worker(worker_id, "SUBNET_DEEP_DONE", f"Deep-scanned {len(live_map)} host(s), {SUBNET_HOST_WORKERS} at a time ({round(time.monotonic() - t_step, 1)}s)")

    merged_protocols = []
    merged_ciphers = []
    merged_groups = []
    merged_hybrid = []
    merged_certs = []
    merged_weak: dict = {}
    merged_findings = [
        {
            "severity": "info",
            "message": f"Subnet {cidr} scan discovered {len(live_map)} live host(s) out of {len(host_ips)} IP(s)"
                       + (f" ({excluded_count} excluded)." if excluded_count else "."),
        }
    ]
    raw_xml_parts = []
    discovered_hosts = []
    all_open_ports = set()
    udp_ports = set()
    type_items: list[dict] = []

    # Merge in address order, so the result does not depend on which host finished first.
    for ip_str, open_p in live_map:
        hr = host_results[ip_str]
        acc = hr["acc"]
        all_open_ports.update(open_p)
        host_tls_ports = acc["tls_ports"]
        host_certs = acc["certs"]
        merged_protocols.extend(acc["protocols"])
        merged_ciphers.extend(acc["ciphers"])
        merged_groups.extend(acc["groups"])
        merged_hybrid.extend(acc["hybrid"])
        merged_certs.extend(host_certs)
        merged_weak.update({f"{ip_str}:{p}": w for p, w in (acc.get("tls_weaknesses") or {}).items()})
        merged_findings.extend(acc["findings"][1:])
        raw_xml_parts.extend(acc["xml"])
        type_items.extend(hr["items"])
        host_udp = sorted(set((hr["udp"].get("ike") or [])) | ({161} if hr["udp"].get("snmp") else set()))
        udp_ports.update(host_udp)

        host_entry = {
            "host": ip_str,
            "actual_name": hr["name"],
            "asset_type": hr["type"],
            "open_ports": open_p,
            "open_udp_ports": host_udp,
            "udp_services": hr["udp"],
            "tls_ports": host_tls_ports,
            "protocols": acc["protocols"],
            "ciphers": acc["ciphers"],
            "groups": acc["groups"],
            "hybrid_groups": sorted(set(acc["hybrid"])),
            "certificates": host_certs,
            "certificates_count": len(host_certs),
            "findings": acc["findings"],
            **({"ike_probe": hr["ike"]} if hr["ike"] is not None else {}),
            **port_evidence_fields(acc),
        }
        host_entry["crypto_summary"] = build_crypto_summary(host_entry)
        discovered_hosts.append(host_entry)

    if not live_map:
        merged_findings.append({
            "severity": "medium",
            "message": f"No live hosts responded on probed ports across subnet {cidr}.",
        })

    parsed = {
        "scan_id": scan_id,
        "target": {"host": cidr, "port": 0},
        "actual_asset_name": cidr,
        "subnet": cidr,
        "live_hosts_count": len(discovered_hosts),
        "discovered_hosts": discovered_hosts,
        "discovered_open_ports": sorted(all_open_ports),
        "protocols": merged_protocols,
        "ciphers": merged_ciphers,
        "groups": merged_groups,
        "hybrid_groups": sorted(set(merged_hybrid)),
        "certificates": merged_certs,
        "findings": merged_findings,
        "tls_weaknesses": merged_weak,
        "discovered_udp_ports": sorted(udp_ports),
        "excluded_addresses": excluded_count,
        "discovery_ports": {"tcp_all_addresses": SUBNET_PROBE_PORTS, "tcp_live_hosts": SUBNET_EXTRA_PORTS, "udp": [500, 4500, 161]},
    }
    if type_items:
        parsed["type_checks"] = {"asset_type": "Subnet", "items": type_items}
    parsed["crypto_summary"] = build_crypto_summary(parsed)
    duration = round(time.monotonic() - started, 2)
    return parsed, "\n".join(raw_xml_parts), 0, duration


def replay_spool(base_url: str, token: str, worker_id: str) -> None:
    for path in list_spooled_requests(SPOOL_DIR):
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
            if doc["endpoint"] == "/api/worker/results":
                deliver_results(base_url, token, doc["payload"], doc["idempotency_key"], timeout=60)
            else:
                api_request(
                    base_url,
                    doc["endpoint"],
                    token,
                    method="POST",
                    payload=doc["payload"],
                    timeout=60,
                    extra_headers={"Idempotency-Key": doc["idempotency_key"]},
                )
            path.unlink(missing_ok=True)
            log_worker(worker_id, "SPOOL_REPLAYED", f"Replayed spooled delivery {path.name}")
        except Exception as exc:
            log_worker(worker_id, "SPOOL_RETRY_DEFERRED", f"Deferred {path.name}: {exc}", level="ERROR")
            break


class JobCancelledError(Exception):
    """Raised when an operator cancels a scan job and the worker acknowledges cancellation."""


# Set by the heartbeat thread when the server says the running job was cancelled. Long stages
# (a subnet sweep, one port after another) check it, so Stop works within seconds instead of
# only at the next stage boundary.
CANCEL_EVENT = threading.Event()


def raise_if_cancelled(where: str = "") -> None:
    if CANCEL_EVENT.is_set():
        raise JobCancelledError(f"Scan cancelled by operator{' during ' + where if where else ''}.")


def sync_job_stage_and_control(
    base_url: str,
    token: str,
    worker_id: str,
    scan_id: str,
    current_stage: str,
    completed_stages: list[str] | None = None,
    counters: dict | None = None,
    message: str | None = None,
) -> None:
    if not base_url or not token:
        return
    try:
        resp = api_request(
            base_url,
            "/api/worker/progress",
            token,
            method="POST",
            payload={
                "scan_id": scan_id,
                "worker_id": worker_id,
                "current_stage": current_stage,
                "completed_stages": completed_stages or [],
                "counters": counters or {},
                "message": message,
            },
            timeout=15,
        )
    except Exception:
        return

    ctrl = str(resp.get("control_action") or "none").lower()
    if ctrl == "cancel_requested" or ctrl == "cancelled":
        try:
            api_request(
                base_url,
                "/api/worker/control-ack",
                token,
                method="POST",
                payload={"scan_id": scan_id, "worker_id": worker_id, "ack_state": "cancelled"},
                timeout=15,
            )
        except Exception:
            pass
        raise JobCancelledError(f"Scan {scan_id} cancelled by operator and acknowledged by worker.")

    if ctrl == "pause_requested" or ctrl == "paused":
        try:
            api_request(
                base_url,
                "/api/worker/control-ack",
                token,
                method="POST",
                payload={"scan_id": scan_id, "worker_id": worker_id, "ack_state": "paused"},
                timeout=15,
            )
            log_worker(worker_id, "JOB_PAUSED_ACK", f"Acknowledged pause for scan {scan_id} at stage {current_stage}")
        except Exception:
            pass

        while True:
            time.sleep(3.0)
            try:
                c_state = api_request(base_url, f"/api/worker/control/{scan_id}", token, method="GET", timeout=15)
                next_ctrl = str(c_state.get("control_action") or "none").lower()
                if next_ctrl in ("cancel_requested", "cancelled"):
                    api_request(
                        base_url,
                        "/api/worker/control-ack",
                        token,
                        method="POST",
                        payload={"scan_id": scan_id, "worker_id": worker_id, "ack_state": "cancelled"},
                        timeout=15,
                    )
                    raise JobCancelledError(f"Paused scan {scan_id} cancelled by operator.")
                if next_ctrl in ("resume_requested", "none") and str(c_state.get("status") or "") != "Paused":
                    api_request(
                        base_url,
                        "/api/worker/control-ack",
                        token,
                        method="POST",
                        payload={"scan_id": scan_id, "worker_id": worker_id, "ack_state": "running"},
                        timeout=15,
                    )
                    log_worker(worker_id, "JOB_RESUMED_ACK", f"Acknowledged resume for scan {scan_id}")
                    break
            except JobCancelledError:
                raise
            except Exception:
                continue


def execute_seven_engine_extensions(
    scan_id: str,
    request: dict,
    parsed: dict,
    live_assets: list[dict],
    worker_id: str,
) -> tuple[dict, list[dict[str, str]]]:
    """Run the canonical 01 -> 07 enterprise discovery engine pipeline for any authorized engines 04-07."""
    from cryptoinv_agent.engines import (
        ArtifactType,
        build_pki_kms_hsm_inventory,
        discover_cloud_provider,
        inspect_artifact_path,
        run_readonly_adapter,
        run_seven_engine_pipeline,
    )

    raw_req_engines = [str(e).strip().lower() for e in (request.get("discovery_engines") or [])]
    engine_configs = request.get("engine_configs") if isinstance(request.get("engine_configs"), dict) else {}
    auth_from_req = {str(e).strip().lower() for e in (request.get("authorized_engines") or [])}

    requested = ["infrastructure", "network_cryptography", "post_quantum"]
    authorized = {"infrastructure", "network_cryptography", "post_quantum"} | auth_from_req

    if "authenticated" in raw_req_engines or (engine_configs.get("authenticated") or {}).get("enabled"):
        requested.append("authenticated")
        if (engine_configs.get("authenticated") or {}).get("separately_authorized"):
            authorized.add("authenticated")
    if "cloud" in raw_req_engines or (engine_configs.get("cloud") or {}).get("enabled"):
        requested.append("cloud")
        if (engine_configs.get("cloud") or {}).get("separately_authorized"):
            authorized.add("cloud")
    if any(k in raw_req_engines for k in ("software", "cbom_lens", "cbom-lens", "artifacts")) or (engine_configs.get("software") or {}).get("enabled"):
        requested.append("software")
        if (engine_configs.get("software") or {}).get("separately_authorized"):
            authorized.add("software")
    if any(k in raw_req_engines for k in ("key_management", "pki", "kms", "hsm")) or (engine_configs.get("key_management") or {}).get("enabled"):
        requested.append("key_management")
        if (engine_configs.get("key_management") or {}).get("separately_authorized"):
            authorized.add("key_management")

    extra_warnings: list[dict[str, str]] = []
    target_host = str(request.get("host") or "")

    def _run_01_infra() -> dict:
        return {
            "live_assets_count": len(live_assets),
            "open_ports": parsed.get("discovered_open_ports") or [],
            "target": target_host,
        }

    def _run_02_net_crypto() -> dict:
        return {
            "ciphers_count": len(parsed.get("ciphers") or []),
            "certificates_count": len(parsed.get("certificates") or []),
            "protocols_count": len(parsed.get("protocols") or []),
        }

    def _run_03_pqc() -> dict:
        return {
            "groups_count": len(parsed.get("groups") or []),
            "hybrid_groups": parsed.get("hybrid_groups") or [],
        }

    def _run_04_authenticated() -> dict:
        cfg = engine_configs.get("authenticated") or {}
        domains = cfg.get("domains") or ["linux"]
        cred_ref = cfg.get("credential_ref") or None
        auth_target = cfg.get("target_override") or target_host
        results = []
        limitations = []
        for dom in domains:
            obs_meta: dict = {}
            cov_lims: list[str] = []
            # Without a credential the target cannot be inspected. Do not substitute the scanner's own
            # OpenSSL/hostname: that would be reported as the target's configuration.
            if not cred_ref:
                cov_lims.append(f"No local credential_ref provided for remote {dom} target '{auth_target}'; remote read-only query skipped.")

            res = run_readonly_adapter(
                domain=str(dom),
                target=str(auth_target),
                separately_authorized=True,
                read_only_confirmed=True,
                credential_ref=cred_ref,
                observed_config_metadata=obs_meta,
                coverage_limitations=cov_lims,
            ).model_dump()
            results.append(res)
            for lim in (res.get("permission_limitations") or []) + (res.get("coverage_limitations") or []):
                limitations.append(lim)
                extra_warnings.append({"code": "ENGINE_04_LIMITATION", "target": str(auth_target), "stage": "authenticated", "message": lim})
        return {"domains": domains, "results": results, "limitations": limitations}

    def _run_05_cloud() -> dict:
        cfg = engine_configs.get("cloud") or {}
        prov_map = {
            "aws": "aws",
            "azure": "azure",
            "gcp": "gcp",
            "oci": "oci",
            "alibaba": "alibaba",
            "local ksa": "local_ksa",
            "local_ksa": "local_ksa",
            "private": "private_cloud",
            "private_cloud": "private_cloud",
            "custom": "custom",
            "custom cloud": "custom",
        }
        raw_provs = cfg.get("providers") or [cfg.get("provider_id") or "aws"]
        regions = cfg.get("regions") or ["default"]
        acct = str(cfg.get("account_id") or "unspecified-account")
        results = []
        limitations = []
        for rp in raw_provs:
            pid = prov_map.get(str(rp).strip().lower(), "custom")
            for reg in regions[:5]:
                res = discover_cloud_provider(
                    provider=pid,
                    account_or_tenancy_id=acct,
                    region=str(reg),
                    separately_authorized=True,
                )
                results.append(res)
                for lim in res.get("unavailable_capabilities") or []:
                    limitations.append(lim)
                    extra_warnings.append({"code": "ENGINE_05_LIMITATION", "target": f"{pid}:{reg}", "stage": "cloud", "message": lim})
        return {"providers": raw_provs, "regions": regions, "results": results, "limitations": limitations}

    def _run_06_software() -> dict:
        cfg = engine_configs.get("software") or {}
        raw_type = str(cfg.get("artifact_type") or "source").strip().lower()
        try:
            art_type = ArtifactType(raw_type)
        except Exception:
            art_type = ArtifactType.SOURCE
        # The scanner's own install folder is never a customer artifact; scanning it reports our own code.
        self_dir = Path(__file__).resolve().parent
        paths = []
        for raw_p in cfg.get("paths") or []:
            try:
                rp = Path(str(raw_p)).resolve()
            except Exception:
                continue
            if rp == self_dir or self_dir in rp.parents:
                extra_warnings.append({"code": "ENGINE_06_LIMITATION", "target": str(raw_p), "stage": "software",
                                       "message": f"Path '{raw_p}' is the scanner's own folder and was skipped."})
                continue
            paths.append(str(raw_p))
        if not paths:
            return {"artifact_type": art_type.value, "paths": [], "files_scanned": 0, "findings_count": 0,
                    "findings": [], "limitations": ["No application artifact path was given; software inspection skipped."]}
        findings = []
        limitations = []
        scanned_files = 0
        allowed_exts = {".py", ".js", ".jsx", ".ts", ".json", ".yml", ".yaml", ".toml", ".pem", ".crt", ".conf", ".cfg", ".txt"}
        for raw_p in paths[:10]:
            p = Path(str(raw_p))
            if p.is_dir():
                candidates = []
                for f in p.rglob("*"):
                    if len(candidates) >= 30:
                        break
                    if f.is_file() and (f.suffix.lower() in allowed_exts or f.name.lower() in ("dockerfile", "requirements.txt", "package.json")):
                        if any(skip in f.parts for skip in ("node_modules", ".git", "__pycache__", "scans", "dist")):
                            continue
                        candidates.append(f)
                for f in candidates:
                    scanned_files += 1
                    r = inspect_artifact_path(f, artifact_type=art_type, separately_authorized=True)
                    findings.extend(r.get("findings") or [])
                    limitations.extend(r.get("limitations") or [])
            else:
                scanned_files += 1
                r = inspect_artifact_path(p, artifact_type=art_type, separately_authorized=True)
                findings.extend(r.get("findings") or [])
                limitations.extend(r.get("limitations") or [])
        for lim in limitations[:10]:
            extra_warnings.append({"code": "ENGINE_06_LIMITATION", "target": str(paths[0]), "stage": "software", "message": lim})
        return {
            "artifact_type": art_type.value,
            "paths": paths,
            "files_scanned": scanned_files,
            "findings_count": len(findings),
            "findings": findings[:100],
            "limitations": limitations[:20],
        }

    def _run_07_key_management() -> dict:
        cfg = engine_configs.get("key_management") or {}
        provider = str(cfg.get("provider") or "Enterprise PKI / X.509 CA Hierarchy")
        endpoint = cfg.get("endpoint") or None
        cred_ref = cfg.get("credential_ref") or None

        all_certs = list(parsed.get("certificates") or [])
        for dh in parsed.get("discovered_hosts") or []:
            all_certs.extend(dh.get("certificates") or [])

        ca_nodes = []
        keys = []
        seen_issuers: set[str] = set()
        for idx, cert in enumerate(all_certs):
            issuer = str(cert.get("issuer") or "").strip()
            subject = str(cert.get("subject") or "").strip()
            sig_alg = str(cert.get("signature_algorithm") or "").strip()
            pk_alg = str(cert.get("public_key_algorithm") or "RSA").strip()
            pk_bits = cert.get("public_key_bits")
            if issuer and issuer not in seen_issuers:
                seen_issuers.add(issuer)
                ca_nodes.append({
                    "ca_id": f"ca-{len(ca_nodes) + 1}",
                    "name": issuer[:120],
                    "role": "root_ca" if cert.get("self_signed") else "issuing_ca",
                    "subject": issuer,
                    "signing_algorithm": sig_alg,
                    "key_size_bits": pk_bits if isinstance(pk_bits, int) else None,
                    "product": provider,
                })
            keys.append({
                "key_id": f"key-{scan_id}-{idx + 1}",
                "key_name": subject[:120] or f"Discovered Key #{idx + 1}",
                "provider": provider,
                "algorithm": pk_alg,
                "key_size_bits": pk_bits if isinstance(pk_bits, int) else None,
                "purposes": ["signing", "key_agreement"],
                "lifecycle_state": "active",
                "protection_mechanism": "os_keystore",
                "linked_service_endpoints": [target_host],
            })

        inv = build_pki_kms_hsm_inventory(ca_nodes=ca_nodes, keys=keys, separately_authorized=True)
        if endpoint and not cred_ref:
            lim = f"KMS/PKI endpoint '{endpoint}' configured without local credential_ref; extracted {len(keys)} key(s) from observed X.509 certificates only."
            inv.setdefault("limitations", []).append(lim)
            extra_warnings.append({"code": "ENGINE_07_LIMITATION", "target": str(endpoint), "stage": "key_management", "message": lim})
        return inv

    pipeline = run_seven_engine_pipeline(
        requested_engines=requested,
        authorized_engines=authorized,
        handlers={
            "infrastructure": _run_01_infra,
            "network_cryptography": _run_02_net_crypto,
            "post_quantum": _run_03_pqc,
            "authenticated": _run_04_authenticated,
            "cloud": _run_05_cloud,
            "software": _run_06_software,
            "key_management": _run_07_key_management,
        },
    )
    log_worker(worker_id, "SEVEN_ENGINE_PIPELINE", f"Completed 01->07 pipeline for {scan_id} ({pipeline['completed_count']}/7 completed)", {
        "stages": [{k: s.get(k) for k in ("step", "engine_id", "status", "duration_ms")} for s in pipeline.get("stages", [])],
    })
    return pipeline, extra_warnings


def process_code_job(base_url: str, token: str, worker_id: str, scan_id: str, request: dict, started_at: str) -> None:
    """Source code scan: read a folder under CODE_ROOT and report algorithm, file and line. No network target."""
    host = str(request.get("host") or "code:all")
    started = time.monotonic()
    try:
        sync_job_stage_and_control(base_url, token, worker_id, scan_id, current_stage="software",
                                   completed_stages=["scope_validation"], message=f"Reading source code ({host})")
        report = scan_folder(CODE_ROOT, str(request.get("code_folder") or ""), should_stop=lambda: raise_if_cancelled("code scan"))
        status = "Completed"
        payload = {
            "schema_version": SCHEMA_VERSION, "scan_id": scan_id, "worker_id": worker_id,
            "status": status, "discovery_status": status, "exit_code": 0,
            "duration_seconds": round(time.monotonic() - started, 2),
            "started_at": started_at, "completed_at": now_iso(),
            "message": f"Source code scan completed: {len(report['findings'])} finding(s) in {report['files_scanned']} file(s).",
            "request": request,
            "result": {"kind": "source_code", "target": {"host": host, "port": 0}, "code_scan": report},
        }
        idem = idempotency_key(scan_id, "/api/worker/results", payload)
        try:
            deliver_results(base_url, token, payload, idem, timeout=60)
        except Exception as upload_err:
            spool_request(SPOOL_DIR, "/api/worker/results", payload, idem)
            log_worker(worker_id, "OUTGOING_SPOOLED", f"Spooled results for scan {scan_id}: {upload_err}", level="ERROR")
            return
        log_worker(worker_id, "OUTGOING_RESULT", payload["message"], {"scan_id": scan_id})
    except JobCancelledError:
        log_worker(worker_id, "JOB_CANCELLED", f"Code scan {scan_id} stopped by the operator")
    except Exception as exc:
        log_worker(worker_id, "JOB_ERROR", f"Code scan {scan_id} failed: {exc}", level="ERROR")
        api_request(base_url, "/api/worker/fail", token, method="POST",
                    payload={"scan_id": scan_id, "worker_id": worker_id, "message": str(exc)}, timeout=30)


def process_cloud_job(base_url: str, token: str, worker_id: str, scan_id: str, request: dict, started_at: str) -> None:
    """Cloud scan: read encryption settings of one AWS account with a login saved on this scanner."""
    host = str(request.get("host") or "cloud:aws")
    started = time.monotonic()
    try:
        name = str(request.get("cloud_account") or "")
        cred = load_cloud_credentials().get(name)
        if not cred:
            raise ValueError(f"No AWS login named '{name}' is set up on this scanner.")
        for field in ("secret_access_key", "session_token"):
            if not cred.get(field) and cred.get(f"{field}_env"):
                cred = {**cred, field: os.environ.get(str(cred[f"{field}_env"]), "")}
        sync_job_stage_and_control(base_url, token, worker_id, scan_id, current_stage="cloud",
                                   completed_stages=["scope_validation"], message=f"Reading AWS settings ({name})")
        report = scan_aws(cred, request.get("cloud_regions") or None, should_stop=lambda: raise_if_cancelled("cloud scan"))
        report["account"] = name
        counts = report["counts"]
        status = "Completed"
        payload = {
            "schema_version": SCHEMA_VERSION, "scan_id": scan_id, "worker_id": worker_id,
            "status": status, "discovery_status": status, "exit_code": 0,
            "duration_seconds": round(time.monotonic() - started, 2),
            "started_at": started_at, "completed_at": now_iso(),
            "message": f"Cloud scan completed: {counts['risk']} risk(s), {counts['unknown']} not checked, {counts['ok']} ok.",
            "request": request,
            "result": {"kind": "cloud", "target": {"host": host, "port": 0}, "cloud_scan": report},
        }
        idem = idempotency_key(scan_id, "/api/worker/results", payload)
        try:
            deliver_results(base_url, token, payload, idem, timeout=60)
        except Exception as upload_err:
            spool_request(SPOOL_DIR, "/api/worker/results", payload, idem)
            log_worker(worker_id, "OUTGOING_SPOOLED", f"Spooled results for scan {scan_id}: {upload_err}", level="ERROR")
            return
        log_worker(worker_id, "OUTGOING_RESULT", payload["message"], {"scan_id": scan_id})
    except JobCancelledError:
        log_worker(worker_id, "JOB_CANCELLED", f"Cloud scan {scan_id} stopped by the operator")
    except Exception as exc:
        log_worker(worker_id, "JOB_ERROR", f"Cloud scan {scan_id} failed: {exc}", level="ERROR")
        api_request(base_url, "/api/worker/fail", token, method="POST",
                    payload={"scan_id": scan_id, "worker_id": worker_id, "message": str(exc)}, timeout=30)


def process_job(base_url: str, token: str, worker_id: str, job: dict, tools: dict | None = None) -> None:
    scan_id = job["id"]
    request = job.get("request") or {"host": job["host"], "port": job["port"]}
    started_at = now_iso()
    tools = tools or detect_tools()
    scan_mode = str(request.get("scan_mode") or ("subnet" if "/" in str(request.get("host") or "") else "host")).lower()
    req_host = str(request.get("host") or "")
    req_port = int(request.get("port") or 0)
    is_subnet = scan_mode == "subnet" or ("/" in req_host and "://" not in req_host)
    target_label = f"{req_host} (subnet)" if is_subnet else (f"{req_host}:{req_port}" if req_port > 0 else f"{req_host} (auto-discover ports)")
    bundle = RunBundle(SCAN_DIR, scan_id)
    log_worker(worker_id, "INCOMING_JOB", f"Received {scan_mode} scan {scan_id} -> {target_label}", request)

    if scan_mode == "source_code":
        process_code_job(base_url, token, worker_id, scan_id, request, started_at)
        return
    if scan_mode == "cloud":
        process_cloud_job(base_url, token, worker_id, scan_id, request, started_at)
        return

    try:
        validate_target_string(req_host)
        bundle.emit_event("scope", "job.accepted", "accepted", {"target": req_host, "port": req_port, "mode": scan_mode})
        bundle.write_stage("01-accepted.json", "scope_validation", {
            "target": req_host,
            "port": req_port,
            "scan_mode": scan_mode,
            "status": "accepted",
        })
        sync_job_stage_and_control(
            base_url, token, worker_id, scan_id,
            current_stage="asset_discovery_identification",
            completed_stages=["scope_validation"],
            counters={"scopes_done": 0, "scopes_total": 1, "subnets_total": 1 if is_subnet else 0},
            message=f"Scope validated; discovering {target_label}",
        )

        bundle.emit_event("liveness", "liveness.started", "running", {"target": req_host})
        if scan_mode == "cbom-lens":
            sync_job_stage_and_control(base_url, token, worker_id, scan_id, "software", ["scope_validation", "asset_discovery_identification"])
            parsed, raw_xml, exit_code, duration = run_cbom_lens_scan(scan_id, request)
        elif is_subnet:
            parsed, raw_xml, exit_code, duration = run_subnet_scan(scan_id, request, worker_id=worker_id)
        elif req_port == 0:
            parsed, raw_xml, exit_code, duration = run_auto_port_scan(scan_id, request, worker_id=worker_id)
        elif req_port in SSH_PORTS or req_port in HTTP_PLAIN_PORTS or req_port in STARTTLS_PORTS:
            sync_job_stage_and_control(base_url, token, worker_id, scan_id, "services", ["scope_validation", "asset_discovery_identification"])
            parsed, raw_xml, exit_code, duration = run_non_tls_service_scan(scan_id, request, worker_id=worker_id)
        else:
            sync_job_stage_and_control(base_url, token, worker_id, scan_id, "network_crypto", ["scope_validation", "asset_discovery_identification", "services"])
            log_worker(worker_id, "TLS_SCAN_START", f"Running SSLScan on {req_host}:{req_port}")
            parsed, raw_xml, exit_code, duration = run_docker_scan(scan_id, request)
            log_worker(worker_id, "TLS_SCAN_DONE", f"{req_host}:{req_port} completed in {duration}s")

        raise_if_cancelled("scan")  # Stop pressed while the scanner tool was running: do not upload results
        if not parsed.get("actual_asset_name"):
            parsed["actual_asset_name"] = resolve_actual_name(req_host, parsed.get("certificates"))
        if not parsed.get("detected_asset_type"):
            parsed["detected_asset_type"] = (
                "Subnet"
                if is_subnet
                else detect_asset_type(
                    parsed.get("discovered_open_ports") or ([req_port] if req_port > 0 else []),
                    parsed.get("tls_ports") or ([req_port] if req_port > 0 else []),
                    parsed.get("certificates"),
                    parsed.get("actual_asset_name") or req_host,
                )
            )

        if not is_subnet and scan_mode != "cbom-lens":
            chosen_type = str((request.get("asset_metadata") or {}).get("asset_type") or request.get("asset_type") or "")
            if not chosen_type or chosen_type == "Auto-detect":
                chosen_type = str(parsed.get("detected_asset_type") or "")
            try:
                parsed["type_checks"] = run_type_checks(req_host, chosen_type, parsed, request, worker_id)
            except Exception as exc:
                log_worker(worker_id, "TYPE_CHECK_ERROR", f"{req_host}: {exc}")

        open_ports = parsed.get("discovered_open_ports") or ([req_port] if req_port > 0 else [])
        live_assets = parsed.get("discovered_hosts") or [{
            "host": req_host,
            "actual_name": parsed.get("actual_asset_name"),
            "asset_type": parsed.get("detected_asset_type"),
            "open_ports": open_ports,
            "tls_ports": parsed.get("tls_ports") or ([req_port] if req_port > 0 else []),
        }]
        bundle.write_stage("02-liveness.json", "liveness", {"target": req_host, "open_ports": open_ports, "live_count": len(live_assets)})
        bundle.write_stage("03-live-assets.json", "live_assets", {"live_assets": live_assets})
        bundle.write_stage("04-asset-types.json", "asset_typing", {
            "assets": [{"host": a.get("host"), "actual_name": a.get("actual_name"), "asset_type": a.get("asset_type"), "confidence": "high"} for a in live_assets]
        })

        planned_checks = []
        for p in open_ports[:10]:
            planned_checks.extend([{"port": p, **c} for c in plan_checks_for_port(int(p), tools)])
        bundle.write_stage("05-scan-plan.json", "scan_plan", {"planned_checks": planned_checks})
        bundle.write_stage("06-scan-progress.json", "scan_progress", {"status": "completed", "duration_seconds": duration})

        observations = build_observations(scan_id, parsed, tools)
        engine_pipeline, engine_warnings = execute_seven_engine_extensions(scan_id, request, parsed, live_assets, worker_id)
        parsed["engine_pipeline"] = engine_pipeline
        bundle.write_stage("07-observations.json", "observations", {"count": len(observations), "engine_pipeline_completed": engine_pipeline.get("completed_count", 0)})
        sync_job_stage_and_control(
            base_url, token, worker_id, scan_id,
            current_stage="cbom_validation",
            completed_stages=["scope_validation", "asset_discovery_identification", "services", "network_crypto", "pqc", "key_management", "evidence"],
            counters={
                "scopes_done": 1,
                "scopes_total": 1,
                "subnets_done": 1 if is_subnet else 0,
                "subnets_total": 1 if is_subnet else 0,
                "assets_done": len(live_assets),
                "assets_total": len(live_assets),
            },
            message="Validating CycloneDX 1.7 CBOM and preparing SaaS ingestion bundle",
        )
        cbom_doc = parsed.get("cbom_document") or build_cbom_17(scan_id, parsed)
        bundle.write_stage("08-cbom-status.json", "cbom", {
            "spec_version": cbom_doc.get("specVersion", "1.7"),
            "components_count": len(cbom_doc.get("components") or []),
            "status": "validated",
        })

        unsupported_checks = [c for c in planned_checks if c.get("status") == "unsupported"]
        coverage = {
            "status": "discovered" if (parsed.get("ciphers") or parsed.get("certificates")) else "partially_discovered",
            "live_assets_count": len(live_assets),
            "observations_count": len(observations),
            "attempted_checks": len(planned_checks),
            "unsupported_checks": len(unsupported_checks),
            "unsupported_tools": sorted({c["tool"] for c in unsupported_checks}),
        }
        parsed["observations"] = observations
        parsed["coverage"] = coverage
        parsed["cbom_document"] = cbom_doc
        parsed["run_id"] = bundle.run_id

        merged_context = {
            **(job.get("context") or {}),
            **(request.get("asset_metadata") or {}),
            **(request.get("quantum_risk_context") or {}),
        }
        assessment = evaluate_risks(
            parsed,
            merged_context,
            int(job.get("context_revision") or 0),
        )
        scan_warnings: list[dict[str, str]] = []
        non_raw_tls_ports = {445: "SMB", 3306: "MySQL", 5432: "PostgreSQL", 1433: "MSSQL", 1521: "Oracle"}
        if exit_code != 0:
            scan_warnings.append({
                "code": "SSLSCAN_NONZERO_EXIT",
                "target": req_host,
                "stage": "collect",
                "message": f"sslscan exited with code {exit_code}; partial TLS telemetry may have been collected.",
            })
        if parsed.get("discovered_hosts"):
            for dh in parsed["discovered_hosts"]:
                dh_ip = str(dh.get("host") or "")
                dh_open = [int(p) for p in (dh.get("open_ports") or [])]
                dh_has_tls = bool((dh.get("ciphers") or []) or (dh.get("certificates") or []))
                unsup = [f"{non_raw_tls_ports[p]}:{p}" for p in dh_open if p in non_raw_tls_ports]
                if unsup and not dh_has_tls:
                    scan_warnings.append({
                        "code": "TLS_PROBE_UNSUPPORTED",
                        "target": dh_ip,
                        "stage": "collect",
                        "message": f"Raw TLS probe unsupported for {', '.join(unsup)}; protocol-specific STARTTLS/encryption probe was not run.",
                    })
        else:
            open_p = [int(p) for p in (parsed.get("discovered_open_ports") or [])]
            has_tls = bool((parsed.get("ciphers") or []) or (parsed.get("certificates") or []))
            unsup = [f"{non_raw_tls_ports[p]}:{p}" for p in open_p if p in non_raw_tls_ports]
            if unsup and not has_tls:
                scan_warnings.append({
                    "code": "TLS_PROBE_UNSUPPORTED",
                    "target": req_host,
                    "stage": "collect",
                    "message": f"Raw TLS probe unsupported for {', '.join(unsup)}; protocol-specific STARTTLS/encryption probe was not run.",
                })
            elif not open_p and not has_tls:
                scan_warnings.append({
                    "code": "NO_OPEN_PORTS",
                    "target": req_host,
                    "stage": "discover",
                    "message": "No open TCP/TLS ports responded on target within timeout.",
                })

        parsed["warnings"] = scan_warnings + engine_warnings
        discovery_status = "Completed with Warnings" if parsed["warnings"] else "Completed"
        warn_suffix = f", {len(parsed['warnings'])} warning(s)" if parsed["warnings"] else ""
        result_payload = {
            "schema_version": SCHEMA_VERSION,
            "scan_id": scan_id,
            "run_id": bundle.run_id,
            "worker_id": worker_id,
            "status": discovery_status,
            "discovery_status": discovery_status,
            "exit_code": exit_code,
            "duration_seconds": duration,
            "started_at": started_at,
            "completed_at": now_iso(),
            "message": f"Scan completed ({len(assessment['risks'])} risk finding(s), {len(observations)} observation(s){warn_suffix}).",
            "request": request,
            "result": parsed,
            "raw_xml": raw_xml,
            "assessment": assessment,
        }
        sanitized_payload, hit_key = sanitize_payload(result_payload)
        if hit_key:
            log_worker(worker_id, "REDACTION_ALERT", f"Private key header detected and redacted in scan {scan_id}", level="ERROR")

        idem = idempotency_key(scan_id, "/api/worker/results", sanitized_payload)
        delivery_accepted = False
        try:
            receipt = deliver_results(base_url, token, sanitized_payload, idem, timeout=60)
            delivery_accepted = bool(receipt.get("ingestion_accepted", receipt.get("ok")))
            if not delivery_accepted:
                raise RuntimeError(f"SaaS did not return ingestion_accepted receipt: {receipt}")
            bundle.write_stage("09-delivery.json", "delivery", {"status": "accepted", "idempotency_key": idem, "receipt_id": receipt.get("receipt_id")})
            bundle.emit_event("delivery", "delivery.accepted", "accepted", {"idempotency_key": idem, "receipt_id": receipt.get("receipt_id")})
            log_worker(worker_id, "OUTGOING_RESULT", f"Accepted results for scan {scan_id} ({duration}s, receipt={receipt.get('receipt_id')})", {
                "scan_id": scan_id,
                "run_id": bundle.run_id,
                "status": discovery_status,
                "actual_asset_name": parsed.get("actual_asset_name"),
                "detected_asset_type": parsed.get("detected_asset_type"),
                "open_ports": parsed.get("discovered_open_ports", []),
                "live_hosts_count": parsed.get("live_hosts_count", 0),
                "observations_count": len(observations),
            })
        except Exception as upload_err:
            spool_path = spool_request(SPOOL_DIR, "/api/worker/results", sanitized_payload, idem)
            bundle.write_stage("09-delivery.json", "delivery", {"status": "spooled", "spool_file": spool_path.name, "error": str(upload_err)})
            bundle.emit_event("delivery", "delivery.failed", "spooled", {"error": str(upload_err)})
            log_worker(worker_id, "OUTGOING_SPOOLED", f"Spooled results for scan {scan_id} to {spool_path.name}: {upload_err}", level="ERROR")

        # Section 26: Never mark optimistic 'succeeded' unless SaaS accepted & processed the results!
        bundle.finalize("succeeded" if delivery_accepted else "pending_delivery_retry", tools, coverage, observations, cbom_doc)
    except JobCancelledError as cancel_exc:
        if CANCEL_EVENT.is_set():
            # Stopped mid-stage by the heartbeat thread: tell the server here (the stage-boundary path acks itself).
            try:
                api_request(base_url, "/api/worker/control-ack", token, method="POST",
                            payload={"scan_id": scan_id, "worker_id": worker_id, "ack_state": "cancelled"}, timeout=15)
            except Exception as ack_exc:
                log_worker(worker_id, "CANCEL_ACK_ERROR", f"Could not acknowledge cancel for {scan_id}: {ack_exc}", level="ERROR")
        bundle.emit_event("job", "job.cancelled", "cancelled", {"reason": str(cancel_exc)})
        bundle.finalize("cancelled", tools, {"status": "cancelled", "reason": str(cancel_exc)}, [], None)
        log_worker(worker_id, "SCAN_CANCELLED_ACK", str(cancel_exc), {"scan_id": scan_id})
    except Exception as exc:
        bundle.emit_event("job", "job.failed", "failed", {"error": str(exc)})
        bundle.finalize("failed", tools, {"status": "failed", "error": str(exc)}, [], None)
        log_worker(worker_id, "SCAN_FAILED", f"Scan {scan_id} failed: {exc}", {"scan_id": scan_id}, level="ERROR")
        try:
            fail_payload = {
                "schema_version": SCHEMA_VERSION,
                "scan_id": scan_id,
                "worker_id": worker_id,
                "message": str(exc),
                "exit_code": 1,
            }
            api_request(
                base_url,
                "/api/worker/fail",
                token,
                method="POST",
                payload=fail_payload,
                extra_headers={"Idempotency-Key": idempotency_key(scan_id, "/api/worker/fail", fail_payload)},
            )
            log_worker(worker_id, "OUTGOING_FAIL", f"Reported failure for scan {scan_id} to backend", {"scan_id": scan_id})
        except Exception as report_err:
            log_worker(worker_id, "REPORT_ERROR", f"Failed to report error to Node API: {report_err}", level="ERROR")


def main() -> int:
    parser = argparse.ArgumentParser(description="SSLScan Local Docker Python Worker")
    parser.add_argument(
        "--api-url",
        default=os.environ.get("SSLSCAN_API_URL", "https://vestoncore.com/zeno/api"),
        help="Deployed Node.js API base URL",
    )
    parser.add_argument(
        "--token",
        default=os.environ.get("WORKER_TOKEN", ""),
        help="Worker Bearer token (loaded from WORKER_TOKEN in .env)",
    )
    parser.add_argument(
        "--worker-id",
        default=os.environ.get("WORKER_ID", socket.gethostname()),
        help="Unique worker identifier",
    )
    parser.add_argument(
        "--poll-interval",
        type=float,
        default=float(os.environ.get("POLL_INTERVAL", "120")),
        help="Seconds between job polls when Docker is idle (default: 120s / 2 minutes)",
    )
    parser.add_argument("--once", action="store_true", help="Poll once and exit")
    parser.add_argument("--scan", help="Run a one-off scan (host or host:port) and push directly to Node.js API")
    parser.add_argument("--doctor", action="store_true", help="Check installed scanner tools, versions, and config")
    parser.add_argument("--dry-run", metavar="TARGET", help="Validate target and print planned checks without sending packets")
    args = parser.parse_args()

    tools = detect_tools()
    if args.doctor:
        print(json.dumps({
            "schema_version": SCHEMA_VERSION,
            "worker_id": args.worker_id,
            "hostname": socket.gethostname(),
            "api_url": args.api_url,
            "token_configured": bool(args.token),
            "tools": tools,
            "spool_pending": len(list_spooled_requests(SPOOL_DIR)),
        }, indent=2))
        return 0

    if args.dry_run:
        target = validate_target_string(args.dry_run)
        is_sub = "/" in target and "://" not in target
        plan = {
            "schema_version": SCHEMA_VERSION,
            "dry_run": True,
            "target": target,
            "mode": "subnet" if is_sub else "host",
            "planned_checks_port_443": plan_checks_for_port(443, tools),
            "planned_checks_port_22": plan_checks_for_port(22, tools),
            "tools": {k: v["status"] for k, v in tools.items()},
        }
        print(json.dumps(plan, indent=2))
        return 0

    if not args.token:
        print("ERROR: WORKER_TOKEN is missing. Set WORKER_TOKEN in worker/.env or pass --token.", file=sys.stderr)
        return 1

    if args.scan:
        if ":" in args.scan and "/" not in args.scan:
            host, port_str = args.scan.rsplit(":", 1)
            port = int(port_str)
        else:
            host, port = args.scan, 0
        job_id = os.urandom(6).hex()
        process_job(
            args.api_url,
            args.token,
            args.worker_id,
            {"id": job_id, "host": host, "port": port, "request": {"host": host, "port": port, "timeout": 10}},
            tools=tools,
        )
        return 0

    log_worker(args.worker_id, "STARTUP", f"Starting worker -> {args.api_url} (idle poll every {int(args.poll_interval)}s)", {
        "tools": {k: v["status"] for k, v in tools.items()},
    })
    def send_heartbeat() -> None:
        docker_ok, version = check_docker()
        try:
            api_request(
                args.api_url,
                "/api/worker/heartbeat",
                args.token,
                method="POST",
                payload={
                    "worker_id": args.worker_id,
                    "hostname": socket.gethostname(),
                    # Kept for backward compatibility: true when the scan engine (sslscan) can run,
                    # locally or through Docker. The two fields below say which.
                    "docker_available": docker_ok,
                    "scanner_version": version,
                    "metadata": {
                        "schema_version": SCHEMA_VERSION,
                        "scan_engine_available": docker_ok,
                        "docker_cli_available": bool(shutil.which("docker")),
                        "tools": tools,
                        "spool_pending": len(list_spooled_requests(SPOOL_DIR)),
                        "ssh_credentials": ssh_credential_names(),
                        "db_checks": True,
                        "db_credentials": db_credential_names(),
                        "cloud_accounts": cloud_account_names(),
                        **({"code_folders": list_folders(CODE_ROOT)} if CODE_ROOT.is_dir() else {}),
                        **({"cred_public_key": cred_public_key()[0], "cred_key_id": cred_public_key()[1]} if cred_public_key() else {}),
                    },
                },
            )
            log_worker(args.worker_id, "OUTGOING_HEARTBEAT", f"Heartbeat sent ({version})", {"docker_available": docker_ok})
        except Exception as exc:
            log_worker(args.worker_id, "HEARTBEAT_ERROR", f"Heartbeat error: {exc}", level="ERROR")

    # Heartbeats run on their own thread, so the scanner stays "Connected" on the
    # server while a long scan (for example a /24 subnet) is running.
    # The server leases a job for a few minutes (lease_ttl_seconds, 300 by default). A long
    # scan must renew it, or the server re-queues the job and it is scanned again.
    current_job: dict = {}

    def renew_lease() -> None:
        job_id, lease_id = current_job.get("id"), current_job.get("lease_id")
        if not job_id or not lease_id:
            return
        try:
            resp = api_request(
                args.api_url,
                f"/api/worker/jobs/{job_id}/lease",
                args.token,
                method="POST",
                payload={"worker_id": args.worker_id, "lease_id": lease_id},
            )
            # The lease answer carries the operator's control action: this is how Stop reaches a long stage.
            if str((resp or {}).get("control_action") or "").lower() in ("cancel_requested", "cancelled"):
                if not CANCEL_EVENT.is_set():
                    log_worker(args.worker_id, "CANCEL_REQUESTED", f"Stop requested for {job_id}; stopping")
                CANCEL_EVENT.set()
        except Exception as exc:
            log_worker(args.worker_id, "LEASE_RENEW_ERROR", f"Lease renew failed for {job_id}: {exc}", level="ERROR")

    def heartbeat_loop() -> None:
        hb_every = max(5.0, float(args.poll_interval))
        lease_every = 15.0  # also how quickly a Stop request is noticed
        last_hb = last_lease = time.monotonic()
        while True:
            time.sleep(5.0)
            now = time.monotonic()
            try:
                if now - last_lease >= lease_every:
                    last_lease = now
                    renew_lease()
                if now - last_hb >= hb_every:
                    last_hb = now
                    send_heartbeat()
            except Exception as exc:  # never let the heartbeat thread die
                log_worker(args.worker_id, "HEARTBEAT_ERROR", f"Heartbeat error: {exc}", level="ERROR")

    send_heartbeat()  # sign in before the first job poll
    threading.Thread(target=heartbeat_loop, name="heartbeat", daemon=True).start()

    while True:
        replay_spool(args.api_url, args.token, args.worker_id)

        try:
            resp = api_request(args.api_url, f"/api/worker/jobs?worker_id={args.worker_id}", args.token)
            job = resp.get("job")
            if job:
                CANCEL_EVENT.clear()
                current_job.update({"id": job.get("id"), "lease_id": job.get("lease_id")})
                try:
                    process_job(args.api_url, args.token, args.worker_id, job, tools=tools)
                finally:
                    current_job.clear()
                if args.once:
                    return 0
                continue
        except Exception as exc:
            log_worker(args.worker_id, "POLL_ERROR", f"Poll error: {exc}", level="ERROR")

        if args.once:
            return 0
        time.sleep(args.poll_interval)


if __name__ == "__main__":
    raise SystemExit(main())
