"""Self-contained Remote Python Worker Agent for ZENO / SSLScan Discovery.

Runs on a machine with Docker (sslscan-local:2.2.3), polls the Node.js + MySQL
API for queued scan jobs, executes Docker SSLScan, parses XML, evaluates
classical and post-quantum (PQC) cryptographic risks, and posts results back.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import ipaddress
import json
import os
import shutil
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

from scanner_spec import (
    SCHEMA_VERSION,
    RunBundle,
    build_cbom_17,
    build_observations,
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
            return True, proc.stdout.strip()
        return False, None
    except Exception:
        return False, None


def parse_scan_xml(xml_path: Path, scan_id: str) -> dict:
    raw = xml_path.read_text(encoding="utf-8", errors="replace").strip()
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
        certificates.append({
            "type": cert.get("type"),
            "subject": (cert.findtext("subject") or "").strip(),
            "issuer": (cert.findtext("issuer") or "").strip(),
            "serial": (cert.findtext("serial") or "").strip() or None,
            "sans": sans_list,
            "pem": pem_blob or None,
            "signature_algorithm": (cert.findtext("signature-algorithm") or "").strip(),
            "public_key_algorithm": pk.get("type") if pk is not None else None,
            "public_key_bits": int(pk.get("bits")) if pk is not None and (pk.get("bits") or "").isdigit() else None,
            "self_signed": (cert.findtext("self-signed") or "").strip().lower() == "true",
            "not_valid_before": cert.findtext("not-valid-before"),
            "not_valid_after": cert.findtext("not-valid-after"),
        })

    hybrid_names = ("MLKEM", "KYBER", "BIKE", "HQC", "FRODO", "NTRU")
    for group in groups:
        name = group.get("name") or ""
        group["classification"] = "hybrid" if any(item in name.upper() for item in hybrid_names) else "classical"
        group["confidence"] = "high" if group.get("name") else "low"

    findings = []
    if any(item["enabled"] and item["version"] in ("2.0", "3.0", "1.0", "1.1") for item in protocols):
        findings.append({"severity": "high", "message": "Deprecated SSL/TLS protocol version is enabled."})
    if any((item.get("strength") or "").lower() in ("weak", "medium") for item in ciphers):
        findings.append({"severity": "medium", "message": "SSLScan reported weak or medium-strength cipher suites."})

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
        if (c.get("strength") or "").lower() in ("weak", "medium") or any(w in name for w in ("RC4", "DES", "MD5", "NULL", "EXPORT")):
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


def evaluate_risks(parsed: dict, context: dict | None, context_revision: int) -> dict:
    impact = _impact_from_context(context)
    risks = []

    deprecated_protos = [
        f"{p['type']} {p['version']}"
        for p in parsed.get("protocols", [])
        if p.get("enabled") and p.get("version") in ("2.0", "3.0", "1.0", "1.1")
    ]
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

    weak_ciphers = [
        c.get("cipher")
        for c in parsed.get("ciphers", [])
        if (c.get("strength") or "").lower() in ("weak", "medium")
    ]
    if weak_ciphers:
        likelihood = 4 if any((c.get("strength") or "").lower() == "weak" for c in parsed.get("ciphers", [])) else 3
        risks.append({
            "rule_id": "TLS-WEAK-CIPHERS",
            "component": ", ".join(weak_ciphers[:5]),
            "severity": _severity_from_score(impact, likelihood),
            "channel": "Classical",
            "impact": impact,
            "likelihood": likelihood,
            "title": f"{len(weak_ciphers)} weak or medium-strength cipher suite(s) accepted.",
        })

    for cert in parsed.get("certificates", []):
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
    local_bin = shutil.which("sslscan")
    if local_bin:
        args = [
            local_bin,
            "--no-colour", f"--timeout={timeout}", f"--connect-timeout={connect_timeout}",
        ]
        if request.get("certificate", True):
            args.append("--show-certificate")
        if request.get("groups", True):
            args.append("--all-groups")
        if request.get("signatures", True):
            args.append("--show-sigs")
        args += [f"--xml={xml_path}", f"{request['host']}:{request['port']}"]
    else:
        container_name = f"sslscan-{scan_id}"
        subprocess.run(["docker", "rm", "-f", container_name], capture_output=True, text=True)
        args = [
            "docker", "run", "--name", container_name,
            "--add-host", "host.docker.internal:host-gateway",
            "-v", f"{SCAN_DIR.resolve()}:/results",
            IMAGE,
            "--no-colour", f"--timeout={timeout}", f"--connect-timeout={connect_timeout}",
        ]
        if request.get("certificate", True):
            args.append("--show-certificate")
        if request.get("groups", True):
            args.append("--all-groups")
        if request.get("signatures", True):
            args.append("--show-sigs")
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
    if request.get("groups", True):
        _augment_pqc_groups_openssl(parsed, str(request["host"]), int(request["port"]), min(timeout, 5))
    parsed["crypto_summary"] = build_crypto_summary(parsed)
    return parsed, raw_xml, completed.returncode, duration


def _augment_pqc_groups_openssl(parsed: dict, host: str, port: int, timeout: int = 4) -> None:
    """Use OpenSSL 3.5+ s_client to actively verify NIST FIPS 203 ML-KEM / hybrid TLS 1.3 key exchange."""
    openssl_bin = shutil.which("openssl")
    if not openssl_bin or not host or port <= 0:
        return
    candidates = [
        ("X25519MLKEM768", "hybrid", "256"),
        ("SecP256r1MLKEM768", "hybrid", "256"),
        ("MLKEM768", "pqc", "192"),
        ("MLKEM1024", "pqc", "256"),
    ]
    existing_names = {str(g.get("name") or "").lower() for g in (parsed.get("groups") or [])}
    hybrid_list = list(parsed.get("hybrid_groups") or [])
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
]


def discover_open_ports(host: str, timeout: float = 1.5) -> list[int]:
    def probe(port: int) -> int | None:
        try:
            with socket.create_connection((host, port), timeout=timeout):
                return port
        except OSError:
            return None

    open_ports: list[int] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=20) as ex:
        for res in ex.map(probe, COMMON_SCAN_PORTS):
            if res is not None:
                open_ports.append(res)
    return open_ports


NON_TLS_SKIP_PORTS = {80, 22, 21, 445, 139, 135}


def run_auto_port_scan(scan_id: str, request: dict, worker_id: str = "worker") -> tuple[dict, str, int, float]:
    host = request["host"]
    started = time.monotonic()
    log_worker(worker_id, "PORT_DISCOVERY_START", f"Probing {len(COMMON_SCAN_PORTS)} common ports on {host}")
    open_ports = discover_open_ports(host, timeout=1.0)
    log_worker(worker_id, "PORT_DISCOVERY_DONE", f"Found {len(open_ports)} open port(s) on {host}: {open_ports}")
    if not open_ports:
        raise RuntimeError(
            f"No open ports discovered on {host} (probed {len(COMMON_SCAN_PORTS)} common service/TLS ports)."
        )

    merged_protocols = []
    merged_ciphers = []
    merged_groups = []
    merged_hybrid = []
    merged_certs = []
    merged_findings = [
        {"severity": "info", "message": f"Open ports discovered on {host}: {', '.join(str(p) for p in open_ports)}"}
    ]
    raw_xml_parts = []
    tls_ports = []

    for port in open_ports:
        if port in NON_TLS_SKIP_PORTS:
            log_worker(worker_id, "TLS_SCAN_SKIP", f"Skipping TLS scan on non-TLS port {host}:{port}")
            continue
        port_req = {**request, "port": port, "timeout": min(int(request.get("timeout") or 5), 5)}
        log_worker(worker_id, "TLS_SCAN_START", f"Running SSLScan on {host}:{port}")
        try:
            p_parsed, p_xml, _rc, p_dur = run_docker_scan(f"{scan_id}_{port}", port_req)
            has_enabled_proto = any(pr.get("enabled") for pr in (p_parsed.get("protocols") or []))
            if has_enabled_proto or p_parsed.get("ciphers") or p_parsed.get("certificates"):
                tls_ports.append(port)
                merged_protocols.extend(p_parsed.get("protocols") or [])
                merged_ciphers.extend(p_parsed.get("ciphers") or [])
                merged_groups.extend(p_parsed.get("groups") or [])
                merged_hybrid.extend(p_parsed.get("hybrid_groups") or [])
                merged_certs.extend(p_parsed.get("certificates") or [])
                merged_findings.extend(p_parsed.get("findings") or [])
                if p_xml:
                    raw_xml_parts.append(p_xml)
                log_worker(worker_id, "TLS_SCAN_DONE", f"{host}:{port} completed in {p_dur}s (certs={len(p_parsed.get('certificates') or [])}, ciphers={len(p_parsed.get('ciphers') or [])})")
            else:
                log_worker(worker_id, "TLS_SCAN_EMPTY", f"{host}:{port} responded without TLS evidence ({p_dur}s)")
        except Exception as exc:
            log_worker(worker_id, "TLS_SCAN_SKIP", f"{host}:{port} no TLS service ({str(exc)[:120]})")
            continue

    if not tls_ports:
        merged_findings.append({
            "severity": "medium",
            "message": f"Open ports found ({', '.join(str(p) for p in open_ports)}) on {host}, but no TLS/SSL service responded.",
        })

    primary_port = tls_ports[0] if tls_ports else 0
    parsed = {
        "scan_id": scan_id,
        "target": {"host": host, "port": primary_port},
        "discovered_open_ports": open_ports,
        "tls_ports": tls_ports,
        "protocols": merged_protocols,
        "ciphers": merged_ciphers,
        "groups": merged_groups,
        "hybrid_groups": sorted(set(merged_hybrid)),
        "certificates": merged_certs,
        "findings": merged_findings,
    }
    parsed["crypto_summary"] = build_crypto_summary(parsed)
    duration = round(time.monotonic() - started, 2)
    return parsed, "\n".join(raw_xml_parts), 0, duration


SUBNET_PROBE_PORTS = [443, 8443, 9443, 80, 8080, 22, 3389, 3306, 5432, 445, 465, 587, 993, 995]


def detect_asset_type(
    open_ports: list[int] | None = None,
    tls_ports: list[int] | None = None,
    certs: list[dict] | None = None,
    hostname: str = "",
) -> str:
    ports = set(open_ports or []) | set(tls_ports or [])
    name_l = str(hostname or "").lower()
    issuer_l = " ".join(str(c.get("issuer") or "").lower() for c in (certs or []))

    if ports & {3306, 5432, 1433, 6379, 27017}:
        return "Database"
    if 6443 in ports:
        return "Container / Kubernetes"
    if 636 in ports:
        return "Directory Server"
    if ports & {25, 465, 587, 993, 995}:
        return "Mail Server"
    if 3389 in ports and not (ports & {443, 80, 8443}):
        return "Endpoint / Windows"
    if 445 in ports and not (ports & {443, 80, 8443}):
        return "Storage / File Server"
    if any(k in name_l or k in issuer_l for k in ("cloudflare", "akamai", "fastly", "cloudfront", "elb", "gateway", "lb-", "proxy")):
        return "Load Balancer"
    if any(k in name_l for k in ("fw", "firewall", "paloalto", "forti", "cisco")):
        return "Firewall"
    if any(k in name_l for k in ("router", "switch", "gw", "gateway")):
        return "Network"
    if ports & {443, 8443, 9443, 4443, 80, 8080, 8000}:
        return "Web Server"
    if 22 in ports:
        return "Linux Server"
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

    host_ips = [str(ip) for ip in (net.hosts() if net.prefixlen <= 30 else net)]
    log_worker(worker_id, "SUBNET_DISCOVERY_START", f"Probing {len(host_ips)} IPs across {cidr} on {len(SUBNET_PROBE_PORTS)} ports")

    pairs = [(ip_str, p) for ip_str in host_ips for p in SUBNET_PROBE_PORTS]

    def probe_pair(pair: tuple[str, int]) -> tuple[str, int] | None:
        ip_str, p = pair
        try:
            with socket.create_connection((ip_str, p), timeout=0.35):
                return ip_str, p
        except OSError:
            return None

    open_by_ip: dict[str, list[int]] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=128) as ex:
        for res in ex.map(probe_pair, pairs):
            if res is not None:
                ip_str, p = res
                open_by_ip.setdefault(ip_str, []).append(p)

    live_map: list[tuple[str, list[int]]] = [(ip, sorted(ports)) for ip, ports in sorted(open_by_ip.items())]
    disc_dur = round(time.monotonic() - started, 2)
    log_worker(worker_id, "SUBNET_DISCOVERY_DONE", f"Discovered {len(live_map)} live host(s) in {cidr} ({disc_dur}s)")
    for ip_str, open_p in live_map:
        log_worker(worker_id, "SUBNET_HOST_FOUND", f"Live host {ip_str} | open_ports={open_p}")

    merged_protocols = []
    merged_ciphers = []
    merged_groups = []
    merged_hybrid = []
    merged_certs = []
    merged_findings = [
        {
            "severity": "info",
            "message": f"Subnet {cidr} scan discovered {len(live_map)} live host(s) out of {len(host_ips)} IP(s).",
        }
    ]
    raw_xml_parts = []
    discovered_hosts = []
    all_open_ports = set()

    for ip_str, open_p in live_map:
        all_open_ports.update(open_p)
        host_tls_ports = []
        host_protocols = []
        host_ciphers = []
        host_groups = []
        host_hybrid = []
        host_certs = []
        host_findings = [
            {"severity": "info", "message": f"Open ports discovered on {ip_str}: {', '.join(str(p) for p in open_p)}"}
        ]

        for p in open_p:
            if p in NON_TLS_SKIP_PORTS:
                log_worker(worker_id, "TLS_SCAN_SKIP", f"Skipping TLS scan on non-TLS port {ip_str}:{p}")
                continue
            log_worker(worker_id, "TLS_SCAN_START", f"Running SSLScan on {ip_str}:{p}")
            try:
                p_parsed, p_xml, _rc, p_dur = run_docker_scan(
                    f"{scan_id}_{ip_str.replace('.', '_')}_{p}",
                    {**request, "host": ip_str, "port": p, "timeout": min(int(request.get("timeout") or 5), 5)},
                )
                has_enabled_proto = any(pr.get("enabled") for pr in (p_parsed.get("protocols") or []))
                if has_enabled_proto or p_parsed.get("ciphers") or p_parsed.get("certificates"):
                    host_tls_ports.append(p)
                    host_protocols.extend(p_parsed.get("protocols") or [])
                    host_ciphers.extend(p_parsed.get("ciphers") or [])
                    host_groups.extend(p_parsed.get("groups") or [])
                    h_hyb = p_parsed.get("hybrid_groups") or []
                    host_hybrid.extend(h_hyb)
                    c_list = p_parsed.get("certificates") or []
                    host_certs.extend(c_list)
                    host_findings.extend(p_parsed.get("findings") or [])

                    merged_protocols.extend(p_parsed.get("protocols") or [])
                    merged_ciphers.extend(p_parsed.get("ciphers") or [])
                    merged_groups.extend(p_parsed.get("groups") or [])
                    merged_hybrid.extend(h_hyb)
                    merged_certs.extend(c_list)
                    merged_findings.extend(p_parsed.get("findings") or [])
                    if p_xml:
                        raw_xml_parts.append(p_xml)
                    log_worker(worker_id, "TLS_SCAN_DONE", f"{ip_str}:{p} completed in {p_dur}s (certs={len(c_list)}, ciphers={len(p_parsed.get('ciphers') or [])})")
                else:
                    log_worker(worker_id, "TLS_SCAN_EMPTY", f"{ip_str}:{p} no TLS evidence ({p_dur}s)")
            except Exception as exc:
                log_worker(worker_id, "TLS_SCAN_SKIP", f"{ip_str}:{p} no TLS service ({str(exc)[:120]})")
                continue

        actual_name = resolve_actual_name(ip_str, host_certs)
        detected_type = detect_asset_type(open_p, host_tls_ports, host_certs, actual_name)
        log_worker(worker_id, "HOST_TYPED", f"{ip_str} -> name='{actual_name}', type='{detected_type}', open={open_p}, tls={host_tls_ports}")
        host_entry = {
            "host": ip_str,
            "actual_name": actual_name,
            "asset_type": detected_type,
            "open_ports": open_p,
            "tls_ports": host_tls_ports,
            "protocols": host_protocols,
            "ciphers": host_ciphers,
            "groups": host_groups,
            "hybrid_groups": sorted(set(host_hybrid)),
            "certificates": host_certs,
            "certificates_count": len(host_certs),
            "findings": host_findings,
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
    }
    parsed["crypto_summary"] = build_crypto_summary(parsed)
    duration = round(time.monotonic() - started, 2)
    return parsed, "\n".join(raw_xml_parts), 0, duration


def replay_spool(base_url: str, token: str, worker_id: str) -> None:
    for path in list_spooled_requests(SPOOL_DIR):
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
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
            if str(dom).lower() == "linux" and not cred_ref:
                try:
                    ossl = subprocess.run(["openssl", "version"], capture_output=True, text=True, timeout=5)
                    if ossl.returncode == 0:
                        obs_meta["openssl_version"] = ossl.stdout.strip()
                except Exception:
                    pass
                obs_meta["scanner_hostname"] = socket.gethostname()
                cov_lims.append("Collected local scanner read-only crypto metadata; supply env:/file: SSH credential reference for remote target hosts.")
            elif not cred_ref:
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
        paths = cfg.get("paths") or ["/app"]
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
        else:
            sync_job_stage_and_control(base_url, token, worker_id, scan_id, "network_crypto", ["scope_validation", "asset_discovery_identification", "services"])
            log_worker(worker_id, "TLS_SCAN_START", f"Running SSLScan on {req_host}:{req_port}")
            parsed, raw_xml, exit_code, duration = run_docker_scan(scan_id, request)
            log_worker(worker_id, "TLS_SCAN_DONE", f"{req_host}:{req_port} completed in {duration}s")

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
            receipt = api_request(
                base_url,
                "/api/worker/results",
                token,
                method="POST",
                payload=sanitized_payload,
                timeout=60,
                extra_headers={"Idempotency-Key": idem},
            )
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
        default=os.environ.get("SSLSCAN_API_URL", "https://vestoncore.com/zeno2/api"),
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
    last_heartbeat = 0.0

    while True:
        now = time.monotonic()
        if now - last_heartbeat >= args.poll_interval:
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
                        "docker_available": docker_ok,
                        "scanner_version": version,
                        "metadata": {
                            "schema_version": SCHEMA_VERSION,
                            "tools": tools,
                            "spool_pending": len(list_spooled_requests(SPOOL_DIR)),
                        },
                    },
                )
                log_worker(args.worker_id, "OUTGOING_HEARTBEAT", f"Heartbeat sent ({version})", {"docker_available": docker_ok})
            except Exception as exc:
                log_worker(args.worker_id, "HEARTBEAT_ERROR", f"Heartbeat error: {exc}", level="ERROR")
            last_heartbeat = now

        replay_spool(args.api_url, args.token, args.worker_id)

        try:
            resp = api_request(args.api_url, f"/api/worker/jobs?worker_id={args.worker_id}", args.token)
            job = resp.get("job")
            if job:
                process_job(args.api_url, args.token, args.worker_id, job, tools=tools)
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
