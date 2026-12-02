"""Self-contained Remote Python Worker Agent for ZENO / SSLScan Discovery.

Runs on a machine with Docker (sslscan-local:2.2.3), polls the Node.js + MySQL
API for queued scan jobs, executes Docker SSLScan, parses XML, evaluates
classical and post-quantum (PQC) cryptographic risks, and posts results back.
"""

from __future__ import annotations

import argparse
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

WORKER_DIR = Path(__file__).resolve().parent
WORKSPACE = WORKER_DIR.parent
SCAN_DIR = WORKER_DIR / "scans"
IMAGE = os.environ.get("SSLSCAN_IMAGE", "sslscan-local:2.2.3")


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
) -> dict:
    clean_base = base_url.rstrip("/")
    clean_path = path[4:] if clean_base.endswith("/api") and path.startswith("/api/") else path
    url = f"{clean_base}{clean_path}"
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json",
        "User-Agent": "Zeno-Scanner-Worker/2.0",
    }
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
        certificates.append({
            "type": cert.get("type"),
            "subject": (cert.findtext("subject") or "").strip(),
            "issuer": (cert.findtext("issuer") or "").strip(),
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
    crit = str((context or {}).get("criticality") or "Medium").strip().lower()
    return {"critical": 5, "high": 4, "medium": 3, "low": 2}.get(crit, 3)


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
        likelihood = 4
        risks.append({
            "rule_id": "PQC-NO-HYBRID-KEX",
            "component": "Key Exchange",
            "severity": _severity_from_score(impact, likelihood),
            "channel": "Quantum",
            "impact": impact,
            "likelihood": likelihood,
            "title": "No post-quantum or hybrid key-exchange group (e.g. ML-KEM) detected (HNDL exposure).",
        })

    return {
        "rule_version": "1.0",
        "context_revision": context_revision,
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
    parsed["crypto_summary"] = build_crypto_summary(parsed)
    return parsed, raw_xml, completed.returncode, duration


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


def process_job(base_url: str, token: str, worker_id: str, job: dict) -> None:
    scan_id = job["id"]
    request = job.get("request") or {"host": job["host"], "port": job["port"]}
    started_at = now_iso()
    scan_mode = str(request.get("scan_mode") or "tls").lower()
    print(f"[{worker_id}] Running {scan_mode} scan {scan_id} -> {request['host']}:{request['port']}")

    try:
        if scan_mode == "cbom-lens":
            parsed, raw_xml, exit_code, duration = run_cbom_lens_scan(scan_id, request)
        else:
            parsed, raw_xml, exit_code, duration = run_docker_scan(scan_id, request)
        assessment = evaluate_risks(
            parsed,
            job.get("context"),
            int(job.get("context_revision") or 0),
        )
        discovery_status = "Completed with Warnings" if parsed.get("findings") else "Completed"
        api_request(
            base_url,
            "/api/worker/results",
            token,
            method="POST",
            payload={
                "scan_id": scan_id,
                "worker_id": worker_id,
                "status": discovery_status,
                "discovery_status": discovery_status,
                "exit_code": exit_code,
                "duration_seconds": duration,
                "started_at": started_at,
                "completed_at": now_iso(),
                "message": f"Scan completed ({len(assessment['risks'])} risk finding(s) evaluated).",
                "request": request,
                "result": parsed,
                "raw_xml": raw_xml,
                "assessment": assessment,
            },
            timeout=60,
        )
        print(f"[{worker_id}] Uploaded results for scan {scan_id} ({duration}s)")
    except Exception as exc:
        print(f"[{worker_id}] Scan {scan_id} failed: {exc}", file=sys.stderr)
        try:
            api_request(
                base_url,
                "/api/worker/fail",
                token,
                method="POST",
                payload={
                    "scan_id": scan_id,
                    "worker_id": worker_id,
                    "message": str(exc),
                    "exit_code": 1,
                },
            )
        except Exception as report_err:
            print(f"[{worker_id}] Failed to report error to Node API: {report_err}", file=sys.stderr)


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
    parser.add_argument("--scan", help="Run a one-off scan (host:port) and push directly to Node.js API")
    args = parser.parse_args()
    if not args.token:
        print("ERROR: WORKER_TOKEN is missing. Set WORKER_TOKEN in worker/.env or pass --token.", file=sys.stderr)
        return 1

    if args.scan:
        if ":" in args.scan:
            host, port_str = args.scan.rsplit(":", 1)
            port = int(port_str)
        else:
            host, port = args.scan, 443
        job_id = os.urandom(6).hex()
        process_job(
            args.api_url,
            args.token,
            args.worker_id,
            {"id": job_id, "host": host, "port": port, "request": {"host": host, "port": port, "timeout": 10}},
        )
        return 0

    print(f"Starting local Docker Python worker '{args.worker_id}' -> {args.api_url} (idle poll every {int(args.poll_interval)}s)")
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
                    },
                )
            except Exception as exc:
                print(f"[{args.worker_id}] Heartbeat error: {exc}", file=sys.stderr)
            last_heartbeat = now

        try:
            resp = api_request(args.api_url, f"/api/worker/jobs?worker_id={args.worker_id}", args.token)
            job = resp.get("job")
            if job:
                process_job(args.api_url, args.token, args.worker_id, job)
                if args.once:
                    return 0
                continue
        except Exception as exc:
            print(f"[{args.worker_id}] Poll error: {exc}", file=sys.stderr)

        if args.once:
            return 0
        time.sleep(args.poll_interval)


if __name__ == "__main__":
    raise SystemExit(main())
