"""External cryptographic tool adapters (openssl, nmap, testssl.sh, ssh-audit, pqcscan, sslscan).

Every adapter:
- Validates host & port strictly before building an argv list (never shell strings).
- Checks startup capability; if the tool is missing, returns CheckStatus.UNSUPPORTED (never fails silently).
- Enforces timeouts and output byte caps via runner.run_tool().
"""

from __future__ import annotations

import json
import re
import threading
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from .models import CheckStatus, ToolCapability, ToolCheckResult, validate_target
from .runner import run_tool


def _unsupported(check: str, tool: str) -> ToolCheckResult:
    return ToolCheckResult(
        check=check,
        tool=tool,
        status=CheckStatus.UNSUPPORTED,
        error=f"External tool '{tool}' is not installed on this host.",
    )


def _write_raw(raw_dir: Path, filename: str, content: str) -> str:
    raw_dir.mkdir(parents=True, exist_ok=True)
    path = raw_dir / filename
    path.write_text(content, encoding="utf-8", errors="replace")
    return f"raw/{filename}"


def run_openssl_check(
    host: str,
    port: int,
    tools: dict[str, ToolCapability],
    raw_dir: Path,
    prefix: str,
    *,
    timeout: float = 15.0,
    max_output_bytes: int = 2 * 1024 * 1024,
    cancel_event: threading.Event | None = None,
) -> ToolCheckResult:
    cap = tools.get("openssl")
    if not cap or not cap.available or not cap.path:
        return _unsupported("openssl_tls_handshake", "openssl")

    safe_host = validate_target(host)
    if port < 1 or port > 65535:
        raise ValueError(f"Invalid port: {port}")

    argv = [
        cap.path,
        "s_client",
        "-connect",
        f"{safe_host}:{port}",
        "-servername",
        safe_host,
        "-showcerts",
        "-brief",
    ]
    res = run_tool(argv, timeout=timeout, max_output_bytes=max_output_bytes, stdin_bytes=b"Q\n", cancel_event=cancel_event)
    combined = f"{res.stdout}\n{res.stderr}".strip()
    raw_ref = _write_raw(raw_dir, f"{prefix}-openssl.txt", combined)

    if res.timed_out:
        return ToolCheckResult(
            check="openssl_tls_handshake",
            tool="openssl",
            status=CheckStatus.TIMEOUT,
            exit_code=res.exit_code,
            duration_seconds=res.duration_seconds,
            truncated=res.truncated,
            error="openssl s_client timed out",
            raw_evidence_file=raw_ref,
        )

    proto_m = re.search(r"Protocol version:\s*([^\r\n]+)", combined)
    cipher_m = re.search(r"Ciphersuite:\s*([^\r\n]+)", combined)
    sig_m = re.search(r"Peer signature type:\s*([^\r\n]+)", combined)
    kex_m = re.search(r"Server Temp Key:\s*([^\r\n]+)", combined)
    parsed: dict[str, Any] = {
        "negotiated_protocol": proto_m.group(1).strip() if proto_m else None,
        "negotiated_cipher": cipher_m.group(1).strip() if cipher_m else None,
        "peer_signature_type": sig_m.group(1).strip() if sig_m else None,
        "server_temp_key": kex_m.group(1).strip() if kex_m else None,
        "certificate_count": combined.count("-----BEGIN CERTIFICATE-----"),
    }
    ok = bool(parsed["negotiated_protocol"] or parsed["negotiated_cipher"] or parsed["certificate_count"])
    return ToolCheckResult(
        check="openssl_tls_handshake",
        tool="openssl",
        status=CheckStatus.OK if ok else CheckStatus.FAILED,
        exit_code=res.exit_code,
        duration_seconds=res.duration_seconds,
        truncated=res.truncated,
        error=None if ok else (res.stderr.strip()[:300] or "TLS handshake did not complete"),
        parsed=parsed,
        raw_evidence_file=raw_ref,
    )


def run_sslscan_check(
    host: str,
    port: int,
    tools: dict[str, ToolCapability],
    raw_dir: Path,
    prefix: str,
    *,
    timeout: float = 25.0,
    max_output_bytes: int = 2 * 1024 * 1024,
    cancel_event: threading.Event | None = None,
) -> ToolCheckResult:
    cap = tools.get("sslscan")
    if not cap or not cap.available or not cap.path:
        return _unsupported("sslscan_tls_enum", "sslscan")

    safe_host = validate_target(host)
    if port < 1 or port > 65535:
        raise ValueError(f"Invalid port: {port}")

    xml_path = raw_dir / f"{prefix}-sslscan.xml"
    raw_dir.mkdir(parents=True, exist_ok=True)
    argv = [
        cap.path,
        "--no-colour",
        "--show-certificate",
        "--show-sigs",
        "--show-groups",
        f"--timeout={int(min(timeout, 20))}",
        f"--xml={xml_path}",
        f"{safe_host}:{port}",
    ]
    res = run_tool(argv, timeout=max(timeout * 3.0, 30.0), max_output_bytes=max_output_bytes, cancel_event=cancel_event)

    if res.timed_out:
        return ToolCheckResult(
            check="sslscan_tls_enum",
            tool="sslscan",
            status=CheckStatus.TIMEOUT,
            exit_code=res.exit_code,
            duration_seconds=res.duration_seconds,
            truncated=res.truncated,
            error="sslscan timed out",
            raw_evidence_file=f"raw/{xml_path.name}" if xml_path.exists() else None,
        )

    if not xml_path.exists():
        return ToolCheckResult(
            check="sslscan_tls_enum",
            tool="sslscan",
            status=CheckStatus.FAILED,
            exit_code=res.exit_code,
            duration_seconds=res.duration_seconds,
            truncated=res.truncated,
            error=(res.stderr or res.stdout).strip()[:300] or "sslscan produced no XML output",
        )

    raw_xml = xml_path.read_text(encoding="utf-8", errors="replace").strip()
    if "<ssltest" in raw_xml and "</document>" not in raw_xml:
        if "</ssltest>" not in raw_xml:
            raw_xml += "\n</ssltest>"
        raw_xml += "\n</document>"

    try:
        root = ET.fromstring(raw_xml)
    except ET.ParseError as exc:
        return ToolCheckResult(
            check="sslscan_tls_enum",
            tool="sslscan",
            status=CheckStatus.FAILED,
            exit_code=res.exit_code,
            duration_seconds=res.duration_seconds,
            error=f"XML parse error: {exc}",
            raw_evidence_file=f"raw/{xml_path.name}",
        )

    protocols = [
        {"type": n.get("type"), "version": n.get("version"), "enabled": n.get("enabled") == "1"}
        for n in root.findall(".//protocol")
    ]
    ciphers = [
        {k: n.get(k) for k in ("status", "sslversion", "cipher", "bits", "strength", "curve", "dhebits")}
        for n in root.findall(".//cipher")
    ]
    groups = [
        {"sslversion": n.get("sslversion"), "bits": n.get("bits"), "name": n.get("name")}
        for n in root.findall(".//group")
    ]
    sig_algs = [
        {"sslversion": n.get("sslversion"), "name": n.get("name")}
        for n in root.findall(".//signature-algorithm")
    ]
    certs: list[dict[str, Any]] = []
    for c in root.findall(".//certificate"):
        pk = c.find("pk")
        certs.append({
            "subject": (c.findtext("subject") or "").strip(),
            "issuer": (c.findtext("issuer") or "").strip(),
            "serial": (c.findtext("serial") or "").strip(),
            "signature_algorithm": (c.findtext("signature-algorithm") or "").strip(),
            "pk_algorithm": pk.get("type") if pk is not None else None,
            "pk_bits": int(pk.get("bits") or 0) if pk is not None and (pk.get("bits") or "").isdigit() else None,
            "not_valid_before": (c.findtext("not-valid-before") or "").strip(),
            "not_valid_after": (c.findtext("not-valid-after") or "").strip(),
            "self_signed": (c.findtext("self-signed") or "").strip().lower() == "true",
        })

    return ToolCheckResult(
        check="sslscan_tls_enum",
        tool="sslscan",
        status=CheckStatus.OK,
        exit_code=res.exit_code,
        duration_seconds=res.duration_seconds,
        truncated=res.truncated,
        parsed={
            "protocols": protocols,
            "ciphers": ciphers,
            "groups": groups,
            "signature_algorithms": sig_algs,
            "certificates": certs,
        },
        raw_evidence_file=f"raw/{xml_path.name}",
    )


def run_nmap_check(
    host: str,
    port: int,
    tools: dict[str, ToolCapability],
    raw_dir: Path,
    prefix: str,
    *,
    timeout: float = 30.0,
    max_output_bytes: int = 2 * 1024 * 1024,
    cancel_event: threading.Event | None = None,
) -> ToolCheckResult:
    cap = tools.get("nmap")
    if not cap or not cap.available or not cap.path:
        return _unsupported("nmap_service_and_crypto", "nmap")

    safe_host = validate_target(host)
    if port < 1 or port > 65535:
        raise ValueError(f"Invalid port: {port}")

    argv = [
        cap.path,
        "-Pn",
        "-sT",
        "-sV",
        "--version-light",
        "-p",
        str(port),
        "--script",
        "ssl-cert,ssl-enum-ciphers,ssh2-enum-algos",
        "-oX",
        "-",
        safe_host,
    ]
    res = run_tool(argv, timeout=timeout, max_output_bytes=max_output_bytes, cancel_event=cancel_event)
    raw_ref = _write_raw(raw_dir, f"{prefix}-nmap.xml", res.stdout or res.stderr)

    if res.timed_out:
        return ToolCheckResult(
            check="nmap_service_and_crypto",
            tool="nmap",
            status=CheckStatus.TIMEOUT,
            exit_code=res.exit_code,
            duration_seconds=res.duration_seconds,
            truncated=res.truncated,
            error="nmap timed out",
            raw_evidence_file=raw_ref,
        )

    service_info: dict[str, Any] = {}
    scripts: dict[str, str] = {}
    try:
        root = ET.fromstring(res.stdout)
        svc = root.find(".//service")
        if svc is not None:
            service_info = {
                "name": svc.get("name"),
                "product": svc.get("product"),
                "version": svc.get("version"),
                "tunnel": svc.get("tunnel"),
            }
        for sc in root.findall(".//script"):
            sid = sc.get("id")
            if sid:
                scripts[sid] = (sc.get("output") or "")[:4000]
    except ET.ParseError:
        pass

    return ToolCheckResult(
        check="nmap_service_and_crypto",
        tool="nmap",
        status=CheckStatus.OK if res.exit_code == 0 else CheckStatus.FAILED,
        exit_code=res.exit_code,
        duration_seconds=res.duration_seconds,
        truncated=res.truncated,
        error=None if res.exit_code == 0 else res.stderr.strip()[:300],
        parsed={"service": service_info, "scripts": scripts},
        raw_evidence_file=raw_ref,
    )


def run_ssh_audit_check(
    host: str,
    port: int,
    tools: dict[str, ToolCapability],
    raw_dir: Path,
    prefix: str,
    *,
    timeout: float = 20.0,
    max_output_bytes: int = 2 * 1024 * 1024,
    cancel_event: threading.Event | None = None,
) -> ToolCheckResult:
    cap = tools.get("ssh-audit")
    if not cap or not cap.available or not cap.path:
        return _unsupported("ssh_audit_kex_hostkey", "ssh-audit")

    safe_host = validate_target(host)
    if port < 1 or port > 65535:
        raise ValueError(f"Invalid port: {port}")

    argv = [cap.path, "-j", "-p", str(port), safe_host]
    res = run_tool(argv, timeout=timeout, max_output_bytes=max_output_bytes, cancel_event=cancel_event)
    raw_ref = _write_raw(raw_dir, f"{prefix}-ssh-audit.json", res.stdout or res.stderr)

    if res.timed_out:
        return ToolCheckResult(
            check="ssh_audit_kex_hostkey",
            tool="ssh-audit",
            status=CheckStatus.TIMEOUT,
            exit_code=res.exit_code,
            duration_seconds=res.duration_seconds,
            truncated=res.truncated,
            error="ssh-audit timed out",
            raw_evidence_file=raw_ref,
        )

    parsed: dict[str, Any] = {}
    try:
        data = json.loads(res.stdout)
        if isinstance(data, dict):
            banner_obj = data.get("banner")
            raw_banner = banner_obj.get("raw", "") if isinstance(banner_obj, dict) else str(banner_obj or "")
            proto_ver = ""
            if isinstance(banner_obj, dict) and banner_obj.get("protocol"):
                proto_ver = f"SSH-{banner_obj['protocol'][0]}.{banner_obj['protocol'][1]}" if isinstance(banner_obj["protocol"], list) and len(banner_obj["protocol"]) >= 2 else str(banner_obj["protocol"])
            elif raw_banner.startswith("SSH-"):
                proto_ver = raw_banner.split("-", 2)[0] + "-" + raw_banner.split("-", 2)[1] if raw_banner.count("-") >= 2 else raw_banner[:7]

            kex_list = data.get("kex") or []
            hybrid_kex = []
            classical_kex = []
            for k in kex_list:
                kname = k.get("algorithm") if isinstance(k, dict) else str(k)
                if any(tok in kname.lower() for tok in ("mlkem", "sntrup", "kyber", "frodo", "ntru")):
                    hybrid_kex.append(kname)
                else:
                    classical_kex.append(kname)

            parsed = {
                "banner": raw_banner or banner_obj,
                "protocol_version": proto_ver or "SSH-2.0",
                "kex": kex_list,
                "classical_kex": classical_kex,
                "hybrid_kex": hybrid_kex,
                "key": data.get("key") or [],
                "fingerprints": data.get("fingerprints") or [],
                "enc": data.get("enc") or [],
                "mac": data.get("mac") or [],
                "negotiated": data.get("negotiated") or {},
                "authentication_attempted": False,
                "user_keys_inferred_from_host_keys": False,
            }
    except json.JSONDecodeError:
        pass

    return ToolCheckResult(
        check="ssh_audit_kex_hostkey",
        tool="ssh-audit",
        status=CheckStatus.OK if parsed else CheckStatus.FAILED,
        exit_code=res.exit_code,
        duration_seconds=res.duration_seconds,
        truncated=res.truncated,
        error=None if parsed else res.stderr.strip()[:300],
        parsed=parsed,
        raw_evidence_file=raw_ref,
    )


def run_testssl_check(
    host: str,
    port: int,
    tools: dict[str, ToolCapability],
    raw_dir: Path,
    prefix: str,
    *,
    timeout: float = 45.0,
    max_output_bytes: int = 2 * 1024 * 1024,
    cancel_event: threading.Event | None = None,
) -> ToolCheckResult:
    cap = tools.get("testssl.sh")
    if not cap or not cap.available or not cap.path:
        return _unsupported("testssl_deep_tls", "testssl.sh")

    safe_host = validate_target(host)
    if port < 1 or port > 65535:
        raise ValueError(f"Invalid port: {port}")

    json_file = raw_dir / f"{prefix}-testssl.json"
    raw_dir.mkdir(parents=True, exist_ok=True)
    argv = [
        cap.path,
        "--quiet",
        "--color",
        "0",
        "--fast",
        "--jsonfile",
        str(json_file),
        f"{safe_host}:{port}",
    ]
    res = run_tool(argv, timeout=timeout, max_output_bytes=max_output_bytes, cancel_event=cancel_event)
    if res.timed_out:
        return ToolCheckResult(
            check="testssl_deep_tls",
            tool="testssl.sh",
            status=CheckStatus.TIMEOUT,
            exit_code=res.exit_code,
            duration_seconds=res.duration_seconds,
            truncated=res.truncated,
            error="testssl.sh timed out",
        )

    findings_count = 0
    if json_file.exists():
        try:
            data = json.loads(json_file.read_text(encoding="utf-8", errors="replace"))
            findings_count = len(data) if isinstance(data, list) else 1
        except json.JSONDecodeError:
            pass

    return ToolCheckResult(
        check="testssl_deep_tls",
        tool="testssl.sh",
        status=CheckStatus.OK if json_file.exists() else CheckStatus.FAILED,
        exit_code=res.exit_code,
        duration_seconds=res.duration_seconds,
        truncated=res.truncated,
        parsed={"findings_count": findings_count},
        raw_evidence_file=f"raw/{json_file.name}" if json_file.exists() else None,
    )


def run_pqcscan_check(
    host: str,
    port: int,
    tools: dict[str, ToolCapability],
    raw_dir: Path,
    prefix: str,
    *,
    mode: str = "tls",
    timeout: float = 20.0,
    max_output_bytes: int = 2 * 1024 * 1024,
    cancel_event: threading.Event | None = None,
) -> ToolCheckResult:
    check_name = "pqcscan_ssh_kex_probe" if mode == "ssh" else "pqcscan_hybrid_probe"
    cap = tools.get("pqcscan")
    if not cap or not cap.available or not cap.path:
        return _unsupported(check_name, "pqcscan")

    safe_host = validate_target(host)
    if port < 1 or port > 65535:
        raise ValueError(f"Invalid port: {port}")

    subcmd = "ssh" if mode == "ssh" else "tls"
    argv = [cap.path, subcmd, f"{safe_host}:{port}", "--json"]
    res = run_tool(argv, timeout=timeout, max_output_bytes=max_output_bytes, cancel_event=cancel_event)
    raw_ref = _write_raw(raw_dir, f"{prefix}-pqcscan-{subcmd}.json", res.stdout or res.stderr)
    if res.timed_out:
        return ToolCheckResult(
            check=check_name,
            tool="pqcscan",
            status=CheckStatus.TIMEOUT,
            exit_code=res.exit_code,
            duration_seconds=res.duration_seconds,
            truncated=res.truncated,
            error="pqcscan timed out",
            raw_evidence_file=raw_ref,
        )

    parsed: dict[str, Any] = {}
    try:
        data = json.loads(res.stdout)
        if isinstance(data, dict):
            parsed = data
    except json.JSONDecodeError:
        pass

    return ToolCheckResult(
        check=check_name,
        tool="pqcscan",
        status=CheckStatus.OK if res.exit_code == 0 else CheckStatus.FAILED,
        exit_code=res.exit_code,
        duration_seconds=res.duration_seconds,
        truncated=res.truncated,
        error=None if res.exit_code == 0 else res.stderr.strip()[:300],
        parsed=parsed,
        raw_evidence_file=raw_ref,
    )


def run_cbomkit_theia_check(
    artifact_path: str,
    tools: dict[str, ToolCapability],
    raw_dir: Path,
    prefix: str,
    *,
    timeout: float = 60.0,
    max_output_bytes: int = 4 * 1024 * 1024,
    cancel_event: threading.Event | None = None,
) -> ToolCheckResult:
    cap = tools.get("cbomkit-theia")
    if not cap or not cap.available or not cap.path:
        return _unsupported("cbomkit_theia_artifact_cbom", "cbomkit-theia")

    clean_path = artifact_path.strip()
    if not clean_path or clean_path.startswith("-") or ".." in Path(clean_path).parts:
        raise ValueError(f"Unsafe artifact_path rejected: {artifact_path!r}")
    target_path = Path(clean_path)
    if not target_path.exists():
        return ToolCheckResult(
            check="cbomkit_theia_artifact_cbom",
            tool="cbomkit-theia",
            status=CheckStatus.FAILED,
            error=f"Artifact path does not exist: {clean_path}",
        )

    argv = [cap.path, "dir", str(target_path)]
    res = run_tool(argv, timeout=timeout, max_output_bytes=max_output_bytes, cancel_event=cancel_event)
    raw_ref = _write_raw(raw_dir, f"{prefix}-cbomkit-theia.json", res.stdout or res.stderr)
    if res.timed_out:
        return ToolCheckResult(
            check="cbomkit_theia_artifact_cbom",
            tool="cbomkit-theia",
            status=CheckStatus.TIMEOUT,
            exit_code=res.exit_code,
            duration_seconds=res.duration_seconds,
            truncated=res.truncated,
            error="cbomkit-theia timed out",
            raw_evidence_file=raw_ref,
        )

    parsed: dict[str, Any] = {}
    try:
        data = json.loads(res.stdout)
        if isinstance(data, dict):
            parsed = {
                "bomFormat": data.get("bomFormat"),
                "specVersion": data.get("specVersion"),
                "components": data.get("components") or [],
            }
    except json.JSONDecodeError:
        pass

    return ToolCheckResult(
        check="cbomkit_theia_artifact_cbom",
        tool="cbomkit-theia",
        status=CheckStatus.OK if res.exit_code == 0 and parsed else CheckStatus.FAILED,
        exit_code=res.exit_code,
        duration_seconds=res.duration_seconds,
        truncated=res.truncated,
        error=None if res.exit_code == 0 else res.stderr.strip()[:300],
        parsed=parsed,
        raw_evidence_file=raw_ref,
    )
