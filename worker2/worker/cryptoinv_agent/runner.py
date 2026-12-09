"""Safe subprocess runner (argument-list only, timeout, output size cap) & startup tool detection."""

from __future__ import annotations

import importlib.metadata
import importlib.util
import re
import shutil
import subprocess
import threading
import time
from dataclasses import dataclass
from typing import Any, IO, Sequence

from .models import ToolCapability

ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
SEMVER_RE = re.compile(r"(\d+)\.(\d+)(?:\.(\d+))?")

EXTERNAL_TOOL_SPECS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("nmap", ("--version",)),
    ("testssl.sh", ("--version",)),
    ("ssh-audit", ("--version",)),
    ("pqcscan", ("--version",)),
    ("cbomkit-theia", ("--version",)),
    ("openssl", ("version",)),
    ("sslscan", ("--version",)),
    ("sslyze", ("--version",)),
)

# Qualified enterprise collector catalog: versions, dependencies, and commercial redistribution rights
COLLECTOR_QUALIFICATION_CATALOG: dict[str, dict[str, Any]] = {
    "nmap": {
        "category": "network_discovery",
        "binary": "nmap",
        "version_args": ("--version",),
        "min_version": "7.94",
        "license_spdx": "NPSL-0.95",
        "commercial_redistribution": "client_installed_only_restricted",
        "dependencies": ["libpcap", "openssl"],
        "notes": "NPSL restricts commercial bundling; detected if client-installed, marked unsupported if absent.",
    },
    "sslscan": {
        "category": "network_tls",
        "binary": "sslscan",
        "version_args": ("--version",),
        "min_version": "2.0.0",
        "license_spdx": "GPL-3.0-only WITH OpenSSL-exception",
        "commercial_redistribution": "external_process_only_copyleft",
        "dependencies": ["openssl"],
        "notes": "Invoked strictly via subprocess argument list; never linked into Python code.",
    },
    "sslyze": {
        "category": "network_tls",
        "binary": "sslyze",
        "python_module": "sslyze",
        "version_args": ("--version",),
        "min_version": "5.0.0",
        "license_spdx": "AGPL-3.0-only",
        "commercial_redistribution": "client_installed_only_restricted",
        "dependencies": ["nassl", "cryptography"],
        "notes": "AGPL-3.0; optional client-installed CLI only, never bundled in commercial SaaS.",
    },
    "testssl.sh": {
        "category": "network_tls",
        "binary": "testssl.sh",
        "version_args": ("--version",),
        "min_version": "3.0.0",
        "license_spdx": "GPL-2.0-only",
        "commercial_redistribution": "external_process_only_copyleft",
        "dependencies": ["bash", "openssl"],
        "notes": "Copyleft GPL-2.0 script; invoked strictly as external process.",
    },
    "openssl": {
        "category": "network_tls",
        "binary": "openssl",
        "version_args": ("version",),
        "min_version": "3.0.0",
        "license_spdx": "Apache-2.0",
        "commercial_redistribution": "allowed_permissive",
        "dependencies": ["libc"],
        "notes": "Apache-2.0; OpenSSL 3.5+ supports native ML-KEM hybrid TLS groups.",
    },
    "ssh-audit": {
        "category": "network_ssh",
        "binary": "ssh-audit",
        "version_args": ("--version",),
        "min_version": "3.0.0",
        "license_spdx": "MIT",
        "commercial_redistribution": "allowed_permissive",
        "dependencies": ["python3"],
        "notes": "Permissive MIT license; safe for commercial distribution.",
    },
    "pqcscan": {
        "category": "pqc_client",
        "binary": "pqcscan",
        "version_args": ("--version",),
        "min_version": "0.8.0",
        "license_spdx": "Apache-2.0",
        "commercial_redistribution": "allowed_permissive",
        "dependencies": [],
        "notes": "Apache-2.0 PQC TLS/SSH hybrid probe client.",
    },
    "cbomkit-theia": {
        "category": "artifact_analysis",
        "binary": "cbomkit-theia",
        "version_args": ("--version",),
        "min_version": "1.0.0",
        "license_spdx": "Apache-2.0",
        "commercial_redistribution": "allowed_permissive",
        "dependencies": [],
        "notes": "Apache-2.0 software/artifact cryptographic discovery & CBOM generator.",
    },
    "db-adapter": {
        "category": "database_adapter",
        "any_binary": ("psql", "mysql", "sqlcmd", "mongosh", "redis-cli"),
        "min_version": None,
        "license_spdx": "Vendor/OSS-Mixed",
        "commercial_redistribution": "client_installed_only_restricted",
        "dependencies": ["openssl", "sslscan"],
        "notes": "Uses protocol-specific STARTTLS/wire probes or client-installed read-only DB CLIs.",
    },
    "cloud-sdk-aws": {
        "category": "cloud_sdk",
        "python_module": "boto3",
        "min_version": "1.28.0",
        "license_spdx": "Apache-2.0",
        "commercial_redistribution": "allowed_permissive",
        "dependencies": ["botocore"],
        "notes": "Read-only AWS KMS/ACM/ELB/RDS metadata collector (requires customer IAM role).",
    },
    "cloud-sdk-azure": {
        "category": "cloud_sdk",
        "python_module": "azure.identity",
        "min_version": "1.12.0",
        "license_spdx": "MIT",
        "commercial_redistribution": "allowed_permissive",
        "dependencies": ["azure-core"],
        "notes": "Read-only Azure Key Vault / App Gateway metadata collector.",
    },
    "cloud-sdk-gcp": {
        "category": "cloud_sdk",
        "python_module": "google.cloud.kms",
        "min_version": "2.18.0",
        "license_spdx": "Apache-2.0",
        "commercial_redistribution": "allowed_permissive",
        "dependencies": ["google-auth"],
        "notes": "Read-only GCP Cloud KMS / Load Balancer metadata collector.",
    },
    "host-adapter-linux": {
        "category": "host_adapter",
        "binary": "ssh",
        "version_args": ("-V",),
        "min_version": "7.0",
        "license_spdx": "BSD-2-Clause",
        "commercial_redistribution": "external_process_only",
        "dependencies": ["openssh-client"],
        "notes": "Read-only Linux cryptographic policy/config collector (requires explicit host authorization).",
    },
    "host-adapter-windows": {
        "category": "host_adapter",
        "any_binary": ("pwsh", "powershell"),
        "min_version": None,
        "license_spdx": "MIT/Proprietary-OS",
        "commercial_redistribution": "client_installed_only_restricted",
        "dependencies": ["winrm"],
        "notes": "Read-only Windows Schannel/cert store metadata adapter (requires explicit authorization).",
    },
    "pki-kms-hsm-adapter": {
        "category": "pki_kms_hsm",
        "any_binary": ("pkcs11-tool", "vault", "openssl"),
        "min_version": None,
        "license_spdx": "LGPL-2.1/BSL-1.1/Apache-2.0",
        "commercial_redistribution": "external_process_only",
        "dependencies": ["opensc-or-vault-or-openssl"],
        "notes": "Read-only PKI/KMS/HSM key-metadata & certificate-template discovery; never exports private keys.",
    },
}


def _parse_semver(raw: str | None) -> tuple[int, int, int] | None:
    if not raw:
        return None
    m = SEMVER_RE.search(raw)
    if not m:
        return None
    return int(m.group(1)), int(m.group(2)), int(m.group(3) or 0)


def _version_meets_min(detected: str | None, minimum: str | None) -> bool:
    if not minimum:
        return True
    d = _parse_semver(detected)
    m = _parse_semver(minimum)
    if d is None or m is None:
        return True
    return d >= m


@dataclass(frozen=True)
class CommandResult:
    argv: tuple[str, ...]
    exit_code: int
    stdout: str
    stderr: str
    duration_seconds: float
    timed_out: bool
    truncated: bool
    cancelled: bool = False


def _read_capped(stream: IO[bytes] | None, max_bytes: int, bucket: list[bytes], trunc_flag: list[bool]) -> None:
    if stream is None:
        return
    chunks: list[bytes] = []
    total = 0
    try:
        while True:
            chunk = stream.read(8192)
            if not chunk:
                break
            if total < max_bytes:
                keep = chunk[: max_bytes - total]
                chunks.append(keep)
                total += len(keep)
                if len(keep) < len(chunk):
                    trunc_flag[0] = True
            else:
                trunc_flag[0] = True
    finally:
        try:
            stream.close()
        except Exception:
            pass
    bucket.append(b"".join(chunks))


def run_tool(
    argv: Sequence[str],
    *,
    timeout: float = 30.0,
    max_output_bytes: int = 2 * 1024 * 1024,
    stdin_bytes: bytes | None = None,
    cancel_event: threading.Event | None = None,
) -> CommandResult:
    """Execute an external binary using an explicit argument list (never shell=True).

    Enforces a strict timeout, caps stdout/stderr size to max_output_bytes, and
    immediately terminates/kills the child process if cancel_event is triggered.
    """
    if not argv or not isinstance(argv[0], str) or not argv[0].strip():
        raise ValueError("argv must be a non-empty sequence of strings")
    cmd_list = [str(a) for a in argv]
    t0 = time.monotonic()
    timed_out = False
    cancelled = False

    proc = subprocess.Popen(
        cmd_list,
        stdin=subprocess.PIPE if stdin_bytes is not None else subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        shell=False,
    )
    if stdin_bytes is not None and proc.stdin is not None:
        try:
            proc.stdin.write(stdin_bytes)
            proc.stdin.close()
        except OSError:
            pass

    out_bucket: list[bytes] = []
    err_bucket: list[bytes] = []
    out_trunc = [False]
    err_trunc = [False]
    t_out = threading.Thread(target=_read_capped, args=(proc.stdout, max_output_bytes, out_bucket, out_trunc), daemon=True)
    t_err = threading.Thread(target=_read_capped, args=(proc.stderr, max_output_bytes, err_bucket, err_trunc), daemon=True)
    t_out.start()
    t_err.start()

    deadline = t0 + timeout
    while proc.poll() is None:
        if cancel_event is not None and cancel_event.is_set():
            cancelled = True
            proc.terminate()
            try:
                proc.wait(timeout=1.5)
            except subprocess.TimeoutExpired:
                proc.kill()
            break
        if time.monotonic() >= deadline:
            timed_out = True
            proc.kill()
            break
        time.sleep(0.05)

    try:
        proc.wait(timeout=2.0)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()

    t_out.join(timeout=2.0)
    t_err.join(timeout=2.0)

    out_raw = out_bucket[0] if out_bucket else b""
    err_raw = err_bucket[0] if err_bucket else b""
    exit_code = -1 if (timed_out or cancelled) else int(proc.returncode if proc.returncode is not None else 1)

    return CommandResult(
        argv=tuple(cmd_list),
        exit_code=exit_code,
        stdout=out_raw.decode("utf-8", errors="replace"),
        stderr=err_raw.decode("utf-8", errors="replace"),
        duration_seconds=round(time.monotonic() - t0, 3),
        timed_out=timed_out,
        truncated=out_trunc[0] or err_trunc[0],
        cancelled=cancelled,
    )


def detect_external_tools(tool_min_versions: dict[str, str] | None = None) -> dict[str, ToolCapability]:
    """Qualify all 15 supported collector tools/adapters at startup: versions, dependencies & redistribution rights."""
    min_overrides = tool_min_versions or {}
    capabilities: dict[str, ToolCapability] = {}

    for name, spec in COLLECTOR_QUALIFICATION_CATALOG.items():
        min_ver = min_overrides.get(name, spec.get("min_version"))
        path: str | None = None
        version: str | None = None
        available = False

        # 1. Check primary binary or any_binary
        if spec.get("binary"):
            path = shutil.which(spec["binary"])
            if path:
                available = True
                try:
                    res = run_tool([path, *(spec.get("version_args") or ("--version",))], timeout=8.0, max_output_bytes=16384)
                    combined = ANSI_RE.sub("", res.stdout or res.stderr or "").strip()
                    version = next((ln.strip() for ln in combined.splitlines() if ln.strip()), "installed")[:120]
                except Exception:
                    version = "installed"
        elif spec.get("any_binary"):
            for cand in spec["any_binary"]:
                found = shutil.which(cand)
                if found:
                    path = found
                    available = True
                    version = f"{cand}:installed"
                    break

        # 2. Check optional Python SDK/module fallback
        if not available and spec.get("python_module"):
            mod_name = spec["python_module"]
            try:
                spec_found = importlib.util.find_spec(mod_name) is not None
            except (ModuleNotFoundError, ValueError):
                spec_found = False
            if spec_found:
                available = True
                path = f"python:{mod_name}"
                try:
                    pkg_root = mod_name.split(".")[0]
                    version = importlib.metadata.version(pkg_root)
                except Exception:
                    version = "installed"

        ver_ok = _version_meets_min(version, min_ver) if available else False
        if not available:
            status = "unsupported"
        elif not ver_ok:
            status = "version_unqualified"
        else:
            status = "available"

        capabilities[name] = ToolCapability(
            name=name,
            category=spec.get("category", "network_tls"),
            available=available and ver_ok,
            status=status,
            path=path,
            version=version,
            min_version_required=min_ver,
            version_qualified=ver_ok,
            license_spdx=spec.get("license_spdx", "Unknown"),
            commercial_redistribution=spec.get("commercial_redistribution", "external_process_only"),
            dependencies=list(spec.get("dependencies") or []),
            qualification_notes=spec.get("notes", ""),
        )
    return capabilities


def select_collectors_for_target(
    *,
    verified_protocol: str,
    profile: str,
    capabilities: dict[str, ToolCapability],
    authorized_categories: set[str] | None = None,
    allow_copyleft_external: bool = True,
    allow_restricted_client_tools: bool = True,
    has_artifact_path: bool = False,
) -> dict[str, list[dict[str, str]]]:
    """Select ONLY applicable collectors by verified service, profile, authorization, capabilities & safety.

    Never runs every tool against every asset; explicitly reports every skipped/unsupported collector with reason.
    """
    selected: list[dict[str, str]] = []
    unsupported_or_skipped: list[dict[str, str]] = []

    # Protocol -> candidate collector order
    proto_candidates: dict[str, list[str]] = {
        "https": ["sslscan", "openssl", "nmap", "testssl.sh", "pqcscan", "sslyze"],
        "direct_tls": ["sslscan", "openssl", "nmap", "testssl.sh", "pqcscan"],
        "ssh": ["ssh-audit", "pqcscan", "nmap"],
        "smtp_starttls": ["sslscan", "openssl", "testssl.sh", "nmap"],
        "imap": ["sslscan", "openssl", "nmap"],
        "pop3": ["sslscan", "openssl", "nmap"],
        "ftp_ftps": ["sslscan", "openssl", "nmap"],
        "ldap_ldaps": ["sslscan", "openssl", "nmap"],
        "rdp": ["sslscan", "nmap"],
        "mysql_mariadb": ["sslscan", "openssl", "db-adapter", "nmap"],
        "postgresql": ["sslscan", "openssl", "db-adapter", "nmap"],
        "mssql": ["db-adapter", "nmap"],
        "oracle": ["db-adapter", "nmap"],
        "mongodb": ["db-adapter", "nmap"],
        "redis": ["db-adapter", "nmap"],
        "smb": ["nmap"],
        "http": ["nmap"],
        "snmp": ["nmap"],
        "ipsec_ike": ["nmap"],
        "openvpn": ["nmap"],
        "kafka": ["openssl", "sslscan", "nmap"],
        "amqp": ["openssl", "sslscan", "nmap"],
        "mqtt": ["openssl", "sslscan", "nmap"],
        "unknown": ["nmap"],
    }

    candidates = list(proto_candidates.get(verified_protocol, ["nmap"]))
    if profile == "discover":
        candidates = ["nmap"]
    elif profile == "standard":
        candidates = [c for c in candidates if c not in ("testssl.sh", "sslyze")]
    elif profile == "ssh":
        candidates = [c for c in candidates if c in ("ssh-audit", "pqcscan", "nmap")]
    elif profile == "tls":
        candidates = [c for c in candidates if c not in ("ssh-audit",)]

    if has_artifact_path:
        candidates.append("cbomkit-theia")

    for name in candidates:
        cap = capabilities.get(name)
        if not cap or not cap.available:
            reason = "not_installed" if (not cap or cap.status == "unsupported") else f"status:{cap.status}"
            unsupported_or_skipped.append({"tool": name, "status": "unsupported", "reason": reason})
            continue
        if authorized_categories is not None and cap.category not in authorized_categories:
            unsupported_or_skipped.append({"tool": name, "status": "unauthorized", "reason": f"category '{cap.category}' not authorized for this job"})
            continue
        if not allow_copyleft_external and cap.commercial_redistribution == "external_process_only_copyleft":
            unsupported_or_skipped.append({"tool": name, "status": "policy_blocked", "reason": f"copyleft license {cap.license_spdx} disabled by policy"})
            continue
        if not allow_restricted_client_tools and cap.commercial_redistribution == "client_installed_only_restricted":
            unsupported_or_skipped.append({"tool": name, "status": "policy_blocked", "reason": f"restricted license {cap.license_spdx} disabled by policy"})
            continue
        selected.append({"tool": name, "version": cap.version or "unknown", "category": cap.category, "license_spdx": cap.license_spdx})

    return {"selected": selected, "unsupported_or_skipped": unsupported_or_skipped}
