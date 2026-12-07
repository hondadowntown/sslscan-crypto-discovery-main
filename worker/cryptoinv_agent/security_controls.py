"""Enterprise Scanner Security Controls, Emergency Stop, Anti-RCE & Tool Integrity (Prompt 21).

Enforces:
- Explicit authorization reference, scan windows, job expiration & active lease validation
- Emergency stop (env var `ZENO_EMERGENCY_STOP=1` or kill-switch file)
- Hard block against arbitrary commands, scripts, or custom CLI flags from SaaS
- External tool binary SHA-256 integrity verification & signed update manifest verification
- Local redacted JSONL audit logs with restricted file permissions (`0o600`)
- Process isolation & resource limit specification (never weakens existing safeguards)
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .engine import sanitize_json
from .readonly_adapters import strip_secrets_for_saas

FORBIDDEN_SAAS_COMMAND_KEYS: frozenset[str] = frozenset({
    "command",
    "cmd",
    "shell",
    "script",
    "custom_args",
    "raw_args",
    "argv",
    "exec",
    "bash",
    "powershell",
    "pre_hook",
    "post_hook",
})

SHELL_META_RE = re.compile(r"[;&|`$]|\$\(|\r|\n")


def is_emergency_stop_active(stop_file: Path | str | None = None) -> tuple[bool, str]:
    """Check if an operator emergency stop has been triggered via env var or sentinel file."""
    if os.environ.get("ZENO_EMERGENCY_STOP", "").strip().lower() in ("1", "true", "yes", "on"):
        return True, "Emergency stop active via ZENO_EMERGENCY_STOP environment variable."
    if stop_file:
        p = Path(stop_file)
        if p.exists():
            return True, f"Emergency stop active via sentinel file '{p}'."
    return False, ""


def validate_no_saas_arbitrary_command(job_payload: dict[str, Any]) -> tuple[bool, str]:
    """Strictly reject any arbitrary commands, scripts, or raw CLI arguments sent from SaaS."""
    def _scan(obj: Any, path: str = "") -> str | None:
        if isinstance(obj, dict):
            for k, v in obj.items():
                kl = str(k).lower()
                if kl in FORBIDDEN_SAAS_COMMAND_KEYS:
                    return f"Forbidden SaaS command/script field '{path}{k}' rejected; scanner executes declarative profiles only."
                hit = _scan(v, f"{path}{k}.")
                if hit:
                    return hit
        elif isinstance(obj, list):
            for idx, item in enumerate(obj):
                hit = _scan(item, f"{path}[{idx}].")
                if hit:
                    return hit
        return None

    err = _scan(job_payload)
    if err:
        return False, err
    return True, "ok"


def validate_job_authorization_and_lease(
    *,
    authorisation_ref: str,
    expires_at_utc: str | None = None,
    lease_expires_at_utc: str | None = None,
    window_start_utc: str | None = None,
    window_end_utc: str | None = None,
    now_utc: datetime | None = None,
    emergency_stop_file: Path | str | None = None,
) -> tuple[bool, str]:
    """Enforce emergency stop, explicit authorization, scan window, job expiration, and active lease."""
    stopped, stop_reason = is_emergency_stop_active(emergency_stop_file)
    if stopped:
        return False, stop_reason

    if not authorisation_ref or not str(authorisation_ref).strip():
        return False, "Missing explicit authorisation_ref; unauthorized execution refused."

    now = now_utc or datetime.now(timezone.utc)

    def _parse(ts: str) -> datetime:
        return datetime.fromisoformat(ts.strip().replace("Z", "+00:00")).astimezone(timezone.utc)

    if expires_at_utc and now > _parse(expires_at_utc):
        return False, f"Job authorization expired at {expires_at_utc}."
    if lease_expires_at_utc and now > _parse(lease_expires_at_utc):
        return False, f"Scanner job lease expired at {lease_expires_at_utc}; renew lease before continuing."
    if window_start_utc and now < _parse(window_start_utc):
        return False, f"Current UTC time precedes authorized scan window start ({window_start_utc})."
    if window_end_utc and now > _parse(window_end_utc):
        return False, f"Current UTC time exceeds authorized scan window end ({window_end_utc})."

    return True, "authorized"


def verify_binary_sha256(binary_path: Path | str, expected_sha256: str) -> tuple[bool, str]:
    """Verify external collector binary integrity against a pinned SHA-256 digest."""
    p = Path(binary_path)
    if not p.exists() or not p.is_file():
        return False, f"Binary not found: {p}"
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    actual = h.hexdigest().lower()
    expected = expected_sha256.strip().lower()
    if not hmac.compare_digest(actual, expected):
        return False, f"Binary SHA-256 mismatch for {p.name}: expected {expected[:12]}…, got {actual[:12]}…"
    return True, actual


def verify_signed_update_manifest(manifest_bytes: bytes, signature_hex: str, signing_key: bytes) -> bool:
    """Verify HMAC-SHA256 signature of a scanner update manifest using constant-time comparison."""
    expected = hmac.new(signing_key, manifest_bytes, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, (signature_hex or "").strip().lower())


def write_secure_evidence_file(path: Path | str, content: bytes) -> Path:
    """Write evidence file atomically with restrictive owner-only permissions (0600 on POSIX)."""
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(p.suffix + ".tmp")
    tmp.write_bytes(content)
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, p)
    return p


def append_scanner_audit_log(audit_path: Path | str, *, event: str, actor: str = "scanner", details: dict[str, Any] | None = None) -> None:
    """Append a redacted JSONL audit entry to the local scanner audit log."""
    p = Path(audit_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    clean_details, _ = strip_secrets_for_saas(details or {})
    entry = sanitize_json({
        "ts_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "event": event,
        "actor": actor,
        "details": clean_details,
    })
    with p.open("a", encoding="utf-8") as f:
        f.write(json.dumps(entry, default=str) + "\n")
    try:
        os.chmod(p, 0o600)
    except OSError:
        pass


def get_process_isolation_policy(
    *,
    max_cpu_seconds: int = 120,
    max_memory_mb: int = 512,
    max_open_files: int = 256,
) -> dict[str, Any]:
    """Declarative least-privilege process isolation & resource limit policy for external collectors."""
    return {
        "shell": False,
        "least_privilege_non_root": True,
        "max_cpu_seconds": max_cpu_seconds,
        "max_memory_bytes": max_memory_mb * 1024 * 1024,
        "max_open_files": max_open_files,
        "allow_saas_arbitrary_commands": False,
    }
