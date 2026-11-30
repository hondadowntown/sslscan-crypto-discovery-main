from __future__ import annotations

import re
import shutil
import subprocess
import threading
from pathlib import Path

from pydantic import BaseModel

from cryptoinv_agent.config.models import ToolsConfig

PRIVATE_KEY_HEADER_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")


class ToolStatus(BaseModel):
    name: str
    path: str
    available: bool
    version: str | None = None
    min_version: str = "0.0"
    error: str | None = None


class ToolExecutionResult(BaseModel):
    tool: str
    args: list[str]
    returncode: int | None
    stdout: str
    stderr: str
    timed_out: bool = False
    cancelled: bool = False
    truncated: bool = False
    private_key_rejected: bool = False


def check_private_key_leak(text: str) -> bool:
    return bool(PRIVATE_KEY_HEADER_RE.search(text))


def redact_text(text: str, patterns: list[str]) -> str:
    out = text
    for pat in patterns:
        out = re.sub(pat, "[REDACTED]", out)
    return out


def _probe_version(binary: str, version_arg: str) -> str | None:
    try:
        proc = subprocess.run([binary, version_arg], capture_output=True, text=True, errors="replace", timeout=5)
        out = (proc.stdout or proc.stderr or "").strip().splitlines()
        return out[0][:120] if out else None
    except Exception:
        return None


def detect_tools(tools: ToolsConfig) -> dict[str, ToolStatus]:
    probes = {
        "nmap": (tools.nmap.path, "--version", tools.nmap.min_version),
        "testssl": (tools.testssl.path, "--version", tools.testssl.min_version),
        "ssh_audit": (tools.ssh_audit.path, "--version", tools.ssh_audit.min_version),
        "pqcscan": (tools.pqcscan.path, "--version", tools.pqcscan.min_version),
        "openssl": (tools.openssl.path, "version", tools.openssl.min_version),
    }
    statuses: dict[str, ToolStatus] = {}
    for name, (path, arg, min_ver) in probes.items():
        resolved = shutil.which(path) or (path if Path(path).exists() else None)
        if not resolved:
            statuses[name] = ToolStatus(name=name, path=path, available=False, min_version=min_ver, error="Binary not found in PATH")
        else:
            ver = _probe_version(resolved, arg)
            statuses[name] = ToolStatus(name=name, path=resolved, available=True, version=ver, min_version=min_ver)
    return statuses


def run_tool(
    tool_name: str,
    args: list[str],
    *,
    timeout_sec: int = 60,
    max_output_bytes: int = 5_242_880,
    cancel_event: threading.Event | None = None,
) -> ToolExecutionResult:
    """Launch an external tool strictly via argument list (never shell=True)."""
    if cancel_event and cancel_event.is_set():
        return ToolExecutionResult(tool=tool_name, args=args, returncode=None, stdout="", stderr="Cancelled", cancelled=True)

    proc = subprocess.Popen(
        args,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        errors="replace",
        shell=False,
    )
    try:
        while proc.poll() is None:
            if cancel_event and cancel_event.is_set():
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                return ToolExecutionResult(tool=tool_name, args=args, returncode=proc.returncode, stdout="", stderr="Cancelled", cancelled=True)
            try:
                stdout, stderr = proc.communicate(timeout=0.5)
                break
            except subprocess.TimeoutExpired:
                timeout_sec_elapsed = getattr(proc, "_elapsed", 0.0) + 0.5
                proc._elapsed = timeout_sec_elapsed  # type: ignore[attr-defined]
                if timeout_sec_elapsed >= timeout_sec:
                    proc.kill()
                    stdout, stderr = proc.communicate()
                    return ToolExecutionResult(
                        tool=tool_name,
                        args=args,
                        returncode=None,
                        stdout=stdout[:max_output_bytes],
                        stderr=stderr[:max_output_bytes],
                        timed_out=True,
                    )
        else:
            stdout, stderr = proc.communicate()

        truncated = len(stdout) > max_output_bytes or len(stderr) > max_output_bytes
        stdout = stdout[:max_output_bytes]
        stderr = stderr[:max_output_bytes]

        if check_private_key_leak(stdout) or check_private_key_leak(stderr):
            return ToolExecutionResult(
                tool=tool_name,
                args=args,
                returncode=proc.returncode,
                stdout="[REJECTED: PRIVATE KEY HEADER DETECTED]",
                stderr="[REJECTED: PRIVATE KEY HEADER DETECTED]",
                private_key_rejected=True,
            )

        return ToolExecutionResult(
            tool=tool_name,
            args=args,
            returncode=proc.returncode,
            stdout=stdout,
            stderr=stderr,
            truncated=truncated,
        )
    except FileNotFoundError:
        return ToolExecutionResult(tool=tool_name, args=args, returncode=None, stdout="", stderr="Tool binary not found")
