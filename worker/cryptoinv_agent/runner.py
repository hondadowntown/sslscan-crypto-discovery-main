"""Safe subprocess runner (argument-list only, timeout, output size cap) & startup tool detection."""

from __future__ import annotations

import re
import shutil
import subprocess
import threading
import time
from dataclasses import dataclass
from typing import IO, Sequence

from .models import ToolCapability

ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")

EXTERNAL_TOOL_SPECS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("nmap", ("--version",)),
    ("testssl.sh", ("--version",)),
    ("ssh-audit", ("--version",)),
    ("pqcscan", ("--version",)),
    ("cbomkit-theia", ("--version",)),
    ("openssl", ("version",)),
    ("sslscan", ("--version",)),
)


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


def detect_external_tools() -> dict[str, ToolCapability]:
    """Detect all supported external tools at startup; mark missing tools as unsupported."""
    capabilities: dict[str, ToolCapability] = {}
    for name, version_args in EXTERNAL_TOOL_SPECS:
        path = shutil.which(name)
        if not path:
            capabilities[name] = ToolCapability(
                name=name,
                available=False,
                status="unsupported",
                path=None,
                version=None,
            )
            continue

        try:
            res = run_tool([path, *version_args], timeout=8.0, max_output_bytes=16384)
            combined = ANSI_RE.sub("", res.stdout or res.stderr or "").strip()
            first_line = next((ln.strip() for ln in combined.splitlines() if ln.strip()), "installed")
            version = first_line[:120]
        except Exception:
            version = "installed"

        capabilities[name] = ToolCapability(
            name=name,
            available=True,
            status="available",
            path=path,
            version=version,
        )
    return capabilities
