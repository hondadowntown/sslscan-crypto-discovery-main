from __future__ import annotations

import errno
import socket
import time
from datetime import datetime, timezone
from typing import Literal

from pydantic import BaseModel


class LivenessResult(BaseModel):
    source_asset_id: str
    address: str
    port: int
    status: Literal["live", "closed", "filtered", "unreachable", "dns_failed"]
    latency_ms: float | None = None
    checked_at: str
    detail: str = ""


def check_tcp_liveness(
    source_asset_id: str,
    address: str,
    port: int,
    timeout_sec: float = 3.0,
) -> LivenessResult:
    checked_at = datetime.now(timezone.utc).isoformat()
    started = time.monotonic()
    sock: socket.socket | None = None
    try:
        family = socket.AF_INET6 if ":" in address else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.settimeout(timeout_sec)
        err = sock.connect_ex((address, port))
        latency_ms = round((time.monotonic() - started) * 1000.0, 2)
        if err == 0:
            return LivenessResult(
                source_asset_id=source_asset_id,
                address=address,
                port=port,
                status="live",
                latency_ms=latency_ms,
                checked_at=checked_at,
                detail="TCP handshake succeeded",
            )
        if err in (errno.ECONNREFUSED, 10061):
            return LivenessResult(
                source_asset_id=source_asset_id,
                address=address,
                port=port,
                status="closed",
                latency_ms=latency_ms,
                checked_at=checked_at,
                detail="Connection refused",
            )
        if err in (errno.ENETUNREACH, errno.EHOSTUNREACH, 10051, 10065):
            return LivenessResult(
                source_asset_id=source_asset_id,
                address=address,
                port=port,
                status="unreachable",
                latency_ms=latency_ms,
                checked_at=checked_at,
                detail=f"Network/host unreachable (errno={err})",
            )
        return LivenessResult(
            source_asset_id=source_asset_id,
            address=address,
            port=port,
            status="filtered",
            latency_ms=latency_ms,
            checked_at=checked_at,
            detail=f"Socket connect error (errno={err})",
        )
    except socket.timeout:
        return LivenessResult(
            source_asset_id=source_asset_id,
            address=address,
            port=port,
            status="filtered",
            latency_ms=round((time.monotonic() - started) * 1000.0, 2),
            checked_at=checked_at,
            detail="TCP connect timed out",
        )
    except OSError as exc:
        return LivenessResult(
            source_asset_id=source_asset_id,
            address=address,
            port=port,
            status="unreachable",
            latency_ms=round((time.monotonic() - started) * 1000.0, 2),
            checked_at=checked_at,
            detail=str(exc),
        )
    finally:
        if sock is not None:
            sock.close()


def check_target_liveness(
    source_asset_id: str,
    address: str,
    ports: list[int],
    timeout_sec: float = 3.0,
) -> list[LivenessResult]:
    return [check_tcp_liveness(source_asset_id, address, p, timeout_sec=timeout_sec) for p in ports]
