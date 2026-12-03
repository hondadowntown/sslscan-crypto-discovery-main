"""Liveness probing facade (DNS + TCP connect classification with latency)."""

from __future__ import annotations

from .engine import discover_live_ports_detailed, probe_tcp_detailed, resolve_target_ips
from .models import LivenessProbeResult

__all__ = [
    "LivenessProbeResult",
    "discover_live_ports_detailed",
    "probe_tcp_detailed",
    "resolve_target_ips",
]
