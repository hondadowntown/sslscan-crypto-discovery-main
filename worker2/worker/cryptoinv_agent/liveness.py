"""Liveness probing facade (DNS + TCP connect classification with latency)."""

from __future__ import annotations

from .engine import (
    classify_host_and_service_reachability,
    discover_live_ports_detailed,
    probe_tcp_detailed,
    resolve_target_ips,
)
from .models import HostReachabilityState, LivenessProbeResult

__all__ = [
    "HostReachabilityState",
    "LivenessProbeResult",
    "classify_host_and_service_reachability",
    "discover_live_ports_detailed",
    "probe_tcp_detailed",
    "resolve_target_ips",
]
