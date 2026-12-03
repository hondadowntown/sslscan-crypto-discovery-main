"""External tool collectors & safe subprocess runner facade."""

from __future__ import annotations

from .adapters import (
    run_cbomkit_theia_check,
    run_nmap_check,
    run_openssl_check,
    run_pqcscan_check,
    run_ssh_audit_check,
    run_sslscan_check,
    run_testssl_check,
)
from .runner import CommandResult, detect_external_tools, run_tool

__all__ = [
    "CommandResult",
    "detect_external_tools",
    "run_cbomkit_theia_check",
    "run_nmap_check",
    "run_openssl_check",
    "run_pqcscan_check",
    "run_ssh_audit_check",
    "run_sslscan_check",
    "run_testssl_check",
    "run_tool",
]
