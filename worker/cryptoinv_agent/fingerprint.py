"""Service fingerprinting & asset typing facade."""

from __future__ import annotations

from .config import DEFAULT_PORT_PROTOCOL_MAP
from .engine import classify_asset_type, identify_asset_type, resolve_hostname

__all__ = [
    "DEFAULT_PORT_PROTOCOL_MAP",
    "classify_asset_type",
    "identify_asset_type",
    "resolve_hostname",
]
