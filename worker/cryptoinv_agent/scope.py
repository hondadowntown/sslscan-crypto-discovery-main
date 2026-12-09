"""Scope enforcement & safety controls facade."""

from __future__ import annotations

from .config import ScopeLimitsConfig, check_target_in_scope
from .models import validate_target

__all__ = ["ScopeLimitsConfig", "check_target_in_scope", "validate_target"]
