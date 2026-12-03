"""Output sinks (file, zip, retention, HTTPS API retry + dead-letter) facade."""

from __future__ import annotations

from .config import ApiSinkConfig, FileSinkConfig
from .engine import _deliver_api as deliver_to_api
from .engine import _prune_old_bundles as prune_old_bundles
from .engine import _zip_bundle_dir as zip_bundle_dir

__all__ = [
    "ApiSinkConfig",
    "FileSinkConfig",
    "deliver_to_api",
    "prune_old_bundles",
    "zip_bundle_dir",
]
