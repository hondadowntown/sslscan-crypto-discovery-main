"""Pydantic v2 models for cryptoinv-agent."""

from __future__ import annotations

import ipaddress
import re
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.(?!-)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$"
)


def validate_target(value: str) -> str:
    """Strictly validate an IPv4/IPv6 address, IPv4/IPv6 CIDR, or RFC-1123 hostname."""
    v = value.strip()
    if not v or v.startswith("-"):
        raise ValueError(f"Invalid or unsafe target: {value!r}")
    if any(ch in v for ch in (";", "|", "&", "$", "`", " ", "\t", "\n", "\r", "..")):
        raise ValueError(f"Disallowed characters in target: {value!r}")
    # Try IP address
    try:
        ipaddress.ip_address(v)
        return v
    except ValueError:
        pass
    # Try CIDR network
    if "/" in v:
        try:
            ipaddress.ip_network(v, strict=False)
            return v
        except ValueError as exc:
            raise ValueError(f"Invalid CIDR target: {value!r}") from exc
    # Try hostname
    if HOSTNAME_RE.match(v):
        return v
    raise ValueError(f"Target must be a valid hostname, IP, or CIDR: {value!r}")


class OutputSink(StrEnum):
    FILE = "file"
    API = "api"
    BOTH = "both"


class JobStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    PARTIAL = "partial"
    COMPLETED = "completed"
    CANCELLED = "cancelled"
    FAILED = "failed"


class ScanProfile(StrEnum):
    DISCOVER = "discover"
    TLS = "tls"
    SSH = "ssh"
    STANDARD = "standard"
    FULL = "full"


class CheckStatus(StrEnum):
    OK = "ok"
    UNSUPPORTED = "unsupported"
    FAILED = "failed"
    TIMEOUT = "timeout"
    SKIPPED = "skipped"


class ToolCapability(BaseModel):
    model_config = ConfigDict(extra="ignore")

    name: str
    available: bool
    status: str
    path: str | None = None
    version: str | None = None


class AssetInput(BaseModel):
    model_config = ConfigDict(extra="ignore")

    target: str = Field(..., min_length=1, max_length=253)
    port: int = Field(default=0, ge=0, le=65535)
    asset_name: str = ""
    asset_type_hint: str = "auto-detect"
    artifact_path: str = ""
    source_asset_id: str = ""
    sni: str = ""

    @field_validator("target")
    @classmethod
    def _check_target(cls, v: str) -> str:
        return validate_target(v)


class LocationInfo(BaseModel):
    model_config = ConfigDict(extra="ignore")

    location_id: str = ""
    site: str = ""
    zone: str = ""
    environment: str = ""


class ScanRequest(BaseModel):
    model_config = ConfigDict(extra="ignore")

    assets: list[AssetInput] = Field(..., min_length=1, max_length=500)
    profile: ScanProfile = ScanProfile.FULL
    dry_run: bool = False
    authorisation_ref: str = ""
    client_id: str = ""
    engagement_id: str = ""
    location: LocationInfo | None = None
    exclusions: list[str] = Field(default_factory=list)
    sink: OutputSink = OutputSink.FILE
    sink_url: str = ""
    sink_token: str = ""
    output_dir: str = ""
    timeout: int = Field(default=15, ge=2, le=120)
    max_output_bytes: int = Field(default=2 * 1024 * 1024, ge=4096, le=20 * 1024 * 1024)


class ToolCheckResult(BaseModel):
    model_config = ConfigDict(extra="ignore")

    check: str
    tool: str
    status: CheckStatus
    exit_code: int | None = None
    duration_seconds: float = 0.0
    truncated: bool = False
    error: str | None = None
    parsed: dict[str, Any] = Field(default_factory=dict)
    raw_evidence_file: str | None = None


class LivenessProbeResult(BaseModel):
    model_config = ConfigDict(extra="ignore")

    port: int
    status: str  # live, closed, filtered, unreachable, dns_failed
    latency_ms: float = 0.0
    probed_at: str = ""


class ObservationRecord(BaseModel):
    model_config = ConfigDict(extra="ignore")

    observation_id: str
    source_asset_id: str
    endpoint: dict[str, Any]
    function: str  # key_exchange, host_authentication, certificate_public_key, certificate_signature, cipher, mac, hash, other
    claim_type: str  # advertised, negotiated, present_in_certificate
    algorithm: str
    parameters: dict[str, Any] = Field(default_factory=dict)
    evidence: dict[str, Any] = Field(default_factory=dict)
    limitations: str = ""


class AssetEvidence(BaseModel):
    model_config = ConfigDict(extra="ignore")

    input_target: str
    source_asset_id: str = ""
    sni: str = ""
    port: int = 0
    live: bool = False
    liveness: list[LivenessProbeResult] = Field(default_factory=list)
    resolved_name: str = ""
    asset_type: str = "unknown_service"
    asset_type_confidence: float = 0.0
    asset_type_evidence: str = ""
    open_ports: list[int] = Field(default_factory=list)
    checks: list[ToolCheckResult] = Field(default_factory=list)
    status: str = "pending"
    error: str | None = None


class CoverageSummary(BaseModel):
    model_config = ConfigDict(extra="ignore")

    total_input_assets: int = 0
    live_assets: int = 0
    not_live: int = 0
    out_of_scope: int = 0
    excluded: int = 0
    scanned_assets: int = 0
    failed_assets: int = 0
    attempted_checks: int = 0
    completed_checks: int = 0
    timed_out_checks: int = 0
    unsupported_checks: int = 0


class JobRecord(BaseModel):
    model_config = ConfigDict(extra="ignore")

    job_id: str
    status: JobStatus
    created_at: str
    started_at: str | None = None
    completed_at: str | None = None
    sink: OutputSink
    sink_url: str = ""
    output_dir: str = ""
    total_assets: int = 0
    live_assets: int = 0
    scanned_assets: int = 0
    failed_assets: int = 0
    delivery_status: str | None = None
    delivery_error: str | None = None
    cbom_path: str | None = None
    evidence_path: str | None = None
    assets: list[AssetInput] = Field(default_factory=list)
    summary: dict[str, Any] | None = None
