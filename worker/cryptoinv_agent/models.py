"""Pydantic v2 models for cryptoinv-agent."""

from __future__ import annotations

import ipaddress
import re
try:
    from enum import StrEnum
except ImportError:  # Python 3.10 compatibility
    from enum import Enum

    class StrEnum(str, Enum):  # type: ignore[no-redef]
        pass
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.(?!-)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$"
)


def parse_ip_range(value: str) -> tuple[ipaddress.IPv4Address | ipaddress.IPv6Address, ipaddress.IPv4Address | ipaddress.IPv6Address] | None:
    """Parse an IPv4/IPv6 range like '10.0.0.1-10.0.0.50', '10.0.0.1-50', or '2001:db8::1-2001:db8::10'."""
    v = value.strip()
    if "-" not in v or "/" in v:
        return None
    left, right = v.split("-", 1)
    left = left.strip().strip("[]")
    right = right.strip().strip("[]")
    try:
        start_ip = ipaddress.ip_address(left)
    except ValueError:
        return None
    try:
        end_ip = ipaddress.ip_address(right)
    except ValueError:
        # Shorthand IPv4 last-octet range: 10.0.0.1-50
        if isinstance(start_ip, ipaddress.IPv4Address) and right.isdigit():
            octet = int(right)
            if 0 <= octet <= 255:
                prefix = ".".join(str(start_ip).split(".")[:3])
                end_ip = ipaddress.IPv4Address(f"{prefix}.{octet}")
            else:
                return None
        else:
            return None
    if type(start_ip) is not type(end_ip):
        raise ValueError(f"Mismatched IP versions in range: {value!r}")
    if int(end_ip) < int(start_ip):
        raise ValueError(f"IP range end precedes start: {value!r}")
    return start_ip, end_ip


def validate_target(value: str) -> str:
    """Strictly validate an IPv4/IPv6 address, IP range, IPv4/IPv6 CIDR, combined targets, or RFC-1123 hostname."""
    v = value.strip()
    if not v or v.startswith("-"):
        raise ValueError(f"Invalid or unsafe target: {value!r}")
    if any(ch in v for ch in ("|", "&", "$", "`", "\t", "\n", "\r", "..")):
        raise ValueError(f"Disallowed characters in target: {value!r}")
    # Support combined comma/semicolon target expressions
    if "," in v or ";" in v:
        parts = [p.strip() for p in re.split(r"[,;]+", v) if p.strip()]
        if not parts:
            raise ValueError(f"Empty combined target: {value!r}")
        for part in parts:
            validate_target(part)
        return v
    if " " in v:
        raise ValueError(f"Disallowed whitespace in target: {value!r}")
    # Strip IPv6 brackets if present
    bare = v[1:-1] if (v.startswith("[") and v.endswith("]")) else v
    # Try IP address
    try:
        ipaddress.ip_address(bare)
        return bare
    except ValueError:
        pass
    # Try CIDR network
    if "/" in bare:
        try:
            ipaddress.ip_network(bare, strict=False)
            return bare
        except ValueError as exc:
            raise ValueError(f"Invalid CIDR target: {value!r}") from exc
    # Try IP range
    if "-" in bare:
        parsed_range = parse_ip_range(bare)
        if parsed_range is not None:
            return bare
    # Try hostname
    if HOSTNAME_RE.match(bare):
        return bare
    raise ValueError(f"Target must be a valid hostname, IP, IP range, or CIDR: {value!r}")


class HostReachabilityState(StrEnum):
    LIVE = "live"
    NOT_RESPONDING = "not_responding"
    UNREACHABLE = "unreachable"
    FILTERED = "filtered"
    EXCLUDED = "excluded"
    OUT_OF_SCOPE = "out_of_scope"
    DNS_FAILED = "dns_failed"
    NOT_ASSESSED = "not_assessed"


class DeploymentModel(StrEnum):
    ON_PREMISES = "on_premises"
    CLOUD = "cloud"
    MULTI_CLOUD = "multi_cloud"
    HYBRID = "hybrid"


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

    target: str = Field(..., min_length=1, max_length=2048)
    port: int = Field(default=0, ge=0, le=65535)
    asset_name: str = ""
    asset_type_hint: str = "auto-detect"
    artifact_path: str = ""
    source_asset_id: str = ""
    sni: str = ""
    organization_id: str = "org-default"
    network_zone: str = "default"
    deployment_model: str = "on_premises"
    cloud_provider: str = ""
    environment: str = ""

    @field_validator("target")
    @classmethod
    def _check_target(cls, v: str) -> str:
        return validate_target(v)


class LocationInfo(BaseModel):
    model_config = ConfigDict(extra="ignore")

    location_id: str = ""
    site: str = ""
    zone: str = ""
    network_zone: str = "default"
    environment: str = ""
    deployment_model: str = "on_premises"
    cloud_provider: str = ""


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
    zone_scoped_asset_id: str = ""
    organization_id: str = "org-default"
    network_zone: str = "default"
    deployment_model: str = "on_premises"
    cloud_provider: str = ""
    sni: str = ""
    port: int = 0
    live: bool = False
    host_reachability: HostReachabilityState = HostReachabilityState.NOT_ASSESSED
    service_availability: str = "not_assessed"
    has_crypto_services: bool = False
    resolved_ips: list[str] = Field(default_factory=list)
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
    not_responding: int = 0
    unreachable: int = 0
    filtered: int = 0
    dns_failed: int = 0
    not_assessed: int = 0
    out_of_scope: int = 0
    excluded: int = 0
    assets_without_crypto_services: int = 0
    limit_truncated_addresses: int = 0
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
