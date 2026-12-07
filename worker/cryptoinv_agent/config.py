"""YAML configuration (`agent.yaml`), target file (`targets.yaml`), auth hashing, and watch-folder loader."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import os
import re
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field

from .models import AssetInput, LocationInfo, OutputSink, ScanProfile, ScanRequest


class ApiSecurityConfig(BaseModel):
    model_config = ConfigDict(extra="ignore")

    host: str = "127.0.0.1"
    port: int = Field(default=8090, ge=1, le=65535)
    bearer_token_hashes: list[str] = Field(default_factory=list)
    tls_certfile: str = ""
    tls_keyfile: str = ""
    tls_ca_certs: str = ""
    max_request_bytes: int = Field(default=1 * 1024 * 1024, ge=1024, le=20 * 1024 * 1024)
    rate_limit_per_minute: int = Field(default=60, ge=1, le=10000)


class ScopeLimitsConfig(BaseModel):
    model_config = ConfigDict(extra="ignore")

    global_concurrency: int = Field(default=8, ge=1, le=32)
    per_target_concurrency: int = Field(default=1, ge=1, le=4)
    rate_per_second: float = Field(default=5.0, gt=0.0, le=25.0)
    per_check_timeout: int = Field(default=60, ge=2, le=180)
    per_target_timeout: int = Field(default=600, ge=10, le=1800)
    max_job_duration_seconds: int = Field(default=3600, ge=10, le=86400)
    max_targets_per_job: int = Field(default=500, ge=1, le=5000)
    max_addresses_per_job: int = Field(default=1024, ge=1, le=65536)
    max_ipv6_addresses_per_cidr: int = Field(default=64, ge=1, le=1024)
    max_assets_per_job: int = Field(default=500, ge=1, le=5000)
    max_services_per_asset: int = Field(default=32, ge=1, le=256)


DEFAULT_PORT_PROTOCOL_MAP: dict[int, str] = {
    443: "tls_endpoint",
    8443: "tls_endpoint",
    9443: "tls_endpoint",
    4443: "tls_endpoint",
    6443: "tls_endpoint",
    465: "tls_endpoint",
    636: "tls_endpoint",
    993: "tls_endpoint",
    995: "tls_endpoint",
    5671: "mq_tls",
    8883: "mq_tls",
    9093: "mq_tls",
    25: "starttls_service",
    587: "starttls_service",
    110: "starttls_service",
    143: "starttls_service",
    21: "starttls_service",
    389: "starttls_service",
    22: "ssh_server",
    2222: "ssh_server",
    3306: "database_tls",
    5432: "database_tls",
    1433: "database_tls",
    3389: "rdp_service",
    500: "vpn_service",
    1194: "vpn_service",
    80: "http_plain",
    8080: "http_plain",
}


class FileSinkConfig(BaseModel):
    model_config = ConfigDict(extra="ignore")

    zip_bundle: bool = False
    retention_days: int = Field(default=30, ge=0, le=3650)


class ApiSinkConfig(BaseModel):
    model_config = ConfigDict(extra="ignore")

    method: str = "POST"  # POST or PUT
    token_env: str = ""
    token_file: str = ""
    max_retries: int = Field(default=3, ge=0, le=10)
    base_backoff_seconds: float = Field(default=0.5, ge=0.05, le=30.0)
    dead_letter_dir: str = ""


class AgentConfig(BaseModel):
    model_config = ConfigDict(extra="ignore")

    db_path: str = "/app/scans/cryptoinv_jobs.db"
    output_dir: str = "/app/scans/bundles"
    default_sink: OutputSink = OutputSink.FILE
    sink_url: str = ""
    sink_token: str = ""
    default_profile: ScanProfile = ScanProfile.FULL
    watch_dir: str = ""
    watch_interval_seconds: float = Field(default=5.0, ge=1.0, le=300.0)
    allow_cidr_discovery: bool = False
    allow_cidrs: list[str] = Field(default_factory=list)
    allow_domain_suffixes: list[str] = Field(default_factory=list)
    tool_paths: dict[str, str] = Field(default_factory=dict)
    tool_min_versions: dict[str, str] = Field(default_factory=dict)
    enabled_profiles: list[ScanProfile] = Field(
        default_factory=lambda: [
            ScanProfile.DISCOVER,
            ScanProfile.TLS,
            ScanProfile.SSH,
            ScanProfile.STANDARD,
            ScanProfile.FULL,
        ]
    )
    redaction_patterns: list[str] = Field(default_factory=list)
    log_level: str = "INFO"
    port_protocol_map: dict[int, str] = Field(default_factory=lambda: dict(DEFAULT_PORT_PROTOCOL_MAP))
    protocol_collector_matrix_overrides: dict[str, dict[str, Any]] = Field(default_factory=dict)
    limits: ScopeLimitsConfig = Field(default_factory=ScopeLimitsConfig)
    file_sink: FileSinkConfig = Field(default_factory=FileSinkConfig)
    api_sink: ApiSinkConfig = Field(default_factory=ApiSinkConfig)
    api: ApiSecurityConfig = Field(default_factory=ApiSecurityConfig)


def apply_env_overrides(cfg: AgentConfig) -> AgentConfig:
    """Apply CRYPTOINV_* environment variable overrides on top of loaded AgentConfig."""
    updates: dict[str, Any] = {}
    if os.environ.get("CRYPTOINV_DB_PATH"):
        updates["db_path"] = os.environ["CRYPTOINV_DB_PATH"].strip()
    if os.environ.get("CRYPTOINV_OUTPUT_DIR"):
        updates["output_dir"] = os.environ["CRYPTOINV_OUTPUT_DIR"].strip()
    if os.environ.get("CRYPTOINV_DEFAULT_SINK"):
        updates["default_sink"] = OutputSink(os.environ["CRYPTOINV_DEFAULT_SINK"].strip().lower())
    if os.environ.get("CRYPTOINV_SINK_URL"):
        updates["sink_url"] = os.environ["CRYPTOINV_SINK_URL"].strip()
    if os.environ.get("CRYPTOINV_LOG_LEVEL"):
        updates["log_level"] = os.environ["CRYPTOINV_LOG_LEVEL"].strip().upper()
    if os.environ.get("CRYPTOINV_WATCH_DIR"):
        updates["watch_dir"] = os.environ["CRYPTOINV_WATCH_DIR"].strip()

    api_updates: dict[str, Any] = {}
    if os.environ.get("CRYPTOINV_API_HOST"):
        api_updates["host"] = os.environ["CRYPTOINV_API_HOST"].strip()
    if os.environ.get("CRYPTOINV_API_PORT") and os.environ["CRYPTOINV_API_PORT"].strip().isdigit():
        api_updates["port"] = int(os.environ["CRYPTOINV_API_PORT"].strip())
    if api_updates:
        updates["api"] = cfg.api.model_copy(update=api_updates)
    return cfg.model_copy(update=updates) if updates else cfg


def validate_agent_config(cfg: AgentConfig) -> list[str]:
    """Validate all configuration rules at startup and return every error at once."""
    errors: list[str] = []
    if cfg.log_level.upper() not in ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"):
        errors.append(f"Invalid log_level: {cfg.log_level!r}")
    if cfg.default_profile not in cfg.enabled_profiles:
        errors.append(f"default_profile '{cfg.default_profile.value}' is not in enabled_profiles")
    if cfg.api_sink.method.upper() not in ("POST", "PUT"):
        errors.append(f"api_sink.method must be POST or PUT, got {cfg.api_sink.method!r}")
    for cidr in cfg.allow_cidrs:
        try:
            ipaddress.ip_network(cidr.strip(), strict=False)
        except ValueError:
            errors.append(f"Invalid CIDR in allow_cidrs: {cidr!r}")
    for pat in cfg.redaction_patterns:
        try:
            re.compile(pat)
        except re.error as exc:
            errors.append(f"Invalid regex in redaction_patterns ({pat!r}): {exc}")
    try:
        validate_bind_security(cfg.api)
    except ValueError as exc:
        errors.append(str(exc))
    return errors


def check_target_in_scope(
    target: str,
    resolved_ips: list[str],
    *,
    allow_cidrs: list[str],
    allow_domain_suffixes: list[str],
    exclusions: list[str],
) -> tuple[str, str | None]:
    """Evaluate exclusions (always win) and allow-list (CIDRs + domain suffixes).

    Returns ("allowed", None), ("excluded", reason), or ("out_of_scope", reason).
    """
    t_lower = target.strip().lower()
    excl_set = {e.strip().lower() for e in exclusions if e.strip()}
    if t_lower in excl_set or any(ip.lower() in excl_set for ip in resolved_ips):
        return "excluded", f"Target '{target}' matched exclusion list"

    # If no allow-list configured, all non-excluded targets are allowed
    if not allow_cidrs and not allow_domain_suffixes:
        return "allowed", None

    # Check domain suffix match (for hostnames)
    domain_ok = False
    is_ip = False
    try:
        ipaddress.ip_address(t_lower)
        is_ip = True
    except ValueError:
        pass

    if not is_ip and allow_domain_suffixes:
        for suffix in allow_domain_suffixes:
            s = suffix.strip().lower().lstrip(".")
            if s and (t_lower == s or t_lower.endswith(f".{s}")):
                domain_ok = True
                break

    # Check CIDR match against target IP or all resolved IPs
    cidr_nets = [ipaddress.ip_network(c.strip(), strict=False) for c in allow_cidrs if c.strip()]
    ips_to_check = [t_lower] if is_ip else resolved_ips
    cidr_ok = False
    if cidr_nets and ips_to_check:
        cidr_ok = all(
            any(ipaddress.ip_address(ip) in net for net in cidr_nets)
            for ip in ips_to_check
        )

    if is_ip:
        if cidr_ok:
            return "allowed", None
        return "out_of_scope", f"IP '{target}' is outside configured allow_cidrs"

    # Hostname: must match allowed domain suffix (if configured) and resolved IPs must match allow_cidrs (if configured)
    if allow_domain_suffixes and not domain_ok:
        return "out_of_scope", f"Hostname '{target}' does not match allow_domain_suffixes"
    if cidr_nets and ips_to_check and not cidr_ok:
        return "out_of_scope", f"Resolved IP(s) {ips_to_check} for '{target}' are outside allow_cidrs"
    if not allow_domain_suffixes and cidr_nets and not ips_to_check:
        return "out_of_scope", f"Could not resolve '{target}' to verify against allow_cidrs"
    return "allowed", None


def hash_bearer_token(token: str) -> str:
    """Return canonical sha256:<hex> digest for storing static bearer tokens in agent.yaml."""
    return "sha256:" + hashlib.sha256(token.encode("utf-8")).hexdigest()


def verify_bearer_token(presented: str, configured_hashes: list[str]) -> bool:
    """Constant-time check of a presented bearer token against configured sha256 hashes."""
    if not presented or not configured_hashes:
        return False
    digest = hash_bearer_token(presented)
    raw_hex = digest.split(":", 1)[1]
    for entry in configured_hashes:
        clean = entry.strip()
        if not clean:
            continue
        expected = clean if clean.startswith("sha256:") else f"sha256:{clean}"
        if hmac.compare_digest(digest, expected) or hmac.compare_digest(raw_hex, clean):
            return True
    return False


def is_loopback_host(host: str) -> bool:
    clean = host.strip().lower()
    if clean in ("localhost", "127.0.0.1", "::1"):
        return True
    try:
        return ipaddress.ip_address(clean).is_loopback
    except ValueError:
        return False


def validate_bind_security(api_cfg: ApiSecurityConfig) -> None:
    """Refuse to bind to a non-loopback address unless TLS and authentication are configured."""
    if is_loopback_host(api_cfg.host):
        return
    has_tls = bool(api_cfg.tls_certfile.strip() and api_cfg.tls_keyfile.strip())
    has_auth = bool(api_cfg.bearer_token_hashes) or bool(api_cfg.tls_ca_certs.strip())
    if not (has_tls and has_auth):
        raise ValueError(
            f"Refusing to bind to non-loopback address '{api_cfg.host}' without TLS "
            "(tls_certfile + tls_keyfile) and authentication (bearer_token_hashes or tls_ca_certs)."
        )


def load_agent_config(path: Path | None) -> AgentConfig:
    if path is None:
        return apply_env_overrides(AgentConfig())
    if not path.exists():
        raise FileNotFoundError(f"Agent config file not found: {path}")
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    if not isinstance(data, dict):
        raise ValueError("agent.yaml must be a YAML mapping")
    cfg = apply_env_overrides(AgentConfig.model_validate(data))
    errs = validate_agent_config(cfg)
    if errs:
        raise ValueError("Configuration validation failed:\n- " + "\n- ".join(errs))
    return cfg


def load_targets_yaml(path: Path, *, allow_cidr_discovery: bool = False) -> ScanRequest:
    """Parse and validate a spec-compliant targets.yaml file into a ScanRequest."""
    if not path.exists():
        raise FileNotFoundError(f"Targets file not found: {path}")
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    if not isinstance(data, dict):
        raise ValueError("targets.yaml must be a YAML mapping")

    schema_ver = data.get("schema_version", 1)
    if str(schema_ver) not in ("1", "1.0"):
        raise ValueError(f"Unsupported targets.yaml schema_version: {schema_ver!r} (expected 1)")

    auth_ref = str(data.get("authorisation_ref") or "").strip()
    if not auth_ref:
        raise ValueError("targets.yaml requires a non-empty 'authorisation_ref'")

    raw_loc = data.get("location")
    location = LocationInfo.model_validate(raw_loc) if isinstance(raw_loc, dict) else None

    raw_targets = data.get("targets")
    if not isinstance(raw_targets, list) or not raw_targets:
        raise ValueError("targets.yaml must contain a non-empty 'targets' list")

    assets: list[AssetInput] = []
    for entry in raw_targets:
        if isinstance(entry, str):
            text = entry.strip()
            if "/" in text and not allow_cidr_discovery:
                raise ValueError(f"CIDR target '{text}' rejected: allow_cidr_discovery is disabled in config")
            if "/" not in text and ":" in text and text.count(":") == 1:
                h, p_s = text.rsplit(":", 1)
                assets.append(AssetInput(target=h, port=int(p_s)))
            else:
                assets.append(AssetInput(target=text, port=0))
            continue
        if not isinstance(entry, dict):
            raise ValueError(f"Invalid target entry in targets.yaml: {entry!r}")

        target_val = str(
            entry.get("host")
            or entry.get("address")
            or entry.get("cidr")
            or entry.get("target")
            or ""
        ).strip()
        if not target_val:
            raise ValueError(f"Target entry missing host/address/cidr: {entry!r}")
        if ("cidr" in entry or "/" in target_val) and not allow_cidr_discovery:
            raise ValueError(f"CIDR target '{target_val}' rejected: allow_cidr_discovery is disabled in config")

        src_id = str(entry.get("source_asset_id") or "").strip()
        name = str(entry.get("name") or entry.get("asset_name") or "").strip()
        sni = str(entry.get("sni") or "").strip()
        artifact_path = str(entry.get("artifact_path") or "").strip()
        ports_raw = entry.get("ports")
        if isinstance(ports_raw, list) and ports_raw:
            for p in ports_raw:
                assets.append(
                    AssetInput(
                        target=target_val,
                        port=int(p),
                        asset_name=name,
                        source_asset_id=src_id,
                        sni=sni,
                        artifact_path=artifact_path,
                    )
                )
        else:
            port_single = int(entry.get("port") or 0)
            assets.append(
                AssetInput(
                    target=target_val,
                    port=port_single,
                    asset_name=name,
                    source_asset_id=src_id,
                    sni=sni,
                    artifact_path=artifact_path,
                )
            )

    exclusions: list[str] = []
    for exc_item in data.get("exclusions") or []:
        if isinstance(exc_item, str) and exc_item.strip():
            exclusions.append(exc_item.strip())
        elif isinstance(exc_item, dict):
            addr = str(exc_item.get("address") or exc_item.get("host") or "").strip()
            if addr:
                exclusions.append(addr)

    profile_raw = str(data.get("profile") or ScanProfile.FULL.value).strip().lower()
    profile = ScanProfile(profile_raw) if profile_raw in {p.value for p in ScanProfile} else ScanProfile.FULL

    return ScanRequest(
        assets=assets,
        profile=profile,
        authorisation_ref=auth_ref,
        client_id=str(data.get("client_id") or "").strip(),
        engagement_id=str(data.get("engagement_id") or "").strip(),
        location=location,
        exclusions=exclusions,
    )
