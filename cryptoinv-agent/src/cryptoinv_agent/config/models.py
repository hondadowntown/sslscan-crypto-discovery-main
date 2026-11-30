from __future__ import annotations

import ipaddress
import os
from pathlib import Path
from typing import Annotated, Any, Literal, Union

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator


def _is_loopback(host: str) -> bool:
    if host.lower() in ("localhost", "127.0.0.1", "::1"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class ServerConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    host: str = "127.0.0.1"
    port: int = Field(default=8443, ge=1, le=65535)
    tls_cert: str | None = None
    tls_key: str | None = None
    auth_tokens_hashed: list[str] = Field(default_factory=list)
    rate_limit_per_minute: int = Field(default=60, ge=1, le=10000)
    max_request_bytes: int = Field(default=1_048_576, ge=1024, le=50_000_000)

    @model_validator(mode="after")
    def _enforce_non_loopback_tls_and_auth(self) -> ServerConfig:
        if not _is_loopback(self.host):
            if not self.tls_cert or not self.tls_key:
                raise ValueError("Refusing to bind to non-loopback address without tls_cert and tls_key.")
            if not self.auth_tokens_hashed:
                raise ValueError("Refusing to bind to non-loopback address without auth_tokens_hashed.")
        return self


class ScopeConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    allowed_cidrs: list[str] = Field(default_factory=lambda: ["127.0.0.1/32"])
    allowed_domains: list[str] = Field(default_factory=list)
    allow_cidr_discovery: bool = False
    discovery_ports: list[int] = Field(default_factory=lambda: [22, 443, 3306, 5432, 8443])

    @field_validator("allowed_cidrs")
    @classmethod
    def _validate_cidrs(cls, value: list[str]) -> list[str]:
        for item in value:
            ipaddress.ip_network(item, strict=False)
        return value

    @field_validator("discovery_ports")
    @classmethod
    def _validate_ports(cls, value: list[int]) -> list[int]:
        for p in value:
            if not 1 <= p <= 65535:
                raise ValueError(f"Invalid discovery port: {p}")
        return value


class LimitsConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    global_concurrency: int = Field(default=8, ge=1, le=32)
    per_target_concurrency: int = Field(default=1, ge=1, le=4)
    rate_per_sec: float = Field(default=5.0, gt=0.0, le=100.0)
    check_timeout_sec: int = Field(default=60, ge=5, le=300)
    target_timeout_sec: int = Field(default=600, ge=10, le=3600)
    max_targets_per_job: int = Field(default=500, ge=1, le=2000)
    max_output_bytes: int = Field(default=5_242_880, ge=4096, le=52_428_800)


class ToolConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    path: str
    min_version: str = "0.0"


class ToolsConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    nmap: ToolConfig = Field(default_factory=lambda: ToolConfig(path="nmap", min_version="7.90"))
    testssl: ToolConfig = Field(default_factory=lambda: ToolConfig(path="testssl.sh", min_version="3.0"))
    ssh_audit: ToolConfig = Field(default_factory=lambda: ToolConfig(path="ssh-audit", min_version="2.5"))
    pqcscan: ToolConfig = Field(default_factory=lambda: ToolConfig(path="pqcscan", min_version="0.1"))
    openssl: ToolConfig = Field(default_factory=lambda: ToolConfig(path="openssl", min_version="3.0"))


class FileSinkConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    type: Literal["file"]
    path: str
    zip_bundle: bool = False
    retention_days: int = Field(default=30, ge=1, le=3650)


class ApiSinkConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    type: Literal["api"]
    url: str
    method: Literal["POST", "PUT"] = "POST"
    token_env: str | None = None
    token_file: str | None = None
    client_cert: str | None = None
    client_key: str | None = None
    ca_bundle: str | None = None
    envelope: Literal["manifest_and_cbom", "manifest_links"] = "manifest_and_cbom"
    dead_letter_dir: str = "./dlq"
    max_retries: int = Field(default=4, ge=0, le=10)
    timeout_sec: int = Field(default=30, ge=2, le=120)

    @field_validator("url")
    @classmethod
    def _require_https_or_loopback(cls, v: str) -> str:
        if not (v.startswith("https://") or v.startswith("http://127.0.0.1") or v.startswith("http://localhost")):
            raise ValueError("API sink URL must use https:// (except loopback for local tests).")
        return v


SinkConfig = Annotated[Union[FileSinkConfig, ApiSinkConfig], Field(discriminator="type")]


class OutputConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    runs_dir: str = "./runs"
    quarantine_dir: str = "./quarantine"
    sinks: list[SinkConfig] = Field(default_factory=list)


class RedactionConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    patterns: list[str] = Field(
        default_factory=lambda: [
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----",
            r"(?i)(bearer\s+)[A-Za-z0-9._-]+",
        ]
    )


class LoggingConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    retention_days: int = Field(default=30, ge=1, le=3650)


class AgentConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    server: ServerConfig = Field(default_factory=ServerConfig)
    scope: ScopeConfig = Field(default_factory=ScopeConfig)
    limits: LimitsConfig = Field(default_factory=LimitsConfig)
    tools: ToolsConfig = Field(default_factory=ToolsConfig)
    port_protocol_map: dict[str, str] = Field(
        default_factory=lambda: {
            "22": "ssh",
            "25": "starttls_smtp",
            "143": "starttls_imap",
            "443": "https",
            "465": "tls",
            "587": "starttls_smtp",
            "636": "tls",
            "993": "tls",
            "995": "tls",
            "1433": "database_tls",
            "3306": "database_tls",
            "3389": "rdp",
            "5432": "database_tls",
            "8443": "https",
        }
    )
    enabled_profiles: list[Literal["discover", "tls", "ssh", "full"]] = Field(
        default=["discover", "tls", "ssh", "full"]
    )
    output: OutputConfig = Field(default_factory=OutputConfig)
    state_db_path: str = "./state/jobs.sqlite3"
    watch_dir: str | None = None
    redaction: RedactionConfig = Field(default_factory=RedactionConfig)
    logging: LoggingConfig = Field(default_factory=LoggingConfig)


def _apply_env_overrides(raw: dict[str, Any]) -> dict[str, Any]:
    data = dict(raw)
    if env_host := os.environ.get("CRYPTOINV_SERVER_HOST"):
        data.setdefault("server", {})["host"] = env_host
    if env_port := os.environ.get("CRYPTOINV_SERVER_PORT"):
        data.setdefault("server", {})["port"] = int(env_port)
    if env_runs := os.environ.get("CRYPTOINV_RUNS_DIR"):
        data.setdefault("output", {})["runs_dir"] = env_runs
    if env_db := os.environ.get("CRYPTOINV_STATE_DB"):
        data["state_db_path"] = env_db
    if env_level := os.environ.get("CRYPTOINV_LOG_LEVEL"):
        data.setdefault("logging", {})["level"] = env_level.upper()
    return data


def load_config(path: str | Path | None = None) -> AgentConfig:
    raw: dict[str, Any] = {}
    if path is not None:
        cfg_path = Path(path)
        if not cfg_path.exists():
            raise FileNotFoundError(f"Configuration file not found: {cfg_path}")
        loaded = yaml.safe_load(cfg_path.read_text(encoding="utf-8")) or {}
        if not isinstance(loaded, dict):
            raise ValueError("Configuration root must be a YAML mapping.")
        raw = loaded
    raw = _apply_env_overrides(raw)
    try:
        return AgentConfig.model_validate(raw)
    except ValidationError as exc:
        messages = [f"{'.'.join(str(p) for p in err['loc'])}: {err['msg']}" for err in exc.errors()]
        raise ValueError("Invalid configuration:\n- " + "\n- ".join(messages)) from exc
