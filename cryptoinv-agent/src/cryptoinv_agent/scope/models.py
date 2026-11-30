from __future__ import annotations

import ipaddress
import re
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")


def validate_hostname(value: str) -> str:
    cleaned = value.strip().rstrip(".")
    if not cleaned:
        raise ValueError("Hostname cannot be empty.")
    try:
        ipaddress.ip_address(cleaned)
        return cleaned
    except ValueError:
        pass
    if not HOSTNAME_RE.fullmatch(cleaned):
        raise ValueError(f"Invalid or unsafe hostname: {value!r}")
    return cleaned


def validate_sni(value: str | None) -> str | None:
    if value is None:
        return None
    return validate_hostname(value)


class LocationMeta(BaseModel):
    model_config = ConfigDict(extra="allow")

    location_id: str = "default"
    site: str = ""
    zone: str = ""
    environment: str = "production"


class TargetSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source_asset_id: str = Field(min_length=1, max_length=128)
    name: str = ""
    host: str | None = None
    address: str | None = None
    cidr: str | None = None
    ports: list[int] = Field(default_factory=list)
    sni: str | None = None

    @field_validator("host")
    @classmethod
    def _val_host(cls, v: str | None) -> str | None:
        return validate_hostname(v) if v is not None else None

    @field_validator("address")
    @classmethod
    def _val_address(cls, v: str | None) -> str | None:
        if v is None:
            return None
        return str(ipaddress.ip_address(v.strip()))

    @field_validator("cidr")
    @classmethod
    def _val_cidr(cls, v: str | None) -> str | None:
        if v is None:
            return None
        return str(ipaddress.ip_network(v.strip(), strict=False))

    @field_validator("ports")
    @classmethod
    def _val_ports(cls, v: list[int]) -> list[int]:
        for p in v:
            if not 1 <= p <= 65535:
                raise ValueError(f"Port out of range (1-65535): {p}")
        return v

    @field_validator("sni")
    @classmethod
    def _val_sni(cls, v: str | None) -> str | None:
        return validate_sni(v)

    @model_validator(mode="after")
    def _require_one_target_locator(self) -> TargetSpec:
        if not (self.host or self.address or self.cidr):
            raise ValueError("Target must specify one of host, address, or cidr.")
        return self


class ExclusionSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    address: str | None = None
    cidr: str | None = None
    host: str | None = None
    reason: str = "excluded"

    @field_validator("address")
    @classmethod
    def _val_addr(cls, v: str | None) -> str | None:
        return str(ipaddress.ip_address(v.strip())) if v is not None else None

    @field_validator("cidr")
    @classmethod
    def _val_cidr(cls, v: str | None) -> str | None:
        return str(ipaddress.ip_network(v.strip(), strict=False)) if v is not None else None

    @field_validator("host")
    @classmethod
    def _val_host(cls, v: str | None) -> str | None:
        return validate_hostname(v) if v is not None else None


class ScanTargetFile(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal[1] = 1
    client_id: str = Field(min_length=1)
    engagement_id: str = Field(min_length=1)
    location: LocationMeta = Field(default_factory=LocationMeta)
    authorisation_ref: str = Field(min_length=1)
    targets: list[TargetSpec] = Field(min_length=1)
    exclusions: list[ExclusionSpec] = Field(default_factory=list)


class ResolvedTarget(BaseModel):
    source_asset_id: str
    name: str
    host_or_ip: str
    resolved_ip: str | None
    ports: list[int]
    sni: str | None = None


class ScopeDecision(BaseModel):
    source_asset_id: str
    target_input: str
    in_scope: bool
    status: Literal["in_scope", "out_of_scope", "excluded", "dns_failed"]
    reason: str
    resolved_ips: list[str] = Field(default_factory=list)
    ports: list[int] = Field(default_factory=list)
    sni: str | None = None


def load_target_file(path: str | Path) -> ScanTargetFile:
    raw = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    return ScanTargetFile.model_validate(raw)
