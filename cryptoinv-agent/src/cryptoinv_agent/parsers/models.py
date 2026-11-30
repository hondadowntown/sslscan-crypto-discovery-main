from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

CryptoFunction = Literal[
    "key_exchange",
    "host_authentication",
    "certificate_public_key",
    "certificate_signature",
    "cipher",
    "mac",
    "hash",
    "other",
]
ClaimType = Literal["advertised", "negotiated", "present_in_certificate"]


class EndpointRef(BaseModel):
    address: str
    port: int
    protocol: str
    sni: str | None = None


class EvidenceRef(BaseModel):
    tool: str
    version: str = "unknown"
    file: str
    locator: str
    source_timestamp: str


class Observation(BaseModel):
    observation_id: str
    source_asset_id: str
    endpoint: EndpointRef
    function: CryptoFunction
    claim_type: ClaimType
    algorithm: str
    parameters: dict[str, Any] = Field(default_factory=dict)
    evidence: EvidenceRef
    limitations: list[str] = Field(default_factory=list)


class ParseResult(BaseModel):
    observations: list[Observation] = Field(default_factory=list)
    diagnostics: list[str] = Field(default_factory=list)
