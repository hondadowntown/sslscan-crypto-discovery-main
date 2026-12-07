"""Read-Only PKI, KMS & HSM Inventory & Relationship Collector (Prompt 15).

Collects read-only metadata:
- CA hierarchies (root, intermediate, issuing CAs)
- Key identifiers, algorithms, key sizes, purposes, creation dates, lifecycle states,
  rotation policies, protection mechanisms, providers, supported algorithms/PQC,
  and product/firmware versions.
- Explicit relationship graph linking keys <-> certificates <-> services <-> providers.

Security Guardrail:
- Strictly read-only; NEVER exports or retains private or secret key material.
"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from .readonly_adapters import strip_secrets_for_saas


class CaHierarchyNode(BaseModel):
    model_config = ConfigDict(extra="ignore")

    ca_id: str
    name: str
    role: str  # root_ca | intermediate_ca | issuing_ca
    parent_ca_id: str | None = None
    subject: str = ""
    signing_algorithm: str = ""
    key_size_bits: int | None = None
    not_before_utc: str | None = None
    not_after_utc: str | None = None
    product: str | None = None
    firmware_or_version: str | None = None
    pqc_supported_algorithms: list[str] = Field(default_factory=list)


class KeyManagementEntityRecord(BaseModel):
    model_config = ConfigDict(extra="ignore")

    key_id: str
    key_name: str = ""
    provider: str  # e.g. AWS KMS, Azure Key Vault, HashiCorp Vault, Thales Luna HSM, ADCS, EJBCA
    product: str | None = None
    firmware_or_version: str | None = None
    algorithm: str
    key_size_bits: int | None = None
    purposes: list[str] = Field(default_factory=list)  # signing, encryption, key_wrapping, key_agreement, mac
    created_at_utc: str | None = None
    lifecycle_state: str = "active"  # pre_active | active | deactivated | suspended | compromised | destroyed | expired
    rotation_metadata: dict[str, Any] = Field(default_factory=dict)
    protection_mechanism: str = "unknown"  # hsm_fips_140_3 | hsm_fips_140_2 | software_kms | tpm | os_keystore | unknown
    supported_algorithms: list[str] = Field(default_factory=list)
    supported_pqc_algorithms: list[str] = Field(default_factory=list)
    linked_certificate_ids: list[str] = Field(default_factory=list)
    linked_service_endpoints: list[str] = Field(default_factory=list)
    exportable_private_material: bool = False


def build_pki_kms_hsm_inventory(
    *,
    ca_nodes: list[dict[str, Any]] | None = None,
    keys: list[dict[str, Any]] | None = None,
    separately_authorized: bool = False,
) -> dict[str, Any]:
    """Normalize read-only PKI/KMS/HSM inventory and build key/certificate/service/provider relationships."""
    if not separately_authorized:
        return {
            "status": "not_authorized",
            "ca_hierarchy": [],
            "keys": [],
            "relationships": [],
            "limitations": ["Read-only PKI/KMS/HSM collection requires separate customer authorization."],
        }

    sanitized_cas, rem1 = strip_secrets_for_saas(ca_nodes or [])
    sanitized_keys, rem2 = strip_secrets_for_saas(keys or [])
    secrets_stripped = rem1 + rem2

    ca_records = [CaHierarchyNode.model_validate(c) for c in (sanitized_cas or [])]
    key_records: list[KeyManagementEntityRecord] = []
    relationships: list[dict[str, str]] = []

    for c in ca_records:
        if c.parent_ca_id:
            relationships.append({"from": c.parent_ca_id, "to": c.ca_id, "relation": "issues_ca"})

    for raw_k in sanitized_keys or []:
        # Hard-enforce exportable_private_material=False regardless of input
        raw_k["exportable_private_material"] = False
        krec = KeyManagementEntityRecord.model_validate(raw_k)
        key_records.append(krec)
        relationships.append({"from": krec.key_id, "to": krec.provider, "relation": "managed_by_provider"})
        for cert_id in krec.linked_certificate_ids:
            relationships.append({"from": krec.key_id, "to": cert_id, "relation": "backs_certificate"})
        for svc in krec.linked_service_endpoints:
            relationships.append({"from": krec.key_id, "to": svc, "relation": "protects_service"})

    limitations: list[str] = []
    if secrets_stripped > 0:
        limitations.append(f"Blocked and stripped {secrets_stripped} prohibited private/secret key field(s); private key material is never exported.")

    return {
        "status": "collected",
        "read_only_enforced": True,
        "private_key_export_prohibited": True,
        "ca_hierarchy": [c.model_dump() for c in ca_records],
        "keys": [k.model_dump() for k in key_records],
        "relationships": relationships,
        "secrets_stripped": secrets_stripped,
        "limitations": limitations,
    }
