"""Extensible Read-Only Multi-Cloud, Local KSA, Private & Custom Cloud Adapters (Prompt 13).

Supports: OCI, GCP, Alibaba Cloud, AWS, Azure, Local KSA clouds, Private Clouds, and Custom Clouds.
Collects applicable: compute, networks/subnets, managed databases, object/block/file storage,
backups, load balancers, certificates, KMS, encryption configuration, rotation metadata, and
customer-managed (CMEK) vs provider-managed key relationships.

Guardrails:
- Preserves provider, account/tenancy/project/subscription, region, and network context.
- NEVER infers cryptographic algorithms solely from `encryption_enabled=True` boolean flags.
- Custom/local KSA/private providers support network discovery + extensible API adapters and
  explicitly report unavailable capabilities.
"""

from __future__ import annotations

import importlib.util
from typing import Any, Callable

from pydantic import BaseModel, ConfigDict, Field

CLOUD_RESOURCE_DOMAINS: tuple[str, ...] = (
    "compute",
    "network_subnet",
    "managed_database",
    "object_storage",
    "block_storage",
    "file_storage",
    "backup",
    "load_balancer",
    "certificate",
    "kms",
)

CLOUD_PROVIDER_CATALOG: dict[str, dict[str, Any]] = {
    "aws": {
        "display_name": "Amazon Web Services (AWS)",
        "provider_type": "hyperscaler",
        "context_id_label": "account_id",
        "sdk_module": "boto3",
        "supported_domains": list(CLOUD_RESOURCE_DOMAINS),
        "network_discovery_supported": True,
    },
    "azure": {
        "display_name": "Microsoft Azure",
        "provider_type": "hyperscaler",
        "context_id_label": "subscription_id",
        "sdk_module": "azure.identity",
        "supported_domains": list(CLOUD_RESOURCE_DOMAINS),
        "network_discovery_supported": True,
    },
    "gcp": {
        "display_name": "Google Cloud Platform (GCP)",
        "provider_type": "hyperscaler",
        "context_id_label": "project_id",
        "sdk_module": "google.cloud.kms",
        "supported_domains": list(CLOUD_RESOURCE_DOMAINS),
        "network_discovery_supported": True,
    },
    "oci": {
        "display_name": "Oracle Cloud Infrastructure (OCI)",
        "provider_type": "hyperscaler",
        "context_id_label": "tenancy_ocid",
        "sdk_module": "oci",
        "supported_domains": list(CLOUD_RESOURCE_DOMAINS),
        "network_discovery_supported": True,
    },
    "alibaba": {
        "display_name": "Alibaba Cloud",
        "provider_type": "hyperscaler",
        "context_id_label": "account_id",
        "sdk_module": "aliyunsdkcore",
        "supported_domains": list(CLOUD_RESOURCE_DOMAINS),
        "network_discovery_supported": True,
    },
    "local_ksa": {
        "display_name": "Local KSA Sovereign / National Cloud",
        "provider_type": "local_ksa",
        "context_id_label": "tenant_id",
        "sdk_module": None,
        "supported_domains": list(CLOUD_RESOURCE_DOMAINS),
        "network_discovery_supported": True,
        "extensible_api_adapter": True,
    },
    "private_cloud": {
        "display_name": "Private Cloud (OpenStack / VMware / Nutanix)",
        "provider_type": "private_cloud",
        "context_id_label": "tenant_or_project_id",
        "sdk_module": None,
        "supported_domains": list(CLOUD_RESOURCE_DOMAINS),
        "network_discovery_supported": True,
        "extensible_api_adapter": True,
    },
    "custom": {
        "display_name": "Custom Cloud Provider",
        "provider_type": "custom",
        "context_id_label": "account_or_tenant_id",
        "sdk_module": None,
        "supported_domains": list(CLOUD_RESOURCE_DOMAINS),
        "network_discovery_supported": True,
        "extensible_api_adapter": True,
    },
}

_CUSTOM_API_ADAPTERS: dict[str, Callable[[dict[str, Any]], list[dict[str, Any]]]] = {}


def register_custom_cloud_provider(
    provider_id: str,
    *,
    display_name: str,
    provider_type: str = "custom",
    context_id_label: str = "tenant_id",
    supported_domains: list[str] | None = None,
    api_adapter: Callable[[dict[str, Any]], list[dict[str, Any]]] | None = None,
) -> None:
    """Register a custom, local KSA, or private cloud provider with an optional extensible read-only API adapter."""
    pid = provider_id.strip().lower()
    CLOUD_PROVIDER_CATALOG[pid] = {
        "display_name": display_name,
        "provider_type": provider_type,
        "context_id_label": context_id_label,
        "sdk_module": None,
        "supported_domains": list(supported_domains or CLOUD_RESOURCE_DOMAINS),
        "network_discovery_supported": True,
        "extensible_api_adapter": api_adapter is not None,
    }
    if api_adapter is not None:
        _CUSTOM_API_ADAPTERS[pid] = api_adapter


class CloudResourceCryptoRecord(BaseModel):
    model_config = ConfigDict(extra="ignore")

    provider: str
    provider_type: str
    account_or_tenancy_id: str
    region: str
    network_context: dict[str, Any] = Field(default_factory=dict)
    resource_type: str
    resource_id: str
    resource_name: str = ""
    encryption_enabled: bool | None = None
    observed_algorithm: str | None = None
    algorithm_status: str = "unknown_not_inferred_from_flag"  # observed | unknown_not_inferred_from_flag | not_applicable
    key_management_mode: str = "unknown"  # customer_managed_cmek | provider_managed | hsm_backed | unknown
    kms_key_ref: str | None = None
    rotation_metadata: dict[str, Any] = Field(default_factory=dict)
    limitations: list[str] = Field(default_factory=list)


def normalize_cloud_resource_crypto(
    raw: dict[str, Any],
    *,
    provider: str,
    account_or_tenancy_id: str,
    region: str,
) -> CloudResourceCryptoRecord:
    """Normalize a cloud resource record without EVER inferring algorithms from encryption_enabled flags."""
    pid = provider.strip().lower()
    spec = CLOUD_PROVIDER_CATALOG.get(pid, CLOUD_PROVIDER_CATALOG["custom"])
    enc_flag = raw.get("encryption_enabled")
    obs_alg = str(raw.get("algorithm") or raw.get("observed_algorithm") or "").strip() or None
    lims: list[str] = []

    if obs_alg:
        alg_status = "observed"
    elif enc_flag is True:
        alg_status = "unknown_not_inferred_from_flag"
        lims.append("Resource reports encryption_enabled=True without explicit algorithm metadata; algorithm is NOT inferred from boolean flag.")
    elif enc_flag is False:
        alg_status = "not_applicable"
    else:
        alg_status = "unknown_not_inferred_from_flag"

    km_mode = str(raw.get("key_management_mode") or "unknown")
    if km_mode == "unknown":
        if raw.get("customer_managed_key") or raw.get("cmek_key_id"):
            km_mode = "customer_managed_cmek"
        elif raw.get("provider_managed_key"):
            km_mode = "provider_managed"

    return CloudResourceCryptoRecord(
        provider=pid,
        provider_type=spec.get("provider_type", "custom"),
        account_or_tenancy_id=account_or_tenancy_id,
        region=region,
        network_context={
            "vpc_or_vcn": raw.get("vpc_id") or raw.get("vcn_id") or raw.get("vnet_id"),
            "subnet_id": raw.get("subnet_id"),
            "network_zone": raw.get("network_zone") or f"{pid}:{region}",
        },
        resource_type=str(raw.get("resource_type") or "unknown"),
        resource_id=str(raw.get("resource_id") or raw.get("id") or "unknown"),
        resource_name=str(raw.get("resource_name") or raw.get("name") or ""),
        encryption_enabled=enc_flag if isinstance(enc_flag, bool) else None,
        observed_algorithm=obs_alg,
        algorithm_status=alg_status,
        key_management_mode=km_mode,
        kms_key_ref=raw.get("kms_key_ref") or raw.get("cmek_key_id") or raw.get("kms_key_arn"),
        rotation_metadata=dict(raw.get("rotation_metadata") or {}),
        limitations=lims,
    )


def discover_cloud_provider(
    *,
    provider: str,
    account_or_tenancy_id: str,
    region: str,
    separately_authorized: bool = False,
    adapter_params: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Run read-only cloud provider discovery or report unavailable SDK/API capabilities honestly."""
    pid = provider.strip().lower()
    spec = CLOUD_PROVIDER_CATALOG.get(pid)
    if not spec:
        return {
            "provider": pid,
            "status": "unsupported_provider",
            "resources": [],
            "network_discovery_available": True,
            "unavailable_capabilities": [f"No registered API adapter for provider '{provider}'; use network discovery or register_custom_cloud_provider()."],
        }

    if not separately_authorized:
        return {
            "provider": pid,
            "status": "not_authorized",
            "resources": [],
            "network_discovery_available": bool(spec.get("network_discovery_supported", True)),
            "unavailable_capabilities": [f"Read-only API discovery for '{pid}' requires separate customer authorization."],
        }

    # Check extensible custom API adapter first
    if pid in _CUSTOM_API_ADAPTERS:
        raw_items = _CUSTOM_API_ADAPTERS[pid](adapter_params or {})
        normalized = [
            normalize_cloud_resource_crypto(item, provider=pid, account_or_tenancy_id=account_or_tenancy_id, region=region).model_dump()
            for item in raw_items
        ]
        return {
            "provider": pid,
            "provider_type": spec["provider_type"],
            "account_or_tenancy_id": account_or_tenancy_id,
            "region": region,
            "status": "collected",
            "resources": normalized,
            "network_discovery_available": True,
            "unavailable_capabilities": [],
        }

    # Check native SDK availability
    sdk_mod = spec.get("sdk_module")
    sdk_installed = False
    if sdk_mod:
        try:
            sdk_installed = importlib.util.find_spec(sdk_mod) is not None
        except (ModuleNotFoundError, ValueError):
            sdk_installed = False

    if not sdk_installed:
        return {
            "provider": pid,
            "provider_type": spec["provider_type"],
            "account_or_tenancy_id": account_or_tenancy_id,
            "region": region,
            "status": "sdk_or_adapter_unavailable",
            "resources": [],
            "network_discovery_available": bool(spec.get("network_discovery_supported", True)),
            "unavailable_capabilities": [
                f"Provider API SDK ({sdk_mod or 'custom API adapter'}) is not installed/registered in this scanner; "
                "network discovery remains available for reachable endpoints."
            ],
        }

    return {
        "provider": pid,
        "provider_type": spec["provider_type"],
        "account_or_tenancy_id": account_or_tenancy_id,
        "region": region,
        "status": "ready_for_readonly_api_collection",
        "resources": [],
        "network_discovery_available": True,
        "unavailable_capabilities": [],
    }
