"""Separately Authorized, Least-Privilege, Read-Only Deep Configuration Adapters (Prompt 12).

Covers all 11 enterprise domains:
  windows, linux, databases, network_devices, storage, backups,
  virtualization, kubernetes, pki, kms, hsm.

Security & Governance Guardrails:
- Requires explicit separate authorization (`separately_authorized=True`) and least-privilege read-only scope.
- Resolves approved credential references (`env:`, `file:`) strictly locally in memory; NEVER transmits
  customer credentials, passwords, private/secret keys, or recovery keys to SaaS.
- Explicitly reports permission and coverage limitations.
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

FORBIDDEN_SECRET_KEYS: frozenset[str] = frozenset({
    "password",
    "passwd",
    "secret",
    "secret_key",
    "private_key",
    "private_key_pem",
    "recovery_key",
    "bitlocker_recovery_key",
    "luks_passphrase",
    "master_key",
    "raw_key_material",
    "credential",
    "credentials",
    "access_token",
    "api_key",
    "client_secret",
    "preshared_key",
})

PRIVATE_KEY_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----", re.I)

READONLY_ADAPTER_CATALOG: dict[str, dict[str, Any]] = {
    "windows": {
        "least_privilege_role": "Read-Only WMI/WinRM & Certificate Store Reader",
        "collects": ["disk_volume_encryption_bitlocker", "os_crypto_policies_schannel", "crypto_providers_cng", "internal_cert_store_metadata", "os_version"],
        "readonly_commands": ["Get-BitLockerVolume (metadata only)", "Get-ItemProperty HKLM:\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL", "Get-ChildItem Cert:\\LocalMachine\\My (public metadata only)"],
    },
    "linux": {
        "least_privilege_role": "Read-Only SSH / Local Audit User (no root write)",
        "collects": ["disk_volume_encryption_luks", "os_crypto_policies", "crypto_libraries_openssl_gnutls_nss", "internal_cert_store_metadata", "os_kernel_version"],
        "readonly_commands": ["update-crypto-policies --show", "lsblk -o NAME,FSTYPE,TYPE", "openssl version -a"],
    },
    "databases": {
        "least_privilege_role": "Read-Only Metadata / Catalog Viewer",
        "collects": ["database_tde", "tablespace_column_encryption", "tls_config", "key_management_metadata", "engine_version"],
        "readonly_commands": ["read-only catalog views (e.g. sys.dm_database_encryption_keys, dba_tablespaces)"],
    },
    "network_devices": {
        "least_privilege_role": "Read-Only Show/Monitor Privilege Level",
        "collects": ["tls_ssh_mgmt_config", "ike_ipsec_policies", "snmpv3_config", "internal_certs_metadata", "firmware_version"],
        "readonly_commands": ["show version", "show crypto isakmp policy", "show ip ssh"],
    },
    "storage": {
        "least_privilege_role": "Read-Only Storage Auditor",
        "collects": ["volume_lun_encryption", "kmip_key_manager_metadata", "algorithm_configuration", "firmware_version"],
        "readonly_commands": ["read-only storage REST/CLI encryption metadata query"],
    },
    "backups": {
        "least_privilege_role": "Read-Only Backup Auditor",
        "collects": ["backup_encryption_algorithm", "kms_key_reference_metadata", "immutability_status", "software_version"],
        "readonly_commands": ["read-only backup policy metadata query (never exports recovery keys)"],
    },
    "virtualization": {
        "least_privilege_role": "Read-Only Hypervisor / vCenter Auditor",
        "collects": ["vm_disk_encryption", "vtpm_status", "kms_cluster_metadata", "hypervisor_version"],
        "readonly_commands": ["read-only vSphere/Hyper-V/KVM encryption policy query"],
    },
    "kubernetes": {
        "least_privilege_role": "ClusterRole read-only metadata (get/list ingresses, cert-manager; NO raw secret data export)",
        "collects": ["etcd_encryption_provider_config_metadata", "ingress_tls_metadata", "cert_manager_certificates", "k8s_version"],
        "readonly_commands": ["kubectl version", "read-only API metadata queries (secret payloads strictly excluded)"],
    },
    "pki": {
        "least_privilege_role": "Read-Only CA Auditor",
        "collects": ["ca_hierarchy_metadata", "certificate_templates", "signing_algorithms", "crl_ocsp_endpoints", "pki_software_version"],
        "readonly_commands": ["read-only CA configuration & template metadata query"],
    },
    "kms": {
        "least_privilege_role": "Read-Only KMS Key Metadata Reader (ListKeys/DescribeKey only; NO Decrypt/Export)",
        "collects": ["key_metadata", "key_algorithms_specs", "rotation_policy", "hsm_backing_status"],
        "readonly_commands": ["ListKeys / DescribeKey metadata only"],
    },
    "hsm": {
        "least_privilege_role": "Read-Only HSM Partition/Slot Metadata Auditor (NO key export)",
        "collects": ["partition_slot_metadata", "supported_mechanisms", "fips_level", "firmware_version"],
        "readonly_commands": ["pkcs11-tool --list-slots --list-mechanisms (read-only)"],
    },
}


def resolve_local_credential_ref(cred_ref: str | None) -> dict[str, Any]:
    """Resolve an approved local credential reference in memory WITHOUT returning the raw secret in audit/outbound dicts."""
    if not cred_ref or not str(cred_ref).strip():
        return {"resolved": False, "scheme": "none", "reason": "No credential reference supplied."}
    ref = str(cred_ref).strip()
    if ref.startswith("env:"):
        var_name = ref[4:].strip()
        if not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", var_name):
            return {"resolved": False, "scheme": "env", "reason": "Invalid environment variable name."}
        val = os.environ.get(var_name)
        return {
            "resolved": bool(val),
            "scheme": "env",
            "reference_id": f"env:{var_name}",
            "exportable_to_saas": False,
            "reason": "Resolved locally from environment." if val else f"Environment variable '{var_name}' is not set.",
        }
    if ref.startswith("file:"):
        fpath = Path(ref[5:].strip())
        exists = fpath.exists() and fpath.is_file()
        return {
            "resolved": exists,
            "scheme": "file",
            "reference_id": f"file:{fpath.name}",
            "exportable_to_saas": False,
            "reason": "Resolved locally from secret file." if exists else "Local secret file not found.",
        }
    return {"resolved": False, "scheme": "unsupported", "reason": "Only approved local 'env:' and 'file:' credential references are permitted."}


def strip_secrets_for_saas(data: Any) -> tuple[Any, int]:
    """Recursively remove any customer credentials, private keys, passwords, or recovery keys before SaaS transmission."""
    removed = 0
    if isinstance(data, dict):
        clean: dict[str, Any] = {}
        for k, v in data.items():
            if str(k).lower() in FORBIDDEN_SECRET_KEYS:
                removed += 1
                continue
            val_clean, sub_rem = strip_secrets_for_saas(v)
            removed += sub_rem
            clean[k] = val_clean
        return clean, removed
    if isinstance(data, list):
        out = []
        for item in data:
            c, r = strip_secrets_for_saas(item)
            removed += r
            out.append(c)
        return out, removed
    if isinstance(data, str) and PRIVATE_KEY_RE.search(data):
        return "[REDACTED_PRIVATE_KEY_PROHIBITED]", 1
    return data, 0


class ReadOnlyAdapterResult(BaseModel):
    model_config = ConfigDict(extra="ignore")

    domain: str
    target: str
    status: str  # collected | partial | not_authorized | unsupported_domain | credential_unavailable
    read_only_enforced: bool = True
    least_privilege_role: str = ""
    credential_ref_status: dict[str, Any] = Field(default_factory=dict)
    collected_metadata: dict[str, Any] = Field(default_factory=dict)
    secrets_stripped_count: int = 0
    permission_limitations: list[str] = Field(default_factory=list)
    coverage_limitations: list[str] = Field(default_factory=list)


def run_readonly_adapter(
    *,
    domain: str,
    target: str,
    separately_authorized: bool = False,
    read_only_confirmed: bool = True,
    credential_ref: str | None = None,
    observed_config_metadata: dict[str, Any] | None = None,
    permission_limitations: list[str] | None = None,
    coverage_limitations: list[str] | None = None,
) -> ReadOnlyAdapterResult:
    """Execute or normalize a least-privilege, read-only adapter result with strict authorization & secret stripping."""
    dom = domain.strip().lower()
    spec = READONLY_ADAPTER_CATALOG.get(dom)
    if not spec:
        return ReadOnlyAdapterResult(
            domain=dom,
            target=target,
            status="unsupported_domain",
            coverage_limitations=[f"No qualified read-only adapter for domain '{domain}'."],
        )

    if not separately_authorized or not read_only_confirmed:
        return ReadOnlyAdapterResult(
            domain=dom,
            target=target,
            status="not_authorized",
            least_privilege_role=spec["least_privilege_role"],
            permission_limitations=[
                f"Domain '{dom}' requires explicit separate authorization and confirmed least-privilege read-only access."
            ],
            coverage_limitations=[f"Skipped collection of {', '.join(spec['collects'])}."],
        )

    cred_status = resolve_local_credential_ref(credential_ref) if credential_ref else {"resolved": True, "scheme": "local_agent_context", "exportable_to_saas": False}
    if credential_ref and not cred_status["resolved"]:
        return ReadOnlyAdapterResult(
            domain=dom,
            target=target,
            status="credential_unavailable",
            least_privilege_role=spec["least_privilege_role"],
            credential_ref_status=cred_status,
            permission_limitations=[cred_status["reason"]],
            coverage_limitations=[f"Could not collect {', '.join(spec['collects'])} without valid local credential reference."],
        )

    sanitized_meta, stripped_cnt = strip_secrets_for_saas(observed_config_metadata or {})
    perm_lims = list(permission_limitations or [])
    cov_lims = list(coverage_limitations or [])
    if stripped_cnt > 0:
        perm_lims.append(f"Stripped {stripped_cnt} prohibited secret/credential/recovery-key field(s) locally before SaaS export.")

    status = "partial" if (perm_lims or cov_lims) else "collected"
    return ReadOnlyAdapterResult(
        domain=dom,
        target=target,
        status=status,
        read_only_enforced=True,
        least_privilege_role=spec["least_privilege_role"],
        credential_ref_status=cred_status,
        collected_metadata=sanitized_meta if isinstance(sanitized_meta, dict) else {},
        secrets_stripped_count=stripped_cnt,
        permission_limitations=perm_lims,
        coverage_limitations=cov_lims,
    )
