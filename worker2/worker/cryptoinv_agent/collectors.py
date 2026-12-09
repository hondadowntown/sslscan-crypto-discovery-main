"""External tool collectors & safe subprocess runner facade."""

from __future__ import annotations

from .adapters import (
    run_cbomkit_theia_check,
    run_nmap_check,
    run_openssl_check,
    run_pqcscan_check,
    run_ssh_audit_check,
    run_sslscan_check,
    run_testssl_check,
)
from .artifact_inspector import (
    ArtifactCryptoFinding,
    ArtifactType,
    ArtifactUsageState,
    inspect_artifact_path,
)
from .cloud_adapters import (
    CLOUD_PROVIDER_CATALOG,
    CloudResourceCryptoRecord,
    discover_cloud_provider,
    normalize_cloud_resource_crypto,
    register_custom_cloud_provider,
)
from .db_adapters import (
    SUPPORTED_DB_ENGINES,
    DatabaseCryptoAssessment,
    assess_database_crypto,
    build_db_probe_plan,
)
from .infra_protocol_adapters import (
    SENSITIVE_INFRA_CATEGORIES,
    enforce_non_intrusive_and_window_policy,
    parse_rdp_crypto_metadata,
    parse_smb_crypto_metadata,
    parse_snmpv3_crypto_metadata,
    parse_vpn_ipsec_ike_metadata,
)
from .pki_kms_hsm import (
    CaHierarchyNode,
    KeyManagementEntityRecord,
    build_pki_kms_hsm_inventory,
)
from .pqc_discovery import (
    PqcDiscoveryRecord,
    PqcObservationState,
    build_pqc_discovery_record,
    classify_pqc_identifier,
)
from .protocol_matrix import (
    DEFAULT_PROTOCOL_COLLECTOR_MATRIX,
    get_protocol_matrix,
    grab_banner_safe,
    port_hint_protocol,
    verify_service_protocol,
)
from .readonly_adapters import (
    READONLY_ADAPTER_CATALOG,
    ReadOnlyAdapterResult,
    resolve_local_credential_ref,
    run_readonly_adapter,
    strip_secrets_for_saas,
)
from .runner import (
    COLLECTOR_QUALIFICATION_CATALOG,
    CommandResult,
    detect_external_tools,
    run_tool,
    select_collectors_for_target,
)

__all__ = [
    "ArtifactCryptoFinding",
    "ArtifactType",
    "ArtifactUsageState",
    "CLOUD_PROVIDER_CATALOG",
    "COLLECTOR_QUALIFICATION_CATALOG",
    "CaHierarchyNode",
    "CloudResourceCryptoRecord",
    "CommandResult",
    "DEFAULT_PROTOCOL_COLLECTOR_MATRIX",
    "DatabaseCryptoAssessment",
    "KeyManagementEntityRecord",
    "PqcDiscoveryRecord",
    "PqcObservationState",
    "READONLY_ADAPTER_CATALOG",
    "ReadOnlyAdapterResult",
    "SENSITIVE_INFRA_CATEGORIES",
    "SUPPORTED_DB_ENGINES",
    "assess_database_crypto",
    "build_db_probe_plan",
    "build_pqc_discovery_record",
    "classify_pqc_identifier",
    "detect_external_tools",
    "enforce_non_intrusive_and_window_policy",
    "get_protocol_matrix",
    "grab_banner_safe",
    "parse_rdp_crypto_metadata",
    "parse_smb_crypto_metadata",
    "parse_snmpv3_crypto_metadata",
    "parse_vpn_ipsec_ike_metadata",
    "port_hint_protocol",
    "run_cbomkit_theia_check",
    "run_nmap_check",
    "run_openssl_check",
    "run_pqcscan_check",
    "run_ssh_audit_check",
    "run_sslscan_check",
    "run_testssl_check",
    "run_tool",
    "select_collectors_for_target",
    "verify_service_protocol",
]
