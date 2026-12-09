"""Protocol-Aware Database Cryptographic Discovery Adapters (Prompt 8).

Supports MySQL, MariaDB, SQL Server (MSSQL), Oracle, PostgreSQL, MongoDB, and
qualified custom DB adapters. Strictly separates:
  1. TLS capability
  2. Negotiated network encryption
  3. Server certificates
  4. Native protocol encryption (e.g. Oracle NNE, MSSQL TDS encryption)
  5. Transparent Data Encryption (TDE)
  6. Tablespace / column / client-side field-level encryption
  7. Key management (wallet, keyring, EKM, KMS/HSM)

Guardrails:
- A failed generic TLS handshake is NEVER evidence of no encryption.
- At-rest encryption (TDE, tablespace/column, key management) is ONLY assessed
  when separately authorized read-only configuration access is granted.
"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field


SUPPORTED_DB_ENGINES: dict[str, dict[str, Any]] = {
    "mysql": {
        "default_port": 3306,
        "wire_mode": "starttls_mysql",
        "starttls_flag": "mysql",
        "supports_native_encryption": False,
        "at_rest_readonly_queries": [
            "SHOW VARIABLES LIKE 'default_table_encryption'",
            "SELECT PLUGIN_NAME, PLUGIN_STATUS FROM INFORMATION_SCHEMA.PLUGINS WHERE PLUGIN_NAME LIKE 'keyring%'",
        ],
    },
    "mariadb": {
        "default_port": 3306,
        "wire_mode": "starttls_mysql",
        "starttls_flag": "mysql",
        "supports_native_encryption": False,
        "at_rest_readonly_queries": [
            "SHOW VARIABLES LIKE 'innodb_encrypt%'",
            "SHOW VARIABLES LIKE 'file_key_management%'",
        ],
    },
    "postgresql": {
        "default_port": 5432,
        "wire_mode": "starttls_postgres",
        "starttls_flag": "postgres",
        "supports_native_encryption": True,  # GSSAPI encryption
        "at_rest_readonly_queries": [
            "SHOW ssl",
            "SHOW ssl_ciphers",
            "SHOW ssl_min_protocol_version",
        ],
    },
    "mssql": {
        "default_port": 1433,
        "wire_mode": "tds_prelogin_tls",
        "starttls_flag": None,
        "supports_native_encryption": True,  # TDS Pre-Login TLS / Always Encrypted
        "at_rest_readonly_queries": [
            "SELECT db_name(database_id), encryption_state, key_algorithm, key_length FROM sys.dm_database_encryption_keys",
            "SELECT name, algorithm_desc FROM sys.column_master_keys",
        ],
    },
    "oracle": {
        "default_port": 1521,
        "wire_mode": "tns_or_tcps",
        "starttls_flag": None,
        "supports_native_encryption": True,  # Oracle Native Network Encryption (NNE)
        "at_rest_readonly_queries": [
            "SELECT tablespace_name, encrypted FROM dba_tablespaces",
            "SELECT wrl_type, status, wallet_type FROM v$encryption_wallet",
        ],
    },
    "mongodb": {
        "default_port": 27017,
        "wire_mode": "direct_tls_optional",
        "starttls_flag": None,
        "supports_native_encryption": False,
        "at_rest_readonly_queries": [
            "db.adminCommand({ getParameter: 1, enableEncryption: 1 })",
        ],
    },
}


class DatabaseCryptoAssessment(BaseModel):
    model_config = ConfigDict(extra="ignore")

    engine: str
    host: str
    port: int
    wire_mode: str
    # 7 strictly separated cryptographic layers
    tls_capability: str = "unknown"  # supported | required | optional | unknown | not_assessed
    negotiated_network_encryption: dict[str, Any] = Field(default_factory=dict)
    certificates: list[dict[str, Any]] = Field(default_factory=list)
    native_encryption: dict[str, Any] = Field(default_factory=lambda: {"status": "unverified"})
    tde: dict[str, Any] = Field(default_factory=lambda: {"status": "not_assessed_requires_authorized_readonly_access"})
    tablespace_column_encryption: dict[str, Any] = Field(default_factory=lambda: {"status": "not_assessed_requires_authorized_readonly_access"})
    key_management: dict[str, Any] = Field(default_factory=lambda: {"status": "not_assessed_requires_authorized_readonly_access"})
    authorized_readonly_config_access: bool = False
    limitations: list[str] = Field(default_factory=list)


def build_db_probe_plan(engine: str, host: str, port: int | None = None) -> dict[str, Any]:
    """Return protocol-aware probe plan for a database engine (never blind raw TLS on TNS/TDS)."""
    eng = engine.strip().lower()
    spec = SUPPORTED_DB_ENGINES.get(eng)
    if not spec:
        return {
            "engine": eng,
            "supported": False,
            "wire_mode": "custom_or_unknown",
            "network_probes": [],
            "limitations": [f"No qualified protocol-aware database adapter for '{engine}'."],
        }
    p = int(port or spec["default_port"])
    probes: list[dict[str, Any]] = []
    if spec["starttls_flag"]:
        probes.append({"tool": "sslscan", "args": [f"--starttls-{spec['starttls_flag']}", f"{host}:{p}"]})
        probes.append({"tool": "openssl", "args": ["s_client", "-starttls", spec["starttls_flag"], "-connect", f"{host}:{p}"]})
    elif spec["wire_mode"] == "tds_prelogin_tls":
        probes.append({"tool": "nmap", "args": ["-Pn", "-sT", "-p", str(p), "--script", "ms-sql-info,ssl-cert", host]})
    elif spec["wire_mode"] == "tns_or_tcps":
        probes.append({"tool": "nmap", "args": ["-Pn", "-sT", "-p", str(p), "--script", "oracle-tns-version", host]})
    elif spec["wire_mode"] == "direct_tls_optional":
        probes.append({"tool": "openssl", "args": ["s_client", "-connect", f"{host}:{p}", "-brief"]})
        probes.append({"tool": "nmap", "args": ["-Pn", "-sT", "-p", str(p), "--script", "mongodb-info", host]})
    return {
        "engine": eng,
        "supported": True,
        "port": p,
        "wire_mode": spec["wire_mode"],
        "network_probes": probes,
        "readonly_at_rest_queries": list(spec["at_rest_readonly_queries"]),
    }


def assess_database_crypto(
    *,
    engine: str,
    host: str,
    port: int,
    generic_tls_failed: bool = False,
    protocol_probe_result: dict[str, Any] | None = None,
    authorized_readonly_config_access: bool = False,
    readonly_config_evidence: dict[str, Any] | None = None,
) -> DatabaseCryptoAssessment:
    """Build a 7-layer DatabaseCryptoAssessment with strict evidence & authorization guardrails."""
    eng = engine.strip().lower()
    spec = SUPPORTED_DB_ENGINES.get(eng, {"wire_mode": "custom_or_unknown", "supports_native_encryption": False})
    probe = protocol_probe_result or {}
    cfg = readonly_config_evidence or {}
    limitations: list[str] = []

    tls_cap = "unknown"
    neg_net: dict[str, Any] = {}
    certs: list[dict[str, Any]] = list(probe.get("certificates") or [])
    native_enc: dict[str, Any] = {"status": "unverified", "supported_by_engine": bool(spec.get("supports_native_encryption"))}

    # Guardrail 1: Failed generic TLS handshake is NEVER evidence of no encryption!
    if generic_tls_failed and not probe.get("negotiated_cipher"):
        tls_cap = "unknown"
        limitations.append(
            "Generic TLS handshake failed; this is NOT evidence of unencrypted database traffic. "
            f"Database engine '{eng}' requires protocol-aware ({spec['wire_mode']}) verification."
        )
    elif probe.get("negotiated_cipher") or probe.get("tls_version"):
        tls_cap = "supported"
        neg_net = {
            "verified": True,
            "tls_version": probe.get("tls_version"),
            "cipher_suite": probe.get("negotiated_cipher"),
            "kex_group": probe.get("kex_group"),
        }
    elif probe.get("tls_capability"):
        tls_cap = str(probe["tls_capability"])

    if probe.get("native_encryption"):
        native_enc = {**native_enc, **probe["native_encryption"]}

    # Guardrail 2: At-rest encryption verified ONLY via separately authorized read-only config access!
    if authorized_readonly_config_access and cfg:
        tde = cfg.get("tde") or {"status": "observed_not_enabled"}
        ts_col = cfg.get("tablespace_column_encryption") or {"status": "observed_not_configured"}
        kms = cfg.get("key_management") or {"status": "observed_not_configured"}
    else:
        tde = {"status": "not_assessed_requires_authorized_readonly_access"}
        ts_col = {"status": "not_assessed_requires_authorized_readonly_access"}
        kms = {"status": "not_assessed_requires_authorized_readonly_access"}
        limitations.append(
            "At-rest encryption (TDE, tablespace/column encryption, key management) was NOT assessed; "
            "requires separately authorized read-only database configuration access."
        )

    return DatabaseCryptoAssessment(
        engine=eng,
        host=host,
        port=port,
        wire_mode=spec["wire_mode"],
        tls_capability=tls_cap,
        negotiated_network_encryption=neg_net,
        certificates=certs,
        native_encryption=native_enc,
        tde=tde,
        tablespace_column_encryption=ts_col,
        key_management=kms,
        authorized_readonly_config_access=authorized_readonly_config_access,
        limitations=limitations,
    )
