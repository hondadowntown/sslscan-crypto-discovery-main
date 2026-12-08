# Zeno Quantum Clarity — Capability Validation Register

**Version:** 2.1.0  
**Last Updated:** 2026-12-08  
**Production Readiness Declared:** **NO** *(Automated unit, contract, security, reconciliation, and isolated-fixture acceptance suites passed; live staging MySQL 8.x migration validation, Docker-containerized 6th Scanner test execution, and live multi-scanner HTTPS E2E sign-off remain mandatory before declaring production readiness.)*

---

## 1. Seven Independent Discovery Engines (+ Shared Certificate Capability)

| Capability / Engine | Implementation Status | Integration Status | Test Results | Supporting Evidence | Limitations | Unresolved Defects |
| --- | --- | --- | --- | --- | --- | --- |
| **1. Infrastructure Discovery Engine** | Implemented | Integrated (`engines.py`, `engine.py`, `fingerprint.py`, `models.py`) | **PASS** (Isolated fixture) | `test_engine1_infrastructure_scope_ipv6_zones_and_profiling` | Nmap is NPSL-restricted (client-installed optional); MAC OUI requires L2 visibility. | None |
| **2. Network Cryptography Engine** | Implemented | Integrated (`protocol_matrix.py`, `parsers.py`, `adapters.py`, `db_adapters.py`, `infra_protocol_adapters.py`) | **PASS** (Isolated fixture) | `test_engine2_network_crypto_protocols_tls13_ssh_db_and_ot` | Native MSSQL TDS / Oracle TNS deep probes require optional client tools (`nmap`/DB clients). | None |
| **3. Post-Quantum (PQC) Discovery Engine** | Implemented | Integrated (`pqc_discovery.py`, `adapters.py`) | **PASS** (Isolated fixture) | `test_engine3_certificates_and_pqc_discovery` + `py_compile` | PQC negotiation testing depends on `pqcscan` or OpenSSL >= 3.5; absence reported as `unsupported`. | Test 6 (legacy/5-bucket check) awaiting Docker restart to execute in Py 3.12 |
| **4. Authenticated Read-Only Engine** | Implemented | Integrated (`readonly_adapters.py`, `engines.py`) | **PASS** (Isolated fixture) | `test_engines_4_5_6_7_readonly_cloud_software_and_pki_kms_hsm` | Requires customer-provisioned least-privilege credentials via local `env:`/`file:` refs; remote WinRM/SSH executors depend on target OS access. | Live remote WinRM/SSH integration not executed in this workspace |
| **5. Cloud & Custom-Cloud Engine** | Implemented | Integrated (`cloud_adapters.py`, `engines.py`) | **PASS** (Isolated fixture) | `test_engines_4_5_6_7_readonly_cloud_software_and_pki_kms_hsm` | Cloud SDKs (`boto3`, `azure-identity`, `google-cloud-kms`, `oci`, `aliyunsdkcore`) are optional runtime deps; missing SDKs reported explicitly. | Live hyperscaler account read-only integration not executed |
| **6. Software & Artifact Engine** | Implemented | Integrated (`artifact_inspector.py`, `adapters.py`) | **PASS** (Isolated fixture) | `test_engines_4_5_6_7_readonly_cloud_software_and_pki_kms_hsm` | Deep binary/container layer unpacking requires optional `cbomkit-theia`; offline inspector extracts metadata without source export. | None |
| **7. Key Management (PKI/KMS/HSM) Engine** | Implemented | Integrated (`pki_kms_hsm.py`, `engines.py`) | **PASS** (Isolated fixture) | `test_engines_4_5_6_7_readonly_cloud_software_and_pki_kms_hsm` | Live PKCS#11 HSM slot querying requires customer HSM client library (`pkcs11-tool`). | None |
| **Shared Capability: X.509 Certificate Processing** | Implemented | Integrated (`certificates.py`, `cbom.py`, `engines.py`) | **PASS** (OpenSSL byte-for-byte DER & SPKI match) | `test_engine3_certificates_and_pqc_discovery` (`der_match=True`, `spki_match=True`) | Provisional IDs (`PROV-CERT-*`) emitted whenever raw DER/PEM bytes are unavailable. | None |

---

## 2. Protocol-Aware Collector Matrix (23 Protocols)

| Protocol Group | Protocols Covered | Implementation Status | Integration Status | Test Results | Limitations |
| --- | --- | --- | --- | --- | --- |
| **Direct TLS & HTTPS** | `https`, `direct_tls` | Implemented | Integrated (`protocol_matrix.py`, `engine.py`) | **PASS** | Verified via TLS handshake/Nmap; unverified ports blocked from blind TLS. |
| **Plaintext HTTP** | `http` | Implemented | Integrated | **PASS** | Generic TLS explicitly disallowed (`generic_tls_allowed=False`). |
| **STARTTLS Upgrades** | `smtp_starttls`, `imap`, `pop3`, `ftp_ftps`, `ldap_ldaps` | Implemented | Integrated | **PASS** | Uses protocol-specific `starttls_flag` (`smtp`, `imap`, `pop3`, `ftp`, `ldap`). |
| **SSH** | `ssh` | Implemented | Integrated (`adapters.py`, `engine.py`) | **PASS** | Pre-auth only; never attempts user authentication or user-key inference. |
| **Databases** | `mysql_mariadb`, `postgresql`, `mssql`, `oracle`, `mongodb`, `redis` | Implemented | Integrated (`db_adapters.py`, `protocol_matrix.py`) | **PASS** | Failed generic TLS never marks DB unencrypted; TDE/at-rest requires separate read-only auth. |
| **Enterprise Infra & VPN** | `smb`, `rdp`, `snmp`, `ipsec_ike`, `openvpn` | Implemented | Integrated (`infra_protocol_adapters.py`) | **PASS** | UDP/IKE/SNMPv3 deep probes depend on optional `nmap`/`ike-scan` or authorized config. |
| **Messaging / Brokers** | `kafka`, `amqp`, `mqtt` | Implemented | Integrated (`protocol_matrix.py`) | **PASS** | Direct TLS optional; verified before TLS collectors execute. |

---

## 3. Scanning Profiles (13 Profiles)

| Profile | Implementation Status | Integration Status | Authorization / Safety Gate | Test Results |
| --- | --- | --- | --- | --- |
| `discover`, `tls`, `ssh`, `standard`, `full` | Implemented | Integrated (`models.py`, `profiles.py`) | Standard job authorization + scope limits | **PASS** |
| `conservative_ot` | Implemented | Integrated (`profiles.py`, `infra_protocol_adapters.py`) | Mandatory for `ot`, `cctv`, `iot`, `hsm`; requires approved window (`<= 1 req/s`, `concurrency=1`) | **PASS** |
| `network_cryptography`, `pqc` | Implemented | Integrated (`models.py`, `profiles.py`, `engines.py`) | Standard authorization + toolchain qualification | `py_compile` PASS (Docker exec pending) |
| `authenticated`, `cloud`, `software`, `key_management`, `comprehensive` | Implemented | Integrated (`models.py`, `profiles.py`, `engines.py`) | Explicit separate per-engine read-only authorization | `py_compile` PASS (Docker exec pending) |

---

## 4. Authenticated Read-Only Adapters (11 Domains)

| Domains | Implementation Status | Integration Status | Test Results | Limitations |
| --- | --- | --- | --- | --- |
| `windows`, `linux`, `databases`, `network_devices`, `storage`, `backups`, `virtualization`, `kubernetes`, `pki`, `kms`, `hsm` | Implemented (`readonly_adapters.py`) | Integrated in `engines.py` & `collectors.py` | **PASS** (Authorization gate, local `env:`/`file:` credential ref resolution, 3-field secret stripping verified) | Live target host/appliance connectors require customer network credentials & approved read-only roles. |

---

## 5. Cloud & Custom Cloud Providers (8 Built-In + Extensible Custom)

| Providers | Implementation Status | Integration Status | Test Results | Limitations |
| --- | --- | --- | --- | --- |
| `aws`, `azure`, `gcp`, `oci`, `alibaba`, `local_ksa`, `private_cloud`, `custom` | Implemented (`cloud_adapters.py`) | Integrated in `engines.py` & `collectors.py` | **PASS** (Zero algorithm inference from `encryption_enabled=True`, custom Local KSA API adapter registration, unavailable SDK disclosure) | Native hyperscaler SDKs are optional runtime dependencies; absent SDKs report `sdk_or_adapter_unavailable` while keeping network discovery available. |

---

## 6. Software & Artifact Discovery Capabilities (10 Types, 6 Usage States)

| Artifact Types | Usage States | Implementation Status | Test Results | Limitations |
| --- | --- | --- | --- | --- |
| `library`, `dependency`, `source`, `package`, `executable`, `container_image`, `configuration`, `certificate_file`, `sbom`, `cbom` | `installed`, `supported`, `referenced`, `configured`, `runtime_observed`, `unverified` | Implemented (`artifact_inspector.py`) | **PASS** (Separate auth gate, raw source & private key withholding, CBOM/source metadata extraction) | Full binary/image unpacking requires optional `cbomkit-theia`. |

---

## 7. SaaS UI Views (43 Views Across 7 Navigation Groups)

| Navigation Group | Views Included | Implementation Status | Build Verification |
| --- | --- | --- | --- |
| **1. Overview (4)** | Executive Dashboard, Quantum Readiness Dashboard, Assessment Coverage Dashboard, User Guide | Implemented | `vite build` **0 errors** (53 modules) |
| **2. Asset Management (6)** | Applications, Environments, Infrastructure Inventory (11-tab Asset 360°), Services & Protocols, Cloud Resources, Software Inventory | Implemented | `vite build` **0 errors** |
| **3. Discovery Management (6)** | Create Assessment (9-step wizard), Scan Jobs, Scanner Fleet, Collection Setup, Scan History (20-tab Results Workspace), Scan Comparison | Implemented | `vite build` **0 errors** |
| **4. Cryptographic Inventory (6)** | Cryptographic Asset Register (23 attrs, 5 views), Algorithm Inventory, Certificate Inventory, Cryptographic Keys, Dependencies (Blast-Radius Graph), CBOM (CycloneDX 1.7) | Implemented | `vite build` **0 errors** |
| **5. Quantum Readiness (6)** | Quantum Vulnerabilities, PQC Discovery, HNDL, Crypto-Agility, Vendor PQC Readiness, Readiness Assessment | Implemented | `vite build` **0 errors** |
| **6. Governance & Migration (5)** | Compliance, Risk Register, Migration Roadmap, Remediation (Kanban/Table), Reports & Exports | Implemented | `vite build` **0 errors** |
| **7. Administration (10)** | Rules, Baselines, Organizations, Users, Roles & Permissions, Notifications, API Integrations, Subscription/Usage, Audit Logs, Settings (Residency & Signed Backups) | Implemented | `vite build` **0 errors** |

---

## 8. Enterprise Reports (18 Reports) & Exports (6 Formats)

| Report Suite | Formats | Implementation Status | Test Results | Supporting Evidence |
| --- | --- | --- | --- | --- |
| All 18 reports (`executive_readiness`, `technical_discovery`, `infrastructure_inventory`, `service_inventory`, `crypto_inventory`, `algorithm_inventory`, `certificate_inventory`, `cbom`, `pqc_discovery`, `quantum_exposure`, `hndl`, `crypto_agility`, `vendor_readiness`, `compliance`, `migration_roadmap`, `coverage`, `warnings`, `historical_comparison`) | `PDF (.pdf)`, `Excel (.xlsx)`, `CSV (.csv)`, `JSON (.json)`, `CycloneDX 1.7`, `CycloneDX 1.6` | Implemented (`reportingEngine.js`, `EnterpriseReportsAndExportsView.jsx`) | **PASS** (`Section 27` test: 18/18 reports count-reconciled, `%PDF-1.4` & `PK\x03\x04` `.xlsx` headers verified, provenance tagged) | `backend/tests/sections24_29_e2e.test.js` (`20/20 passed`) |

---

## 9. Shared Contract, Security, Distributed Execution & Unresolved Defects

| Control / Capability | Implementation Status | Test Results | Unresolved Defects / Remaining Validation |
| --- | --- | --- | --- |
| **Zero SaaS Direct Infrastructure Scanning** | Implemented & Audited | **PASS** (`Section 1` & `Section 29` static AST/regex tests) | None |
| **Shared Versioned API Contract (`v2.0.0`)** | Implemented (`contracts/scanner-saas-contract.v2.json` + `backend/src/contracts/` + embedded fallback) | **PASS** (`Section 26` test + live cPanel heartbeat verified) | None |
| **One-Time Enrollment -> Short-Lived Machine Token Exchange** | Implemented (`POST /api/worker/token/exchange`, `saas_protocol.py`) | `node --check` + `py_compile` PASS | Docker Py 3.12 execution of test 6 + live MySQL token expiry test pending |
| **Separate 4 Statuses + Incremental Chunk Ingestion + Post-Lease Delivery** | Implemented (`scans.{execution,delivery,ingestion,assessment}_status`, `POST /api/worker/results/chunk`) | `node --check` + `py_compile` PASS | Live MySQL staging E2E chunk replay test pending |
| **Scheduled Reassessments (`scheduled_reassessments`)** | Implemented (`GET/POST/DELETE /api/enterprise/schedules`) | `node --check` + `npm test` PASS | Background cron trigger daemon for auto-firing due schedules in SaaS is not yet scheduled as a separate worker loop |
| **CIDR Dispatch Gate Precision** | Implemented (`securityGuard.js`) | **PASS** (`Section 25` test) | Currently uses `/24` IPv4 prefix matching; arbitrary non-`/24` & IPv6 CIDR masks require bitwise mask matching |
| **Docker Desktop Host Daemon** | Operational Environment | Stopped after host restart (`2026-12-08`) | Start Docker Desktop to execute test 6 and rebuild `sslscan-worker` image with latest modules |
