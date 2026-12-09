# Changelog — cryptoinv-agent

## [2.1.0] — 2026-12-04 (Audit Remediation for Scan `b1b80b4200b6`)

### Group A — CycloneDX 1.7 CBOM Structure Fixes
- **A1 (Per-endpoint services & locations):** Added CycloneDX `services` entries per `address:port` endpoint with hostname/DNS kept separate from certificate CN, full `dependencies` linking services → protocols/certificates/algorithms, `scope.network_id` custom property, and eliminated CIDR strings from `evidence.occurrences[].location`.
- **A2 (Certificate deduplication & shared_certificate):** Filtered `sslscan` bare-CN `type="short"` duplicates, keyed every distinct certificate by DER SHA-256 (deterministic canonical fallback when raw DER is absent in historical fixtures) with `bom-ref = cert:sha256:<16-hex>` and component `hashes`. Shared certificates (such as the Netgear certificate on `.2`, `.23`, `.36`, `.40`, `.45`) now emit 1 component with 5 occurrences plus a `shared_certificate` observation.
- **A3 (Certificate public key & signature algorithm):** Emitted certificate signature algorithms as `algorithm` components (`signatureAlgorithmRef`) and subject public keys as `related-crypto-material` (`type: "public-key"`, `size` derived solely from the certificate public key, `subjectPublicKeyRef`).
- **A4 (Protocol & cipher-suite modelling):** Modelled each endpoint-protocol-version as an `assetType: "protocol"` component with CycloneDX 1.7 `cipherSuites` (IANA names, 2-byte hex identifiers, and `algorithms` refs to deduplicated primitive `algorithm` components). Removed protocol version suffixes from all algorithm names.
- **A5 (Accurate primitives & cipher-suite mapping table):** Added `cryptoinv_agent/cipher_suites.py` with tested OpenSSL/IANA mappings: RC4 as `stream-cipher`, AES-CCM8 with separate `key_size` (128/256) and `tag_length` (64), DES (56-bit), 3DES (112-bit effective per NIST SP 800-57), IDEA (128-bit), ChaCha20-Poly1305 (256-bit), MD5/SHA-1 as `hash`, and `unmapped_cipher_suite` diagnostics instead of guessed fields.
- **A6 (Accepted vs tested-not-supported groups):** Emitted key-agreement groups as CBOM components only when accepted/offered; recorded `tested_not_supported` groups in `coverage.json` and marked every component with `evidence.kind` (`negotiated`, `offered_by_server`, `present_in_certificate`).
- **A7 (ISO 8601 UTC certificate dates):** Converted raw OpenSSL ASN.1 date strings to ISO 8601 UTC (`YYYY-MM-DDTHH:MM:SSZ`) without altering source timestamps.
- **A8 (Unified UTC timestamps & 1.6 export fix):** Shared a single timezone-aware UTC timestamp across CBOM `metadata.timestamp`, `manifest.json`, `coverage.json`, and the generated text report. Fixed `backend/src/routes/api.js` so `?version=1.6` no longer returns a `1.7` CBOM byte-identically.
- **A9 (Complete metadata):** Added `metadata.component` (scanned scope), all underlying scanner tools/versions in `metadata.tools.components`, and `metadata.properties` (`scan.job_id`, `scanner.id`, `scope.network_id`, `scope.authorisation_ref`, `scan.profile`, `cbom.schema_version`).

### Group B — Report Reconciliation, Findings & Coverage
- **B1 (Single canonical findings list):** Generated one `findings` list in `cryptoinv_agent/findings.py`; header, summary, and detail counts all read directly from it.
- **B2 (Versioned findings ruleset):** Added `cryptoinv_agent/rules/findings_rules.yaml` (`v1.0.0`) with separated categories (`classical_weakness`, `certificate_hygiene`, `quantum_vulnerability`, `service_posture`) covering RSA < 2048, MD5/SHA-1 signatures, SSLv3/TLS 1.0/1.1, weak ciphers, expired certs, epoch-default validity, self-signed certs, shared certs, and no-TLS services.
- **B3 (Expired vs invalid_validity_period):** Evaluated every certificate against scan time, classifying pre-1990/epoch-default dates as `invalid_validity_period` and past valid dates as `expired` (catching `.98`, `.100`, `.105`, `.108`, `.122`).
- **B4 (Eliminated overclaims):** Replaced "Unencrypted database / SMB" with `not_assessed: TLS probe unsupported for this protocol` (for `192.168.2.15`) and "Encryption in transit disabled" with `no_tls_observed on scanned ports` plus the exact scanned port list (for `.102`, `.112`, `.113`).
- **B5 (Port coverage):** Recorded per-host `ports_scanned`, `open_ports`, `closed_ports`, `filtered_ports`, and `probe_method` in `coverage.json` and the generated report.
- **B6 (Honest PQC wording):** Removed `0/20 PQC-ready` ratios; reported probe tool capability explicitly (`not_assessed` if hybrid PQC tool was not executed) and marked non-TLS hosts `not_applicable`.
- **B7 (Separated queue vs execution duration):** Recorded `created_at`, `queued_at`, `started_at`, `finished_at`, `execution_duration_seconds`, and `queue_duration_seconds`.
- **B8 (Explicit warnings):** Listed structured warnings (`code`, `target`, `stage`, `message`) in `manifest.json` and the text report for every non-success status.
- **B9 (Typed asset identity & categories):** Separated DNS/operator hostname from certificate CN, keyed identity by `(scope, network_id, address)`, and replaced catch-all buckets with typed categories + confidence + rule.
- **B10 & B11 (Separated key lengths & JSON-generated report):** Added `cryptoinv_agent/report.py` generating the text report strictly from the JSON bundle, separating public-key, symmetric, and hash sizes with units on every count.

### Group C — Diagnostics & Observations
- **C1 & C2:** Added structured `diagnostics` list (`epoch_default_validity`, `expired_at_scan_time`, `not_yet_valid`, `validity_longer_than_20_years`, `unmapped_cipher_suite`, `tls_probe_unsupported`, `cidr_endpoint_rejected`).
- **C3:** Added `observations` linking every CBOM `component_ref` to its `claim_type`, tool, tool version, raw evidence file, and locator.

### Notes / Limitations
- Raw DER bytes were not stored in the historical `b1b80b4200b6` MySQL scan snapshot, so the regression fixture uses deterministic canonical SHA-256 fallback (`certificate.fingerprint_source = canonical_fields_sha256`); live scans with DER/PEM input automatically use `der_sha256`.
- In the raw `b1b80b4200b6` scan data, the 5 Netgear routers (`.2`, `.23`, `.36`, `.40`, `.45`) actually have 4 distinct self-generated certificates (`.2` and `.40` share identical `2024-03-19T14:16:12Z`, while `.23`, `.36`, `.45` have distinct timestamps seconds apart), yielding **15 genuinely distinct certificates** (eliminating all bare-CN duplicates from the old 24-component CBOM). The 5-endpoint identical-DER shared-certificate case is additionally verified in `test_shared_certificate_deduplication_5_endpoints`.
