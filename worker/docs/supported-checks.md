# Supported-Checks Matrix & Known Limitations

## Supported Checks by Asset Type

| Asset Type | Default Ports | Profiles | External Tools Invoked | Tested Version | Evidence & CBOM Output | Known Limitations |
| --- | --- | --- | --- | --- | --- | --- |
| `tls_endpoint` | `443, 8443, 9443, 4443, 6443, 465, 636, 993, 995` | `tls`, `standard`, `full` | `sslscan`, `openssl`, `testssl.sh`, `pqcscan`, `nmap` (if client-installed) | `sslscan 2.1.5`, `OpenSSL 3.5.9`, `testssl.sh v3.2.0`, `pqcscan 0.8.0` | Protocols, ciphers, key-exchange groups, certs, negotiated handshake, PQC hybrid probes -> CycloneDX 1.7 CBOM + `observations.json` | Network TLS observation only; does not inspect backend or at-rest encryption. `nmap` marked `unsupported` unless client-installed (NPSL licence). |
| `starttls_service` | `25, 587, 110, 143, 21, 389` | `tls`, `standard`, `full` | `sslscan`, `openssl`, `testssl.sh`, `pqcscan`, `nmap` | Same as above | STARTTLS cipher/cert & negotiation evidence | Requires server to accept unauthenticated STARTTLS upgrade; authenticated mail/LDAP sessions are never attempted. |
| `database_tls` | `3306, 5432, 1433` | `tls`, `standard`, `full` | `sslscan`, `openssl`, `testssl.sh`, `pqcscan`, `nmap` | Same as above | Transport TLS cipher/cert evidence | Does not inspect TDE / column-level encryption at rest. |
| `mq_tls` / `rdp_service` | `5671, 8883, 9093, 3389` | `tls`, `standard`, `full` | `sslscan`, `openssl`, `testssl.sh`, `pqcscan`, `nmap` | Same as above | Transport TLS cipher/cert evidence | Proprietary non-TLS framing before TLS upgrade may require protocol-specific probes. |
| `ssh_server` | `22, 2222` | `ssh`, `standard`, `full` | `ssh-audit`, `pqcscan` (`ssh`), `nmap` (if client-installed) | `ssh-audit v3.3.0`, `pqcscan 0.8.0` | Advertised KEX, host keys, ciphers, MACs, PQC KEX support -> CBOM + `observations.json` | Unauthenticated banner/KEX exchange only; never attempts login or credential testing. |
| `artifact` (`artifact_path`) | Local filesystem path | Any | `cbomkit-theia` (optional client-installed) | `v1.1.2` (tagged) | Merges artifact CycloneDX components into `cbom/run.cdx.json` | Marked `unsupported` if `cbomkit-theia` is not installed on the host. |
| `http_plain` / `unknown_service` / `vpn_service` | `80, 8080, 500, 1194`, unmapped | All | Liveness + typing only | N/A | Recorded as `no_supported_check` in `evidence.json` and `coverage.json` | Unknown or plaintext services are never reported as "safe"; they remain explicitly visible in coverage. |
