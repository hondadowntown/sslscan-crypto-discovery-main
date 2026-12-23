# ZENO Cryptographic Discovery Coverage Matrix

Audit date: 23 Dec 2026, updated the same day after fixing defects D1–D5 (section 8). Code: branch Z5, working tree (including the scanner fixes in `SCANNER.md` section 9).
Image: `worker-sslscan-worker:latest` (sslscan 2.1.5, OpenSSL 3.5.10, OpenSSH 10.0p2).

## 1. How each row was checked

| Mark | Meaning |
|---|---|
| **F** | Fixture: the worker's own function ran against a local test server inside the image with `--network none`, plus the production hardening (`cap_drop: ALL`, `no-new-privileges`). The result shown is what it returned. |
| **S** | Synthetic output: the parser and rules ran on canned command output. The remote command itself did not run (no Windows host or network device was used). |
| **C** | Code only: read in the source, not run. |

| Status | Meaning |
|---|---|
| **Implemented** | Runs on the normal scan path; its evidence reaches the scan record, the risk rules, and (where it applies) the observations and CBOM. |
| **Partial** | Runs, but with a stated gap: only on some scan paths, only shown as a check and risk (not in observations or CBOM), or limited detail. |
| **Unsupported** | Not implemented, not reachable from the app, or the tool is missing. |

Fixtures used:
- TLS 1.2/1.3, RSA-2048, X25519MLKEM768.
- Legacy TLS 1.0–1.2 (88 suites, RSA-1024 with a SHA-1 signature, expired).
- ML-KEM-768-only TLS 1.3 with an ML-DSA-65 certificate.
- ECDSA P-384 TLS 1.2.
- SMTP: one server offering STARTTLS and one not offering it.
- SSH KEXINIT with ML-KEM, sntrup761 and weak algorithms.
- HTTP.
- HTTPS JWKS with RS256, ES256 and HS256 keys.
- DNS: one zone signed with RSA-2048 and ECDSA keys, one unsigned zone.
- IKEv2/IKEv1 responder with a fixed policy that accepts AES-GCM, DH 19, ML-KEM ADDKE, and the weak options DH 2, 3DES and SHA-1.
- SQL Server TDS (encryption on, TLS 1.0–1.2 inside TDS).
- Linux host files for the SSH inventory script. The script ran in a local shell inside the container, not over SSH.

Test scripts: `fixtures.sh`, `fixtures2.sh`, `pyfixtures.py`, `pyfixtures2.py`, `probe4.py`, `probe5.py`, `probe6.py` (checks for the D1–D5 fixes) in the session scratchpad. They are not part of the repo.

## 2. Discovery methods

| # | Method | Status | Check | Evidence / gap |
|---|---|---|---|---|
| M1 | Single host, explicit TLS port (sslscan + OpenSSL) | Implemented | F | All 4 TLS fixtures read correctly. 30 / 95 / 4 observations |
| M2 | Auto port discovery (port 0, 39 TCP ports or up to 40 chosen ports) | Implemented | F | Finds and probes every open port; each TLS port keeps its own crypto in observations and CBOM (fixed D1: 25, 443, 4443 and 22 each have their own entries) |
| M3 | Subnet sweep (up to /24; 30 TCP ports on every address, 37 more on live hosts; UDP IKE 500/4500 and SNMPv3 161; exclusions; 4 hosts deep-scanned at once) | Implemented | F (/30) | One CBOM endpoint and one set of observations per host and TLS port (fixed D1: the RSA-1024 certificate appears only on `:8443` of each host) |
| M4 | STARTTLS (SMTP, POP3, IMAP, LDAP, FTP, MySQL, PostgreSQL, XMPP) via `openssl s_client -starttls` | Partial | F (SMTP), C (others) | Works for explicit targets (`host:25`, fixed D2) and in M2/M3. SMTP 25 gives TLS 1.2+1.3, X25519MLKEM768, RSA-2048; 587 gives `STARTTLS-NOT-OFFERED`; a closed port fails with "STARTTLS probe could not connect". Remaining gap: only the negotiated suite per TLS version is recorded, not a full cipher list |
| M5 | SSH KEXINIT reader (built-in) | Implemented | F | kex, host key, cipher and MAC lists; 11 observations and 11 CBOM components |
| M6 | ssh-audit (fallback when KEXINIT fails) | Partial | C | Runs only if the built-in reader gets no algorithms |
| M7 | HTTP banner (80, 8080 …) | Implemented | F | Cleartext HTTP finding. There is no cryptography to put in the CBOM |
| M8 | JWKS / OIDC key fetch | Implemented | F | Runs for asset type "API Gateway" or when `jwks_url` is set. RS256 2048, ES256 256 and HS256 found; `JWT-SIGNING-NOT-PQC` raised; keys are in observations and CBOM as `https` endpoint algorithms (fixed D3) |
| M9 | DNSSEC DNSKEY query | Implemented | F | Needs asset type DNS and `dns_zone`. KSK RSA/SHA-256 2048 and ZSK ECDSA P-256 found and written to CBOM at `:53`; unsigned zone flagged |
| M10 | IKE active probe (UDP 500) | Implemented | F | Only for asset types VPN / firewall / router. Preferred suite, accepted weak options (DH 2, 3DES, SHA-1), rejected ones (DH 1/5, DES, MD5), ML-KEM ADDKE and IKEv1. Negotiated and accepted algorithms are in CBOM at `:500` (fixed D3) |
| M11 | SQL Server TDS PRELOGIN + TLS inside TDS | Implemented | F | Version, encryption mode, TLS 1.0/1.1/1.2 accepted, cipher, certificate; `MSSQL-OLD-TLS` raised; cipher and certificate in CBOM as a `tds` endpoint. TDS 8 strict mode and SQL Browser (UDP 1434) are C only |
| M12 | Oracle Net encryption (network) | Unsupported | F | Returns a "not checked" item; needs a host login to read `sqlnet.ora` |
| M13 | OPC UA security policy | Unsupported | F | Returns a "not probed yet" item |
| M14 | Linux host inventory over SSH (read-only login) | Implemented | F (local shell) | Reads the OS, OpenSSL version (ML-KEM support), OpenSSH version and host keys with sizes, `sshd_config`, crypto policy, `openssl.cnf`, packages, web server TLS settings, certificate files, IPsec/OpenVPN config, `sqlnet.ora` and `mssql.conf`. 5 risk rules. Host keys, certificate keys and VPN algorithms go to CBOM as a `host-config` endpoint, marked as configuration, not network evidence |
| M15 | Windows inventory over SSH + PowerShell | Implemented | S | SChannel protocols, cipher suites, curves, LocalMachine\My certificates, IIS bindings, .NET strong crypto, RDP layer, SQL Server registry and `sqlnet.ora`. 6 risk rules. Cipher suites, curves and certificate keys go to CBOM (`host-config`). The PowerShell script was not run on Windows |
| M16 | Network device inventory (Cisco IOS/ASA, FortiGate, PAN-OS, Junos, MikroTik) | Implemented | S (FortiGate) | IKE/IPsec algorithms, IKEv1 / Aggressive Mode, PQC (ML-KEM / PPK), SNMPv3 weak auth/privacy; VPN and SNMP algorithms go to CBOM (`device-config`). The CLI session was not run; the other 5 vendors are C only |
| M17 | CBOM-Lens (files and containers) | Unsupported | F (backend) | Binary not in the image; the backend now refuses the request with 400 |
| M18 | Engines 04–07 (authenticated host, cloud, software artefacts, PKI/KMS/HSM) | Unsupported | C | Code exists in `cryptoinv_agent`, but the backend always sends only the 4 network engines |
| M19 | testssl.sh, pqcscan, nmap | Unsupported | F (`detect_tools`) | testssl.sh and pqcscan are installed but never run (`used_by_worker: no`); nmap is not installed |

## 3. Protocols

| Protocol | Status | Check | Notes |
|---|---|---|---|
| TLS 1.0, 1.1, 1.2, 1.3 | Implemented | F | Version support, the full cipher list per version, groups, risk rules |
| SSL 2.0 / 3.0 | Partial | C | sslscan tests them when its OpenSSL build allows; not covered by a fixture |
| Implicit-TLS ports (LDAPS 636, SMTPS 465, IMAPS 993, POP3S 995, KMIP 5696, MQTT 8883, AMQPS 5671, SIP-TLS 5061 …) | Implemented | C | Same sslscan path as 443 (M1); not covered by a separate fixture |
| STARTTLS protocols | Partial | F (SMTP) | See M4: explicit and discovered ports both work; negotiated suite per version only |
| SSH 2 | Implemented | F | M5 |
| IKEv2 / IKEv1 | Implemented | F | M10, plus config through M14 and M16 |
| SQL Server TDS 7.x | Implemented | F | M11 |
| RDP (3389) | Unsupported (network) | C | Port 3389 is in the port lists, but sslscan runs without `--rdp`, so RDP's TLS is not negotiated. The Windows inventory reads the RDP security layer (S) |
| Oracle TNS / NNE | Unsupported (network) | F | M12; `sqlnet.ora` is read through M14 and M15 |
| DNS | Partial | F | DNSSEC keys only (M9); DoT 853 goes through the TLS path |
| HTTP (cleartext) | Implemented | F | Detected and flagged |
| SNMP | Partial | S | Only from device configuration (M16); no network probe |
| DTLS, QUIC / HTTP/3, other UDP TLS | Unsupported | C | No UDP TLS probing |
| SMB, Kerberos, WireGuard | Unsupported | C | Not probed |

## 4. Algorithms

| Area | Status | Check | Notes |
|---|---|---|---|
| TLS cipher suites (full list per version) | Implemented | F | 88 suites on the legacy fixture, 24 weak; suites are split into CBOM algorithms (AES-256-GCM, SHA-384, ECDHE, …) |
| Cipher strength classes (null / anonymous / weak / medium) | Implemented | F | `TLS-WEAK-CIPHERS` |
| TLS key-exchange groups (`--all-groups`) | Implemented | F | secp384r1, x25519, ffdhe…, ML-KEM groups |
| TLS signature algorithms (`--show-sigs`) | Partial | C | Parsed into `signature_algorithms` and used in the summary; not written to observations or CBOM |
| SSH kex / host key / cipher / MAC | Implemented | F | Weak markers include `3des-cbc`, `diffie-hellman-group1-sha1`, `ssh-rsa`, `hmac-sha1` |
| IKE encryption / PRF / integrity / DH | Implemented | F | In checks, risks, observations and CBOM (`ike_encryption`, `ike_prf`, `ike_integrity`, `ike_key_exchange`) |
| JWT signing algorithms | Implemented | F | `jwt_signing_key` observations and CBOM algorithms |
| DNSSEC algorithms (1, 3, 5–8, 10, 13–16) | Implemented | F | `dnssec_signing_key` observations and CBOM algorithms |
| Host configuration (sshd_config, openssl.cnf, nginx/apache/haproxy, IPsec, OpenVPN, SChannel) | Partial | F / S | Host keys, certificate keys, VPN algorithms, SChannel suites and curves go to CBOM. `sshd_config`, `openssl.cnf` and web server lines stay as checks and risks only |
| TLS weaknesses sslscan already reports (Heartbleed, renegotiation, compression) | Implemented | F (real sslscan run), S (vulnerable XML) | Parsed per port into `tls_weaknesses`; rules `TLS-HEARTBLEED`, `TLS-INSECURE-RENEGOTIATION`, `TLS-COMPRESSION` (fixed D5). The vulnerable case was checked with a crafted sslscan XML file, because no fixture server is vulnerable |

## 5. Certificates

| Area | Status | Check | Notes |
|---|---|---|---|
| Server leaf certificate: subject, issuer, SAN, key type and size, signature, validity | Implemented | F | RSA 1024/2048, EC P-384, ML-DSA-65. Key size is re-read from the certificate with OpenSSL, because sslscan reports EC keys by security strength |
| Certificate risk rules | Implemented | F | `CERT-EXPIRED`, `CERT-NOT-YET-VALID`, `CERT-SELF-SIGNED`, `CERT-WEAK-SIGNATURE`, `CERT-SHORT-RSA-KEY` |
| Certificates on STARTTLS ports | Implemented | F | Explicit targets and discovered ports |
| SQL Server certificate (TLS inside TDS) | Implemented | F | Check (including SQL Server's self-signed fallback), plus key and signature in CBOM |
| Certificate files on Linux hosts | Implemented | F | 7 files read (RSA, ML-DSA-65); expired and weak flagged; keys in CBOM. Files whose path contains "key", "chain" or "ca-bundle" are skipped |
| Windows LocalMachine\My store | Implemented | S | Key type and size, signature, expiry, thumbprint; keys in CBOM |
| Chain / intermediates, trust path validation, hostname match | Unsupported | C | Only the leaf certificate is parsed; there is no rule for an untrusted chain or a name mismatch |
| Revocation (OCSP, CRL), Certificate Transparency | Unsupported | C | No code on the scan path |
| Short EC keys, weak EdDSA, certificate lifetime policy | Unsupported | C | Only RSA key length has a rule |

## 6. Keys

| Key source | Status | Check | Notes |
|---|---|---|---|
| TLS certificate public keys | Implemented | F | In observations (`certificate_public_key`) and CBOM (`related-crypto-material`) |
| SSH host key algorithms (network) | Implemented | F | Algorithm names only; the network gives no key size |
| SSH host keys with sizes (login) | Implemented | F | ED25519 256, RSA 3072 through M14; in CBOM with the key size |
| JWKS public keys (RSA, EC, oct, AKP) | Implemented | F | In CBOM with key size and curve. A published symmetric `oct` secret raises a critical finding (C: the fixture key had no `k`) |
| DNSSEC KSK / ZSK | Implemented | F | M9 |
| Private key files, PKCS#12, JKS / keystores | Unsupported | C | The host script skips any file with "key" in its path; keystores are not opened |
| KMS / HSM / Vault inventory | Unsupported | C | Engine 07 is unreachable (M18) |

## 7. Post-quantum (PQC)

| Capability | Status | Check | Notes |
|---|---|---|---|
| TLS hybrid ML-KEM (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024) | Implemented | F (X25519MLKEM768), C (others) | OpenSSL probe after sslscan; in observations and CBOM |
| TLS pure ML-KEM (MLKEM512 / 768 / 1024) | Implemented | F (MLKEM768) | Also recovers TLS 1.3 that sslscan reports as disabled for ML-KEM-only servers |
| ML-DSA certificates | Implemented | F | `ML-DSA-65` key and signature in CBOM |
| SLH-DSA certificates | Partial | C | Name is recognised; no fixture |
| FN-DSA (Falcon) certificates | Unsupported | C | Not recognised |
| SSH PQC key exchange (mlkem768x25519-sha256, sntrup761x25519) | Implemented | F | CBOM primitive `kem`; `SSH-NO-PQC-KEX` when absent |
| IKEv2 ML-KEM additional key exchange (RFC 9370) | Implemented | F | Detected, shown as "quantum-safe", and recorded in CBOM as `ML-KEM-768` with primitive `kem` |
| IKE PPK (RFC 8784) | Partial | S | Only from configuration text (M14, M16) |
| JWT PQC keys (AKP, ML-DSA / SLH-DSA `alg`) | Partial | C | Marked quantum-safe by `_jwk_summary`; no fixture |
| DNSSEC PQC algorithms | Unsupported | C | No PQC algorithm numbers in the table |
| Host readiness (OpenSSL ≥ 3.5, OpenSSH PQC kex, Windows ML-KEM curves) | Partial | F / S | Checks only |
| PQC risk rules | Implemented | F | `PQC-NO-HYBRID-KEX`, `SSH-NO-PQC-KEX`, `JWT-SIGNING-NOT-PQC`, `DNSSEC-NOT-PQC`, `VPN-CONFIG-NO-PQC`, `WIN-TLS-NO-PQC` |

## 8. Defects found by this audit: fixed on 23 Dec 2026

All five were found in this audit and fixed the same day. Each fix was checked with `probe6.py` (31/31 checks passed). Explicit TLS and SSH results were unchanged (30/21, 95/32 and 11/11 observations / CBOM components, same names and risks).

| ID | Defect | Fix | Proof after the fix |
|---|---|---|---|
| D1 | Crypto from every TLS port of one host was recorded under the host's first TLS port (pre-existing) | `scanner_spec.tls_port_views` builds one view per port from the worker's `per_port` evidence; observations and CBOM endpoints use it for single hosts and for each subnet host | Auto scan 25/22/4443/443: ML-DSA-65 and MLKEM768 only at `:4443`. Subnet /30: RSA-1024 only at `:8443`; observations carry host addresses, not the CIDR. CBOM validates |
| D2 | An explicit STARTTLS target ran plain sslscan and ended with a wrong warning (pre-existing) | `process_job` sends STARTTLS ports to `run_non_tls_service_scan`, which now probes them with `openssl -starttls` like port discovery | `:25` Completed, 5 observations; `:587` raises `STARTTLS-NOT-OFFERED`; closed `:143` fails with "STARTTLS probe could not connect" |
| D3 | JWKS, DNSSEC, IKE, SQL Server and login inventories were only checks and risks (design gap) | `scanner_spec.crypto_records` turns them into records; `build_observations` adds them and `build_cbom_17` adds one CBOM service per address / port / protocol (`EndpointInput.extra_algorithms`). Configuration records say they are configuration, not network evidence | JWKS keys at `:9443`, DNSSEC keys at `:53`, IKE (including ML-KEM-768 and the weak MODP-1024 / 3DES / HMAC-SHA1) at `:500`, SQL Server cipher and certificate on `tds`, Linux and Windows inventory on `host-config`. Each CBOM validates |
| D4 | The scan plan listed sslscan for STARTTLS ports (pre-existing) | Plan rows now say `openssl` for STARTTLS and MySQL/PostgreSQL, and the built-in TDS probe for SQL Server 1433 | Plan for 25: openssl queued, testssl.sh not_run; 3306: openssl; 1433: built-in |
| D5 | Heartbleed, renegotiation and compression results from sslscan were discarded (pre-existing) | `parse_scan_xml` reads them per port into `tls_weaknesses` (also kept per port in auto and subnet scans); 3 new risk rules; the Admin console and Help page explain them | Crafted vulnerable XML raises all 3 rules; real sslscan run on the legacy fixture fills the fields with "not vulnerable" and raises none of them |
