# ZENO Scanner (Worker): Architecture, Capabilities and Limits

Investigation of the scanner service on branch `Z5`, 23 Dec 2026. The investigation changed nothing in the application.

Each finding is checked against the code (file:line) or measured.

**Fixture runs.** "Measured" means a fixture run inside the scanner image `worker-sslscan-worker:latest`:
- The container ran with `--network none`, so only its own loopback (127.0.0.1) could be reached.
- The fixtures were local servers started for the test (section 6).
- No external host was scanned, and nothing was sent to the live server.

Companion documents: [ARCHITECTURE.md](ARCHITECTURE.md), [AUDIT.md](AUDIT.md).

## 1. Components

| Part | What it is | Where |
|---|---|---|
| Worker loop | One Python process: poll for a job, run it, upload, repeat | `worker/worker.py` (4,373 lines) |
| Spec helpers | Tool detection, scan plan matrix, observations, CBOM 1.7, run bundle, spool, idempotency keys | `worker/scanner_spec.py` |
| Engine library | 7-engine pipeline wrapper, certificate, JWKS and protocol helpers, adapters | `worker/cryptoinv_agent/` (only `engines.py` and what it imports are on the scan path, `worker.py:3680`) |
| Not on the scan path | `cryptoinv_agent/engine.py`, `runner.py` collectors, `collectors.py`, `saas_protocol.py`, `standalone.py` | used by the CLI and tests only |
| Image | `python:3.12-slim` with OS tools | `worker/Dockerfile` |
| Run config | `docker-compose.yml`: env `SSLSCAN_API_URL`, `WORKER_TOKEN`, `POLL_INTERVAL` (default 120), `WORKER_ID`; volumes `./scans` (read/write) and `./config` (read-only) | `worker/docker-compose.yml` |

## 2. Containers on this PC (measured)

| Container | Image | Points to | Poll | Code |
|---|---|---|---|---|
| `sslscan-worker` (id `docker-sslscan-worker`) | `worker-sslscan-worker:latest`, built today | local backend `host.docker.internal:8010` | 15 s | same as the repo (`worker.py` sha256 `ead5eaf4…`): has the heartbeat thread, lease renewal, Stop and chunked upload |
| `zeno-worker-05` | untagged image `9f340f4d4c3b` (22 Dec) | **live** `vestoncore.com/zeno/api` | 60 s | **old** `worker.py` (4,268 lines, sha256 `e7ab755e…`): **no** heartbeat thread, lease renewal, Stop or chunked upload |

**Effect.** The live scanner still has the faults fixed on 22–23 Dec. During a long job it sends no heartbeat and does not renew its lease. The server therefore shows it offline and re-queues the job after 5 minutes. It also cannot be stopped mid-stage.

Both containers run as root (uid 0) and have restart policy `unless-stopped`. Neither has CPU or memory limits.

## 3. Job lifecycle (code)

1. **Start-up** (`worker.py:4196`):
   - `detect_tools()` runs.
   - One heartbeat is sent.
   - The heartbeat thread starts: 5 s tick, heartbeat every `POLL_INTERVAL`, lease renewal every 15 s.
2. **Poll** (`main` loop):
   - `replay_spool()` runs first.
   - Then the worker calls `GET /api/worker/jobs?worker_id=…`.
   - With no job, it sleeps `POLL_INTERVAL`.
   - **One job at a time.** The backend profile says `max_concurrent_jobs: 4` (`routes/worker.js`), but the worker never runs jobs in parallel.
3. **Run** (`process_job`, `worker.py:3928`). The scan mode is picked as follows:
   - `scan_mode=cbom-lens` → `run_cbom_lens_scan` (the `cbom-lens` binary is not installed);
   - CIDR → `run_subnet_scan` (at most /24; exclusions skipped; step 1: 30 TCP ports and UDP IKE/SNMPv3 on every address; step 2: 37 more ports and a slower recheck on live hosts; 32 parallel probes; deep scan `SUBNET_HOST_WORKERS` (4) hosts at a time);
   - port 0 → `run_auto_port_scan` (39 common ports, 20 parallel);
   - port 22/2222/80 → `run_non_tls_service_scan` (SSH KEXINIT read, HTTP banner);
   - otherwise → `run_docker_scan` (local `sslscan`), then openssl checks for TLS 1.3 and ML-KEM groups.
   - Then come `run_type_checks` for the asset type (DNSSEC, JWKS, IKE, SSH/device/Windows login, MSSQL, Oracle), `evaluate_risks`, observations, CBOM and the 7-engine pipeline.
4. **Progress and control:**
   - `POST /progress` at stage boundaries. The reply carries pause/cancel.
   - The lease renewal reply carries cancel too. It sets `CANCEL_EVENT`, which the port probes and the subnet sweep check.
5. **Upload:**
   - `deliver_results()` sends `POST /results` with an `Idempotency-Key`. Above 8 MB it sends 2 MB pieces to `/results/chunk`.
   - A failed upload is written to `scans/spool/` and replayed on the next poll.
   - A scan that fails sends `POST /fail`.
6. **Evidence bundle:**
   - Each job writes `scans/RUN-*/`: stage JSON files, the CBOM, a manifest and `checksums.sha256`.

## 4. Installed tools: installed vs. actually used

| Tool | Installed (both containers) | Used by `worker.py` | Notes |
|---|---|---|---|
| sslscan 2.1.5 | yes | **yes**: every TLS scan | |
| OpenSSL 3.5.10 | yes (7 ML-KEM KEM entries) | **yes**: TLS 1.3 and ML-KEM checks, STARTTLS, certificate parsing, IKE key shares | |
| OpenSSH client 10.0p2, sshpass | yes | yes: login inventory (needs `config/credentials.json`) | |
| ssh-audit 3.3.0 | yes | fallback only, when the single KEXINIT read fails (`worker.py:1324`) | |
| testssl.sh 3.2.0 | yes | **no**: 0 references in `worker.py` | used only by `cryptoinv_agent/collectors.py`, which is not on the scan path |
| pqcscan 0.8.0 | yes | **no**: 0 references | same |
| dig, curl | yes | not called by the worker (DNSSEC uses its own UDP query) | |
| nmap | **no** (`INSTALL_NMAP=false`, licence) | no | |
| cbom-lens | **no** | only for `scan_mode=cbom-lens` | that mode fails without it |
| docker CLI | **no** | `run_docker_scan` falls back to `docker run` only when sslscan is missing | |
| Python `cryptography` | **no** | not needed; the worker uses the `openssl` binary | |

**Misleading evidence:**
- `05-scan-plan.json` and the heartbeat metadata list testssl.sh and pqcscan checks as `queued` or available (`scanner_spec.py:178`), but they never run.
- `docker_available: true` is reported although there is no docker binary: `check_docker()` really checks for sslscan.
- The version strings for sslscan, ssh-audit and testssl.sh include terminal colour codes; for testssl.sh the version is just `\x1b[1m`.

## 5. Heartbeat, polling, lease (measured on the running containers)

| Check | `sslscan-worker` (new code) | `zeno-worker-05` (old code) |
|---|---|---|
| Heartbeats in 30 min | 103 (every ~15 s) | every ~61 s, sent by the main loop only, so none during a job |
| Backend view (`GET /api/workers`) | connected, last seen 7 s, spool 0 | live backend: not checked (read-only rule) |
| Lease renewal | every 15 s (tested 23 Dec, stub and real backend) | none |
| Old registration | `zeno-worker-01` still listed, last seen 22.8 h ago | |

## 6. Fixture results (measured, `--network none`)

| Fixture (127.0.0.1) | Function under test | Result |
|---|---|---|
| F1 `openssl s_server` :443, TLS 1.2+1.3, RSA-2048, groups `X25519MLKEM768:X25519:P-256` | `run_docker_scan` | 0.4 s. TLS 1.2/1.3 found; 23 ciphers; **hybrid `X25519MLKEM768` found**; certificate RSA 2048 / SHA-256, self-signed. Risks: `CERT-SELF-SIGNED` only (correct) |
| F2 `openssl s_server` :8443, TLS 1.0–1.2, all ciphers at SECLEVEL 0, RSA-1024 / SHA-1 certificate expired 2021 | `run_docker_scan`, `evaluate_risks` | TLS 1.0/1.1 found; 88 ciphers, 24 weak/anonymous; expired, SHA-1, 1024-bit. 8 correct risks: deprecated protocol, no TLS 1.3, weak ciphers, expired, self-signed, weak signature, short RSA key, no hybrid key exchange |
| F5 SSH KEXINIT responder :22 (kex `mlkem768x25519`, `sntrup761`, `group1-sha1`; `ssh-rsa`; `3des-cbc`; `hmac-sha1`) | `read_ssh_kexinit`, `run_non_tls_service_scan`, `process_job` | Banner and all algorithms read in one connection; both PQC hybrid kex found. Risk `SSH-WEAK-ALGORITHMS` (High) lists 3des-cbc, group1-sha1 and ssh-rsa, but **not hmac-sha1**. **0 observations and 0 CBOM components** for this SSH-only job |
| F3 `http.server` :80 | `run_non_tls_service_scan` | Banner read; finding "cleartext HTTP" |
| F4 HTTPS JWKS :9443 (RSA-2048, EC P-256, an `oct` key without key material) | `fetch_jwks` | 3 keys read with sizes and curves; RSA and EC marked quantum-vulnerable |
| All of the above | `run_auto_port_scan` (port 0) | 1.4 s; ports 443, 8443, 9443, 80, 22 found, and the 3 TLS ports identified |
| 127.0.0.0/30 | `run_subnet_scan` | 2.0 s; 2 live hosts (Linux answers on all of 127/8); same 5 ports |
| F1 as a full job, with the API stubbed | `process_job` | 3.1 s; 3 progress calls and 1 results call of 55 KB; 30 observations, 1 risk; engines 01–03 completed, 04–07 `not_requested` |
| Closed port 4444, full job | `process_job` | 1.5 s; `POST /fail` sent, no results |

Earlier tests in this session against the real local backend: Stop (5 worker + 7 backend checks) and chunked upload (7 checks). See AUDIT section 9.2.

## 7. Implemented capabilities (confirmed)

- TLS: protocol versions SSLv2–TLS 1.3, cipher suites with strength, key-exchange groups including ML-KEM hybrids, certificate details, signature algorithms, STARTTLS via OpenSSL.
- SSH: banner and the full algorithm list from one KEXINIT read; PQC hybrid kex detection; weak algorithm risk.
- HTTP cleartext detection, JWKS key inventory, port discovery, /24 subnet sweep, asset type guess.
- Risk rules with business-context impact, observations from TLS data (30 for fixture F1), CycloneDX 1.7 CBOM, evidence bundle with checksums.
- Robust delivery: idempotency keys, spool and replay, chunking over 8 MB, lease renewal and Stop (new code only).
- Code exists, but this investigation did not exercise it with fixtures: IKE/IPsec probe, MSSQL TDS pre-login, DNSSEC, SSH, device and Windows login inventory (needs `config/credentials.json`, not present in either container), Oracle and MSSQL config reading.

## 8. Technical limitations

| # | Limitation | Evidence |
|---|---|---|
| 1 | **The live scanner runs old code**: no in-job heartbeat, lease renewal, Stop or chunking | section 2 |
| 2 | testssl.sh and pqcscan are shipped (~image size, licence notes) but never run; the scan plan still says `queued` | section 4 |
| 3 | SSH-only and HTTP-only results produce no observations and no CBOM components: observations are built from sslscan data | F5, `scanner_spec.py:201` |
| 4 | `hmac-sha1` (and other SSH MACs) not treated as weak | F5; `SSH_WEAK_MARKERS`, `worker.py:428` |
| 5 | One job at a time per scanner; a /24 sweep blocks the scanner for its whole run (App22 took 23 min) | `main` loop |
| 6 | Subnets above /24 are refused; 67 TCP ports per subnet host (two steps), 39 for port-0 targets; UDP only IKE 500/4500 and SNMPv3 161 (no SNMPv1/v2c, no ping/ARP) | `worker.py:3330`, `1136` |
| 7 | Engines 04–07 exist but never run from the app: the backend drops them when queuing (AUDIT 4.3) | F1 job: `not_requested` |
| 8 | `cbom-lens` mode cannot work in the image (binary absent) | section 4 |
| 9 | Heartbeat metadata is partly wrong: `docker_available`, colour codes in versions | section 4 |
| 10 | Containers run as root without resource limits; the image also copies `tests/` and `deploy/` | Dockerfile, `docker inspect` |
| 11 | **57 raw scan outputs are committed to git** under `worker/scans/` (34 XML, 18 JSON, 1 `.db`, …). Only `worker.log`, `ssh_known_hosts` and `scanner_cred_key.pem` are ignored | `git ls-files worker/scans` |
| 12 | Timing: sslscan `--timeout` defaults to 10 s and connect timeout to 5 s; a host that drops packets costs that per port. Not measured, because `--network none` refuses connections at once | `worker.py:668` |

## 9. Fixes (23 Dec 2026)

Status of each limitation in section 8 after the fix pass. "Tested" means a test ran and passed; the numbers come from `--network none` fixture runs comparing the old and new code.

| # | Status | What changed | Proof |
|---|---|---|---|
| 1 | **Open: needs approval** | The code and `backend/worker-bundle.tar.gz` are updated, but `zeno-worker-05` (the live scanner) still runs the 22 Dec image. It must be rebuilt and recreated | not done |
| 2 | Fixed | The scan plan now shows `not_run` for testssl.sh and pqcscan, `fallback_only` for ssh-audit and `queued` only for tools the worker runs. The heartbeat tool list adds `used_by_worker` (`yes` / `fallback` / `no`) | fixture plan for ports 443 and 22 |
| 3 | Fixed for SSH | An SSH endpoint now adds one observation per key exchange, host key, cipher and MAC (functions `ssh_key_exchange`, `ssh_host_key`, `ssh_cipher`, `ssh_mac`, protocol `ssh`) and matching CBOM components (ML-KEM / sntrup hybrids as `kem`, ChaCha20-Poly1305 and GCM as `ae`). An HTTP-only port has no cryptography to record, so it still has none | SSH fixture: 0 → 11 observations, 0 → 11 components. TLS fixtures unchanged: 30/21 and 95/32 |
| 4 | Fixed | `hmac-sha1` is in `SSH_WEAK_MARKERS["mac"]` | `SSH-WEAK-ALGORITHMS` now lists `3des-cbc, diffie-hellman-group1-sha1, hmac-sha1, ssh-rsa` |
| 5 | Not changed | One job at a time is a design choice: parallel jobs need per-job leases and limits on the scanning host | — |
| 6 | Not changed | /24, port lists and no UDP are deliberate limits | — |
| 7 | Not changed | The backend drops engines 04–07 on purpose: they have no working collector yet | — |
| 8 | Fixed | A scan with `scan_mode` or `discovery_method` `cbom-lens` is refused with 400 and a clear message, and no scan is created. Before, it was turned into a network scan of the file path | 3/3 HTTP checks |
| 9 | Fixed | Tool versions are read without colour codes or `#` lines. The heartbeat keeps `docker_available` (old servers read it) and adds `scan_engine_available` and `docker_cli_available` | `detect_tools`: `sslscan 2.1.5`, `testssl.sh version 3.2.0 …` |
| 10 | Partly fixed | `worker/docker-compose.yml` and the compose file written by the setup scripts now set `no-new-privileges`, drop all capabilities except `DAC_OVERRIDE` (so root can still write to a host-owned `./scans`), `mem_limit: 1g`, `cpus: 2`, `pids_limit: 256`. The user stays root, because a non-root user cannot write to bind-mounted `./scans` folders created by the host | fixtures and jobs ran with exactly these limits; `docker compose config` passes for both files |
| 11 | Fixed (staged) | `worker/scans/` is in `.gitignore`; the 57 files are removed from git's index with `git rm --cached` and stay on disk | `git status`: 57 staged deletions; `ls worker/scans` still lists the files |
| 12 | Not changed | Timeouts need a test network that drops packets | — |

Also fixed: the 2 stale tests in `worker/tests/test_agent.py` now match the current engine (a negotiated suite gives 4 observations; a closed port that answers with TCP RST counts as a live host). Worker tests: 42 passed, 0 failed.

**Security note:** `worker/docker-compose.yml` (committed since `a45110a`) has a real-looking `WORKER_TOKEN` as its default value. `worker/.env` already sets `WORKER_TOKEN`, so the default can be removed; the token in git history should be rotated. Not changed in this pass.
