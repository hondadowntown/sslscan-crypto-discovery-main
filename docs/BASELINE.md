# ZENO functional baseline — 23 December 2026

This is the state of ZENO before new functionality is added. Everything below was run or read on 23 Dec 2026
on the development machine. Nothing was changed on the live server; the live checks were read-only HTTP status checks.

| | |
|---|---|
| Base commit | `6843831` on branch `Z5` ("Remove obsolete scan files and enhance TLS vulnerability reporting"). It already contains the login-after-discovery feature, the new logo, and the Scan History and D1–D5 changes. |
| Added by this baseline | Regression tests, database backup and restore scripts, this document (section 6) |
| Checkpoint | Proposed tag `baseline-2026-12-23` on the commit that adds this file. It is created only after approval (section 7). |

## 1. Environment

| Part | Version |
|---|---|
| Backend | Node.js 22.12.0, Express 4, mysql2 3 (`backend/`, port 8010) |
| Frontend | React 19, Vite 6 (`frontend/`, port 5173) |
| Database | MySQL 8.0.36, database `ssl_app`: 46 tables, 12,269 rows, about 16 MB on disk, no views, routines or triggers |
| Scanner image | `worker-sslscan-worker:latest` (`sha256:44154315…`, built 23 Dec 2026): Python 3.12.16, sslscan 2.1.5, OpenSSL 3.5.10 |
| Worker bundle | `backend/worker-bundle.tar.gz`: 58 files, identical to `worker/` (all 57 earlier files compared byte for byte, plus the new test file) |

## 2. What ZENO does today

- **Pages:** 42 sidebar entries in six stages: Overview, 01 Define, 02 Discover, 03 Diagnose, 04 Design, 05 Drive, 06 Administration, and Help.
- **API:** 80 route handlers: 35 in `api.js`, 32 in `enterprise.js` and 13 for the scanner in `worker.js`.
- **Scanning:** what each discovery method finds, and how far, is in `docs/COVERAGE.md`. The scanner's design and checks are in `docs/SCANNER.md`.
- **Main workflow:**
  1. Define a scope (hosts or a subnet up to /24).
  2. Run the first scan without a login.
  3. In **Run Scan / Start**, tick the hosts it found (filter by type) and add one read-only login. The login is encrypted in the browser for one scanner, and can be saved by name and reused.
  4. Scan those hosts again with the login.
  5. Read the results in **Scan History → Inspect**, which opens its own page at `#/history/scan/<id>`. The results feed the dashboards, the risk register and the CBOM.

## 3. Regression tests

| Suite | Command | Needs | Result 23 Dec |
|---|---|---|---|
| Backend unit (29 existing + 13 new) | `cd backend && npm test` | nothing | **42 / 42 pass** |
| Backend API integration (new) | `cd backend && npm run test:integration` | backend running, its database | **35 / 35 checks pass**, plus 1 TODO (DEF-01) |
| Worker (42 existing + 29 new) | `python -m pytest tests/` in the scanner image | `pytest` | **71 / 71 pass** |
| Frontend | `cd frontend && npx vite build` | nothing | **builds** (no automated UI tests, see DEF-09) |

New tests:

- `backend/tests/regression_baseline.test.js` (13 tests, no database):
  - target parsing and the /24 subnet limit, and probe-port cleaning;
  - logins: only the encrypted blob is kept, never a clear-text password; Windows and device logins; saved-login names; hosts outside the scanned subnet;
  - rescan payload and run groups;
  - **route contract:** every `/api/...` path in `frontend/src` must have a backend route. Proven to fail when a fake call is added;
  - Scan History: no "Scan again" or "Schedule" button, and Inspect opens a page.
- `backend/tests-integration/login_scans.integration.test.mjs`:
  - **What it covers:** saved-login validation, create, list, delete and the scanner key changing; bulk login scans (duplicates, hosts outside the scan, the 200-host limit, Windows and device logins); the single-host login rescan; auditor role blocked (403); audit entries.
  - **Data:** only synthetic data: fake scanner `zz-fake-worker`, TEST-NET 192.0.2.0/29, user `zz_test_auditor`. Every job is assigned to the fake scanner, so no real scan runs, and everything is deleted at the end (checked: 0 rows left).
  - **DEF-01:** reported as TODO until fixed.
- `worker/tests/test_regression_baseline.py` (29 tests, hand-written sslscan XML, TEST-NET addresses):
  - D1: crypto stays with its own TLS port;
  - D3: IKE, DNSSEC, JWKS, SQL Server, and Windows and device login results become CBOM records;
  - D4: STARTTLS and SQL Server ports get the right checks;
  - D5: Heartbleed, insecure renegotiation and compression become findings and risks, for single hosts and subnets;
  - host-type detection, secret redaction, VPN configuration parsing.

## 4. Known defects

Each was checked on 23 Dec 2026. None is fixed in this baseline; fixing them is new work that needs approval.

| ID | Severity | Defect | Evidence |
|---|---|---|---|
| DEF-01 | **Critical** | `GET /api/workers`, `/api/scans` and `/api/scans/:id` answer without a session. Anyone who can reach the server can read every scan result, including scanner names, target lists, usernames and the encrypted login blobs. The routes are declared before `router.use(requireAdminAuth)` (`api.js:72, 161, 208`). The router is also mounted at `/` (`index.js:48`). | Local and live (`vestoncore.com/zeno/api/scans?limit=1`, `/workers`) both return 200 with no token and with a wrong token. Already listed as open in `docs/AUDIT.md` 6 and 9.3. Integration test DEF-01 (TODO). |
| DEF-02 | High | There is no database backup or recovery procedure in the product. `POST /enterprise/backups` was removed earlier. `tenant_backups` is still read by the dashboard, but nothing writes to it. | Code search. This baseline adds a tested procedure (section 5) as scripts; there is still nothing in the app or scheduled. |
| DEF-03 | High | `worker/docker-compose.yml` contains a default `WORKER_TOKEN`, committed since `a45110a`. | File in git history. Rotate the token on every installation that kept the default. |
| DEF-04 | High | The live scanner `zeno-worker-05` still runs the 22 Dec image. The D1–D5 and STARTTLS fixes are not on live. | `docs/SCANNER.md` §9, item 1. Rebuilding it needs approval. |
| DEF-05 | Medium | **Subnet discovery is narrow:** 18 TCP ports, no ping/ARP sweep, no UDP, IPv4 only, at most /24. | Same subnet, 22 Dec: Q-CARM (nmap) found 59 responsive hosts, 45 with an open port; ZENO found 40. The 6 hosts only Q-CARM found answered only on ports ZENO does not probe (554, 6666, 6668, 8000, 49152, 62078). On the 18 ports ZENO probes, both found the same open ports on every host they both saw. |
| DEF-06 | Medium | `exclusions` is stored with each scan request, but the scanner never reads it and the UI never sends it. | `scanQueue.js:247`; no use in `worker.py`. |
| DEF-07 | Medium | Certificates: no trust-chain, hostname, revocation or CT checks; no HSTS check. | `docs/COVERAGE.md` §3. |
| DEF-08 | Medium | Discovery methods that are installed or written but not used: testssl.sh, pqcscan, engines 04–07, CBOM-Lens. No RDP TLS, SMB, Oracle network encryption, OPC UA, QUIC/DTLS. | `docs/COVERAGE.md` M12–M19 and §2. |
| DEF-09 | Medium | The frontend has no automated tests. UI changes are checked only by building and by screenshots in a headless browser. | `frontend/package.json` |
| DEF-10 | Low | No new schedules can be made from the UI, since "Schedule" was removed from Scan History on 23 Dec. Existing schedules still run and can be stopped. | Approved change; the scheduler API is unchanged. |
| DEF-11 | Low | **Login scans:** a Linux login can be applied to hosts typed "Router / Switch" without a warning (a warning appears only for mixed types). Saved-login names are unique across the whole app, not per organization. | `StartScansPage.jsx`, `saved_logins` unique key. |
| DEF-12 | Low | **Left open from `docs/AUDIT.md` 9.3:** run totals read from message text; two "time ago" helpers; CBOM built both by the scanner and by the backend. | `docs/AUDIT.md` 9.3 |
| DEF-13 | Medium (closed, see 8.3) | Long scans were sent to a scanner again: ERPApp-2085 (21 Dec) and App22-3708 (22 Dec) were each dispatched 3 times, about 20 minutes apart. | `worker_logs` `job_dispatched`. Both runs are older than the lease renewal (commit `b068b00`, 22 Dec 12:04 UTC). |
| DEF-14 | Low | **Stop waits for the running TLS check.** After Stop, the scanner finishes the sslscan run in progress (up to about 70 s on a port that accepts but never answers), then stops before the next port. Same as before the parallel deep scan. | Test 8.3: Stop took 65 s on the tarpit port. |

## 5. Database backup and recovery

### 5.1 Backup

```
cd backend
npm run db:backup                         # -> backend/backups/ssl_app-<UTC time>.sql
BACKUP_DIR=D:/zeno-backups npm run db:backup
```

- **How it dumps:** `mysqldump --single-transaction` takes a consistent snapshot, so the app keeps running. The password goes in `MYSQL_PWD`, never on the command line.
- **What it writes:**
  - the `.sql` dump;
  - a `.sha256` file;
  - a `.manifest.json` with every table's row count and `CHECKSUM TABLE` value, taken before and after the dump.
- **Where backups go:** `backend/backups/` is ignored by git. Backups hold all scan data, so keep them on protected storage.

### 5.2 Verify a backup (no risk to live data)

```
npm run db:restore-verify -- backups/ssl_app-20261223T104527Z.sql
```

It runs four steps:

1. It checks the sha256.
2. It restores into a new database `ssl_app_restore_verify_<time>`.
3. It compares every table with the manifest.
4. It drops the scratch database.

It refuses the live database name and any database that already exists.

### 5.3 Recovery (after data loss; needs approval because it changes production)

1. Verify the chosen backup (5.2).
2. Restore it into a new database: `npm run db:restore-verify -- <file> --keep --into ssl_app_restored`.
3. Stop the backend. Set `DB_NAME=ssl_app_restored` in `backend/.env` (or rename the databases), then start the backend. `ensureSchema()` runs at start and adds anything newer than the backup.
4. Check `GET /api/health`, then open Scan History and the dashboards.
5. Keep the damaged database until the restored one is confirmed. Do not drop it in the same session.

### 5.4 Verified on 23 Dec 2026

| Check | Result |
|---|---|
| Backup `ssl_app-20261223T104527Z.sql` | 46 tables, 12,269 rows, 9.0 MB, sha256 `3ad309bf…2e83` |
| Restore into a scratch database | 9.1 s. 44 tables identical (rows and checksum). The 2 tables the app wrote to during the dump (`workers`, `worker_logs`) were within the before/after range. **Restore verified.** Scratch database dropped. |
| Changed backup file | refused: sha256 mismatch |
| `--into ssl_app` (live) | refused |
| `--into` an existing database | refused, nothing overwritten |

The full recovery switch (5.3, steps 3–5) was not run, because it changes the running system. It is the same restore with `--keep`; only the `DB_NAME` switch is extra.

## 6. Files added or changed by this baseline

- `docs/BASELINE.md` (this file)
- `backend/tests/regression_baseline.test.js`
- `backend/tests-integration/login_scans.integration.test.mjs`
- `worker/tests/test_regression_baseline.py`
- `backend/scripts/db-backup.mjs`, `backend/scripts/db-restore-verify.mjs`
- `backend/package.json`: scripts `test:integration`, `db:backup`, `db:restore-verify`
- `.gitignore`: `backend/backups/`, `*.sql.manifest.json`
- `backend/worker-bundle.tar.gz`, `backend/worker-bundle.json`: rebuilt to include the new worker test (58 files)

## 7. Checkpoint

1. **Approval:** the developer approves this baseline.
2. **Commit:** commit the files in section 6 on `Z5`.
3. **Tag:** `git tag -a baseline-2026-12-23 -m "ZENO functional baseline"` on that commit.
4. **Before any new feature:** run `npm test`, `npm run test:integration`, the worker tests and `vite build`. Any result worse than section 3 is a regression.
5. **Rollback:** `git checkout baseline-2026-12-23` for code. For data, restore the backup taken at the same time (section 5.3).

## 8. After the baseline: discovery work (23 Dec, not committed)

Asked for on 23 Dec ("teeno kaam ... ya kr do"). This is new work on top of the baseline. Commit the baseline (section 6) first if the two are to be kept apart. Note: `backend/worker-bundle.tar.gz` has been rebuilt again and now contains this work (59 files).

### 8.1 What changed

| Item | Change | Files |
|---|---|---|
| DEF-05 | **Two-step ports.** Step 1, every address: 30 TCP ports (the old 18, plus 4443, 8000, 8008, 8009, 5000, 7000, 1433, 25, 53, 135, 139, 554). Step 2, only hosts that answered: 37 more ports (web panels, Kubernetes, WinRM, databases, MQTT, AMQP, LDAP, mail, DoT, SIP-TLS, 2222, Telnet, VNC, 9010, 6666) and a slower second look at the step-1 ports. 67 TCP ports in total. Telnet, VNC and WinRM-HTTP are not TLS-scanned. | `worker/worker.py` |
| DEF-05 | **UDP, every address:** IKEv2 on 500 and 4500 (one SA_INIT offer; 4500 with the NAT-T marker) and SNMPv3 on 161 (engine discovery only: no user, no community string, nothing read). A host that answers only on UDP is now found. IKE → type "VPN Gateway". SNMP and no TCP → "Router / Switch". On UDP 500 the full IKE probe runs, and its results become host checks and risks (`IKE-WEAK-ACCEPTED`, `IKEV1-ENABLED`, `IKE-NO-PQC`) for subnet scans too. | `worker/worker.py` |
| DEF-06 | **Exclusions work.** New "Do not scan (optional)" box under Subnets. Addresses or CIDRs (/16 to /32), at most 256. Checked by the server (400 for a bad entry) and skipped by the scanner. The count shows in the result (`excluded_addresses`) and in the summary finding. | `backend/src/services/scanQueue.js`, `backend/src/routes/api.js`, `frontend/src/pages/NewScanPage.jsx`, `frontend/src/App.jsx`, `frontend/src/utils/uiHelpers.js`, `worker/worker.py` |
| Speed | **Deep scan of 4 hosts at a time** (`SUBNET_HOST_WORKERS`, 1–8, default 4). Results are merged in address order, so they do not depend on which host finished first. Stop still works (see DEF-14). | `worker/worker.py` |
| UI | Run Scan / Start: the per-scope "Start scan →" button is removed. Scans start only from "Start selected (n)", which is disabled until a scope is ticked. | `frontend/src/pages/StartScansPage.jsx` |

New result fields: `discovered_udp_ports`, `excluded_addresses`, `discovery_ports`; per host `open_udp_ports`, `udp_services`, `ike_probe`.

### 8.2 Tests

| Suite | Result |
|---|---|
| Backend unit (`npm test`; +4 in `tests/exclusions.test.js`) | **46 / 46 pass** |
| Backend integration | **35 / 35 checks pass**, DEF-01 still TODO, 0 rows left |
| Worker (+13 in `tests/test_subnet_discovery.py`) | **84 / 84 pass** |
| Loopback subnet test (127.0.0.0/29, `--network none`, synthetic services) | **22 / 22 pass**: exclusion skipped; step-2 ports found; IKE 500 and 4500; SNMPv3 engine ID; IKE risks raised; 4 hosts at once; address order |
| `vite build`; Run Scan / Start in a headless browser | builds. No "Start scan" button. "Start selected" goes (0) disabled → (1) enabled → (0) disabled. |

Not tested: a real network. The time on the 192.168.2.0/24 network is an estimate until the user runs it (step 1 about 4 min, UDP about 40 s, step 2 seconds; the deep scan should be shorter than before because of the 4-at-a-time scan).

### 8.3 DEF-13 check (lease)

A separate test scanner (`zz-lease-worker`, this code, local backend) got a job assigned only to it: 127.0.0.0/26 with a loopback tarpit port, so the scan ran far longer than the 300 s lease.

| Check | Result |
|---|---|
| Ran past the first lease expiry | 6 min 49 s (first lease would have ended at 5 min) |
| `job_dispatched` | **1**; same `lease_id` the whole time |
| `lease_expires_at` | kept moving forward (every 15 s renewal) |
| Stop | acknowledged, no results uploaded (65 s, see DEF-14) |

DEF-13 does not happen with the current code. Test rows, the test scanner and its container were removed afterwards (0 left).

### 8.4 Summary by host type, and correcting a host's type (23 Dec, not committed)

- **Summary:** Run Scan / Start shows a card per host type above the host list (count, how many were scanned with a login, PQC hosts, types set by a person). A card filters the list to that type.
- **Correcting the type:** each host's Type is a list. The first entry is the type the scan found; choosing another one saves it. "Set type of selected" does the same for every ticked host, and "Back to the scanner's type" undoes it.
- **Storage:** `PUT /api/assets/type` (`hosts`, `asset_type`; `''` clears). Needs `write:assets_verify` (admin, architect, analyst; not auditor). Writes `assets.manual_overrides_json.asset_type` and `verified_by` / `verified_at` on every asset row of the host, and an audit entry (`asset_type_set` / `asset_type_cleared`). Later scans do not touch it. `GET /api/assets` now returns `manual_overrides`.
- **Where the set type is used:** Run Scan / Start (and Architecture, through `scopeView.js`), Assets, Cryptographic Inventory, the backend evidence processor (it already preferred `manual_overrides.asset_type`), and login scans (the type sent with the login).
- **Files:** `backend/src/services/assetType.js` (new), `backend/src/routes/api.js`, `frontend/src/App.jsx`, `frontend/src/pages/StartScansPage.jsx`, `frontend/src/utils/scopeView.js`, `frontend/src/pages/AssetsPage.jsx`, `frontend/src/pages/CryptoInventoryPage.jsx`, `frontend/src/styles.css`.
- **Tests:** `backend/tests/asset_type.test.js` (3; includes "backend type list = frontend list"); `backend/tests-integration/asset_type.integration.test.mjs` (13 checks on TEST-NET rows, removed afterwards). Backend unit 49/49, integration 13/13 + 35/35 (DEF-01 TODO). In the browser: summary cards and filter on MyNetwork (24 Web / App Server, 5 Router / Switch, 2 Database); the type lists send the right requests (caught in the page, nothing sent to the server, no real host changed).
