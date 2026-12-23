# ZENO Quantum Clarity: Code Audit

Audit of the frontend pages, backend services, REST APIs, database schema, middleware and main workflows on branch `Z3` (commit `d056a5a`), 23 Dec 2026.

Every finding names the file and line it was checked in. "Measured" means a command was run against the local backend; the database held 10 scans at the time. Nothing in the application was changed. Companion document: [ARCHITECTURE.md](ARCHITECTURE.md).

**How the API inventory was built:**
- Backend routes were extracted from the three route files (106 routes).
- Frontend calls were extracted from every `apiFetch`, `apiDownload`, `apiUrl` and `fetch` call (52 distinct calls).
- Each "never called" route was then searched for again by its path text in `frontend/src`, so routes built from variables are not miscounted.

## 1. Summary

| Area | Main findings |
|---|---|
| REST APIs | No frontend call points at a missing route. **About 40 backend routes have no UI and no caller**, including the scanner enrolment, scan pause/cancel, schedules and backups modules. |
| Frontend | **5 page files are dead code** (853 lines). **Every 5 s each open tab downloads about 3.9 MB**, and two of the eight responses are never used. Failed requests are silently shown as empty data. |
| Backend services | Scan IDs can collide; there is no uniqueness check. Scan creation, risk writing, CBOM generation and status lists are each implemented 2–4 times. |
| Database | **16 of 45 tables are written but never read.** The "canonical" inventory tables are filled on every scan, but no screen or API reads them. |
| Middleware | Open read routes and `auto-session` (see ARCHITECTURE 7.1). Roles are enforced on only 15 of the 106 routes. 105 handlers return raw `err.message` to the client. No global error handler. |
| Workflows | Scan pause/cancel exists end to end except for a button. Chunked result delivery and scheduled reassessments are half-built. The `/scans` list stops at 100. |

## 2. REST APIs

### 2.1 Frontend calls without a backend route

None. The checker flagged four calls, and all four were false positives:
- `risk/register` is built from a template string;
- the two `.csv` names are local download file names;
- `ScannerSetupPage.jsx:51` calls `apiUrl('')` only to read the base URL.

### 2.2 Backend routes with no caller (incomplete integration)

Each of these was confirmed by searching its path text in `frontend/src` (0 matches). None is called by the scanner either.

| Module | Routes (file:line) | Effect |
|---|---|---|
| **Per-scanner enrolment** | `POST /enterprise/scanners/enroll`, `/:id/approve`, `/:id/rotate-token`, `/:id/revoke`, `/:id/deactivate`, `/:id/activate`, `GET /enterprise/scanners` (`enterprise.js:1278-1528`) | The secure per-scanner credential flow is built in the backend, but nothing uses it. Every scanner shares the single `WORKER_TOKEN`. |
| **Scan control** | `POST /scans/:id/control` (pause/resume/cancel, `enterprise.js:598`) | The worker already polls `/api/worker/control/{id}` and acknowledges it (`worker.py:3559-3601`), but the UI has no Pause or Cancel button. A wrong subnet scan cannot be stopped from the app. |
| **Schedules** | `GET/POST/DELETE /enterprise/schedules` (`enterprise.js:1748-1794`) | Rows are stored in `scheduled_reassessments`, but nothing runs them: there is no timer or job runner anywhere in `backend/src` (searched for `setInterval`). |
| **Backups** | `POST /enterprise/backups`, `/:id/verify` (`enterprise.js:1681, 1726`) | No UI. |
| **Scan compare** | `GET /scans/compare/:leftId/:rightId` (`enterprise.js:554`) | Fits the new "Scan again" runs, but is not wired. |
| **Asset 360 / verify** | `GET /enterprise/assets/:id/360`, `POST /enterprise/assets/:id/verify` (`enterprise.js:218, 228`) | No UI. |
| Others | `/auth/register`, `POST /scans`, `POST /scans/bulk`, `/risk/context`, `/risk/override`, `/enterprise/applications` (GET, POST), `/enterprise/services`, `/enterprise/crypto-inventory`, `/enterprise/pqc-discovery`, `/enterprise/coverage`, `/enterprise/hndl`, `PUT /enterprise/hndl-context`, `/enterprise/threat-scenarios`, `/enterprise/agility-vendor` (3 routes), `POST /enterprise/baselines`, `/enterprise/migration-tasks` (GET, PUT), `/enterprise/reports/catalog`, `/enterprise/capability-register`, `PATCH /enterprise/warnings/:id`, `/cbom/snapshots/:id`, `/enterprise/scan-jobs` | No caller. These are either API-only features or unfinished. `POST /scans` is listed in the in-app API reference (`HelpPages.jsx:178`). |

**Scanner routes never called by `worker.py`:**
- `POST /api/worker/register`
- `POST /api/worker/results/chunk`
- `POST /api/worker/token/exchange`
- `GET /api/worker/asset-decisions`

The checked list of worker calls is at `worker.py:3538-4291`.

### 2.3 Response handling

- **Errors are returned raw:** 105 handlers send `res.status(500).json({ error: err.message })`, so database messages such as "Data too long for column 'component'" reach the browser. There is no Express error middleware.
- **Failures are hidden as empty data:** in `App.jsx:311-319` the frontend wraps every load in `.catch(() => [])` or `.catch(() => null)`. When an endpoint fails, the page shows "no data" instead of an error.

## 3. Frontend pages

### 3.1 Dead pages

These files are not imported anywhere (checked against all imports in `frontend/src`):

| File | Lines |
|---|---|
| `pages/AdministrationPage.jsx` | 289 |
| `pages/UsersAdminPage.jsx` | 217 |
| `pages/RolesPermissionsPage.jsx` | 176 |
| `pages/SettingsPage.jsx` | 139 |
| `pages/AuditLogsPage.jsx` | 32 |

`AdminConsolePage.jsx` replaced them.

### 3.2 Polling load (measured)

`App.jsx:421-430` calls `loadAll()` every 5 s (`LIGHT_POLL_MS`) while the tab is visible, and `/enterprise/dashboard` every 30 s.

| Endpoint (every 5 s) | Bytes | Used? |
|---|---|---|
| `/assets` | 3,579,334 | yes |
| `/risk/register` | 286,734 | yes |
| `/scans` | 13,570 | yes |
| `/audit` | 13,338 | **no**: `audit` state is never read in `App.jsx` |
| `/scopes` | 12,375 | yes |
| `/risk/overview` | 6,072 | yes |
| `/workers` | 4,010 | yes |
| `/analytics/overview` | 125 | **no**: `analytics` state is never read |
| **Total per 5 s** | **3,915,558** | |

`/enterprise/dashboard` adds 4,824,379 bytes every 30 s.

With 10 scans, one open tab moves about 3.4 GB an hour, and this grows with every scan. The response is the same until a scan finishes.

### 3.3 Scan list limit

- `GET /scans` (`api.js:225-232`) returns only the 100 newest scans. Older scans silently drop out of Scan History, even though the app says scans are kept as evidence.
- The query also reads `result_json` for all 100 rows on every poll, only to count warnings.

### 3.4 Duplicated frontend logic

- **"Is the scanner online":** the same expression (`typeof w.connected === 'boolean' ? … : status`) is written 6 times in `App.jsx` (lines 389, 591, 600, 1158, 1236), once in `AdminConsolePage.jsx:121` and once in `AdministrationPage.jsx:31`.
- **"Time ago" text:** formatted separately in `ScannerPicker.jsx:6`, `ScannerSetupPage.jsx:24` and `AdministrationPage.jsx:277`.
- **`fmtDuration`:** defined twice, in `ScanInspectDrawer.jsx:314` and `ScanHistoryPage.jsx:14`.
- **Active scan statuses:** the list `'Request Created','Request Sent','Queued','Running','Assessing'` is hard-coded in `App.jsx`, `ScanHistoryPage.jsx` and `backend/src/routes/api.js` separately.
- **Run totals from text:** `ScanHistoryPage.jsx:103` reads risk and observation counts from the human-readable `message` text with a regex. If the backend wording changes, the run totals break. The numbers should come from a structured field.

## 4. Backend services

### 4.1 Scan ID collisions

- `generateAppScanId()` (`api.js:316-323`) and `/enterprise/reassess` (`enterprise.js:760-761`) build IDs as `<App>-<4 random digits>`, which gives 9,000 values per application.
- Neither checks whether the ID already exists.
- **Effect:**
  - By the birthday bound, a collision becomes likely (about 50%) after roughly 110 scans of the same application.
  - The `INSERT` then fails with a duplicate-key error. In `/scans/rescan-run` that rolls back the whole run.

### 4.2 Duplicated logic

| Logic | Copies |
|---|---|
| Creating a scan row | `queueAssetScan` (`api.js:466`), `/enterprise/reassess` (`enterprise.js:782`) and the worker result path (`worker.js:502`). `reassess` bypasses `queueAssetScan`, so it skips scanner choice (`pickScannerForJob`), the run grouping and the normalised metadata. |
| Building a rescan payload | `/scans/:id/rescan`, `/scans/:id/rescan-with-login` and `/scans/rescan-run` in `api.js` each copy the same field list. |
| Writing `risks` | `worker.js:636` (risks from the scanner) and `evidenceProcessor.js:2426` (risks from the backend rules), with different ID formulas and different length handling. |
| CBOM generation | `backend/src/cbom.js:138`, `worker/scanner_spec.py:276`, `worker/cryptoinv_agent/cbom.py:70` and `worker/cryptoinv_agent/engine.py:680`. The scanner sends its own `cbom_document` and the backend builds a second one for the same scan (`evidenceProcessor.js`, step 4). The two can differ. |
| IPv4/CIDR helpers | Only in `api.js` (`isValidIpv4Cidr:18`, `ipv4ToInt:637`, `ipInCidr:645`). Not duplicated, but kept in a route file. |

### 4.3 Incomplete modules (from the code's own comments)

- `api.js` `queueAssetScan` drops the host-login, cloud-API, software and PKI/KMS engines with the comment "the scanner has no working … collector yet".
- The matching tables and routes still exist: `cloud_resources`, `software_components`, `key_management_entities`, `/enterprise/agility-vendor`.

## 5. Database schema

### 5.1 Tables written but never read

Found by searching every table name for `INSERT/UPDATE/DELETE` and for `FROM/JOIN` in `backend/src`.

**Written only by `canonicalPersistence.js`:**
- `asset_observations`, `crypto_observations`, `pqc_observations`;
- `crypto_components`, `crypto_implementations`, `protocol_implementations`;
- `spki_public_keys`, `dependency_edges`, `service_instances`;
- `cloud_resources`, `software_components`, `key_management_entities`;
- `coverage_records`, `evidence_artifacts`, `assessment_limitations`.

**Written only by `worker.js:876`:** `scan_result_chunks`. Chunks are stored but never put back together.

**Effect:** every scan writes a normalised inventory twice. All dashboards are built from `scans.result_json` and `assets` instead (`evidenceProcessor.js`), so the normalised tables are dead weight and cannot be trusted as a second source.

### 5.2 Schema definition

These points were covered in ARCHITECTURE 7.2:
- 45 tables are created in `db.js`, but `schema.sql` defines only 6;
- changes are ad-hoc `ALTER` statements at start-up;
- start-up does not fail when the schema is wrong.

One more oddity: the `risks` table is written with an invalid column definition, which is patched by a string replace before it runs (`db.js:113`, `db.js:128`).

## 6. Middleware

| Check | Finding |
|---|---|
| Authentication | `requireAdminAuth` applies from `api.js:539`. `GET /health`, `/workers`, `/scans`, `/scans/:id` and `POST /auth/login`, `/auth/auto-session` are open. Verified on local and live (ARCHITECTURE 7.1). |
| Authorisation | `requirePermission()` (`securityGuard.js:48`) is used on 15 routes, all in `enterprise.js`. None of the `api.js` write routes check roles: an `auditor` or `executive` session can start scans, rescan, edit scopes and override risk severity (`/scans/*`, `/scopes/*`, `/risk/override`). |
| Errors | No error middleware. 105 handlers return raw `err.message`. |
| Input size | `express.json({ limit: '15mb' })` for every route. The largest scan result seen was 2.4 MB, so this is fine today. Chunked delivery was meant for larger results but is unfinished (5.1). |
| Logging | No request log. Audit entries are written per action (`recordAudit`). |
| Mounting | The API router is also mounted at `/` (`index.js:44`), so every admin route answers at the site root too. |

## 7. Workflows

| Workflow | Status | Issue |
|---|---|---|
| Scope → priorities → start → scanner → results → dashboards | Works | The lease renewal and over-length risk field that made scans repeat were fixed on 22 Dec. `started_at` can still end up later than `completed_at` after a re-lease. |
| Scan again / runs | Works (new) | Run totals are read from message text (3.4). `/enterprise/reassess` does not create runs (4.2). |
| Pause / cancel scan | Backend and worker only | No UI (2.2). |
| Scheduled reassessment | Stored only | Never executed (2.2). |
| Large results (chunks) | Backend half only | The worker never sends chunks, and the backend never assembles them (5.1). |
| Per-scanner credentials | Backend only | No UI. The shared token is used instead (2.2). |

## 8. Suggested fixes, by value

Most of these were done on 23 Dec (uncommitted); see section 9. Still open: closing the open read routes and `auto-session` on live, structured run totals, and the scanner enrolment UI.

1. **Security:** close the open read routes and `auto-session` on live, and add `requirePermission` to the `api.js` write routes.
2. **Load:** poll only what changed (scan status), not 3.9 MB every 5 s. Drop the unused `/audit` and `/analytics/overview` polls, and page `/scans` instead of the hard limit of 100.
3. **Correctness:**
   - make scan IDs collision-safe, for example by retrying on a duplicate key;
   - send structured run totals instead of parsing text;
   - route `/enterprise/reassess` through `queueAssetScan`.
4. **Finish or remove:** decide for each half-built module (scan control UI, schedules runner, chunked delivery, scanner enrolment UI) whether to finish it or delete it, together with its write-only tables.
5. **Clean-up:**
   - delete the 5 dead pages;
   - share one helper each for "is online", "time ago", the active statuses, the rescan payload and risk writing;
   - add an Express error handler that logs the detail and returns a generic message.

## 9. Fixes applied, 23 Dec 2026 (uncommitted, awaiting approval)

Sections 1–8 describe the code before these changes.

### 9.1 What changed

| Finding | Change | Files |
|---|---|---|
| ~40 routes with no caller (2.2) | 30 routes removed (106 → 76): `/auth/register`, `/scans/bulk`, `/risk/context`, `/risk/override`, applications (2), `/enterprise/assets` (3), services, crypto-inventory, pqc-discovery, `/cbom/snapshots/:id`, `/scans/compare`, scan-jobs, coverage, `PATCH warnings/:id`, hndl (2), `POST threat-scenarios`, agility-vendor (3), `POST baselines`, migration-tasks (2), reports/catalog, backups (2, a fake backup), capability-register. Kept: `POST /scans` (documented API), scan control, schedules, scanner enrolment, `/results/chunk`, and `/api/worker/asset-decisions` (part of scanner contract v2). Database tables are unchanged. | `routes/api.js`, `routes/enterprise.js` |
| No cancel button (2.2, 7) | **Stop** button on Scan History for a scan or a whole run, plus a **Stopped** filter. Queued scans, and running scans whose scanner lease has expired, stop at once. A running scan stops within about 15 s: the scanner's lease renewal (every 15 s) returns the stop request, and the subnet sweep and each port probe check it. Late results for a stopped scan are acknowledged but not stored. A "Cancel Requested" scan whose scanner died is finished when its lease runs out. | `worker/worker.py`, `routes/enterprise.js`, `routes/worker.js`, `ScanHistoryPage.jsx`, `App.jsx`, `utils/scanStatus.js` |
| Schedules never run (2.2) | Scheduler in `services/scheduleRunner.js`, started after the schema check, runs every 60 s. A schedule repeats one Scan History run daily, weekly or monthly through the same path as "Scan again". It is claimed atomically, so two servers never start it twice, and it is skipped while the previous scheduled run is still active. Missed runs are skipped, not replayed. **Schedule** / **Stop schedule** on each finished run. Stopping deactivates the row; it is not deleted. | `services/scheduleRunner.js`, `routes/enterprise.js`, `db.js` (7 columns), `index.js`, `ScanHistoryPage.jsx` |
| Chunks never sent or joined (5.1) | A result over 8 MB is sent by the scanner as 2 MB pieces of its JSON text (`domain: "transport"`). The server joins them, checks the sha256, parses the JSON, deletes the pieces and handles the result exactly like `POST /results`. Spool replay uses the same path. The old per-domain chunk mode is unchanged. | `worker/worker.py`, `routes/worker.js` |
| 3.9 MB every 5 s (3.2) | The 5 s poll fetches only `/scans` and `/workers`. Assets, risks, scopes and schedules reload when a scan reaches a final state, after a user action, and every 5 minutes. The dashboard reloads when a scan finishes and every 5 minutes. The unused `/audit` and `/analytics/overview` polls are removed. Returning to the tab refreshes the scan list, and the heavy data only if it is older than 5 minutes. | `App.jsx` |
| Scan ID collisions (4.1) | `generateAppScanId` checks the database: 12 tries with 4 digits, then 12 with 6 digits, then random hex. The insert also retries on a duplicate key. `/enterprise/reassess` now uses `queueAssetScan`. | `services/scanQueue.js`, `routes/enterprise.js` |
| Duplicated logic (3.4, 4.2) | One module for scan creation, the rescan payload and "run again" (`services/scanQueue.js`), used by `api.js`, reassess and the scheduler. One risk id and component rule (`services/riskStore.js`), used by `worker.js` and `evidenceProcessor.js`. Frontend: `isScannerOnline` and `fmtDuration` in `utils/uiHelpers.js` (replacing 9 inline copies), and the active statuses in `utils/scanStatus.js`. | as listed |
| Dead pages (3.1) | The 5 files are deleted (853 lines). | `frontend/src/pages` |
| Failures shown as "no data" (2.3) | Every load keeps the data already on screen when its request fails, and shows one warning naming what failed, only when the set of failures changes. A notice appears when it recovers. | `App.jsx` |
| Scan History stops at 100 (3.3) | `GET /scans?limit=&before=&before_id=` (default 100, max 500; still returns an array). **Load older scans** at the bottom of Scan History. | `routes/api.js`, `App.jsx`, `ScanHistoryPage.jsx` |
| Raw `err.message` to the browser (2.3, 6) | `services/httpErrors.js`: database, driver and programming errors are logged with an id, and the browser receives a generic message with the same `error_id`. Validation messages are kept. The audit counted 105; the actual count was 72 call sites (66 `500`, 5 catch-all `400`, 1 `503`), all replaced. | `routes/*.js`, `auth.js` |
| No global error handler (6) | `globalErrorHandler` in `index.js`. Invalid JSON returns 400 and a too-large body returns 413; anything else is a generic 500. | `index.js`, `services/httpErrors.js` |
| No roles on `api.js` writes (6) | `requirePermission`: scans, rescans, scopes and scope start/edit/delete require `write:scans`; priorities and risk treatment require `write:assessments`. Scan control, reassess and schedules require `write:scans`. Auditor and executive sessions can still read. | `routes/api.js`, `routes/enterprise.js` |

### 9.2 Tests run

All tests used synthetic data only. Scans used TEST-NET hosts (192.0.2.x), and every row created was removed afterwards. No real scan was queued, and nothing was sent to the live server.

| Test | Result |
|---|---|
| Backend `npm test` | 29 passed, 0 failed |
| Frontend `vite build` | passes |
| Worker pytest | 42 tests: 40 passed, 2 failed. The same 2 tests (`test_agent.py::test_cbom_and_secret_sanitization`, `test_local_fixture_servers_integration`) fail on the 9 Dec commit too: they test `engine.py`, which is not on the scan path |
| Roles over HTTP (synthetic auditor session) | 27/27: 12 write routes return 403 for an auditor, reads return 200, admin passes the guard, removed routes return 404, no token returns 401 |
| Error helper (unit) | 8/8: a database error inside a 400 catch returns a generic 500 with an id, and the log line has the detail; validation messages are kept; the global handler returns 413 and a generic 500 |
| Cancel, backend (synthetic scans) | 7/7: queued scan stops at once; dead lease stops at once; live lease goes to Cancel Requested; the lease answer carries the request; scanner ack sets Cancelled; a second stop returns 409; late results are dropped |
| Cancel, worker (in the scanner image) | 5/5: port probe stops; subnet sweep stops in 0.08 s with no network use; `process_job` acknowledges the cancel and uploads no results; a running job stops 11 s after the stop request (lease tick 15 s) |
| Schedules (synthetic scans, synthetic scanner that never polls) | 19/19: next-run maths (daily, weekly, 31 Jan → 28 Feb); validation (400, 404, 403, 409); two runners at once start the run exactly once; new scans keep the scanner and point back to the run; next run moves a week ahead; skipped while the previous run is active; stop keeps the row; a stopped schedule does not run |
| Chunks (worker in the scanner image → local backend) | 7/7: a 9.4 MB result goes as 5 pieces; the server joins it, checks it and handles it like `/results`; a replay works; a wrong sha256 returns 422; a small result uses one request; no pieces are left behind |
| `/scans` paging | walking pages of 3 returns all scans in order, with no duplicates |
| Browser (headless Edge) | Stop → confirm → "Stopping"; the Schedule dialog opens and closes (not saved); filter chips and the scan count are shown; no horizontal overflow. In 40 s after load only `/scans` and `/workers` were requested: 18 requests, 44,553 bytes (before: about 31 MB in the same time) |

### 9.3 Still open

- **Structured run totals:** Scan History still reads the risk and observation counts from the message text. Fixing it needs per-scan counts that the database does not store today: risks are stored per asset.
- **"Time ago" helper:** not unified. The copies in `ScannerPicker.jsx` and `ScannerSetupPage.jsx` use different rules.
- **CBOM built twice (4.2):** left as is. The scanner's CBOM records what the scanner saw. The backend's CBOM is built from the stored evidence and backend rules. Merging them changes what the evidence says, so it needs a product decision.
- **Open read routes / `AUTO_LOGIN` on live (6):** not changed.
- **Upload to live:** the changed backend, frontend and worker bundle are local only.
- **Restart:** the backend restarts by itself (`node --watch`). The running scanner containers still run the old `worker.py` until they are rebuilt or re-downloaded. The worker bundle was rebuilt (57 files, no secrets).
