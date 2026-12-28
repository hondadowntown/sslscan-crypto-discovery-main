# ZENO Quantum Clarity: Current Architecture and Gaps

Written from the repository on branch `Z3` (commit `d056a5a`) on 2026-12-23. Where a statement was checked by running something, the check is named. Nothing in the application was changed for this review.

## 1. What the system does

ZENO finds the cryptography in use on an organisation's network (TLS/SSL, SSH, certificates, key exchange groups) and rates how ready each system is for post-quantum cryptography.

It has three parts:

- A **web app** where users define scopes, start scans and read dashboards.
- A **backend API** that stores everything and works out the risks.
- One or more **scanners** (workers) that run inside the customer's network. Each scanner asks the backend for work, scans, and sends the results back.

The backend never scans anything itself. A test checks this (Section 29 in `backend/tests`).

```
 Browser (React SPA)                  Customer network
 ┌──────────────────┐                 ┌──────────────────────────────┐
 │ frontend/        │                 │ Scanner (Docker, Python)     │
 │ hash routes #/…  │                 │ worker/worker.py             │
 └────────┬─────────┘                 │ sslscan · testssl.sh ·       │
          │ HTTPS, Bearer token       │ ssh-audit · pqcscan · openssl│
          ▼                           └──────────────┬───────────────┘
 ┌──────────────────────────────┐   polls, HTTPS,     │
 │ backend/ (Node 22, Express 4)│◄────────────────────┘
 │ /api/*        admin routes   │   Bearer worker token
 │ /api/worker/* scanner routes │
 └────────┬─────────────────────┘
          ▼
 ┌──────────────────┐
 │ MySQL (ssl_app)  │  45 tables, created at start-up
 └──────────────────┘
```

## 2. Repository layout

| Folder | Status | Contents |
|---|---|---|
| `frontend/` | Active | React 19 + Vite 6 single-page app (≈26,500 lines incl. CSS) |
| `backend/` | Active | Express API, MySQL access, rules and evidence processing (≈12,700 lines) |
| `worker/` | Active | Python 3.12 scanner, Dockerfile, compose file, `cryptoinv_agent` package (≈16,000 lines) |
| `frontend2/`, `backend2/` | Old copies | Tracked in git (51 and 23 files). Not used by the active app. |
| `results/` | Old output | 4 scan XML files, tracked in git |
| `USER_GUIDE.md` | Docs | User guide (dated 14 Dec) |

## 3. Technology stack (versions as installed)

| Layer | Technology |
|---|---|
| Frontend | React 19.3.1, Vite 6.4.6, `sonner` (toasts), `xlsx` 0.18.5 (Excel export). No router library: routing uses `window.location.hash`. No TypeScript, no linter. |
| Backend | Node.js 22.12, Express 4.22.3, `mysql2` 3.24.6 (pool of 10), `cors`, `dotenv`. ES modules. No TypeScript, no linter. |
| Database | MySQL, database `ssl_app`. |
| Scanner | Python 3.12-slim image. External tools: `sslscan` (apt), `testssl.sh` v3.2.0 (SHA-256 checked), `ssh-audit` 3.3.0, `pqcscan` 0.8.0 (SHA-256 checked), `openssl`, `dnsutils`, `openssh-client`, `sshpass`. Python dependencies are pinned with hashes (`requirements.lock`). |
| Hosting | Live server: frontend `https://zenopqc.com`, API `https://zenopqc.com/zeno/api` (previously `https://vestoncore.com/zeno/api` on a cPanel/Passenger Node host, `/home/wwwvesto/nodeapp`). Local development: backend on port 8010, Vite on 5173 with a `/api` proxy. |

## 4. Backend

### 4.1 Entry point: `backend/src/index.js`

- `app.js` and `server.js` only import `src/index.js`.
- CORS allows `zenopqc.com`, `www.zenopqc.com`, the previous hosts `zeno.vestoncore.com` and `vestoncore.com`, and localhost:5173.
- JSON body limit: 15 MB.
- Security headers are set by hand: HSTS, `nosniff`, `X-Frame-Options: DENY`, `no-referrer`, and a CSP that allows `'unsafe-inline'`.
- The same routers are mounted under several base paths (`/api`, `/zeno/api`, `/zeno2/api`, `/ssl/api`, and `/`), so the app works behind cPanel sub-paths.
- If `frontend/dist` exists, the backend also serves the built SPA.
- `ensureSchema()` runs after the server starts listening.

### 4.2 Routes

| File | Lines | Routes | Auth |
|---|---|---|---|
| `routes/api.js` | 1,790 | 35 | `router.use(requireAdminAuth)` from line 539. The routes above that line are open (see 7.1). |
| `routes/enterprise.js` | 1,827 | 58 | Mounted after the admin guard |
| `routes/worker.js` | 928 | 13 | `requireWorkerAuth` on every route |

Scanner protocol (`/api/worker/*`):

- `register`, `heartbeat`;
- `jobs` (lease a job), `jobs/:id/lease` (renew);
- `progress`, `control/:id`, `control-ack`;
- `results`, `results/chunk`, `fail`;
- `token/exchange`, `bundle`, `asset-decisions`.

### 4.3 Services

| Service | Lines | Role |
|---|---|---|
| `evidenceProcessor.js` | 2,475 | Turns scanner results into assets, certificates, risks and CBOM snapshots; builds dashboard data |
| `governanceOperationsEngine.js` | 1,563 | Governance, compliance and roadmap data |
| `cryptoRulesEngine.js` | 617 | The 10 policy rules |
| `reportingEngine.js` | 578 | Reports |
| `canonicalPersistence.js` | 303 | Writes normalised crypto inventory tables |
| `securityGuard.js` | 285 | Dispatch rules (which scanner may take which job), payload sanitising |
| `workerBundle.js` | 162 | Builds the scanner download from `worker/` or a prebuilt `worker-bundle.tar.gz` |
| `scannerContractValidator.js` | 122 | Checks results against `contracts/scanner-saas-contract.v2.json` (lease TTL 300 s) |
| `cbom.js` | 789 | CycloneDX 1.6 / 1.7 CBOM export |

### 4.4 Authentication (`backend/src/auth.js`)

**Users:**
- Sessions are random tokens. Only their SHA-256 hash is stored, in `user_sessions`.
- `ADMIN_TOKEN` from `.env` also works as a master admin token.
- Roles (admin, architect, analyst, auditor, executive) are stored. `requirePermission()` (`services/securityGuard.js`) checks them on 15 routes, all in `enterprise.js`. The `api.js` routes check only that a session exists (corrected 23 Dec; see AUDIT.md section 6).

**Scanners:**
- Per-scanner enrolled credentials (`scanner_credentials`, hashed).
- Or the shared bootstrap `WORKER_TOKEN`.

**Logins for hosts:** a typed host login is encrypted in the browser for one scanner's public key (`utils/scannerCrypto.js`). The backend only stores the encrypted blob.

### 4.5 Database (`backend/src/db.js`)

- 45 tables are created with `CREATE TABLE IF NOT EXISTS` at start-up. Columns added later use `ALTER TABLE … ADD COLUMN` statements.
- A `schema_migrations` table exists.
- Main groups of tables:
  - **scanning:** `scans`, `scan_scopes`, `workers`, `worker_logs`, `scanner_credentials`, `scan_result_chunks`, `ingestion_idempotency_ledger`;
  - **inventory:** `assets`, `certificates_catalog`, `crypto_components`, `crypto_observations`, `spki_public_keys`, `pqc_observations`, `service_instances`, `dependency_edges`;
  - **risk:** `assessments`, `risks`, `warnings_register`, `threat_scenarios`, `hndl_context_profiles`;
  - **governance:** `organizations`, `users`, `user_sessions`, `audit_logs`, `methodology_configs`, `compliance_baselines`, `migration_tasks`, `cbom_snapshots`.
- Scan requests and results are stored as JSON (`request_json`, `result_json`, `payload_json`).

## 5. Frontend

- `src/App.jsx` (1,482 lines, 35 `useState` hooks) holds the global state: scans, assets, workers, scopes. It also holds most actions (start scan, rescan, import) and passes them to the pages as props. There is no shared store or context.
- 30 pages in `src/pages`, 8 components, 5 utilities.
- Routing: `#/<tab>` hash routes, read in `App.jsx`.
- API access: `src/api.js`.
  - The base URL is `VITE_API_BASE_URL`, defaulting to the live server.
  - The session token is kept in `localStorage`.
- Data is refreshed by polling. When a scan finishes, all data is reloaded.
- Styling: plain CSS. `styles.css` alone is 6,990 lines.
- Build check: `npx vite build` passes. It produces one JS bundle of about 775 KB, and Vite warns about the chunk size.

## 6. Scanner (worker)

- `worker.py` is a single 4,311-line script. The container starts it with `CMD ["python","-u","worker.py"]`.
- **Loop:**
  1. Replay results that are waiting in the spool.
  2. Poll `GET /api/worker/jobs`.
  3. Run one job at a time.
  4. Post the results.
- **Background thread:** sends a heartbeat every poll interval and renews the job lease every 60 s. Added in `b068b00`.
- **Subnet scans:** a TCP sweep of 18 probe ports with 32 threads, then sslscan, testssl.sh, ssh-audit and STARTTLS probes on each live host.
- **Failed deliveries:** results are saved to `scans/spool/` and sent again later.
- **Install:** the backend generates a setup file (`.sh` or `.bat`). It downloads the worker bundle, writes `.env` and runs `docker compose up -d --build`.
- `cryptoinv_agent/` (37 files) is a Python package. Its FastAPI/Typer CLI is installed in the image. `worker.py` imports only its `engines` module.

## 7. Architectural gaps

Ordered by risk. "Verified" means checked by a command during this review.

### 7.1 Critical: security

1. **Scan data can be read without signing in on the live server.**
   - `GET /scans`, `GET /scans/:id` and `GET /workers` are declared before the admin guard in `api.js`.
   - Verified with a plain GET, no token, on both the local backend (23 Dec: `/scans` 200, `/workers` 200, `/audit` 401) and live:
     - `https://vestoncore.com/zeno/api/scans` returned HTTP 200 with 11 scans;
     - `/scans/QCARM2-9182` returned HTTP 200;
     - `/audit` returned 401, as expected.
   - Scan detail includes the internal network map: hosts, open ports, certificates and weaknesses.
2. **Anyone can get an admin session on the live server.**
   - `POST /auth/auto-session` hands out a 7-day session for the first active user when `AUTO_LOGIN=true`.
   - Verified: the live server and the local backend both returned HTTP 200. The token was not read or kept.
   - The code comment says this is for local installs only.
3. **Roles are only partly enforced.** 15 `enterprise.js` routes use `requirePermission()`. The `api.js` write routes (start scan, rescan, edit scope, risk override) accept any valid session, including `auditor` and `executive`.
4. **Secrets and scan evidence are in git.**
   - `worker/docker-compose.yml` has a default `WORKER_TOKEN`, which is also in the history.
   - 57 scanner output files are tracked under `worker/scans/`, plus 4 under `results/`.
   - These files describe internal hosts.
5. **No rate limiting** on `/auth/login` or the scanner routes.
6. **The token is stored in `localStorage`**, so any XSS could read it, and the CSP allows `'unsafe-inline'`.
7. **The scanner container runs as root.** The Dockerfile has no `USER` line.

### 7.2 High: reliability and data integrity

1. **The schema is defined in two places.** `schema.sql` creates 6 tables, `db.js` creates 45, and changes are ad-hoc `ALTER` statements at start-up. A fresh install from `schema.sql` would not work. There is no versioned migration step.
2. **Schema errors at start-up do not stop the server.** `ensureSchema()` runs after `listen()`, and a failure is only logged.
3. **String limits break whole result deliveries.** Example: `risks.component VARCHAR(255)` rejected a subnet result, so the scan ran three times (fixed on 22 Dec by deduplicating and trimming that one field). Other free-text columns fed from scanner data have no such guard.
4. **Scan timestamps can go backwards.** A re-leased scan can end up with `started_at` later than `completed_at`. The result of an older delivery overwrites the newer run.
5. **One job at a time per scanner.** A /24 subnet takes about 23 minutes, and a second scope waits behind it.

### 7.3 Medium: maintainability

1. **Very large files:**
   - backend: `evidenceProcessor.js` 2,475 lines, `enterprise.js` 1,827, `api.js` 1,790;
   - scanner: `worker.py` 4,311;
   - frontend: `App.jsx` 1,482, `styles.css` 6,990.

   Business logic, SQL and HTTP handling are mixed in the route files.
2. **No frontend state layer.** All state and actions are in `App.jsx` and passed down as props.
3. **Duplicate and dead code is tracked.** This includes `frontend2/`, `backend2/`, unused pages (`UsersAdminPage`, `RolesPermissionsPage`, `SettingsPage`) and 81 `__pycache__` files.
4. **Deployment settings are hard-coded:**
   - the live URL is the default API base in `src/api.js`;
   - the CORS list and mount paths are in `index.js`;
   - `docker-compose.yml` defaults to `/zeno2/api`, while live uses `/zeno/api`.
5. **No linting, formatting or type checking**, and no CI (there is no `.github/` folder).
6. The worker bundle (`worker-bundle.tar.gz`) is a build artefact tracked in git, and it must be rebuilt by hand with `npm run pack-worker`.

### 7.4 Testing gaps

| Suite | Result in this review |
|---|---|
| Backend `npm test` (node:test, 29 tests, sections 16–29) | **Ran: 29 passed, 0 failed** |
| Frontend | No tests exist. `vite build` passes. |
| Worker pytest (`worker/tests`, 42 tests) | **Ran (23 Dec), in a throwaway container from the worker image with pytest 8.3.4: 40 passed, 2 failed.** Failing: `test_agent.py::test_cbom_and_secret_sanitization` (expects 1 observation, code makes 4) and `test_agent.py::test_local_fixture_servers_integration` (expects 2 live assets, gets 3). The same 2 fail on commit `1ae267e` (9 Dec), so they predate the December changes: the tests and `cryptoinv_agent` have drifted apart. |
| Dependency audit (`npm audit`) | **Not run.** The npm registry on this machine (`registry.npmmirror.com`) does not support audit. `xlsx` 0.18.5 is the last npm release of SheetJS and has public advisories; check it against the official advisory list. |
| End-to-end (UI → backend → scanner) | None automated. |

## 8. Suggested order of work

Not started; each item needs approval first.

1. Put `GET /scans`, `/scans/:id` and `/workers` behind the admin guard, and set `AUTO_LOGIN` off on the live server. These are the two critical exposures.
2. Rotate `WORKER_TOKEN`, remove it from `docker-compose.yml`, and untrack `worker/scans/`, `results/` and `__pycache__`.
3. Add `requirePermission()` to the `api.js` write routes, using the existing role list.
4. Add rate limiting on login, and run the scanner container as a non-root user.
5. Make `db.js` the single schema source with numbered migrations, and fail start-up when the schema is wrong.
6. Split `api.js`, `enterprise.js`, `evidenceProcessor.js` and `worker.py` into modules. Add ESLint and Ruff, and set up CI that runs the backend and worker tests.
