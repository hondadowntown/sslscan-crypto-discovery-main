# Zeno Quantum Clarity — Enterprise User Guide

**Version:** 2.1.0  
**Platform:** Enterprise Cryptographic Discovery, Post-Quantum Readiness & Migration Management SaaS + Distributed Customer Scanner

---

## 1. Platform Architecture Overview

Zeno Quantum Clarity separates **governance and analytics (SaaS)** from **network and infrastructure discovery (Customer Scanner)**:

```text
Customer Infrastructure (On-Prem / Cloud / Hybrid / OT)
   ▲
   │  Local read-only protocol-aware discovery (TLS, SSH, DB, SMB, RDP, PQC, CBOM)
   ▼
Zeno Customer Scanner (Docker / Linux / Windows)
   │
   │  OUTBOUND HTTPS ONLY (Zero inbound firewall ports required)
   │  Shared v2.0.0 Contract + Bearer Token + Idempotency-Key
   ▼
Zeno Quantum Clarity SaaS (Backend API + Canonical MySQL DB + Web UI)
```

- **Zero Direct SaaS Scanning:** The SaaS backend never connects to or probes customer infrastructure directly.
- **Zero Secret Storage:** Customer passwords, private keys, and recovery keys are never stored in or transmitted to the SaaS platform.
- **One Canonical Database:** All dashboards, tables, 20-tab scan results, 18 enterprise reports, and exports reconcile against the exact same database records.

---

## 2. Quick Start & Installation

### 2.1 SaaS Backend & Frontend
1. **Configure Backend (`backend/.env`):** Set MySQL credentials (`DB_HOST`, `DB_USER`, `DB_PASSWORD`, `DB_NAME`), `ADMIN_TOKEN`, `WORKER_TOKEN`, and `DATA_ENCRYPTION_KEY`.
2. **Start Backend:**
   ```bash
   cd backend
   npm install
   npm start
   ```
   On startup, `initDb()` automatically runs idempotent, non-destructive versioned migrations (`schema_migrations`) while preserving existing data.
3. **Start or Build Frontend:**
   ```bash
   cd frontend
   npm install
   npm run build   # Production bundle (dist/)
   npm run dev     # Local development server
   ```

### 2.2 Customer Scanner Worker (`Discovery Management → Collection Setup`)
1. Open the SaaS UI and navigate to **Discovery Management → Collection Setup**.
2. Enter your **Worker ID**, **SaaS API URL**, and **Install Directory**.
3. Download the generated **Windows Setup Script (`.bat`)** or **Linux Setup Script (`.sh`)**, or copy the `.env` configuration into `worker/.env`.
4. Ensure **Docker Desktop** (Windows/macOS) or **Docker Engine** (Linux) is running, then launch the collector:
   ```bash
   cd worker
   docker compose up -d --build
   ```
5. Verify installed cryptographic tools inside the container:
   ```bash
   docker exec sslscan-worker python3 worker.py --doctor
   ```
6. Return to **Collection Setup** or **Scanner Fleet** to confirm the scanner status is **Online / Healthy**.

---

## 3. Managing the Scanner Fleet (`Discovery Management → Scanner Fleet`)

- **Enroll New Scanner:** Click **+ Enroll Scanner**, specify Location, Provider, Network Zone, Authorized Scopes (CIDRs/hostnames), Available Engines, and Max Concurrent Jobs. Copy the one-time `zscn_*` token immediately.
- **Approve Scanner:** Newly enrolled scanners start in `pending_approval` and cannot receive jobs until an Admin clicks **Approve**.
- **Credential Lifecycle:** Use **Rotate Key** to issue a new token and invalidate the old one, **Deactivate** to pause dispatch temporarily, or **Revoke** to permanently block a compromised scanner.
- **Authorized Dispatch Gate:** Jobs are dispatched **only** to scanners that are approved, active, tenant-matched (`org_id`), within authorized CIDR/scope boundaries, API-compatible (`v2.0.0`), engine-capable, and under concurrency capacity.

---

## 4. Creating & Running Assessments

### 4.1 9-Step Assessment Wizard (`Discovery Management → Create Assessment`)
1. **Organization & Application:** Enter Application Name (required) plus optional ID, owners, criticality, data classification, and confidentiality lifetime.
2. **Environments & Deployment:** Select Production, Staging, UAT, Dev, or Custom environments across On-Premises, Cloud, Multi-Cloud, or Hybrid (AWS, Azure, GCP, OCI, Alibaba, Local KSA, Private, or Custom Cloud).
3. **Targets & Scope:** Add individual IPv4/IPv6 addresses, FQDNs, IP ranges (`10.0.0.1-10.0.0.50`), IPv4 subnets (`/24`), bounded IPv6 CIDRs, or combined targets. Configure **Exclusions** (exclusions always win).
4. **Profile & Engines:** Choose a declarative profile:
   - `discover` — Reachability & service typing only (no crypto handshakes).
   - `tls` — Full SSL/TLS, STARTTLS, certificates, cipher suites, named groups, and PQC hybrid discovery.
   - `ssh` — Pre-authentication SSH KEX, host keys, fingerprints, ciphers, MACs, and hybrid PQC KEX.
   - `standard` — Standard unauthenticated TLS + SSH discovery.
   - `full` — Complete applicable discovery across all qualified engines.
   - `conservative_ot` — Ultra-low-rate (`<= 1 req/s`), strictly read-only profile for OT, CCTV, IoT, and critical infrastructure within customer-approved maintenance windows.
5. **Scanner Assignment & Launch:** Assign an authorized scanner (or auto-select compatible) and click **Launch Assessment**. Each scan receives a readable ID in the format `<AppName>-<4-digits>` (e.g., `CoreBanking-4821`).

### 4.2 Monitoring & Controlling Jobs (`Discovery Management → Scan Jobs` & `Scan History`)
- **Live Pipeline:** Track applicable execution stages, separated Execution vs. Ingestion progress, and active leases.
- **Pause / Resume / Cancel:** Control actions are sent to the scanner and confirmed only upon explicit worker acknowledgment (`paused`, `resumed`, `cancelled`).
- **20-Tab Scan Results Workspace:** Click **Inspect** on any scan in **Scan History** to view all 20 structured tabs (Overview, Assets, Services, Protocols, Ciphers, Key Exchange, Certificates, Public Keys, PQC, Dependencies, Cloud, Software, Key Management, CBOM, Coverage, Warnings, Limitations, Evidence, Diff, Raw) with 6-dimension filtering.
- **Scan Comparison (`Discovery Management → Scan Comparison`):** Compare two historical scans across 10 domains. Missing items due to timeouts or profile drift are marked `not_rediscovered` or `not_comparable` — never falsely claimed as `confirmed_removed`.

---

## 5. Navigating the 7 Enterprise Modules

| Module | Key Views | What You Can Do |
| --- | --- | --- |
| **1. Overview** | Executive Dashboard, Quantum Readiness Dashboard, Assessment Coverage Dashboard | View reconciled real-DB KPIs, 9-dimension readiness scores (suppressed transparently if evidence gates are unmet), 12 interactive charts, and 9-slice/11-state coverage with explicit denominator disclosure. |
| **2. Asset Management** | Applications, Environments, Infrastructure Inventory, Services & Protocols, Cloud Resources, Software Inventory | Open the **11-tab Asset 360° Drawer**, manually verify asset ownership/classification (preserved across re-scans), distinguish `confirmed_tls` / `confirmed_ssh` / `confirmed_plaintext` / `unsupported_protocol` / `open_port_only`. |
| **3. Discovery Management** | Create Assessment, Scan Jobs, Scanner Fleet, Collection Setup, Scan History, Scan Comparison | Deploy scanners, enroll/rotate keys, run assessments, monitor stages, inspect 20-tab results, and diff historical runs. |
| **4. Cryptographic Inventory** | Cryptographic Asset Register, Algorithm Inventory, Certificate Inventory, Cryptographic Keys, Dependencies, CBOM | Inspect 23-attribute crypto register across 5 separated views, verified DER/SPKI SHA-256 vs. `PROV-CERT-*` provisional IDs, SPKI key-reuse clusters, interactive Dependency & Blast-Radius Graph, and CycloneDX 1.7 CBOM validation/consolidation. |
| **5. Quantum Readiness** | Quantum Vulnerabilities, PQC Discovery, HNDL, Crypto-Agility, Vendor PQC Readiness, Readiness Assessment | Review Shor/Grover quantum exposure separated from classical weaknesses, track ML-KEM/ML-DSA/SLH-DSA/hybrids, enter owner confidentiality lifetime (`X`) & migration duration (`Y`) for honest HNDL verdicts, and upload SHA-256 hashed vendor attestations. |
| **6. Governance & Migration** | Compliance, Risk Register, Migration Roadmap, Remediation, Reports & Exports | Validate applicability before activating NCA ECC/NCS, SAMA CSF, NIST, or Organizational baselines; track 17-attribute migration tasks in Roadmap/Table/Kanban views; download all 18 enterprise reports. |
| **7. Administration** | Rules, Baselines, Organizations, Users, Roles & Permissions, Notifications, Audit Logs, Settings | Switch Light/Dark theme, manage RBAC roles (`admin`, `architect`, `analyst`, `executive`, `auditor`), configure Regional Data Residency (`KSA-Riyadh`, `UAE-Dubai`, `EU-Frankfurt`, `US-East`, `On-Premises`), retention days, view `schema_migrations`, and create/verify HMAC-signed tenant backups. |

---

## 6. Exporting All 18 Enterprise Reports (`Governance → Reports and Exports`)

1. Choose **Date Basis**: `Report Date (Current)` or `Historical Observation Date`.
2. Select any of the **18 Enterprise Reports** (Executive Readiness, Technical Discovery, Infrastructure Inventory, Service Inventory, Crypto Inventory, Algorithm Inventory, Certificate Inventory, CBOM, PQC Discovery, Quantum Exposure, HNDL, Crypto-Agility, Vendor Readiness, Compliance, Migration Roadmap, Coverage, Warnings, Historical Comparison).
3. Review the **Count Reconciliation Banner** confirming exact parity across Scanner → Database → Dashboard → Table → Report → Export, plus explicit badges distinguishing **Collector Observations** from **SaaS-Derived Findings**.
4. Download in any applicable format: **PDF (`.pdf`)**, **Excel (`.xlsx`)**, **CSV (`.csv`)**, **JSON (`.json`)**, or **CycloneDX 1.7 / 1.6**.

---

## 7. Security & Operational Troubleshooting

- **Emergency Stop (Scanner):** Set `ZENO_EMERGENCY_STOP=1` in `worker/.env` (or create the configured sentinel file) to halt all scanner execution immediately.
- **Docker Pipe Error on Windows (`open //./pipe/dockerDesktopLinuxEngine`):** Start **Docker Desktop** and wait ~20–30 seconds until the tray icon shows *Engine running* (or run `Start-Service com.docker.service` in an Administrator PowerShell) before running `docker compose up -d --build`.
- **Database Column/Migration Updates:** Restart the backend server (`npm start`) after upgrading — `initDb()` applies all new tables and `ALTER TABLE` migrations automatically without deleting existing data.
- **Standalone Mode (Air-Gapped Environments):** The scanner can run completely offline via `python3 standalone.py` with identical scope limits, CBOM 1.7 validation, and 17-file canonical bundle output (`manifest.json`, `cbom-1.7.json`, `scan-report.txt`, `checksums.sha256`, etc.).
