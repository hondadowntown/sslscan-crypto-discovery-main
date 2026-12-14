# Zeno Quantum Clarity — Complete Application User Guide

This guide covers the complete end-to-end operation of **Zeno Quantum Clarity**, aligned 100% to the menus, screens, discovery engines (`01 → 07`), dashboards, and export workflows in your application.

---

## 1. Platform Architecture Overview

Zeno Quantum Clarity consists of three decoupled components:

1. **Web Workspace (`frontend/`)** — Enterprise UI organized into **Overview**, the 5-stage Zeno lifecycle (**01 Define → 02 Discover → 03 Diagnose → 04 Design → 05 Drive**), and **06 Administration**.
2. **Control Plane API & MySQL Database (`backend/`)** — Stores engagement scopes, worker heartbeats, canonical 20-domain scan evidence, CycloneDX 1.7/1.6 CBOMs, risk register states, and compliance baselines.
   - *Security rule:* The SaaS server **never** initiates direct network scans into your internal LAN.
3. **Customer Scanner Worker (`worker/`)** — Runs inside your laptop, server, or network segment (Docker / Linux / Windows) and polls the backend strictly over **outbound HTTP/HTTPS** (`POLL_INTERVAL=15s`, zero inbound firewall ports).

---

## 2. 5-Minute Quick Start (First Scan to CBOM)

1. **Sign In:** Open the web app and sign in with your administrator credentials. Check the top header pill (`1 Scanner Online` or `No Scanner Online`).
2. **Connect Scanner (`02 Discover → Collection Setup`):**
   - Download the Windows (`.bat`) or Linux (`.sh`) installer, **or** configure `worker/.env` and start Docker:
     ```powershell
     cd worker; docker compose up -d --build
     ```
   - *Local laptop note:* When running Backend locally on port `8010` and Worker inside Docker Desktop, set `SSLSCAN_API_URL=http://host.docker.internal:8010` in `worker/.env`.
3. **Create Scope (`01 Define → Engagement & Scope`):**
   - **Card 01:** Enter `Application Name` (e.g., `Corp-LAN`), `Environment` (`Production`), `Deployment Model` (`On-premises`, `Cloud`, or `Hybrid`), `Criticality`, `Data Classification`, and `Confidentiality Period`.
   - **Card 02:** Add a subnet under **Scan Subnets / CIDRs** (e.g., `192.168.2.0/24`) **or** add specific hosts/ports under **Add Individual Assets** (e.g., `192.168.2.10`, ports `443, 22, 8443`).
   - **Card 03:** Keep **Engines 01–03** checked (default unauthenticated discovery). Optionally expand and authorize **Engines 04–07** (Read-Only) if scanning hosts, cloud accounts, source/containers, or PKI/KMS.
   - Tick the authorization checkbox and click **Save Scope & Start Scan**.
4. **Inspect 20 Evidence Domains (`02 Discover → Scan History`):**
   - Wait until scan status shows `COMPLETED`, then click **Inspect** to view all **20 workspace tabs** (`Summary`, `Infrastructure`, `Services`, `Crypto Assets`, `Algorithms`, `Certificates`, `Keys`, `TLS/SSL`, `SSH`, `PQC Evidence`, `Authenticated`, `Cloud`, `Software`, `Key Mgmt`, `CBOM`, `Risks`, `Compliance`, `Coverage`, `Warnings`, `Raw Evidence`).
5. **Explore Cryptographic Registers (`02 Discover → Cryptographic Inventory`):**
   - Expand the **Cryptographic Inventory** sub-menu in the left sidebar to audit:
     - `Cryptographic Asset Register`
     - `Algorithm Inventory`
     - `Certificate Inventory`
     - `Cryptographic Keys`
     - `Dependencies`
6. **Review Dashboards & Export CBOM (`Overview` & `05 Drive → Progress & Reporting`):**
   - Check **Overview → Executive Dashboard**, **Quantum Readiness Dashboard**, and **Assessment Coverage Dashboard**.
   - Open **05 Drive → Progress & Reporting** (or **02 Discover → CBOM Library**) to download **CycloneDX 1.7 CBOM**, **CycloneDX 1.6 CBOM**, **Executive Report (`.txt`)**, **Risk Register (`.json`)**, and **Scan CSV**.

---

## 3. Left Sidebar Menu Reference

### Overview (4 Views)
| Menu Item | Purpose |
| :--- | :--- |
| **Executive Dashboard** | Live KPIs (Quantum Readiness Gate/Score, Discovered Services, Shor-Exposed Assets, HNDL-At-Risk Systems), Readiness Distribution Bar (`PQC-Ready`, `Hybrid`, `Classical-Safe`, `Quantum-Vulnerable`), Governance Milestones, and Monitored Applications & Services table. |
| **Quantum Readiness Dashboard** | Composite Governance Gate (`Zeno-QRM-v2.0` — never fabricates scores when evidence gates are unmet), 9 Readiness Dimension cards, Quantum vs. Classical Vulnerability Breakdown, and filterable Application Readiness Posture table. |
| **Assessment Coverage Dashboard** | 11-State Asset & Target Accounting Ledger (distinguishing assessed hosts, closed ports, unreachable targets, and exclusions), Dimension Coverage Tabs, and Reassessment Candidate Queue. |
| **User Guide** | Interactive in-app manual with live scanner telemetry, search filter, copyable Docker commands, and direct navigation links to every screen. |

---

### 01 Define (3 Views)

#### A. Engagement & Scope
- **Card 01 — Application & Business Context:**
  - `Application / System Name`: Logical name used to group scans and generate readable scan IDs.
  - `Environment`: `Production`, `Staging`, `Development`, `DR`, etc.
  - `Application Criticality`, `Data Classification`, `Confidentiality Period`: Drives **Harvest-Now, Decrypt-Later (HNDL)** risk prioritization.
  - `Deployment Model`: `On-premises`, `Cloud`, or `Hybrid` (automatically adapts hosting platform options).
- **Card 02 — Infrastructure Scope:**
  - **Scan Subnets / CIDRs:** Enter CIDR ranges such as `192.168.2.0/24` or `10.10.0.0/24` for automatic host liveness + service discovery.
  - **Add Individual Assets:** Enter exact `IP Address / Hostname`, `Asset Type` (`Auto-detect`, `Web Server`, `Load Balancer`, `VPN Gateway`, `Database`, etc.), and `Service Ports` (e.g., `443, 22, 8443, 3389`).
- **Card 03 — Cryptographic Discovery Engines (01 → 07):**
  - **Engines 01–03 (Unauthenticated Network Discovery — Enabled by Default):**
    - `01` Infrastructure & Non-Intrusive Service Banner Identification
    - `02` Network TLS/SSL/SSH & X.509 Certificate / DER / SPKI Extraction
    - `03` Post-Quantum & Hybrid KEM Named-Group Probing (`ML-KEM` / `Kyber`)
  - **Engines 04–07 (Require Separate Read-Only Authorization):**
    - `04 — Authenticated Discovery Engine`: Select domains (`Linux Host`, `Windows Host`, `Databases (TDE)`, `Network Devices`, `Storage`, `Backups`, `Virtualization`, `Kubernetes`), read-only username, credential env/vault reference, and optional target override, then tick **Separately Authorized (Read-Only)**.
    - `05 — Cloud Cryptographic Discovery Engine`: Select provider (`AWS`, `Azure`, `GCP`, `OCI`, `Alibaba`, `Local KSA`, `Private`, `Custom`), Account/Subscription ID, Regions, and read-only credential ref, then tick **Separately Authorized (Read-Only)**.
    - `06 — Software Cryptographic Discovery Engine`: Select artifact type (`Source Code`, `Dependency Manifests`, `Crypto Libraries`, `Config Files`, `Certificates`, `Container Image`, `SBOM`, `CBOM`) and container/mounted paths (e.g., `/workspace`), then tick **Separately Authorized (Read-Only)**.
    - `07 — Key Management Discovery Engine`: Select PKI/KMS/HSM provider (`Enterprise PKI`, `ADCS`, `EJBCA`, `AWS KMS`, `Azure Key Vault`, `GCP KMS`, `HashiCorp Vault`, `Thales Luna HSM`, etc.), endpoint, and credential ref, then tick **Separately Authorized (Read-Only)**.
- **Right Panel — Saved Scopes:**
  - Lists all previously saved scopes. Click **Edit** to load any saved scope back into the form (including Engines `01–07` settings) and click **Update Saved Scope**, or click **Delete** to remove it.

#### B. Business Priorities
- Select any saved scope to refine `Criticality`, `Data Classification`, and `Confidentiality Period` (`< 1 year` up to `More than 20 years`) and view live **HNDL Priority** (`Critical`, `High`, `Moderate`, or `Baseline`).

#### C. Architecture & DIWs
- Visualizes Data-in-Motion / Data-in-Use / Digital Interaction Workflows (DIWs), hosting zones, connected collectors, and discovered endpoints per scope.

---

### 02 Discover (6 Views + 5 Sub-Menus)

1. **Collection Setup:**
   - Displays live registered collectors, version, heartbeat age (`Just now` / `Online`), and detected cryptographic tools (`openssl`, `sslscan`, `nmap`, `ssh-audit`).
   - Generates one-click Windows (`.bat`) and Linux (`.sh`) worker setup scripts pre-filled with your SaaS API URL.
2. **Run Scan / Import:**
   - Displays all saved scopes from **Engagement & Scope** so you can select one or multiple scopes and dispatch scan jobs immediately to your online worker.
3. **Scan History:**
   - Searchable, filterable (`ALL`, `COMPLETED`, `RUNNING`, `QUEUED`, `FAILED`), paginated ledger of all scan executions.
   - Actions per scan: **Inspect** (opens the **20-Tab Scan Results Workspace**), **Re-scan**, **Load into Scope Form**, and **Delete**.
4. **CBOM Library:**
   - Per-asset Cryptographic Bill of Materials catalog with one-click **CycloneDX 1.7** and **CycloneDX 1.6** JSON downloads.
5. **Cryptographic Inventory (Expandable Sub-Menu):**
   - **Cryptographic Asset Register:** Unified 23-attribute register of discovered TLS/SSH services, protocols, key lengths, PQC status, and owners.
   - **Algorithm Inventory:** Breakdown of symmetric, asymmetric, hashing, key-exchange, and signature algorithms with Shor/Grover quantum impact classification.
   - **Certificate Inventory:** X.509 leaf & chain certificates, issuers, validity dates, key sizes, self-signed flags, and SHA-256 fingerprints.
   - **Cryptographic Keys:** Public key material, key lengths, SPKI reuse tracking, and KMS/HSM lifecycle metadata.
   - **Dependencies:** Interactive cryptographic dependency mapping between applications, hosts, certificates, and protocols.
6. **Coverage & Evidence:**
   - Analytical breakdown of protocol distribution, cipher strength, certificate expiry windows, and scan evidence completeness.

---

### 03 Diagnose (3 Views)
1. **PQC Readiness:** Evaluates classical protocol hygiene alongside Post-Quantum readiness (`ML-KEM`, `ML-DSA`, `SLH-DSA`, hybrid TLS/SSH groups).
2. **Quantum Risk Register:** Full list of automated & contextual cryptographic risk findings with effective severity (`Critical`, `High`, `Medium`, `Low`) and direct treatment state controls.
3. **Dependencies & Gaps:** Highlights shared certificate blast-radius risks, unencrypted HTTP ports, and missing PQC hybrid support.

---

### 04 Design (3 Views)
1. **Target Requirements:** Evaluates live scan evidence against database-backed `compliance_baselines` (**NIST SP 800-52r2 / 800-57 / 800-131Ar2**, **NCA ECC-1:2018 / ECC-2:2024**, **NCA NCS-1:2020**, **SAMA Cyber Security Framework**, and **NIST FIPS 203 / 204 / 205**).
2. **Migration Roadmap:** Automatically organizes remediation into **4 Migration Waves**:
   - `Wave 1`: Immediate hygiene (deprecated SSL/TLS 1.0/1.1, RC4/3DES/MD5, 1024-bit RSA, expired certificates)
   - `Wave 2`: TLS 1.3 & modern AEAD standardization + crypto-agility preparation
   - `Wave 3`: Hybrid PQC key-exchange (`X25519MLKEM768` / FIPS 203 `ML-KEM`) rollout on HNDL-exposed endpoints
   - `Wave 4`: Post-quantum digital signatures & PKI transition (FIPS 204 `ML-DSA` / FIPS 205 `SLH-DSA`)
3. **Validation Plan:** Pre-production interoperability, latency, packet-size (MTU), and rollback verification checklist for PQC migration waves.

---

### 05 Drive (3 Views)
1. **Actions & Milestones:** Update risk findings between `Open`, `In Progress`, and `Mitigated / Resolved` (or `Accepted`) and track milestone completion percentages.
2. **Inventory Refresh:** Re-trigger verification scans on remediated hosts to confirm risk closure with fresh collector evidence.
3. **Progress & Reporting:**
   - 5-Stage Lifecycle Score (`01 Define → 05 Drive`)
   - **Download Executive Report (`.txt`)**
   - **Export Risk JSON (`/api/reports/export`)**
   - Per-scan **CycloneDX 1.7**, **CycloneDX 1.6**, **CSV**, and **Inspect** shortcuts.

---

### 06 Administration (3 Views)
1. **Users:** Create, view, and manage workspace user accounts and role assignments.
2. **Role / Permission:** 4 enterprise RBAC roles (**Administrator**, **Security Analyst**, **Compliance Auditor**, **Read-Only Viewer**) with full module permission matrix.
3. **Settings:** Switch workspace appearance between **Light View** and **Dark View** (saved automatically in browser preferences).

---

## 4. Customer Scanner Worker Commands & Troubleshooting

### Useful Docker Commands (Run inside `worker/`)
```powershell
# 1. Build and start the background worker container
cd worker; docker compose up -d --build

# 2. Verify all cryptographic tools & 7 engines
docker exec sslscan-worker python3 worker.py --doctor

# 3. Watch live outbound heartbeats and scan jobs
docker logs -f sslscan-worker

# 4. Recreate container after editing worker/.env
cd worker; docker compose up -d --force-recreate
```

### Common Troubleshooting Q&A
- **Scanner container is running locally, why does the header show `No Scanner Online`?**
  - Inside Docker Desktop, `127.0.0.1` refers to the container itself, not your Windows host. Set `SSLSCAN_API_URL=http://host.docker.internal:8010` in `worker/.env`, verify `WORKER_API_KEY` matches `backend/.env`, and run `cd worker; docker compose up -d --force-recreate`.
- **Why did Engines 04–07 show `Requires Separate Authorization` in Scan Inspect?**
  - By security design, Engines `04–07` never probe host/cloud/code/KMS targets without explicit read-only authorization. In **Engagement & Scope → Card 03**, check the desired engine (`04`, `05`, `06`, or `07`), fill its configuration fields, and check **Separately Authorized (Read-Only)** before starting the scan.
- **Windows Docker error `open //./pipe/dockerDesktopLinuxEngine: The system cannot find the file specified`:**
  - Docker Desktop is closed. Open **Docker Desktop** from the Start Menu, wait ~20–30 seconds until it says *Engine running*, then run `docker compose up -d --build`.
- **Why does Quantum Readiness Dashboard show `Suppressed` instead of a percentage?**
  - Zeno enforces zero score fabrication. Until minimum discovery coverage and PQC probe gates are satisfied by real scan data, composite readiness scores remain transparently suppressed with the exact gate reason displayed.
