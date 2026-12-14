import React, { useMemo, useState } from 'react';
import '../stitch-dashboards.css';

const GUIDE_TABS = [
  { id: 'quickstart', label: 'Quick Start (6 Steps)' },
  { id: 'worker', label: 'Collection Setup (Worker)' },
  { id: 'scope', label: 'Engagement & 7 Engines' },
  { id: 'menus', label: 'All App Menus (00–06)' },
  { id: 'exports', label: 'Inspect, CBOM & Reports' },
  { id: 'faq', label: 'Admin & Troubleshooting' },
];

const QUICKSTART_STEPS = [
  {
    step: 'STEP 01',
    badge: '02 Discover',
    badgeVariant: 'zd-pill-success',
    title: 'Connect Customer Scanner Worker',
    desc: 'Open 02 Discover → Collection Setup. Configure worker/.env (use SSLSCAN_API_URL=http://host.docker.internal:8010 for local Docker Desktop, or your live HTTPS URL) + WORKER_API_KEY, then start the container. Top bar will show "1 Scanner Online".',
    actionLabel: 'Open Collection Setup',
    tab: 'setup',
    menuKey: 'disc-setup',
  },
  {
    step: 'STEP 02',
    badge: '01 Define',
    badgeVariant: 'zd-pill-secondary',
    title: 'Create Scope & Select Engines 01–07',
    desc: 'Open 01 Define → Engagement & Scope. Fill Card 01 (App Name, Environment, Deployment Model), Card 02 (Subnet CIDR like 192.168.2.0/24 or Individual Assets + Ports), and Card 03 (Engines 01–03 default; tick Separately Authorized for Engines 04–07).',
    actionLabel: 'Open Engagement & Scope',
    tab: 'new',
    menuKey: 'define-scope',
  },
  {
    step: 'STEP 03',
    badge: '01 Define · 02 Discover',
    badgeVariant: 'zd-pill-secondary',
    title: 'Dispatch Scan or Edit Saved Scopes',
    desc: 'Click "Save Scope & Start Scan" directly, edit any existing scope from the right-side Saved Scopes list, or launch multiple saved scopes anytime from 02 Discover → Run Scan / Import.',
    actionLabel: 'Open Run Scan / Import',
    tab: 'start',
    menuKey: 'disc-run',
  },
  {
    step: 'STEP 04',
    badge: '20-Tab Workspace',
    badgeVariant: 'zd-pill-secondary',
    title: 'Inspect Scan & 5 Crypto Sub-Menus',
    desc: 'When status reaches COMPLETED in 02 Discover → Scan History, click Inspect to review all 20 evidence tabs, then open Cryptographic Inventory (Asset Register, Algorithms, Certificates, Keys, Dependencies).',
    actionLabel: 'Open Scan History',
    tab: 'history',
    menuKey: 'disc-history',
  },
  {
    step: 'STEP 05',
    badge: 'Overview · 03 · 04',
    badgeVariant: 'zd-pill-secondary',
    title: 'Review 3 Dashboards, Risks & 4 Waves',
    desc: 'Check Executive, Quantum Readiness & Assessment Coverage Dashboards under Overview, inspect findings in 03 Diagnose (PQC Readiness & Risk Register), and align NIST/NCA/SAMA/FIPS baselines & Waves 1–4 in 04 Design.',
    actionLabel: 'Open Quantum Readiness Dashboard',
    tab: 'ov_quantum_readiness',
    menuKey: 'ov-qreadiness',
  },
  {
    step: 'STEP 06',
    badge: '05 Drive · CBOM 1.7',
    badgeVariant: 'zd-pill-secondary',
    title: 'Track Remediation & Export CBOM / Reports',
    desc: 'Update finding states (Open → In Progress → Mitigated) in 05 Drive → Actions & Milestones, re-verify in Inventory Refresh, and export CycloneDX 1.7/1.6 CBOM, Executive Report (.txt), Risk JSON & CSV in Progress & Reporting.',
    actionLabel: 'Open Progress & Reporting',
    tab: 'reporting',
    menuKey: 'drv-prog',
  },
];

const SCOPE_CARDS_GUIDE = [
  {
    card: 'CARD 01',
    title: 'Application & Business Context',
    pill: 'Required + HNDL Context',
    pillClass: 'zd-pill-secondary',
    bullets: [
      'Application / System Name: Logical name (e.g. Corp-LAN or Payment-API) used for readable scan IDs.',
      'Environment & Deployment Model: Choose Production/Staging/Dev and On-premises, Cloud, or Hybrid.',
      'Criticality, Data Classification & Confidentiality Period: Drives HNDL risk priority (can also be updated per scope in 01 Define → Business Priorities).',
    ],
  },
  {
    card: 'CARD 02',
    title: 'Infrastructure Scope (Subnets vs. Individual Assets)',
    pill: 'Targets & Ports',
    pillClass: 'zd-pill-success',
    bullets: [
      'Scan Subnets / CIDRs: Enter network ranges such as 192.168.2.0/24 to discover all live hosts and open services automatically.',
      'Add Individual Assets: Click "+ Add Asset" to enter specific IP/Hostname (e.g. 192.168.2.15), Asset Type, and custom Service Ports (e.g. 443, 22, 8443, 3389).',
      'Right-Side Saved Scopes Panel: Click Edit on any saved scope to load all fields back into the form and click Update Saved Scope.',
    ],
  },
  {
    card: 'CARD 03',
    title: 'Cryptographic Discovery Engines (01 → 07)',
    pill: '7 Engines',
    pillClass: 'zd-pill-warning',
    bullets: [
      'Engines 01–03 (Enabled by Default): Unauthenticated network liveness/banners (01), TLS/SSL/SSH + X.509 DER/SPKI certificates (02), and PQC/Hybrid ML-KEM probing (03).',
      'Engines 04–07 (Optional Read-Only): Check 04 Authenticated, 05 Cloud, 06 Software, or 07 Key Management, fill the expanded read-only config form, and tick "Separately Authorized (Read-Only)".',
      'Without ticking Separately Authorized, Engines 04–07 safely skip execution and report "Requires Separate Authorization".',
    ],
  },
];

const DISCOVERY_ENGINES_GUIDE = [
  {
    code: 'ENGINE 01',
    authLabel: 'Default · Unauthenticated',
    badgeVariant: 'zd-pill-success',
    name: 'Infrastructure & Service Identification',
    scope: 'Host reachability, open vs. closed TCP port separation, non-intrusive service banners, and asset type profiling.',
  },
  {
    code: 'ENGINE 02',
    authLabel: 'Default · Unauthenticated',
    badgeVariant: 'zd-pill-success',
    name: 'Network TLS/SSL/SSH & X.509 Certificates',
    scope: 'SSLv2–TLS 1.3 & SSH handshakes, cipher suites, SSH KEX/host keys, certificate chains, expiry, and DER/SPKI SHA-256 fingerprints.',
  },
  {
    code: 'ENGINE 03',
    authLabel: 'Default · Unauthenticated',
    badgeVariant: 'zd-pill-success',
    name: 'Post-Quantum & Hybrid KEM Probing',
    scope: 'Probes ML-KEM (Kyber), hybrid TLS/SSH key-exchange named groups, and post-quantum signature support.',
  },
  {
    code: 'ENGINE 04',
    authLabel: 'Read-Only Auth Config',
    badgeVariant: 'zd-pill-warning',
    name: 'Authenticated Discovery Engine',
    scope: 'Inputs: Domains (Linux, Windows, Databases TDE, Network, Storage, Backups, Virtualization, Kubernetes), RO Username & Credential Ref.',
  },
  {
    code: 'ENGINE 05',
    authLabel: 'Read-Only Auth Config',
    badgeVariant: 'zd-pill-warning',
    name: 'Cloud Cryptographic Discovery Engine',
    scope: 'Inputs: Provider (AWS, Azure, GCP, OCI, Alibaba, Local KSA, Private, Custom), Account/Subscription ID, Regions & Credential Ref.',
  },
  {
    code: 'ENGINE 06',
    authLabel: 'Read-Only Auth Config',
    badgeVariant: 'zd-pill-warning',
    name: 'Software Cryptographic Discovery Engine',
    scope: 'Inputs: Artifact Type (Source Code, Manifests, Crypto Libraries, Configs, Cert Files, Container Image, SBOM, CBOM) & Target Paths.',
  },
  {
    code: 'ENGINE 07',
    authLabel: 'Read-Only Auth Config',
    badgeVariant: 'zd-pill-warning',
    name: 'Key Management Discovery Engine',
    scope: 'Inputs: Provider (Enterprise PKI, ADCS, EJBCA, AWS KMS, Azure Key Vault, GCP KMS, HashiCorp Vault, Thales/Entrust HSM), Endpoint & Ref.',
  },
];

const APP_SECTIONS_GUIDE = [
  {
    num: 'OVERVIEW',
    group: 'Overview (Top Menu)',
    badge: '4 Pages',
    items: [
      { label: 'Executive Dashboard', note: '4 executive KPIs, PQC/Hybrid/Classical/Vulnerable tier bar, milestones & monitored services.', tab: 'overview', key: 'ov-exec' },
      { label: 'Quantum Readiness Dashboard', note: 'Governance gate score, 9 readiness dimensions, Shor/classical breakdown & app table.', tab: 'ov_quantum_readiness', key: 'ov-qreadiness' },
      { label: 'Assessment Coverage Dashboard', note: '11-state target accounting ledger, dimension tabs & reassessment candidates.', tab: 'ov_assessment_coverage', key: 'ov-coverage' },
      { label: 'User Guide', note: 'This step-by-step operational manual & downloadable USER_GUIDE.md.', tab: 'user_guide', key: 'ov-guide' },
    ],
  },
  {
    num: 'SECTION 01',
    group: '01 Define',
    badge: '3 Pages',
    items: [
      { label: 'Engagement & Scope', note: 'Create/edit scopes, subnets, individual assets, Engines 01–07 & Saved Scopes list.', tab: 'new', key: 'define-scope' },
      { label: 'Business Priorities', note: 'Set Criticality, Data Classification & Confidentiality Period to calculate HNDL priority.', tab: 'priorities', key: 'define-priorities' },
      { label: 'Architecture & DIWs', note: 'Review deployment topology, hosting platforms, collectors & Digital Interaction Workflows.', tab: 'architecture', key: 'define-arch' },
    ],
  },
  {
    num: 'SECTION 02',
    group: '02 Discover (+ 5 Inventory Sub-Menus)',
    badge: '11 Pages',
    items: [
      { label: 'Collection Setup', note: 'Live worker heartbeat status + Windows (.bat) / Linux (.sh) & Docker worker setup.', tab: 'setup', key: 'disc-setup' },
      { label: 'Run Scan / Import', note: 'Start one or multiple saved engagement scopes on your connected worker.', tab: 'start', key: 'disc-run' },
      { label: 'Scan History', note: 'All scans with status filter, Re-scan, Delete & 20-Tab Inspect Workspace drawer.', tab: 'history', key: 'disc-history' },
      { label: 'CBOM Library', note: 'Per-asset CycloneDX 1.7 & 1.6 Cryptographic Bill of Materials downloads.', tab: 'assets', key: 'disc-cbom' },
      { label: 'Cryptographic Asset Register', note: 'Sub-menu 1: Unified cryptographic service, protocol & PQC posture register.', tab: 'crypto_register', key: 'ci-register' },
      { label: 'Algorithm / Certificate / Keys / Dependencies', note: 'Sub-menus 2–5: Algorithms, X.509 Certificates, Public Keys & Dependency Graph.', tab: 'algorithm_inventory', key: 'ci-algorithms' },
      { label: 'Coverage & Evidence', note: 'Protocol, cipher strength & certificate validity analytics across discovered assets.', tab: 'analytics', key: 'disc-cov' },
    ],
  },
  {
    num: 'SECTION 03',
    group: '03 Diagnose',
    badge: '3 Pages',
    items: [
      { label: 'PQC Readiness', note: 'Evaluate post-quantum & hybrid KEM readiness alongside classical TLS/SSH posture.', tab: 'readiness', key: 'diag-pqc' },
      { label: 'Quantum Risk Register', note: 'Filterable cryptographic risk register with automated & effective severity.', tab: 'register', key: 'diag-risk' },
      { label: 'Dependencies & Gaps', note: 'Shared certificate blast-radius & cryptographic coverage gap analysis.', tab: 'analytics', key: 'diag-gaps' },
    ],
  },
  {
    num: 'SECTION 04',
    group: '04 Design',
    badge: '3 Pages',
    items: [
      { label: 'Target Requirements', note: 'Live DB compliance_baselines mapping (NIST, NCA ECC/NCS, SAMA CSF, FIPS 203–205).', tab: 'requirements', key: 'des-req' },
      { label: 'Migration Roadmap', note: '4-Wave migration plan (Wave 1 Hygiene → Wave 2 TLS 1.3 → Wave 3 Hybrid KEM → Wave 4 PQC PKI).', tab: 'roadmap', key: 'des-road' },
      { label: 'Validation Plan', note: 'Handshake size, MTU, latency & rollback test plan before production cutover.', tab: 'validation', key: 'des-val' },
    ],
  },
  {
    num: 'SECTION 05',
    group: '05 Drive',
    badge: '3 Pages',
    items: [
      { label: 'Actions & Milestones', note: 'Update risk states (Open, In Progress, Mitigated, Accepted) & track milestones.', tab: 'treatment', key: 'drv-act' },
      { label: 'Inventory Refresh', note: 'Re-scan remediated assets to verify cryptographic fixes with fresh evidence.', tab: 'refresh', key: 'drv-ref' },
      { label: 'Progress & Reporting', note: '5-Stage Lifecycle score + Executive Report (.txt), Risk JSON, CBOM 1.7/1.6 & CSV exports.', tab: 'reporting', key: 'drv-prog' },
    ],
  },
  {
    num: 'SECTION 06',
    group: '06 Administration',
    badge: '3 Pages',
    items: [
      { label: 'Users', note: 'Add and manage workspace user accounts and role assignments.', tab: 'users', key: 'admin-users' },
      { label: 'Role / Permission', note: '4 enterprise roles (Administrator, Security Analyst, Compliance Auditor, Read-Only Viewer).', tab: 'roles', key: 'admin-roles' },
      { label: 'Settings', note: 'Switch workspace theme between Light View and Dark View.', tab: 'settings', key: 'admin-settings' },
    ],
  },
];

const EXPORT_LOCATIONS = [
  {
    tag: '02 Discover · Scan History',
    title: 'Inspect Drawer (20 Evidence Tabs)',
    formats: '20 Interactive Tabs · Raw Scan JSON · Scan CSV',
    desc: 'Click "Inspect" on any scan in Scan History to audit Summary, Infrastructure Assets, Services, Crypto Assets, Algorithms, Certificates, Keys, TLS, SSH, PQC Evidence, Authenticated (04), Cloud (05), Software (06), Key Mgmt (07), CBOM, Risks, Compliance, Coverage, Warnings & Raw JSON.',
    actionLabel: 'Open Scan History',
    tab: 'history',
    menuKey: 'disc-history',
  },
  {
    tag: '02 Discover · CBOM Library',
    title: 'CycloneDX 1.7 & 1.6 CBOM Repository',
    formats: 'CycloneDX 1.7 (.json) · CycloneDX 1.6 (.json)',
    desc: 'Download standards-compliant Cryptographic Bill of Materials JSON packages per discovered host/scope for audit, SBOM/CBOM pipelines, or regulatory submission.',
    actionLabel: 'Open CBOM Library',
    tab: 'assets',
    menuKey: 'disc-cbom',
  },
  {
    tag: '05 Drive · Progress & Reporting',
    title: 'Executive & Reconciled Audit Exports',
    formats: 'Executive Summary (.txt) · Risk Register (.json) · CBOM 1.7/1.6 · CSV',
    desc: 'One-click board-ready 5-stage program summary (.txt), full risk register JSON export, and completed scan export table.',
    actionLabel: 'Open Progress & Reporting',
    tab: 'reporting',
    menuKey: 'drv-prog',
  },
];

const TROUBLESHOOTING = [
  {
    code: 'LOCAL-DOCKER-URL',
    tone: 'zd-pill-success',
    q: 'Local Docker worker is running on my laptop, why does the top bar say "No Scanner Online"?',
    a: 'Inside Docker Desktop, 127.0.0.1 refers to the container itself. Set SSLSCAN_API_URL=http://host.docker.internal:8010 in worker/.env (matching WORKER_API_KEY in backend/.env) and run "cd worker; docker compose up -d --force-recreate".',
  },
  {
    code: 'ENGINES-04-07',
    tone: 'zd-pill-warning',
    q: 'Why do Engines 04–07 show "Requires Separate Authorization" after scanning?',
    a: 'Engines 01–03 run automatically over the network. To run Engines 04–07 (Authenticated, Cloud, Software, Key Management), check them in Engagement & Scope → Card 03, fill their read-only details, and tick "Separately Authorized (Read-Only)".',
  },
  {
    code: 'SUBNET-SCAN',
    tone: 'zd-pill-secondary',
    q: 'How do I scan my entire local subnet (e.g. 192.168.2.0/24) from my laptop?',
    a: 'Ensure your local Docker worker is online, open 01 Define → Engagement & Scope, select On-premises (or Hybrid), enter 192.168.2.0/24 under Card 02 → Scan Subnets / CIDRs, keep Engines 01–03 checked, tick authorization, and click Save Scope & Start Scan.',
  },
  {
    code: 'DOCKER-WIN',
    tone: 'zd-pill-warning',
    q: 'Windows error: open //./pipe/dockerDesktopLinuxEngine: The system cannot find the file specified',
    a: 'Docker Desktop is closed. Launch Docker Desktop from the Windows Start Menu, wait ~20–30 seconds until the engine is running, then run "cd worker; docker compose up -d --build".',
  },
  {
    code: 'GATE-SUPPRESSED',
    tone: 'zd-pill-secondary',
    q: 'Why does Quantum Readiness Dashboard display "Suppressed" instead of a readiness score?',
    a: 'Zeno never fabricates scores on empty or partial telemetry. Once scans meet the minimum discovery coverage & PQC probe completeness gates, composite scores unlock automatically.',
  },
  {
    code: 'LIGHT-DARK-VIEW',
    tone: 'zd-pill-secondary',
    q: 'Where do I switch between Light View and Dark View, or manage the 4 user roles?',
    a: 'Open 06 Administration → Settings to toggle Light View / Dark View, and open 06 Administration → Role / Permission to review Administrator, Security Analyst, Compliance Auditor, and Read-Only Viewer permissions.',
  },
];

function buildDownloadableMarkdown(methodologyVersion, minGatePct) {
  return [
    '# Zeno Quantum Clarity — Application User Guide',
    '',
    `Methodology: ${methodologyVersion} (Minimum Discovery Coverage Gate: ${minGatePct}%)`,
    '',
    '## 1. Quick Start (6 Steps)',
    ...QUICKSTART_STEPS.map((s) => `- **${s.step} — ${s.title} (${s.badge}):** ${s.desc}`),
    '',
    '## 2. Customer Scanner Worker Setup (02 Discover -> Collection Setup)',
    '- Local Docker Desktop URL: `SSLSCAN_API_URL=http://host.docker.internal:8010` in `worker/.env`',
    '- Start container: `cd worker; docker compose up -d --build`',
    '- Verify tools & 7 engines: `docker exec sslscan-worker python3 worker.py --doctor`',
    '- Follow live logs: `docker logs -f sslscan-worker`',
    '',
    '## 3. Engagement & Scope + Discovery Engines (01 -> 07)',
    ...DISCOVERY_ENGINES_GUIDE.map((e) => `- **${e.code} (${e.authLabel}) — ${e.name}:** ${e.scope}`),
    '',
    '## 4. Complete Application Menu Map',
    ...APP_SECTIONS_GUIDE.flatMap((sec) => [
      `### ${sec.group}`,
      ...sec.items.map((it) => `- **${it.label}:** ${it.note}`),
      '',
    ]),
    '## 5. Troubleshooting & FAQ',
    ...TROUBLESHOOTING.map((t) => `- **${t.q}**\n  ${t.a}`),
    '',
  ].join('\n');
}

function StitchCommandRow({ label, cmd, copiedKey, onCopy }) {
  const isCopied = copiedKey === label;
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
      <span className="zd-kicker">{label}</span>
      <div className="zd-cmd-box">
        <code className="zd-mono" style={{ color: 'var(--zd-on-surface)', overflowX: 'auto', whiteSpace: 'pre' }}>
          {cmd}
        </code>
        <button
          type="button"
          className="zd-btn-secondary"
          style={{ padding: '4px 10px', fontSize: 11, flexShrink: 0 }}
          onClick={() => onCopy(label, cmd)}
        >
          {isCopied ? 'Copied ✓' : 'Copy'}
        </button>
      </div>
    </div>
  );
}

export default function UserGuideView({ enterpriseData, workers = [], onNavigate }) {
  const [activeTab, setActiveTab] = useState('quickstart');
  const [query, setQuery] = useState('');
  const [copiedKey, setCopiedKey] = useState('');

  const onlineWorkersList = useMemo(
    () =>
      workers.filter((w) =>
        typeof w.connected === 'boolean' ? w.connected : String(w.status || '').toLowerCase() === 'online'
      ),
    [workers]
  );
  const degradedWorkersList = useMemo(
    () =>
      workers.filter((w) =>
        typeof w.connected === 'boolean' ? !w.connected : String(w.status || '').toLowerCase() !== 'online'
      ),
    [workers]
  );

  const onlineCount = onlineWorkersList.length;
  const totalWorkers = workers.length;
  const methodologyVersion = enterpriseData?.methodology?.version || 'Zeno-QRM-v2.0';
  const minGatePct = enterpriseData?.methodology?.gates?.min_discovery_coverage_pct ?? 80;

  const handleCopy = (key, text) => {
    navigator.clipboard?.writeText(text);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(''), 1800);
  };

  const handleDownloadGuide = () => {
    const md = buildDownloadableMarkdown(methodologyVersion, minGatePct);
    const blob = new Blob([md], { type: 'text/markdown;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'ZENO_USER_GUIDE.md';
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  const q = query.trim().toLowerCase();

  const filteredSteps = useMemo(
    () => QUICKSTART_STEPS.filter((s) => !q || `${s.step} ${s.badge} ${s.title} ${s.desc}`.toLowerCase().includes(q)),
    [q]
  );
  const filteredEngines = useMemo(
    () =>
      DISCOVERY_ENGINES_GUIDE.filter(
        (e) => !q || `${e.code} ${e.authLabel} ${e.name} ${e.scope}`.toLowerCase().includes(q)
      ),
    [q]
  );
  const filteredScopeCards = useMemo(
    () =>
      SCOPE_CARDS_GUIDE.filter(
        (c) => !q || `${c.card} ${c.title} ${c.bullets.join(' ')}`.toLowerCase().includes(q)
      ),
    [q]
  );
  const filteredSections = useMemo(
    () =>
      APP_SECTIONS_GUIDE.map((sec) => ({
        ...sec,
        items: sec.items.filter(
          (it) => !q || `${sec.group} ${it.label} ${it.note}`.toLowerCase().includes(q)
        ),
      })).filter((sec) => sec.items.length > 0),
    [q]
  );
  const filteredExports = useMemo(
    () =>
      EXPORT_LOCATIONS.filter(
        (x) => !q || `${x.tag} ${x.title} ${x.formats} ${x.desc}`.toLowerCase().includes(q)
      ),
    [q]
  );
  const filteredFaq = useMemo(
    () => TROUBLESHOOTING.filter((f) => !q || `${f.code} ${f.q} ${f.a}`.toLowerCase().includes(q)),
    [q]
  );

  const showQuickstart = q ? filteredSteps.length > 0 : activeTab === 'quickstart';
  const showWorker = q
    ? 'collection setup worker setup outbound https docker compose sslscan-worker host.docker.internal --doctor worker_api_key .bat .sh'.includes(q)
    : activeTab === 'worker';
  const showScope = q
    ? filteredEngines.length > 0 || filteredScopeCards.length > 0
    : activeTab === 'scope';
  const showMenus = q ? filteredSections.length > 0 : activeTab === 'menus';
  const showExports = q ? filteredExports.length > 0 : activeTab === 'exports';
  const showFaq = q ? filteredFaq.length > 0 : activeTab === 'faq';

  return (
    <div className="z-dash">
      {/* Hero Card */}
      <section className="zd-guide-hero">
        <div className="zd-guide-hero-left">
          <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: 6 }}>
            <span className="zd-pill zd-pill-secondary">Zeno Quantum Clarity</span>
            <span className={`zd-pill ${onlineCount > 0 ? 'zd-pill-success' : 'zd-pill-warning'}`}>
              {onlineCount > 0 ? `${onlineCount} Scanner Online` : 'Scanner Offline · See Step 01'}
            </span>
            <span
              className="zd-mono"
              style={{
                padding: '2px 9px',
                borderRadius: 9999,
                background: 'var(--zd-surface-container)',
                color: 'var(--zd-on-surface)',
              }}
            >
              Engines 01–07 · CycloneDX 1.7
            </span>
          </div>

          <h1 className="zd-h1">Application User Guide</h1>
          <p className="zd-subtitle">
            Practical step-by-step manual built specifically for your Zeno workspace — covering{' '}
            <strong>Overview Dashboards</strong>, <strong>01 Define → 05 Drive</strong>,{' '}
            <strong>Cryptographic Inventory (5 Sub-Menus)</strong>, <strong>20-Tab Scan Inspect</strong>, and{' '}
            <strong>06 Administration</strong>.
          </p>
        </div>

        <div className="zd-guide-hero-right" style={{ width: 350 }}>
          <div className="zd-guide-search-wrap">
            <span className="zd-guide-search-icon" aria-hidden="true">
              <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                <circle cx="11" cy="11" r="7" />
                <path d="M20 20l-3.5-3.5" />
              </svg>
            </span>
            <input
              type="search"
              id="guide-search"
              className="zd-guide-search-input"
              placeholder="Search subnet, Engine 04, CBOM, Dark View..."
              aria-label="Search application user guide"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
            <button
              type="button"
              id="btn-worker-setup"
              className="zd-btn-primary"
              style={{ flex: 1 }}
              onClick={() => {
                setQuery('');
                setActiveTab('worker');
              }}
            >
              Worker Setup
            </button>
            <button
              type="button"
              className="zd-btn-secondary"
              style={{ flex: 1 }}
              onClick={() => onNavigate?.('new', 'define-scope')}
            >
              New Scope
            </button>
            <button
              type="button"
              className="zd-btn-secondary"
              style={{ width: '100%' }}
              onClick={handleDownloadGuide}
            >
              Download Full User Guide (.md)
            </button>
          </div>
        </div>
      </section>

      {/* Guide Section Tabs */}
      <section style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
        <div role="tablist" aria-label="User guide sections" className="zd-guide-tabs">
          {GUIDE_TABS.map((t) => {
            const isSelected = activeTab === t.id && !q;
            return (
              <button
                key={t.id}
                type="button"
                role="tab"
                aria-selected={isSelected}
                className={`zd-guide-tab ${activeTab === t.id ? 'active' : ''}`}
                onClick={() => {
                  setQuery('');
                  setActiveTab(t.id);
                }}
              >
                {t.label}
              </button>
            );
          })}
        </div>

        {/* Tab 1: Quick Start (6 Steps) */}
        {showQuickstart && (
          <div id="tab-quickstart" style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
            <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
              <h2 className="zd-h2">Start-to-Finish Workflow in Your App</h2>
              <span className="zd-mono" style={{ color: 'var(--zd-on-surface-variant)' }}>
                Collection Setup → Engagement &amp; Scope → Scan Inspect → CBOM
              </span>
            </div>

            <div className="zd-guide-grid">
              {filteredSteps.map((st) => (
                <article key={st.step} className="zd-guide-card">
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                    <header style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
                      <span className="zd-mono" style={{ color: 'var(--zd-on-surface-variant)' }}>
                        {st.step}
                      </span>
                      <span className={`zd-pill ${st.badgeVariant}`}>{st.badge}</span>
                    </header>
                    <h3 className="zd-guide-card-title">{st.title}</h3>
                    <p className="zd-guide-card-body">{st.desc}</p>
                  </div>
                  <footer className="zd-guide-card-foot">
                    <button
                      type="button"
                      className="zd-link-btn"
                      onClick={() => onNavigate?.(st.tab, st.menuKey)}
                    >
                      {st.actionLabel} <span aria-hidden="true">→</span>
                    </button>
                  </footer>
                </article>
              ))}
            </div>
          </div>
        )}

        {/* Tab 2: Worker Setup */}
        {showWorker && (
          <div id="tab-worker" style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
            <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
              <h2 className="zd-h2">How to Connect Your Customer Scanner Worker</h2>
              <span className={`zd-pill ${onlineCount > 0 ? 'zd-pill-success' : 'zd-pill-neutral'}`}>
                {onlineCount}/{totalWorkers} Scanners Online
              </span>
            </div>

            <div className="zd-card-lg">
              <div className="zd-tier-grid" style={{ borderTop: 'none', paddingTop: 0 }}>
                <div className="zd-tier-box">
                  <div className="zd-tier-title" style={{ color: 'var(--zd-primary)' }}>
                    OPTION A · LOCAL LAPTOP / LOCAL BACKEND (:8010)
                  </div>
                  <p className="zd-tier-body">
                    In <span className="zd-mono">worker/.env</span>, set{' '}
                    <span className="zd-mono">SSLSCAN_API_URL=http://host.docker.internal:8010</span> and ensure{' '}
                    <span className="zd-mono">WORKER_API_KEY</span> matches <span className="zd-mono">backend/.env</span>.
                  </p>
                </div>
                <div className="zd-tier-box">
                  <div className="zd-tier-title" style={{ color: 'var(--zd-success)' }}>
                    OPTION B · LIVE SERVER OR INSTALLER SCRIPT
                  </div>
                  <p className="zd-tier-body">
                    Open <strong>02 Discover → Collection Setup</strong>, choose <strong>Windows (.bat)</strong> or{' '}
                    <strong>Linux (.sh)</strong>, and download the pre-configured installer pointing to your SaaS URL.
                  </p>
                </div>
              </div>

              <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
                <StitchCommandRow
                  label="1. Build & Start Scanner Container (Inside Project Root)"
                  cmd="cd worker; docker compose up -d --build"
                  copiedKey={copiedKey}
                  onCopy={handleCopy}
                />
                <StitchCommandRow
                  label="2. Recreate Container After Changing worker/.env"
                  cmd="cd worker; docker compose up -d --force-recreate"
                  copiedKey={copiedKey}
                  onCopy={handleCopy}
                />
                <StitchCommandRow
                  label="3. Verify All Cryptographic Tools & 7 Engines (--doctor)"
                  cmd="docker exec sslscan-worker python3 worker.py --doctor"
                  copiedKey={copiedKey}
                  onCopy={handleCopy}
                />
                <StitchCommandRow
                  label="4. Watch Live Heartbeat & Scan Job Logs"
                  cmd="docker logs -f sslscan-worker"
                  copiedKey={copiedKey}
                  onCopy={handleCopy}
                />
              </div>

              <div className="zd-guide-card-foot">
                <button
                  type="button"
                  className="zd-link-btn"
                  onClick={() => onNavigate?.('setup', 'disc-setup')}
                >
                  Open 02 Discover → Collection Setup <span aria-hidden="true">→</span>
                </button>
              </div>
            </div>
          </div>
        )}

        {/* Tab 3: Engagement & Scope + 7 Engines */}
        {showScope && (
          <div id="tab-scope" style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
            <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
              <h2 className="zd-h2">How to Fill Engagement &amp; Scope (Cards 01–03 &amp; Engines 01–07)</h2>
              <span className="zd-mono" style={{ color: 'var(--zd-on-surface-variant)' }}>
                {methodologyVersion} · {minGatePct}% Discovery Coverage Gate
              </span>
            </div>

            {filteredScopeCards.length > 0 && (
              <div className="zd-guide-grid">
                {filteredScopeCards.map((sc) => (
                  <article key={sc.card} className="zd-guide-card">
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                      <header style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
                        <span className="zd-mono" style={{ color: 'var(--zd-on-surface-variant)' }}>
                          {sc.card}
                        </span>
                        <span className={`zd-pill ${sc.pillClass}`}>{sc.pill}</span>
                      </header>
                      <h3 className="zd-guide-card-title">{sc.title}</h3>
                      <ul style={{ margin: 0, paddingLeft: 18, display: 'flex', flexDirection: 'column', gap: 6 }}>
                        {sc.bullets.map((b, idx) => (
                          <li key={idx} className="zd-guide-card-body">
                            {b}
                          </li>
                        ))}
                      </ul>
                    </div>
                  </article>
                ))}
              </div>
            )}

            <div className="zd-card-lg">
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 8 }}>
                <h3 className="zd-guide-card-title">Reference: All 7 Cryptographic Discovery Engines</h3>
                <span className="zd-mono" style={{ color: 'var(--zd-on-surface-variant)' }}>
                  01–03 Automatic · 04–07 Separately Authorized (Read-Only)
                </span>
              </div>

              <div className="zd-guide-grid">
                {filteredEngines.map((eng) => (
                  <div
                    key={eng.code}
                    style={{
                      padding: 14,
                      borderRadius: 6,
                      background: 'var(--zd-surface-low)',
                      border: '1px solid var(--zd-outline-variant)',
                      display: 'flex',
                      flexDirection: 'column',
                      gap: 8,
                    }}
                  >
                    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, flexWrap: 'wrap' }}>
                      <span className="zd-mono" style={{ color: 'var(--zd-on-surface)' }}>
                        {eng.code}
                      </span>
                      <span className={`zd-pill ${eng.badgeVariant}`}>{eng.authLabel}</span>
                    </div>
                    <strong className="zd-guide-card-title">{eng.name}</strong>
                    <p className="zd-guide-card-body">{eng.scope}</p>
                  </div>
                ))}
              </div>

              <div className="zd-guide-card-foot" style={{ display: 'flex', flexWrap: 'wrap', gap: 18 }}>
                <button
                  type="button"
                  className="zd-link-btn"
                  onClick={() => onNavigate?.('new', 'define-scope')}
                >
                  Open Engagement &amp; Scope <span aria-hidden="true">→</span>
                </button>
                <button
                  type="button"
                  className="zd-link-btn"
                  onClick={() => onNavigate?.('priorities', 'define-priorities')}
                >
                  Open Business Priorities (HNDL) <span aria-hidden="true">→</span>
                </button>
              </div>
            </div>
          </div>
        )}

        {/* Tab 4: Complete Menu-by-Menu Guide (Overview + 01..06) */}
        {showMenus && (
          <div id="tab-menus" style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
            <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
              <h2 className="zd-h2">Every Menu &amp; Page in Your Sidebar (Click Any Page to Open)</h2>
              <span className="zd-mono" style={{ color: 'var(--zd-on-surface-variant)' }}>
                Overview + Sections 01 → 06
              </span>
            </div>

            <div className="zd-split-12">
              {filteredSections.map((sec) => (
                <article key={sec.num} className="zd-card-lg zd-col-6">
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
                    <header style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
                      <div>
                        <span className="zd-mono" style={{ color: 'var(--zd-on-surface-variant)' }}>
                          {sec.num}
                        </span>
                        <h3 className="zd-h2">{sec.group}</h3>
                      </div>
                      <span className="zd-pill zd-pill-secondary">{sec.badge}</span>
                    </header>

                    <div className="zd-dl">
                      {sec.items.map((it) => (
                        <div
                          key={it.label}
                          className="zd-dl-row"
                          style={{ alignItems: 'flex-start', flexDirection: 'column', gap: 4 }}
                        >
                          <button
                            type="button"
                            className="zd-link-btn"
                            onClick={() => onNavigate?.(it.tab, it.key)}
                          >
                            {it.label} <span aria-hidden="true">→</span>
                          </button>
                          <span className="zd-guide-card-body">{it.note}</span>
                        </div>
                      ))}
                    </div>
                  </div>
                </article>
              ))}
            </div>
          </div>
        )}

        {/* Tab 5: Inspect, CBOM & Reports */}
        {showExports && (
          <div id="tab-exports" style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
            <h2 className="zd-h2">Where to Inspect Evidence &amp; Download CBOM / Executive Reports</h2>
            <div className="zd-card-lg">
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                <span className="zd-pill zd-pill-success">CycloneDX 1.7 CBOM (.json)</span>
                <span className="zd-pill zd-pill-success">CycloneDX 1.6 CBOM (.json)</span>
                <span className="zd-pill zd-pill-secondary">20-Tab Scan Inspect Drawer</span>
                <span className="zd-pill zd-pill-secondary">Executive Report (.txt)</span>
                <span className="zd-pill zd-pill-secondary">Risk Register (.json) &amp; Scan CSV</span>
              </div>

              <div className="zd-guide-grid">
                {filteredExports.map((ex) => (
                  <article key={ex.title} className="zd-guide-card" style={{ padding: 16 }}>
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                      <header style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
                        <span className="zd-pill zd-pill-secondary">{ex.tag}</span>
                      </header>
                      <h3 className="zd-guide-card-title">{ex.title}</h3>
                      <div className="zd-mono" style={{ color: 'var(--zd-primary)', fontSize: 11 }}>
                        {ex.formats}
                      </div>
                      <p className="zd-guide-card-body">{ex.desc}</p>
                    </div>
                    <footer className="zd-guide-card-foot">
                      <button
                        type="button"
                        className="zd-link-btn"
                        onClick={() => onNavigate?.(ex.tab, ex.menuKey)}
                      >
                        {ex.actionLabel} <span aria-hidden="true">→</span>
                      </button>
                    </footer>
                  </article>
                ))}
              </div>
            </div>
          </div>
        )}

        {/* Tab 6: Admin & Troubleshooting */}
        {showFaq && (
          <div id="tab-faq" style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
            <h2 className="zd-h2">Administration (Users, 4 Roles, Light/Dark View) &amp; Troubleshooting</h2>
            <div className="zd-card-lg">
              <p className="zd-subtitle">
                {degradedWorkersList.length > 0 ? (
                  <>
                    Offline or stale heartbeat detected for collector{' '}
                    <span className="zd-mono" style={{ color: 'var(--zd-warning)' }}>
                      {degradedWorkersList.map((w) => w.name || w.worker_id || w.id).join(', ')}
                    </span>
                    . Verify container logs or check <span className="zd-mono">SSLSCAN_API_URL</span> below.
                  </>
                ) : (
                  <>
                    Live collector status: <strong>{onlineCount}/{totalWorkers}</strong> online. Below are solutions to
                    the most common setup, scanning, and theme/RBAC questions.
                  </>
                )}
              </p>

              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(290px, 1fr))', gap: 12 }}>
                {filteredFaq.map((item) => (
                  <div
                    key={item.code}
                    style={{
                      padding: 14,
                      borderRadius: 6,
                      background: 'var(--zd-surface-low)',
                      border: '1px solid var(--zd-outline-variant)',
                      display: 'flex',
                      flexDirection: 'column',
                      gap: 8,
                    }}
                  >
                    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
                      <span className={`zd-pill ${item.tone}`}>{item.code}</span>
                    </div>
                    <strong style={{ fontSize: 13, lineHeight: '18px', color: 'var(--zd-on-surface)' }}>
                      {item.q}
                    </strong>
                    <p className="zd-guide-card-body">{item.a}</p>
                  </div>
                ))}
              </div>

              <div className="zd-guide-card-foot" style={{ display: 'flex', flexWrap: 'wrap', gap: 18 }}>
                <button
                  type="button"
                  className="zd-link-btn"
                  onClick={() => onNavigate?.('users', 'admin-users')}
                >
                  Open Users <span aria-hidden="true">→</span>
                </button>
                <button
                  type="button"
                  className="zd-link-btn"
                  onClick={() => onNavigate?.('roles', 'admin-roles')}
                >
                  Open Role / Permission (4 Roles) <span aria-hidden="true">→</span>
                </button>
                <button
                  type="button"
                  className="zd-link-btn"
                  onClick={() => onNavigate?.('settings', 'admin-settings')}
                >
                  Open Settings (Light / Dark View) <span aria-hidden="true">→</span>
                </button>
              </div>
            </div>
          </div>
        )}

        {q && !showQuickstart && !showWorker && !showScope && !showMenus && !showExports && !showFaq && (
          <div className="zd-card">
            <p className="zd-subtitle">
              No guide topics matched <span className="zd-mono">&ldquo;{query}&rdquo;</span>. Try searching for{' '}
              <span className="zd-mono">192.168.2.0/24</span>, <span className="zd-mono">host.docker.internal</span>,{' '}
              <span className="zd-mono">Engine 04</span>, <span className="zd-mono">CBOM</span>, or{' '}
              <span className="zd-mono">Dark View</span>.
            </p>
          </div>
        )}
      </section>
    </div>
  );
}
