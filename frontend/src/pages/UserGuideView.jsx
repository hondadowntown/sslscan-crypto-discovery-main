import React, { useMemo, useState } from 'react';
import { SemanticBadge } from '../components/EnterpriseDataTable.jsx';

const SECTIONS = [
  { id: 'overview', label: 'Architecture & Flow' },
  { id: 'setup', label: 'Worker Setup' },
  { id: 'assessments', label: 'Running Assessments' },
  { id: 'modules', label: '7 Platform Modules' },
  { id: 'reports', label: '18 Reports & Exports' },
  { id: 'security', label: 'Security & Troubleshooting' },
];

const FLOW_STEPS = [
  {
    step: '01',
    title: 'Define Scope & Launch',
    badge: 'SaaS UI',
    desc: 'Use the 9-Step Assessment Wizard to select Org, Application, Environment, targets (IPs, FQDNs, ranges, subnets, IPv6), exclusions, and declarative scan profile. SaaS never scans customer networks directly.',
    action: { label: 'Open Create Assessment →', view: 'create_assessment' },
  },
  {
    step: '02',
    title: 'Enroll & Approve Scanner',
    badge: 'Outbound HTTPS',
    desc: 'Deploy the Docker/Linux/Windows collector inside your network via Collection Setup. Scanner initiates outbound HTTPS only (zero inbound ports). Approve it in Scanner Fleet to authorize job dispatch.',
    action: { label: 'Open Collection Setup →', view: 'collection_setup' },
  },
  {
    step: '03',
    title: 'Protocol-Aware Discovery',
    badge: '7 Engines',
    desc: 'Scanner verifies protocols from banners/handshakes (never port-only), separates host reachability from closed ports, profiles 25 infrastructure categories, and collects TLS, SSH, DB, SMB, RDP, PQC & X.509 DER/SPKI evidence.',
    action: { label: 'Open Scanner Fleet →', view: 'scanner_fleet' },
  },
  {
    step: '04',
    title: 'CBOM 1.7 & Durable Ingestion',
    badge: 'ACID Receipt',
    desc: 'Scanner generates & validates CycloneDX 1.7 CBOM (quarantining invalid docs) and submits idempotently. Completion is confirmed only after SaaS transactionally commits and returns an accepted receipt.',
    action: { label: 'Open Scan History →', view: 'scan_history' },
  },
  {
    step: '05',
    title: 'Quantum Readiness & Governance',
    badge: 'Authoritative Rules',
    desc: 'SaaS evaluates Shor/Grover quantum exposure separately from classical weaknesses, computes honest HNDL risk with owner context, checks NCA/SAMA/NIST compliance, and builds 17-attribute migration plans.',
    action: { label: 'Open Quantum Readiness →', view: 'quantum_readiness' },
  },
  {
    step: '06',
    title: 'Reconciled Reports & Exports',
    badge: '18 Reports',
    desc: 'Generate executive and technical reports in PDF, Excel (.xlsx), CSV, JSON, and CycloneDX 1.7/1.6 with cross-layer count reconciliation and explicit Collector Observation vs. SaaS-Derived Finding provenance.',
    action: { label: 'Open Reports & Exports →', view: 'reports_exports' },
  },
];

const SCAN_PROFILES = [
  { name: 'discover', tone: 'neutral', scope: 'TCP liveness & service typing only (no crypto handshakes).' },
  { name: 'tls', tone: 'info', scope: 'Full SSL/TLS, STARTTLS, certificates, cipher suites, named groups, extensions & PQC hybrid probes.' },
  { name: 'ssh', tone: 'info', scope: 'Pre-authentication SSH protocol version, KEX (classical & hybrid PQC), host keys, sizes, fingerprints, enc & MACs.' },
  { name: 'standard', tone: 'ready', scope: 'Standard unauthenticated TLS (sslscan, openssl, nmap) and SSH (ssh-audit, nmap) discovery.' },
  { name: 'full', tone: 'ready', scope: 'Complete applicable discovery across TLS/STARTTLS, SSH, PQC hybrid, protocol-aware DB/infra & optional artifact CBOM.' },
  { name: 'conservative_ot', tone: 'warning', scope: 'Ultra-low-rate (<=1 req/s, concurrency=1), strictly read-only profile for OT, CCTV, IoT & critical infrastructure inside approved windows.' },
];

const MODULES_GUIDE = [
  { group: '1. Overview', views: 'Executive Dashboard, Quantum Readiness, Assessment Coverage', desc: 'Real DB KPIs, 9-dimension readiness scores (transparently suppressed if evidence gates are unmet), 12 interactive charts, and 9-slice/11-state coverage with denominator disclosure.', target: 'executive_dashboard' },
  { group: '2. Asset Management', views: 'Applications, Environments, Infrastructure, Services, Cloud, Software', desc: '11-tab Asset 360° drawer, manual ownership/classification verification preserved across re-scans, and strict separation of infrastructure categories from service types.', target: 'infrastructure_inventory' },
  { group: '3. Discovery Management', views: 'Create Assessment, Scan Jobs, Scanner Fleet, Collection Setup, Scan History, Scan Comparison', desc: '9-step wizard, live applicable stages with acknowledged Pause/Resume/Cancel, 20-tab Scan Results Workspace, and compatibility-aware 10-domain Scan Comparison.', target: 'scan_jobs' },
  { group: '4. Cryptographic Inventory', views: 'Crypto Register, Algorithms, Certificates, Keys, Dependencies, CBOM', desc: '23-attribute register across 5 views, verified DER/SPKI SHA-256 vs PROV-CERT-* IDs, SPKI key-reuse clusters, interactive blast-radius graph, and CycloneDX 1.7 lifecycle.', target: 'crypto_register' },
  { group: '5. Quantum Readiness', views: 'Quantum Vulnerabilities, PQC Discovery, HNDL, Crypto-Agility, Vendor Readiness', desc: 'Classical vs Shor/Grover separation, ML-KEM/ML-DSA/SLH-DSA/hybrid tracking, zero-fabrication HNDL with owner context, and SHA-256 hashed vendor attestations.', target: 'pqc_discovery' },
  { group: '6. Governance & Migration', views: 'Compliance, Risk Register, Migration Roadmap, Remediation, Reports & Exports', desc: 'Pre-validated NCA ECC/NCS, SAMA CSF, NIST baselines (independent of quantum exposure), 17-attribute Roadmap/Table/Kanban tasks, and 18 reconciled multi-format reports.', target: 'migration_roadmap' },
  { group: '7. Administration', views: 'Rules, Baselines, Organizations, Users, Roles, Audit Logs, Settings', desc: 'Light/Dark theme, server-side RBAC, Regional Data Residency (KSA/UAE/EU/US/On-Prem), retention days, versioned schema_migrations ledger, and HMAC-signed tenant backups.', target: 'settings' },
];

const TROUBLESHOOTING = [
  {
    q: 'Docker error on Windows: open //./pipe/dockerDesktopLinuxEngine: The system cannot find the file specified',
    a: 'Docker Desktop is stopped. Launch Docker Desktop from the Start Menu and wait ~20–30 seconds until the tray icon shows "Engine running", or run "Start-Service com.docker.service" in Administrator PowerShell, then re-run "docker compose up -d --build".',
  },
  {
    q: 'How do I trigger an immediate Emergency Stop on a customer scanner?',
    a: 'Set ZENO_EMERGENCY_STOP=1 in worker/.env (or create the configured sentinel file). The scanner immediately halts new executions and refuses job dispatch.',
  },
  {
    q: 'Why does a readiness score show "Suppressed" instead of a percentage?',
    a: 'By governance policy, Zeno never fabricates scores. When minimum evidence gates (e.g., discovery coverage or PQC probe completeness) are not met, overall score is transparently suppressed with exact reasons.',
  },
  {
    q: 'How do I run the scanner in an air-gapped / offline network?',
    a: 'Use Standalone Mode (python3 standalone.py) inside the isolated network. It enforces identical scope/rate safeguards and produces the full 17-file canonical bundle + validated cbom-1.7.json for offline import.',
  },
];

function CommandBlock({ label, cmd, copiedKey, onCopy }) {
  const isCopied = copiedKey === label;
  return (
    <div style={{ marginBottom: 10 }}>
      <div style={{ fontSize: 12, fontWeight: 600, marginBottom: 4 }}>{label}</div>
      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          gap: 10,
          padding: '9px 12px',
          borderRadius: 8,
          background: 'var(--bg-subtle)',
          border: '1px solid var(--border-subtle)',
          fontFamily: 'monospace',
          fontSize: 12,
        }}
      >
        <code style={{ overflowX: 'auto', whiteSpace: 'pre' }}>{cmd}</code>
        <button
          type="button"
          className="ent-btn-secondary"
          style={{ padding: '4px 10px', fontSize: 11, flexShrink: 0 }}
          onClick={() => onCopy(label, cmd)}
        >
          {isCopied ? 'Copied ✓' : 'Copy'}
        </button>
      </div>
    </div>
  );
}

export default function UserGuideView({ onNavigate }) {
  const [activeSection, setActiveSection] = useState('overview');
  const [query, setQuery] = useState('');
  const [copiedKey, setCopiedKey] = useState('');

  const handleCopy = (label, text) => {
    navigator.clipboard?.writeText(text);
    setCopiedKey(label);
    setTimeout(() => setCopiedKey(''), 1800);
  };

  const q = query.trim().toLowerCase();

  const filteredModules = useMemo(
    () => MODULES_GUIDE.filter((m) => !q || `${m.group} ${m.views} ${m.desc}`.toLowerCase().includes(q)),
    [q]
  );

  const filteredFaq = useMemo(
    () => TROUBLESHOOTING.filter((f) => !q || `${f.q} ${f.a}`.toLowerCase().includes(q)),
    [q]
  );

  return (
    <div className="ent-page">
      {/* Hero Banner */}
      <div
        className="ent-table-card"
        style={{
          marginBottom: 18,
          padding: 22,
          borderLeft: '4px solid var(--accent-primary)',
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          flexWrap: 'wrap',
          gap: 16,
        }}
      >
        <div style={{ maxWidth: 680 }}>
          <div style={{ display: 'flex', gap: 8, alignItems: 'center', marginBottom: 6, flexWrap: 'wrap' }}>
            <SemanticBadge status="info">Zeno Quantum Clarity v2.1</SemanticBadge>
            <SemanticBadge status="ready">Outbound HTTPS Only</SemanticBadge>
            <SemanticBadge status="neutral">CycloneDX 1.7 CBOM</SemanticBadge>
          </div>
          <h1 style={{ margin: '4px 0 6px', fontSize: 24 }}>Interactive Enterprise User Guide</h1>
          <p style={{ margin: 0, color: 'var(--text-muted)', fontSize: 13.5, lineHeight: 1.55 }}>
            Step-by-step guide for deploying customer-side scanners, running protocol-aware cryptographic &amp; PQC
            assessments, managing governance baselines, and exporting reconciled enterprise reports.
          </p>
        </div>
        <div style={{ display: 'flex', flexDirection: 'column', gap: 8, minWidth: 260 }}>
          <input
            className="ent-input"
            placeholder="Search guide topics, profiles, or troubleshooting..."
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
            <button type="button" className="ent-btn-primary" onClick={() => onNavigate?.('collection_setup')}>
              Worker Setup
            </button>
            <button type="button" className="ent-btn-secondary" onClick={() => onNavigate?.('create_assessment')}>
              New Assessment
            </button>
          </div>
        </div>
      </div>

      {/* Section Tabs */}
      <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginBottom: 18 }}>
        {SECTIONS.map((s) => (
          <button
            key={s.id}
            type="button"
            className={activeSection === s.id ? 'ent-btn-primary' : 'ent-btn-secondary'}
            onClick={() => setActiveSection(s.id)}
          >
            {s.label}
          </button>
        ))}
      </div>

      {/* 1. Architecture & End-to-End Flow */}
      {(activeSection === 'overview' || q) && (
        <div style={{ marginBottom: 20 }}>
          <h2 style={{ margin: '0 0 12px', fontSize: 17 }}>End-to-End Platform Workflow</h2>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(290px, 1fr))', gap: 14 }}>
            {FLOW_STEPS.map((st) => (
              <div
                key={st.step}
                className="ent-table-card"
                style={{ padding: 16, display: 'flex', flexDirection: 'column', justifyContent: 'space-between', gap: 10 }}
              >
                <div>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 8 }}>
                    <span style={{ fontWeight: 800, fontSize: 18, color: 'var(--accent-primary)' }}>STEP {st.step}</span>
                    <SemanticBadge status="info">{st.badge}</SemanticBadge>
                  </div>
                  <h3 style={{ margin: '0 0 6px', fontSize: 15 }}>{st.title}</h3>
                  <p style={{ margin: 0, fontSize: 12.5, color: 'var(--text-muted)', lineHeight: 1.55 }}>{st.desc}</p>
                </div>
                <div>
                  <button
                    type="button"
                    className="ent-btn-secondary"
                    style={{ fontSize: 12, padding: '6px 10px' }}
                    onClick={() => onNavigate?.(st.action.view)}
                  >
                    {st.action.label}
                  </button>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* 2. Worker Setup */}
      {(activeSection === 'setup' || q) && (
        <div className="ent-table-card" style={{ marginBottom: 20, padding: 18 }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 10, marginBottom: 12 }}>
            <div>
              <h2 style={{ margin: 0, fontSize: 17 }}>Customer Scanner Worker Setup (Zero Inbound Ports)</h2>
              <p style={{ margin: '4px 0 0', fontSize: 12.5, color: 'var(--text-muted)' }}>
                The collector runs inside your network and communicates strictly over outbound HTTPS 443.
              </p>
            </div>
            <button type="button" className="ent-btn-primary" onClick={() => onNavigate?.('collection_setup')}>
              Open Collection Setup →
            </button>
          </div>
          <ol style={{ margin: '0 0 14px', paddingLeft: 20, fontSize: 13, lineHeight: 1.7 }}>
            <li>Open <strong>Discovery Management → Collection Setup</strong> and download the Windows (<code>.bat</code>) or Linux (<code>.sh</code>) installer script, or copy your <code>.env</code> credentials.</li>
            <li>For per-scanner enterprise tokens (<code>zscn_*</code>), enroll the scanner in <strong>Scanner Fleet → + Enroll Scanner</strong> and click <strong>Approve</strong>.</li>
            <li>Ensure Docker Desktop / Docker Engine is running, then build &amp; start the collector container:</li>
          </ol>
          <CommandBlock label="1. Build & Start Scanner Worker Container" cmd="cd worker && docker compose up -d --build" copiedKey={copiedKey} onCopy={handleCopy} />
          <CommandBlock label="2. Verify Installed Cryptographic Tools (--doctor)" cmd="docker exec sslscan-worker python3 worker.py --doctor" copiedKey={copiedKey} onCopy={handleCopy} />
          <CommandBlock label="3. View Live Scanner Logs" cmd="docker logs -f sslscan-worker" copiedKey={copiedKey} onCopy={handleCopy} />
        </div>
      )}

      {/* 3. Running Assessments & Scan Profiles */}
      {(activeSection === 'assessments' || q) && (
        <div className="ent-table-card" style={{ marginBottom: 20, padding: 18 }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 10, marginBottom: 12 }}>
            <div>
              <h2 style={{ margin: 0, fontSize: 17 }}>Declarative Scan Profiles &amp; Target Syntax</h2>
              <p style={{ margin: '4px 0 0', fontSize: 12.5, color: 'var(--text-muted)' }}>
                Supports individual IPv4/IPv6, FQDNs, IP ranges (<code>10.0.0.1-50</code>), IPv4 subnets, bounded IPv6 CIDRs, and overlapping private network zones.
              </p>
            </div>
            <button type="button" className="ent-btn-primary" onClick={() => onNavigate?.('create_assessment')}>
              Launch 9-Step Wizard →
            </button>
          </div>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))', gap: 10 }}>
            {SCAN_PROFILES.map((pr) => (
              <div key={pr.name} style={{ padding: 12, borderRadius: 8, background: 'var(--bg-subtle)', border: '1px solid var(--border-subtle)' }}>
                <div style={{ marginBottom: 6 }}>
                  <SemanticBadge status={pr.tone}>{pr.name}</SemanticBadge>
                </div>
                <div style={{ fontSize: 12.5, color: 'var(--text-muted)', lineHeight: 1.5 }}>{pr.scope}</div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* 4. All 7 Platform Modules */}
      {(activeSection === 'modules' || q) && (
        <div style={{ marginBottom: 20 }}>
          <h2 style={{ margin: '0 0 12px', fontSize: 17 }}>7 Enterprise Modules Quick Reference</h2>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(310px, 1fr))', gap: 12 }}>
            {filteredModules.map((m) => (
              <div key={m.group} className="ent-table-card" style={{ padding: 16, display: 'flex', flexDirection: 'column', justifyContent: 'space-between', gap: 10 }}>
                <div>
                  <strong style={{ fontSize: 14.5 }}>{m.group}</strong>
                  <div style={{ fontSize: 11.5, color: 'var(--accent-primary)', margin: '4px 0 6px' }}>{m.views}</div>
                  <p style={{ margin: 0, fontSize: 12.5, color: 'var(--text-muted)', lineHeight: 1.5 }}>{m.desc}</p>
                </div>
                <div>
                  <button type="button" className="ent-btn-secondary" style={{ fontSize: 12, padding: '5px 10px' }} onClick={() => onNavigate?.(m.target)}>
                    Open Module →
                  </button>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* 5. 18 Reports & Exports */}
      {(activeSection === 'reports' || q) && (
        <div className="ent-table-card" style={{ marginBottom: 20, padding: 18 }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 10, marginBottom: 12 }}>
            <div>
              <h2 style={{ margin: 0, fontSize: 17 }}>18 Enterprise Reports &amp; Multi-Format Exports</h2>
              <p style={{ margin: '4px 0 0', fontSize: 12.5, color: 'var(--text-muted)' }}>
                Every report embeds Scope, Methodology, Date Basis (Report vs. Observation), Limitations, Recommendations, and Cross-Layer Count Reconciliation.
              </p>
            </div>
            <button type="button" className="ent-btn-primary" onClick={() => onNavigate?.('reports_exports')}>
              Open Reports &amp; Exports →
            </button>
          </div>
          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginBottom: 12 }}>
            <SemanticBadge status="info">PDF (.pdf)</SemanticBadge>
            <SemanticBadge status="info">Excel (.xlsx)</SemanticBadge>
            <SemanticBadge status="info">CSV (.csv)</SemanticBadge>
            <SemanticBadge status="info">JSON (.json)</SemanticBadge>
            <SemanticBadge status="ready">CycloneDX 1.7 / 1.6 CBOM</SemanticBadge>
          </div>
          <p style={{ margin: 0, fontSize: 13, color: 'var(--text-muted)', lineHeight: 1.6 }}>
            Includes Executive Readiness, Technical Discovery, Infrastructure / Service / Crypto / Algorithm / Certificate Inventories,
            CBOM, PQC Discovery, Quantum Exposure, HNDL, Crypto-Agility, Vendor Readiness, Compliance, Migration Roadmap, Coverage, Warnings, and Historical Comparison.
          </p>
        </div>
      )}

      {/* 6. Security & Troubleshooting */}
      {(activeSection === 'security' || q) && (
        <div className="ent-table-card" style={{ padding: 18 }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 10, marginBottom: 14 }}>
            <div>
              <h2 style={{ margin: 0, fontSize: 17 }}>Security Guardrails &amp; Troubleshooting FAQ</h2>
              <p style={{ margin: '4px 0 0', fontSize: 12.5, color: 'var(--text-muted)' }}>
                Tenant isolation, server-side RBAC, AES-256-GCM at rest, regional data residency, signed backups, and zero secret storage.
              </p>
            </div>
            <button type="button" className="ent-btn-secondary" onClick={() => onNavigate?.('settings')}>
              Open Security &amp; Residency Settings →
            </button>
          </div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            {filteredFaq.map((item, idx) => (
              <div key={idx} style={{ padding: 12, borderRadius: 8, background: 'var(--bg-subtle)', border: '1px solid var(--border-subtle)' }}>
                <div style={{ fontWeight: 700, fontSize: 13, marginBottom: 4 }}>{item.q}</div>
                <div style={{ fontSize: 12.5, color: 'var(--text-muted)', lineHeight: 1.55 }}>{item.a}</div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
