import React, { useEffect, useState } from 'react';
import { apiFetch } from '../api.js';
import EnterpriseDataTable, { SemanticBadge } from '../components/EnterpriseDataTable.jsx';

// ============================================================================
// SECTION 12: PQC Discovery (Check Funnel + ML-KEM, ML-DSA, SLH-DSA, Hybrids)
// ============================================================================
export function PqcDiscoveryView({ enterpriseData, loading }) {
  const pqc = enterpriseData?.pqc_discovery || { funnel: {}, mechanisms: {}, items: [] };
  const funnel = pqc.funnel || {};
  const mech = pqc.mechanisms || {};

  const cols = [
    { key: 'application', label: 'Application' },
    { key: 'asset', label: 'Asset' },
    { key: 'service', label: 'Service' },
    { key: 'endpoint', label: 'Endpoint', render: (r) => <code>{r.endpoint}</code> },
    { key: 'protocol', label: 'Protocol' },
    { key: 'algorithm', label: 'Algorithm / Parameter Set', render: (r) => <strong>{r.algorithm}</strong> },
    { key: 'hybrid_combination', label: 'Hybrid Combination' },
    { key: 'claim_type', label: 'Claim Type', render: (r) => <SemanticBadge status={r.claim_type}>{r.claim_type}</SemanticBadge> },
    { key: 'scanner_capability', label: 'Scanner Capability / Tool Version' },
    { key: 'verification_status', label: 'Negotiation / Verification', render: (r) => <SemanticBadge status={r.verification_status}>{r.verification_status}</SemanticBadge> },
    { key: 'evidence', label: 'Evidence & Fallback Notes', render: (r) => <span style={{ fontSize: 12 }}>{r.evidence}</span> },
  ];

  return (
    <div className="ent-page">
      <div className="ent-page-head">
        <div>
          <h1>Post-Quantum Cryptography (PQC) & Hybrid Discovery</h1>
          <p>
            Separately tracks PQC check execution funnel and visualizes <strong>ML-KEM (FIPS 203)</strong>, <strong>ML-DSA (FIPS 204)</strong>, <strong>SLH-DSA (FIPS 205)</strong>, and <strong>Hybrids</strong>. Missing group telemetry is classified as <code>unknown</code> — never falsely claimed as unsupported PQC.
          </p>
        </div>
      </div>

      <div className="ent-kpi-grid">
        <div className="ent-kpi-card"><div className="ent-kpi-label">PQC Checks Requested</div><div className="ent-kpi-val-row"><span className="ent-kpi-val">{funnel.requested ?? 0}</span><span className="ent-kpi-unit">checks</span></div></div>
        <div className="ent-kpi-card"><div className="ent-kpi-label">PQC Checks Attempted</div><div className="ent-kpi-val-row"><span className="ent-kpi-val">{funnel.attempted ?? 0}</span><span className="ent-kpi-unit">checks</span></div></div>
        <div className="ent-kpi-card"><div className="ent-kpi-label">PQC Checks Completed</div><div className="ent-kpi-val-row"><span className="ent-kpi-val">{funnel.completed ?? 0}</span><span className="ent-kpi-unit">checks</span></div></div>
        <div className="ent-kpi-card"><div className="ent-kpi-label">Unsupported Protocol Checks</div><div className="ent-kpi-val-row"><span className="ent-kpi-val">{funnel.unsupported ?? 0}</span><span className="ent-kpi-unit">checks</span></div></div>
        <div className="ent-kpi-card"><div className="ent-kpi-label">Unknown (Not Enumerated)</div><div className="ent-kpi-val-row"><span className="ent-kpi-val">{funnel.unknown ?? 0}</span><span className="ent-kpi-unit">checks</span></div></div>
      </div>

      <div className="ent-charts-grid" style={{ gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))' }}>
        {[
          ['ML-KEM (FIPS 203)', (mech.ml_kem || []).length, 'Key Encapsulation'],
          ['ML-DSA (FIPS 204)', (mech.ml_dsa || []).length, 'Lattice Signatures'],
          ['SLH-DSA (FIPS 205)', (mech.slh_dsa || []).length, 'Stateless Hash Signatures'],
          ['Hybrid Classical+PQC', (mech.hybrids || []).length, 'e.g. X25519MLKEM768'],
        ].map(([title, cnt, sub]) => (
          <div key={title} className="ent-chart-card">
            <h3>{title}</h3>
            <div style={{ fontSize: 28, fontWeight: 800, color: cnt > 0 ? 'var(--sem-green-fg)' : 'var(--text-muted)' }}>{cnt}</div>
            <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>{sub} observations</div>
          </div>
        ))}
      </div>

      <EnterpriseDataTable
        tableId="pqc-discovery-11col"
        title="PQC & Hybrid Capability Evidence Ledger (11-Column Telemetry)"
        rows={pqc.items || []}
        columns={cols}
        loading={loading}
        filters={[{ key: 'family_bucket', label: 'Mechanism' }, { key: 'verification_status', label: 'Verification' }]}
        exportFilename="zeno-pqc-discovery.csv"
      />
    </div>
  );
}

// ============================================================================
// Quantum Vulnerabilities, HNDL, Crypto-Agility, Vendor Readiness & Compliance
// ============================================================================
export function QuantumVulnerabilitiesView({ enterpriseData, loading }) {
  const impls = (enterpriseData?.crypto_register?.implementations || []).filter(
    (i) => i.quantum_classification.includes('Vulnerable') || i.quantum_classification.includes('Broken') || i.quantum_classification.includes('Insufficient') || i.quantum_classification.includes('Reduced')
  );
  const holisticAssets = (enterpriseData?.assets || []).filter((a) => a.holistic_channel_vulnerable);

  return (
    <div className="ent-page">
      <div className="ent-page-head">
        <div>
          <h1>Classical Weaknesses vs. Quantum Cryptographic Vulnerabilities</h1>
          <p>
            Separates pre-quantum classical weaknesses (RC4, DES, 3DES, MD5, SHA-1, RSA &lt; 2048) from Shor/Grover quantum exposure, and enforces the holistic channel rule: <strong>AES-256 over classical KEX is NOT quantum-ready</strong> ({holisticAssets.length} asset(s) affected).
          </p>
        </div>
      </div>

      <EnterpriseDataTable
        tableId="quantum-vulns-ledger"
        title="Exposed Cryptographic Implementations"
        rows={impls}
        columns={[
          { key: 'endpoint', label: 'Endpoint', render: (r) => <code>{r.endpoint}</code> },
          { key: 'application', label: 'Application' },
          { key: 'algorithm', label: 'Algorithm', render: (r) => <strong>{r.algorithm}</strong> },
          { key: 'purpose', label: 'Purpose' },
          { key: 'parameter_set', label: 'Parameters' },
          { key: 'classical_security', label: 'Classical Security Axis', render: (r) => <SemanticBadge status={r.classical_security}>{r.classical_security}</SemanticBadge> },
          { key: 'quantum_classification', label: 'Quantum Vulnerability Axis', render: (r) => <SemanticBadge status={r.quantum_classification}>{r.quantum_classification}</SemanticBadge> },
          { key: 'migration_priority', label: 'Migration Priority', render: (r) => <SemanticBadge status={r.migration_priority}>{r.migration_priority}</SemanticBadge> },
          { key: 'migration_direction', label: 'Authoritative Remediation' },
        ]}
        loading={loading}
        filters={[{ key: 'classical_security', label: 'Classical Axis' }, { key: 'quantum_classification', label: 'Quantum Axis' }, { key: 'migration_priority', label: 'Priority' }]}
        exportFilename="zeno-quantum-vulnerabilities.csv"
      />
    </div>
  );
}

export function HndlAssessmentView({ enterpriseData, loading }) {
  const [horizonZ, setHorizonZ] = useState(enterpriseData?.methodology?.config?.quantum_horizon_years_default || 10);
  const assets = (enterpriseData?.assets || []).map((a) => {
    const x = a.confidentiality_years;
    const y = a.classical_weakness_count > 0 || a.implementation_count > 15 ? 4 : 3;
    const shor = a.shor_vulnerable_count > 0 || a.holistic_channel_vulnerable;
    const moscaSum = x !== null ? x + y : null;
    const status = x === null
      ? 'Suppressed (Lifetime Unknown)'
      : !shor
        ? 'Protected (No Classical KEX)'
        : moscaSum > horizonZ
          ? `HNDL Exposed (${x}+${y}=${moscaSum}y > ${horizonZ}y)`
          : `Within Horizon (${x}+${y}=${moscaSum}y <= ${horizonZ}y)`;
    return { ...a, lead_years: y, mosca_sum: moscaSum, hndl_eval: status };
  });

  return (
    <div className="ent-page">
      <div className="ent-page-head">
        <div>
          <h1>Harvest-Now-Decrypt-Later (HNDL) Mosca Exposure Analysis</h1>
          <p>Evaluates Mosca’s inequality <strong>X (Data Confidentiality Lifetime) + Y (Migration Lead Time) &gt; Z (CRQC Horizon)</strong> on assets using Shor-vulnerable key exchange.</p>
        </div>
        <div className="ent-field" style={{ minWidth: 230 }}>
          <label>Planning Quantum Horizon Z: <strong>{horizonZ} years</strong></label>
          <input type="range" min={5} max={25} value={horizonZ} onChange={(e) => setHorizonZ(Number(e.target.value))} />
        </div>
      </div>

      <EnterpriseDataTable
        tableId="hndl-mosca-table"
        rows={assets}
        loading={loading}
        columns={[
          { key: 'display_name', label: 'Asset', render: (r) => <strong>{r.display_name}</strong> },
          { key: 'application', label: 'Application' },
          { key: 'confidentiality_lifetime_raw', label: 'Confidentiality Lifetime (X)' },
          { key: 'lead_years', label: 'Est. Migration Lead (Y)', render: (r) => `${r.lead_years}y` },
          { key: 'shor_vulnerable_count', label: 'Shor KEX Impls' },
          { key: 'hndl_eval', label: 'Mosca HNDL Verdict', render: (r) => <SemanticBadge status={r.hndl_eval.includes('Exposed') ? 'critical' : r.hndl_eval.includes('Suppressed') ? 'unknown' : 'info'}>{r.hndl_eval}</SemanticBadge> },
        ]}
        exportFilename="zeno-hndl-assessment.csv"
      />
    </div>
  );
}

export function CryptoAgilityView({ enterpriseData, loading }) {
  const services = (enterpriseData?.services || []).filter((s) => ['confirmed_tls', 'confirmed_ssh'].includes(s.crypto_status));
  const rows = services.map((s) => {
    const hasTls13 = (s.tls_ssh_versions || []).includes('TLS 1.3');
    const hasLegacy = (s.tls_ssh_versions || []).some((v) => ['TLS 1.0', 'TLS 1.1', 'SSL 3.0', 'SSL 2.0'].includes(v));
    return {
      ...s,
      tls13_agile: hasTls13 ? 'TLS 1.3 Supported' : 'Lacks TLS 1.3',
      legacy_debt: hasLegacy ? 'Deprecated Protocols Enabled' : 'Clean Modern Versions',
    };
  });

  return (
    <div className="ent-page">
      <div className="ent-page-head">
        <div>
          <h1>Cryptographic Agility Posture</h1>
          <p>Evaluates protocol negotiation agility (TLS 1.3 key_share extensibility), legacy protocol debt, and automated certificate lifecycle readiness.</p>
        </div>
      </div>
      <EnterpriseDataTable
        tableId="crypto-agility-table"
        rows={rows}
        loading={loading}
        columns={[
          { key: 'endpoint', label: 'Service Endpoint', render: (r) => <code>{r.endpoint}</code> },
          { key: 'application_name', label: 'Application' },
          { key: 'tls_ssh_versions', label: 'Negotiable Versions', render: (r) => (r.tls_ssh_versions || []).join(', ') },
          { key: 'tls13_agile', label: 'TLS 1.3 KEM Extensibility', render: (r) => <SemanticBadge status={r.tls13_agile.includes('Supported') ? 'info' : 'warning'}>{r.tls13_agile}</SemanticBadge> },
          { key: 'legacy_debt', label: 'Protocol Debt', render: (r) => <SemanticBadge status={r.legacy_debt.includes('Deprecated') ? 'critical' : 'info'}>{r.legacy_debt}</SemanticBadge> },
          { key: 'pqc_status', label: 'Observed PQC Group Support', render: (r) => <SemanticBadge status={r.pqc_status}>{r.pqc_status}</SemanticBadge> },
        ]}
        exportFilename="zeno-crypto-agility.csv"
      />
    </div>
  );
}

export function VendorPqcReadinessView({ enterpriseData, loading }) {
  const services = enterpriseData?.services || [];
  const rows = services.map((s) => ({
    id: s.id,
    endpoint: s.endpoint,
    application: s.application_name,
    vendor_product: s.product_name || 'Unfingerprinted Service',
    version: s.product_version || 'Unknown',
    pqc_observed: s.pqc_status,
    readiness_note: s.product_name
      ? 'Verify OpenSSL 3.5+ / BoringSSL / OpenSSH 9.9+ ML-KEM support in vendor release notes.'
      : 'Banner suppressed or TLS-only port; import host CBOM-Lens inventory to map underlying crypto library.',
  }));

  return (
    <div className="ent-page">
      <div className="ent-page-head">
        <div>
          <h1>Vendor & Third-Party Software PQC Readiness</h1>
          <p>Maps observed server software and libraries against post-quantum KEM/signature support readiness.</p>
        </div>
      </div>
      <EnterpriseDataTable
        tableId="vendor-pqc-table"
        rows={rows}
        loading={loading}
        columns={[
          { key: 'endpoint', label: 'Endpoint', render: (r) => <code>{r.endpoint}</code> },
          { key: 'application', label: 'Application' },
          { key: 'vendor_product', label: 'Vendor Product', render: (r) => <strong>{r.vendor_product}</strong> },
          { key: 'version', label: 'Detected Version' },
          { key: 'pqc_observed', label: 'Observed PQC Status', render: (r) => <SemanticBadge status={r.pqc_observed}>{r.pqc_observed}</SemanticBadge> },
          { key: 'readiness_note', label: 'Upgrade & Dependency Guidance' },
        ]}
        exportFilename="zeno-vendor-pqc-readiness.csv"
      />
    </div>
  );
}

export function ComplianceStandardsView({ enterpriseData, loading }) {
  const impls = enterpriseData?.crypto_register?.implementations || [];
  return (
    <div className="ent-page">
      <div className="ent-page-head">
        <div>
          <h1>Cryptographic Standards & Baseline Compliance</h1>
          <p>Evaluates observed implementations strictly against published NIST FIPS 203/204/205, SP 800-52r2, SP 800-57r5, SP 800-131Ar2, and IETF RFC 8446 / 8996 / 7465 / 6151 baselines (zero invented regulatory deadlines).</p>
        </div>
      </div>
      <EnterpriseDataTable
        tableId="compliance-ledger"
        rows={impls}
        loading={loading}
        columns={[
          { key: 'endpoint', label: 'Endpoint', render: (r) => <code>{r.endpoint}</code> },
          { key: 'application', label: 'Application' },
          { key: 'algorithm', label: 'Algorithm', render: (r) => <strong>{r.algorithm}</strong> },
          { key: 'protocol_version', label: 'Protocol' },
          { key: 'compliance_status', label: 'Authoritative Compliance Verdict', render: (r) => <SemanticBadge status={r.compliance_status}>{r.compliance_status}</SemanticBadge> },
          { key: 'classical_security', label: 'Classical Security', render: (r) => <SemanticBadge status={r.classical_security}>{r.classical_security}</SemanticBadge> },
          { key: 'quantum_classification', label: 'Quantum Classification', render: (r) => <SemanticBadge status={r.quantum_classification}>{r.quantum_classification}</SemanticBadge> },
          { key: 'migration_direction', label: 'Required Control Action' },
        ]}
        filters={[{ key: 'compliance_status', label: 'Compliance Verdict' }, { key: 'application', label: 'Application' }]}
        exportFilename="zeno-compliance-posture.csv"
      />
    </div>
  );
}

// ============================================================================
// SECTION 13: Authoritative Versioned Rules Engine Catalog
// ============================================================================
export function AuthoritativeRulesView() {
  const [rulesData, setRulesData] = useState({ ruleset_version: '2.0.0', axes: [], rules: [] });
  useEffect(() => {
    apiFetch('/api/enterprise/rules').then(setRulesData).catch(() => {});
  }, []);

  return (
    <div className="ent-page">
      <div className="ent-page-head">
        <div>
          <h1>Authoritative Cryptographic Rules Catalog (v{rulesData.ruleset_version})</h1>
          <p>
            Separates 7 evaluation axes ({(rulesData.axes || []).join(', ')}). Every rule includes verified published NIST / IETF standard citations, parameters, required evidence, and zero invented deadlines.
          </p>
        </div>
      </div>

      <EnterpriseDataTable
        tableId="authoritative-rules-catalog"
        rows={rulesData.rules || []}
        columns={[
          { key: 'rule_id', label: 'Rule ID', render: (r) => <code>{r.rule_id}</code> },
          { key: 'rule_version', label: 'Version' },
          { key: 'axis', label: 'Evaluation Axis', render: (r) => <SemanticBadge status="info">{r.axis}</SemanticBadge> },
          { key: 'severity', label: 'Severity', render: (r) => <SemanticBadge status={r.severity}>{r.severity}</SemanticBadge> },
          { key: 'title', label: 'Rule Title', render: (r) => <strong>{r.title}</strong> },
          { key: 'rationale', label: 'Technical Rationale' },
          {
            key: 'authoritative_sources',
            label: 'Verified Authoritative Sources',
            render: (r) => (r.authoritative_sources || []).map((s) => `${s.authority} ${s.document} (${s.version})`).join('; '),
          },
          { key: 'evidence_required', label: 'Required Evidence', render: (r) => (r.evidence_required || []).join(', ') },
        ]}
        filters={[{ key: 'axis', label: 'Axis' }, { key: 'severity', label: 'Severity' }]}
        exportFilename="zeno-authoritative-rules.csv"
      />
    </div>
  );
}

// ============================================================================
// SECTION 2: Administration Views (10 Views)
// ============================================================================
export function AdministrationView({ viewId, enterpriseData, audit = [], workers = [], theme, onToggleTheme, userRole, onChangeRole, onRefresh }) {
  const [orgs, setOrgs] = useState([]);
  const [users, setUsers] = useState([]);
  const [newUser, setNewUser] = useState({ username: '', role: 'analyst', password: '' });
  const [methList, setMethList] = useState([]);
  const [minCoverageGate, setMinCoverageGate] = useState(50);
  const [savedBanner, setSavedBanner] = useState('');
  const [govSec, setGovSec] = useState(null);
  const [residencyRegion, setResidencyRegion] = useState('KSA-Riyadh');
  const [retentionDays, setRetentionDays] = useState(365);
  const [backupBusy, setBackupBusy] = useState(false);

  const loadGovernanceSecurity = () => {
    apiFetch('/api/enterprise/governance-security')
      .then((res) => {
        setGovSec(res);
        if (res?.organization?.residency_region) setResidencyRegion(res.organization.residency_region);
        if (res?.organization?.retention_days) setRetentionDays(res.organization.retention_days);
      })
      .catch(() => {});
  };

  useEffect(() => {
    if (viewId === 'organizations') {
      apiFetch('/api/enterprise/organizations').then(setOrgs).catch(() => {});
      loadGovernanceSecurity();
    }
    if (viewId === 'users') apiFetch('/api/enterprise/users').then(setUsers).catch(() => {});
    if (viewId === 'settings') loadGovernanceSecurity();
    if (viewId === 'baselines') {
      apiFetch('/api/enterprise/methodology').then((list) => {
        setMethList(list);
        if (list[0]?.config?.minimum_evidence_gates?.min_discovery_coverage_pct != null) {
          setMinCoverageGate(list[0].config.minimum_evidence_gates.min_discovery_coverage_pct);
        }
      }).catch(() => {});
    }
  }, [viewId]);

  const handleSaveResidency = async () => {
    await apiFetch('/api/enterprise/residency-retention', {
      method: 'PUT',
      body: JSON.stringify({ residency_region: residencyRegion, retention_days: Number(retentionDays || 365) }),
    });
    setSavedBanner(`Data residency (${residencyRegion}) & retention (${retentionDays}d) saved.`);
    loadGovernanceSecurity();
  };

  const handleCreateBackup = async () => {
    setBackupBusy(true);
    try {
      const res = await apiFetch('/api/enterprise/backups', { method: 'POST' });
      setSavedBanner(`Created HMAC-signed tenant backup ${res.id} (${res.storage_region}).`);
      loadGovernanceSecurity();
    } finally {
      setBackupBusy(false);
    }
  };

  const handleVerifyBackup = async (id) => {
    const res = await apiFetch(`/api/enterprise/backups/${encodeURIComponent(id)}/verify`, { method: 'POST' });
    setSavedBanner(`Backup ${id} integrity check: ${res.integrity_verified ? 'VERIFIED' : 'FAILED'}.`);
  };

  const handleAddUser = async (e) => {
    e.preventDefault();
    if (!newUser.username.trim()) return;
    await apiFetch('/api/enterprise/users', { method: 'POST', body: JSON.stringify(newUser) });
    setNewUser({ username: '', role: 'analyst', password: '' });
    const updated = await apiFetch('/api/enterprise/users');
    setUsers(updated);
  };

  const handleSaveMethodology = async () => {
    const active = methList[0]?.config || {};
    await apiFetch('/api/enterprise/methodology', {
      method: 'PUT',
      body: JSON.stringify({
        version: 'Zeno-QRM-v2.0',
        name: 'Zeno Quantum Readiness & GRC Methodology v2.0',
        config: {
          ...active,
          minimum_evidence_gates: {
            ...(active.minimum_evidence_gates || {}),
            min_assessed_assets: 1,
            min_discovery_coverage_pct: Number(minCoverageGate),
            require_pqc_probe_for_readiness_score: true,
          },
        },
      }),
    });
    setSavedBanner('Methodology minimum-evidence gates updated.');
    if (onRefresh) onRefresh();
  };

  if (viewId === 'audit_logs') {
    return (
      <div className="ent-page">
        <div className="ent-page-head"><div><h1>Immutable Platform Audit Logs</h1><p>Chronological record of scope authorizations, worker dispatches, manual asset verifications, CBOM imports, and administrative changes.</p></div></div>
        <EnterpriseDataTable
          tableId="admin-audit-logs"
          rows={audit}
          columns={[
            { key: 'created_at', label: 'Timestamp', render: (r) => new Date(r.created_at).toLocaleString() },
            { key: 'actor', label: 'Actor' },
            { key: 'action', label: 'Action', render: (r) => <SemanticBadge status="info">{r.action}</SemanticBadge> },
            { key: 'subject', label: 'Subject', render: (r) => <code>{r.subject}</code> },
            { key: 'details', label: 'Details' },
          ]}
          filters={[{ key: 'action', label: 'Action' }, { key: 'actor', label: 'Actor' }]}
          exportFilename="zeno-audit-logs.csv"
        />
      </div>
    );
  }

  if (viewId === 'users') {
    return (
      <div className="ent-page">
        <div className="ent-page-head"><div><h1>Users & Identity Directory</h1><p>Manage enterprise platform operators and role assignments.</p></div></div>
        <form onSubmit={handleAddUser} className="ent-table-card" style={{ display: 'flex', gap: 10, alignItems: 'flex-end', flexWrap: 'wrap' }}>
          <div className="ent-field"><label>Username</label><input value={newUser.username} onChange={(e) => setNewUser({ ...newUser, username: e.target.value })} placeholder="analyst@corp.org" /></div>
          <div className="ent-field"><label>Role</label><select value={newUser.role} onChange={(e) => setNewUser({ ...newUser, role: e.target.value })}><option value="admin">Admin</option><option value="architect">Security Architect</option><option value="analyst">Crypto Analyst</option><option value="executive">Executive</option><option value="auditor">Auditor</option></select></div>
          <div className="ent-field"><label>Password</label><input type="password" value={newUser.password} onChange={(e) => setNewUser({ ...newUser, password: e.target.value })} placeholder="Initial password" /></div>
          <button type="submit" className="ent-btn-primary">+ Add / Update User</button>
        </form>
        <EnterpriseDataTable
          tableId="admin-users-table"
          rows={users}
          columns={[
            { key: 'username', label: 'Username', render: (r) => <strong>{r.username}</strong> },
            { key: 'role', label: 'Assigned Role', render: (r) => <SemanticBadge status="info">{r.role}</SemanticBadge> },
            { key: 'is_active', label: 'Status', render: (r) => <SemanticBadge status={r.is_active ? 'valid' : 'unknown'}>{r.is_active ? 'Active' : 'Disabled'}</SemanticBadge> },
            { key: 'created_at', label: 'Created', render: (r) => (r.created_at ? new Date(r.created_at).toLocaleString() : '—') },
          ]}
        />
      </div>
    );
  }

  if (viewId === 'roles_permissions') {
    const matrix = [
      { id: 'admin', role: 'Platform Administrator (admin)', nav_groups: 'All 7 Groups (41 Views)', capabilities: 'Full scope authorization, scanner tokens, rules/methodology config, user RBAC' },
      { id: 'architect', role: 'Cryptography Architect (architect)', nav_groups: 'Overview, Asset Mgmt, Discovery, Crypto Inventory, Quantum, Governance', capabilities: 'Create assessments, verify assets, ingest/export CBOM 1.7, manage roadmap' },
      { id: 'analyst', role: 'Security Operations Analyst (analyst)', nav_groups: 'Overview, Asset Mgmt, Discovery, Crypto Inventory, Quantum, Governance', capabilities: 'Run approved scopes, inspect 360° telemetry, triage risks' },
      { id: 'auditor', role: 'Compliance & GRC Auditor (auditor)', nav_groups: 'Overview, Asset Mgmt, Crypto Inventory, Quantum, Governance, Admin (Read)', capabilities: 'Read-only evidence verification, CBOM export, audit log inspection' },
      { id: 'executive', role: 'Executive / CISO (executive)', nav_groups: 'Overview, Quantum Readiness, Governance & Migration', capabilities: 'Executive KPIs, 9-dimension readiness, HNDL & migration tracking' },
    ];
    return (
      <div className="ent-page">
        <div className="ent-page-head">
          <div><h1>Role-Based Access Control (RBAC) Matrix</h1><p>Preview role-aware navigation filtering or inspect permission boundaries.</p></div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <span style={{ fontSize: 12.5 }}>Active Role Preview:</span>
            <select className="ent-filter-select" value={userRole} onChange={(e) => onChangeRole(e.target.value)}>
              <option value="admin">admin</option>
              <option value="architect">architect</option>
              <option value="analyst">analyst</option>
              <option value="auditor">auditor</option>
              <option value="executive">executive</option>
            </select>
          </div>
        </div>
        <EnterpriseDataTable tableId="rbac-matrix" rows={matrix} columns={[{ key: 'role', label: 'Role' }, { key: 'nav_groups', label: 'Visible Navigation Groups' }, { key: 'capabilities', label: 'Authorized Capabilities' }]} />
      </div>
    );
  }

  if (viewId === 'baselines') {
    return (
      <div className="ent-page">
        <div className="ent-page-head"><div><h1>Cryptographic Baselines & Methodology Evidence Gates</h1><p>Configure minimum evidence thresholds required before Zeno displays composite readiness scores.</p></div></div>
        <div className="ent-table-card">
          {savedBanner && <div style={{ marginBottom: 10 }}><SemanticBadge status="valid">{savedBanner}</SemanticBadge></div>}
          <div className="ent-form-grid">
            <div className="ent-field">
              <label>Minimum Discovery Assessment Coverage Gate (%)</label>
              <input type="number" min={10} max={100} value={minCoverageGate} onChange={(e) => setMinCoverageGate(e.target.value)} />
            </div>
            <div className="ent-field">
              <label>Active Baseline Profile</label>
              <input readOnly value="NIST FIPS 203 / 204 / 205 + SP 800-52r2 + RFC 8446" />
            </div>
          </div>
          <button type="button" className="ent-btn-primary" style={{ marginTop: 12 }} onClick={handleSaveMethodology}>Save Methodology Gate</button>
        </div>
      </div>
    );
  }

  if (viewId === 'organizations') {
    return (
      <div className="ent-page">
        <div className="ent-page-head"><div><h1>Organizations & Tenant Profile</h1><p>Enterprise organization hierarchy for consolidated CycloneDX 1.7 CBOM rollups.</p></div></div>
        <EnterpriseDataTable
          tableId="orgs-table"
          rows={orgs}
          columns={[
            { key: 'id', label: 'Org ID', render: (r) => <code>{r.id}</code> },
            { key: 'name', label: 'Organization Name', render: (r) => <strong>{r.name}</strong> },
            { key: 'industry', label: 'Industry' },
            { key: 'country', label: 'Jurisdiction' },
          ]}
        />
      </div>
    );
  }

  if (viewId === 'subscription_usage') {
    const k = enterpriseData?.kpis || {};
    return (
      <div className="ent-page">
        <div className="ent-page-head"><div><h1>Subscription & Telemetry Usage</h1><p>Live SaaS resource utilization across discovered assets, independent workers, and CBOM snapshots.</p></div></div>
        <div className="ent-kpi-grid">
          <div className="ent-kpi-card"><div className="ent-kpi-label">Edition</div><div className="ent-kpi-val">Enterprise</div></div>
          <div className="ent-kpi-card"><div className="ent-kpi-label">Monitored Assets</div><div className="ent-kpi-val">{k.discovered_assets?.value ?? 0}</div></div>
          <div className="ent-kpi-card"><div className="ent-kpi-label">Registered Scanners</div><div className="ent-kpi-val">{workers.length}</div></div>
          <div className="ent-kpi-card"><div className="ent-kpi-label">Stored CBOM Snapshots</div><div className="ent-kpi-val">{(enterpriseData?.cbom_snapshots_summary || []).length}</div></div>
        </div>
      </div>
    );
  }

  if (viewId === 'api_integrations') {
    return (
      <div className="ent-page">
        <div className="ent-page-head"><div><h1>REST API & Outbound Worker Integrations</h1><p>Authenticated HTTPS endpoints for independent scanners, CI/CD CycloneDX 1.7 CBOM ingestion, and SIEM/GRC integration.</p></div></div>
        <div className="ent-table-card" style={{ fontSize: 13, lineHeight: 1.8 }}>
          <div><strong>Independent Scanner Poll/Push Boundary:</strong> <code>GET /api/worker/jobs</code> • <code>POST /api/worker/results</code> • <code>POST /api/worker/heartbeat</code> (Outbound Worker Bearer Auth only)</div>
          <div><strong>CycloneDX 1.7 Ingestion & Export:</strong> <code>POST /api/cbom/ingest</code> • <code>GET /api/cbom/consolidate?level=organization&amp;version=1.7</code></div>
          <div><strong>Enterprise Analytics & Graph API:</strong> <code>GET /api/enterprise/dashboard</code> • <code>GET /api/enterprise/dependency-graph</code></div>
        </div>
      </div>
    );
  }

  if (viewId === 'notifications') {
    const exp = enterpriseData?.kpis?.expired_certificates?.value ?? 0;
    const expSoon = enterpriseData?.kpis?.expiring_certificates?.value ?? 0;
    const p1 = enterpriseData?.kpis?.p1_migration_items?.value ?? 0;
    return (
      <div className="ent-page">
        <div className="ent-page-head"><div><h1>Operational & Certificate Expiry Notifications</h1><p>Active threshold alerts derived from live cryptographic evidence.</p></div></div>
        <div className="ent-table-card" style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
          <div><SemanticBadge status={exp > 0 ? 'critical' : 'info'}>Expired Certificates: {exp}</SemanticBadge> Alert when X.509 certificates pass <code>notValidAfter</code>.</div>
          <div><SemanticBadge status={expSoon > 0 ? 'warning' : 'info'}>Expiring &lt;= 30d: {expSoon}</SemanticBadge> Pre-expiry renewal notification window.</div>
          <div><SemanticBadge status={p1 > 0 ? 'critical' : 'info'}>P1 Classical Broken Primitives: {p1}</SemanticBadge> Immediate alert on RC4, DES, 3DES, MD5, SHA-1, or &lt;2048-bit RSA.</div>
        </div>
      </div>
    );
  }

  // Default: `settings`
  const posture = govSec?.security_posture || {};
  const migrations = govSec?.schema_migrations || [];
  const backups = govSec?.backups || [];
  return (
    <div className="ent-page">
      <div className="ent-page-head">
        <div>
          <h1>Platform Security, Data Residency, Backups & Settings</h1>
          <p>Enforce regional data residency, retention, safe schema migrations, HMAC-signed tenant backups, and UI appearance.</p>
        </div>
      </div>

      {savedBanner && (
        <div className="ent-table-card" style={{ marginBottom: 14, borderLeft: '4px solid var(--accent-ready)' }}>
          {savedBanner}
        </div>
      )}

      <div className="ent-table-card" style={{ display: 'flex', gap: 16, alignItems: 'center', flexWrap: 'wrap', marginBottom: 16 }}>
        <div>
          <strong>Color Theme:</strong> Current mode is <code>{theme}</code>
        </div>
        <button type="button" className="ent-btn-primary" onClick={onToggleTheme}>
          Switch to {theme === 'dark' ? 'Light Mode ☀' : 'Dark Mode ☾'}
        </button>
      </div>

      <div className="ent-table-card" style={{ marginBottom: 16 }}>
        <h3 style={{ marginTop: 0 }}>Platform Security & Tenant Isolation Posture</h3>
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
          <SemanticBadge status={posture.tenant_isolation_enforced ? 'ready' : 'warning'}>Tenant Isolation Enforced</SemanticBadge>
          <SemanticBadge status={posture.server_side_rbac_enforced ? 'ready' : 'warning'}>Server-Side RBAC Active</SemanticBadge>
          <SemanticBadge status={posture.saas_direct_scanning_disabled ? 'ready' : 'critical'}>Zero SaaS Direct Scanning</SemanticBadge>
          <SemanticBadge status={posture.untrusted_scanner_sanitization ? 'ready' : 'warning'}>Untrusted Payload Sanitization</SemanticBadge>
          <SemanticBadge status={posture.secret_storage_prohibited ? 'ready' : 'critical'}>No Customer Secret Storage</SemanticBadge>
          <SemanticBadge status="info">At Rest: {posture.encryption_at_rest || 'AES-256-GCM'}</SemanticBadge>
          <SemanticBadge status="info">In Transit: {posture.encryption_in_transit || 'TLS 1.2+ / HSTS'}</SemanticBadge>
        </div>
      </div>

      <div className="ent-table-card" style={{ marginBottom: 16 }}>
        <h3 style={{ marginTop: 0 }}>Regional Data Residency & Retention Policy</h3>
        <div style={{ display: 'flex', gap: 12, alignItems: 'flex-end', flexWrap: 'wrap' }}>
          <div className="ent-field">
            <label>Data Residency Region</label>
            <select value={residencyRegion} onChange={(e) => setResidencyRegion(e.target.value)}>
              <option value="KSA-Riyadh">KSA-Riyadh (Saudi Arabia)</option>
              <option value="UAE-Dubai">UAE-Dubai</option>
              <option value="EU-Frankfurt">EU-Frankfurt</option>
              <option value="US-East">US-East</option>
              <option value="Customer-On-Premises">Customer On-Premises</option>
            </select>
          </div>
          <div className="ent-field">
            <label>Retention Window (Days)</label>
            <input type="number" min={30} max={3650} value={retentionDays} onChange={(e) => setRetentionDays(e.target.value)} />
          </div>
          <button type="button" className="ent-btn-primary" onClick={handleSaveResidency}>
            Save Residency & Retention
          </button>
        </div>
      </div>

      <div className="ent-table-card" style={{ marginBottom: 16 }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 10 }}>
          <h3 style={{ margin: 0 }}>HMAC-Signed Tenant Backups & Recovery Verification</h3>
          <button type="button" className="ent-btn-primary" disabled={backupBusy} onClick={handleCreateBackup}>
            {backupBusy ? 'Creating Snapshot…' : '+ Create Signed Backup'}
          </button>
        </div>
        <div style={{ overflowX: 'auto' }}>
          <table className="ent-table">
            <thead>
              <tr>
                <th>Backup ID</th>
                <th>Region</th>
                <th>Counts</th>
                <th>SHA-256</th>
                <th>Status</th>
                <th>Verify</th>
              </tr>
            </thead>
            <tbody>
              {backups.map((b) => (
                <tr key={b.id}>
                  <td><code>{b.id}</code></td>
                  <td>{b.storage_region}</td>
                  <td style={{ fontSize: 12 }}>
                    Assets: {b.record_counts?.assets ?? 0} · Scans: {b.record_counts?.scans ?? 0} · Certs: {b.record_counts?.certificates ?? 0}
                  </td>
                  <td style={{ fontFamily: 'monospace', fontSize: 11 }}>{String(b.checksum_sha256 || '').slice(0, 16)}…</td>
                  <td><SemanticBadge status="ready">{b.status}</SemanticBadge></td>
                  <td>
                    <button type="button" className="ent-btn-secondary" style={{ padding: '4px 8px', fontSize: 11 }} onClick={() => handleVerifyBackup(b.id)}>
                      Verify HMAC
                    </button>
                  </td>
                </tr>
              ))}
              {backups.length === 0 && (
                <tr><td colSpan={6} style={{ color: 'var(--text-muted)', textAlign: 'center' }}>No signed backup snapshots created yet.</td></tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      <div className="ent-table-card">
        <h3 style={{ marginTop: 0 }}>Safe Versioned Database Migrations ({migrations.length})</h3>
        <div style={{ overflowX: 'auto' }}>
          <table className="ent-table">
            <thead>
              <tr><th>Version</th><th>Description</th><th>Applied At</th></tr>
            </thead>
            <tbody>
              {migrations.map((m) => (
                <tr key={m.version}>
                  <td><code>{m.version}</code></td>
                  <td>{m.description}</td>
                  <td>{m.applied_at ? new Date(m.applied_at).toLocaleString() : '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
