import React, { useEffect, useMemo, useState } from 'react';
import { apiFetch } from '../api.js';
import EnterpriseDataTable, { SemanticBadge } from '../components/EnterpriseDataTable.jsx';

// ============================================================================
// SECTION 19: Zero-Fabrication HNDL Risk & Owner Business Context Engine
// ============================================================================
export function EnterpriseHndlView({ enterpriseData, onRefresh }) {
  const [report, setReport] = useState({ scenarios: [], items: [] });
  const [loading, setLoading] = useState(true);
  const [editingRow, setEditingRow] = useState(null);
  const [form, setForm] = useState({});
  const [newScenarioOpen, setNewScenarioOpen] = useState(false);
  const [scenForm, setScenForm] = useState({ name: '', horizon_years: 10, description: '', is_default: false });

  const loadHndl = async () => {
    setLoading(true);
    try {
      const d = await apiFetch('/api/enterprise/hndl');
      setReport(d);
    } catch {
      // ignore
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadHndl();
  }, [enterpriseData]);

  const openEditor = (row) => {
    setEditingRow(row);
    setForm({
      target_type: 'asset',
      target_ref: row.asset_id,
      criticality: row.criticality || 'Unknown',
      data_classification: row.data_classification || 'Unknown',
      confidentiality_lifetime_years: row.confidentiality_lifetime_years ?? '',
      retention_years: row.retention_years ?? '',
      migration_duration_years: row.migration_duration_years ?? '',
      network_exposure: row.network_exposure || 'Unknown',
      compensating_controls_csv: (row.compensating_controls || []).join(', '),
      threat_scenario_id: row.threat_scenario_id || report.scenarios[0]?.id || '',
      treatment: row.treatment || 'Mitigate via Hybrid ML-KEM',
      owner: row.owner || '',
    });
  };

  const saveContext = async (e) => {
    e.preventDefault();
    await apiFetch('/api/enterprise/hndl-context', {
      method: 'PUT',
      body: JSON.stringify({
        ...form,
        compensating_controls: form.compensating_controls_csv.split(',').map((s) => s.trim()).filter(Boolean),
      }),
    });
    setEditingRow(null);
    await loadHndl();
    if (onRefresh) onRefresh();
  };

  const saveScenario = async (e) => {
    e.preventDefault();
    await apiFetch('/api/enterprise/threat-scenarios', {
      method: 'POST',
      body: JSON.stringify(scenForm),
    });
    setNewScenarioOpen(false);
    setScenForm({ name: '', horizon_years: 10, description: '', is_default: false });
    await loadHndl();
  };

  const cols = [
    { key: 'application', label: 'Application' },
    { key: 'asset_name', label: 'Asset', render: (r) => <strong>{r.asset_name}</strong> },
    { key: 'affected_services_count', label: 'Services / Impls', render: (r) => `${r.affected_services_count} svcs / ${r.affected_implementations_count} Shor impls` },
    { key: 'kex_vulnerability', label: 'KEX Vulnerability', render: (r) => <SemanticBadge status={r.kex_vulnerability}>{r.kex_vulnerability}</SemanticBadge> },
    { key: 'criticality', label: 'Criticality / Class', render: (r) => `${r.criticality} • ${r.data_classification}` },
    { key: 'network_exposure', label: 'Exposure' },
    {
      key: 'confidentiality_lifetime_years',
      label: 'X / Retention / Y / Z',
      render: (r) => (
        <span style={{ fontSize: 12 }}>
          X={r.confidentiality_lifetime_years ?? '?'}y • Ret={r.retention_years ?? '?'}y • Y={r.migration_duration_years ?? '?'}y • Z={r.horizon_years}y
        </span>
      ),
    },
    { key: 'risk_rating', label: 'HNDL Risk Verdict', render: (r) => <SemanticBadge status={r.risk_rating.includes('Exposed') ? 'critical' : r.risk_rating.includes('Incomplete') ? 'warning' : 'info'}>{r.risk_rating}</SemanticBadge> },
    {
      key: 'missing_information',
      label: 'Missing Information',
      render: (r) =>
        (r.missing_information || []).length > 0 ? (
          <SemanticBadge status="warning">{r.missing_information.join(', ')}</SemanticBadge>
        ) : (
          <SemanticBadge status="valid">Complete</SemanticBadge>
        ),
    },
    { key: 'treatment', label: 'Treatment & Priority', render: (r) => `${r.treatment} (${r.priority})` },
    { key: 'rationale', label: 'Rationale', render: (r) => <span style={{ fontSize: 12 }}>{r.rationale}</span> },
    {
      key: 'edit',
      label: 'Owner Context',
      sortable: false,
      render: (r) => (
        <button type="button" className="ent-btn-primary" onClick={() => openEditor(r)}>
          Complete Context
        </button>
      ),
    },
  ];

  return (
    <div className="ent-page">
      <div className="ent-page-head">
        <div>
          <h1>Harvest-Now-Decrypt-Later (HNDL) Risk & Business Context Engine</h1>
          <p>
            Combines observed Key Establishment vulnerability with criticality, classification, confidentiality lifetime (X), network exposure, retention, owner migration duration (Y), compensating controls, and configurable threat scenarios (Z). <strong>Zero lifetimes or timelines are ever fabricated.</strong>
          </p>
        </div>
        <button type="button" className="ent-btn-secondary" onClick={() => setNewScenarioOpen((v) => !v)}>
          {newScenarioOpen ? 'Close Scenarios' : 'Configure Threat Scenarios (Z)'}
        </button>
      </div>

      {newScenarioOpen && (
        <form onSubmit={saveScenario} className="ent-table-card">
          <h3>Configurable CRQC Planning Threat Scenarios</h3>
          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginBottom: 12 }}>
            {report.scenarios.map((s) => (
              <SemanticBadge key={s.id} status={s.is_default ? 'info' : 'unknown'}>
                {s.name}: Z = {s.horizon_years}y {s.is_default ? '(Default)' : ''}
              </SemanticBadge>
            ))}
          </div>
          <div className="ent-form-grid">
            <div className="ent-field"><label>Scenario Name</label><input required value={scenForm.name} onChange={(e) => setScenForm({ ...scenForm, name: e.target.value })} placeholder="e.g. Board Regulated Horizon (8 Years)" /></div>
            <div className="ent-field"><label>Planning Horizon Z (Years)</label><input type="number" step="0.5" min="1" max="40" required value={scenForm.horizon_years} onChange={(e) => setScenForm({ ...scenForm, horizon_years: e.target.value })} /></div>
            <div className="ent-field"><label>Description</label><input value={scenForm.description} onChange={(e) => setScenForm({ ...scenForm, description: e.target.value })} /></div>
          </div>
          <label style={{ display: 'inline-flex', gap: 6, marginTop: 8, fontSize: 12.5 }}>
            <input type="checkbox" checked={scenForm.is_default} onChange={(e) => setScenForm({ ...scenForm, is_default: e.target.checked })} /> Set as default planning scenario
          </label>
          <div style={{ marginTop: 10 }}><button type="submit" className="ent-btn-primary">Save Threat Scenario</button></div>
        </form>
      )}

      <EnterpriseDataTable
        tableId="enterprise-hndl-zero-fab"
        title="HNDL Assessment Ledger (Click 'Complete Context' to Supply Missing Owner Parameters)"
        rows={report.items}
        columns={cols}
        loading={loading}
        filters={[{ key: 'risk_rating', label: 'HNDL Verdict' }, { key: 'application', label: 'Application' }]}
        exportFilename="zeno-hndl-assessment.csv"
      />

      {editingRow && (
        <div className="ent-modal-backdrop" onClick={() => setEditingRow(null)}>
          <form className="ent-modal-panel" onClick={(e) => e.stopPropagation()} onSubmit={saveContext}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 12 }}>
              <h3 style={{ margin: 0 }}>Complete HNDL Business Context — {editingRow.asset_name}</h3>
              <button type="button" className="ent-btn-secondary" onClick={() => setEditingRow(null)}>Close ✕</button>
            </div>
            <div className="ent-form-grid">
              <div className="ent-field">
                <label>Scope Level</label>
                <select value={form.target_type} onChange={(e) => setForm({ ...form, target_type: e.target.value, target_ref: e.target.value === 'application' ? editingRow.application : editingRow.asset_id })}>
                  <option value="asset">This Asset ({editingRow.asset_id})</option>
                  <option value="application">Entire Application ({editingRow.application})</option>
                </select>
              </div>
              <div className="ent-field">
                <label>Threat Scenario (Z)</label>
                <select value={form.threat_scenario_id} onChange={(e) => setForm({ ...form, threat_scenario_id: e.target.value })}>
                  {report.scenarios.map((s) => <option key={s.id} value={s.id}>{s.name} ({s.horizon_years}y)</option>)}
                </select>
              </div>
              <div className="ent-field"><label>Confidentiality Lifetime X (Years)</label><input type="number" step="0.5" min="0" value={form.confidentiality_lifetime_years} onChange={(e) => setForm({ ...form, confidentiality_lifetime_years: e.target.value })} placeholder="Leave blank if unknown" /></div>
              <div className="ent-field"><label>Estimated Migration Duration Y (Years)</label><input type="number" step="0.5" min="0" value={form.migration_duration_years} onChange={(e) => setForm({ ...form, migration_duration_years: e.target.value })} placeholder="Leave blank if unknown" /></div>
              <div className="ent-field"><label>Retention Period (Years)</label><input type="number" step="0.5" min="0" value={form.retention_years} onChange={(e) => setForm({ ...form, retention_years: e.target.value })} placeholder="Leave blank if unknown" /></div>
              <div className="ent-field">
                <label>Network Exposure</label>
                <select value={form.network_exposure} onChange={(e) => setForm({ ...form, network_exposure: e.target.value })}>
                  <option value="Unknown">Unknown</option>
                  <option value="Internet-Facing">Internet-Facing (High Capture Exposure)</option>
                  <option value="External Partner / B2B">External Partner / B2B</option>
                  <option value="Internal Segment">Internal Segment</option>
                  <option value="Isolated / Air-Gapped">Isolated / Air-Gapped</option>
                </select>
              </div>
              <div className="ent-field">
                <label>Business Criticality</label>
                <select value={form.criticality} onChange={(e) => setForm({ ...form, criticality: e.target.value })}>
                  <option value="Unknown">Unknown</option>
                  <option value="Critical">Critical</option>
                  <option value="High">High</option>
                  <option value="Medium">Medium</option>
                  <option value="Low">Low</option>
                </select>
              </div>
              <div className="ent-field">
                <label>Data Classification</label>
                <select value={form.data_classification} onChange={(e) => setForm({ ...form, data_classification: e.target.value })}>
                  <option value="Unknown">Unknown</option>
                  <option value="Highly Confidential">Highly Confidential</option>
                  <option value="Confidential">Confidential</option>
                  <option value="Internal">Internal</option>
                  <option value="Public">Public</option>
                </select>
              </div>
              <div className="ent-field"><label>Compensating Controls (comma-separated)</label><input value={form.compensating_controls_csv} onChange={(e) => setForm({ ...form, compensating_controls_csv: e.target.value })} placeholder="e.g. Outer PQC VPN, mTLS, Segmentation" /></div>
              <div className="ent-field"><label>Treatment Strategy</label><input value={form.treatment} onChange={(e) => setForm({ ...form, treatment: e.target.value })} /></div>
              <div className="ent-field"><label>Context Owner</label><input value={form.owner} onChange={(e) => setForm({ ...form, owner: e.target.value })} placeholder="e.g. Payment Architecture Lead" /></div>
            </div>
            <div style={{ marginTop: 14 }}><button type="submit" className="ent-btn-primary">Save Owner Context</button></div>
          </form>
        </div>
      )}
    </div>
  );
}

// ============================================================================
// SECTION 20: Crypto-Agility & Vendor PQC Readiness (8 Domains, 3 Evidence Tiers)
// ============================================================================
export function EnterpriseAgilityAndVendorView({ mode = 'agility', enterpriseData }) {
  const [data, setData] = useState({ deployed_evidence: [], vendor_claims: [], manual_assessments: [], all: [] });
  const [tierTab, setTierTab] = useState('deployed_evidence');
  const [loading, setLoading] = useState(true);
  const [formOpen, setFormOpen] = useState(false);
  const [form, setForm] = useState({
    evidence_source_type: mode === 'vendor' ? 'vendor_claim' : 'manual_assessment',
    application: '',
    vendor_product: '',
    product_version: '',
    algorithm_replacement: 'Policy-Configurable (Agile)',
    library_firmware_protocol_upgrades: 'OpenSSL 3.5+ / TLS 1.3 Upgrade Planned',
    certificate_replacement: 'Automated ACME / CLM Ready',
    pki_kms_hsm_migration: 'HSM FIPS 203/204 Firmware Roadmap',
    vendor_support: 'Vendor Roadmap Claimed',
    hw_sw_dependencies: '',
    eol_status: 'Active Support',
    blockers: '',
    owner: '',
    evidence_filename: '',
    evidence_content: '',
    evidence_url: '',
  });

  const loadAgilityVendor = async () => {
    setLoading(true);
    try {
      const res = await apiFetch('/api/enterprise/agility-vendor');
      setData(res);
    } catch {
      // ignore
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadAgilityVendor();
  }, [enterpriseData, mode]);

  const handleFileChange = (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      setForm((prev) => ({
        ...prev,
        evidence_filename: file.name,
        evidence_content: String(reader.result || '').slice(0, 8000),
      }));
    };
    reader.readAsText(file);
  };

  const handleSubmit = async (e) => {
    e.preventDefault();
    await apiFetch('/api/enterprise/agility-vendor', {
      method: 'POST',
      body: JSON.stringify(form),
    });
    setFormOpen(false);
    setTierTab(form.evidence_source_type === 'vendor_claim' ? 'vendor_claims' : 'manual_assessments');
    await loadAgilityVendor();
  };

  const handleReview = async (id, status) => {
    await apiFetch(`/api/enterprise/agility-vendor/${encodeURIComponent(id)}/review`, {
      method: 'PATCH',
      body: JSON.stringify({ review_status: status }),
    });
    await loadAgilityVendor();
  };

  const rows =
    tierTab === 'deployed_evidence'
      ? data.deployed_evidence
      : tierTab === 'vendor_claims'
        ? data.vendor_claims
        : tierTab === 'manual_assessments'
          ? data.manual_assessments
          : data.all;

  const cols = [
    {
      key: 'evidence_source_type',
      label: 'Evidence Tier',
      render: (r) => (
        <SemanticBadge status={r.evidence_source_type === 'deployed_evidence' ? 'info' : 'warning'}>
          {r.evidence_source_type}
        </SemanticBadge>
      ),
    },
    { key: 'application', label: 'Application / Scope', render: (r) => `${r.application || '—'} (${r.scope_ref})` },
    { key: 'vendor_product', label: 'Vendor / Product / Version', render: (r) => <strong>{r.vendor_product} {r.product_version || ''}</strong> },
    { key: 'algorithm_replacement', label: '1. Algorithm Replacement' },
    { key: 'library_firmware_protocol_upgrades', label: '2. Library / Firmware / Protocol' },
    { key: 'certificate_replacement', label: '3. Certificate Replacement' },
    { key: 'pki_kms_hsm_migration', label: '4. PKI / KMS / HSM Migration' },
    { key: 'vendor_support', label: '5. Vendor PQC Support' },
    { key: 'hw_sw_dependencies', label: '6. HW / SW Dependencies', render: (r) => r.hw_sw_dependencies || '—' },
    { key: 'eol_status', label: '7. EOL Status', render: (r) => <SemanticBadge status={String(r.eol_status).toLowerCase().includes('eol') ? 'critical' : 'info'}>{r.eol_status}</SemanticBadge> },
    { key: 'blockers', label: '8. Blockers', render: (r) => r.blockers || 'None recorded' },
    {
      key: 'evidence_attachment',
      label: 'Uploaded Evidence',
      render: (r) =>
        r.evidence_attachment ? (
          <span title={r.evidence_attachment.sha256 ? `SHA-256: ${r.evidence_attachment.sha256}` : ''}>
            <code>{r.evidence_attachment.filename || r.evidence_attachment.type}</code>
          </span>
        ) : '—',
    },
    { key: 'owner', label: 'Owner' },
    {
      key: 'review_status',
      label: 'Review & Validation Date',
      render: (r) => (
        <div>
          <SemanticBadge status={r.review_status === 'verified' ? 'valid' : r.review_status === 'rejected' ? 'critical' : 'warning'}>
            {r.review_status}
          </SemanticBadge>
          {r.validation_date && <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>{new Date(r.validation_date).toLocaleDateString()}</div>}
          {r.evidence_source_type !== 'deployed_evidence' && r.review_status !== 'verified' && (
            <div style={{ marginTop: 4, display: 'flex', gap: 4 }}>
              <button type="button" className="ent-btn-ghost" onClick={() => handleReview(r.id, 'verified')}>Approve</button>
              <button type="button" className="ent-btn-ghost" onClick={() => handleReview(r.id, 'rejected')}>Reject</button>
            </div>
          )}
        </div>
      ),
    },
  ];

  return (
    <div className="ent-page">
      <div className="ent-page-head">
        <div>
          <h1>{mode === 'vendor' ? 'Vendor PQC Readiness & Support Ledger' : 'Cryptographic Agility & PKI/KMS/HSM Readiness'}</h1>
          <p>
            Evaluates all 8 agility & vendor dimensions while strictly separating <strong>Deployed Telemetry Evidence</strong>, <strong>Vendor Claims</strong>, and <strong>Manual Architect Assessments</strong> with evidence upload, owner, review status, and validation date.
          </p>
        </div>
        <button type="button" className="ent-btn-primary" onClick={() => setFormOpen((v) => !v)}>
          {formOpen ? 'Cancel' : '+ Record Vendor Claim / Manual Assessment & Upload Evidence'}
        </button>
      </div>

      {formOpen && (
        <form onSubmit={handleSubmit} className="ent-table-card">
          <h3>New Vendor Claim or Manual Crypto-Agility Assessment (8 Domains + Evidence Upload)</h3>
          <div className="ent-form-grid">
            <div className="ent-field">
              <label>Evidence Source Tier *</label>
              <select value={form.evidence_source_type} onChange={(e) => setForm({ ...form, evidence_source_type: e.target.value })}>
                <option value="vendor_claim">Vendor Claim (Roadmap / Release Note / Attestation)</option>
                <option value="manual_assessment">Manual Assessment (Architect / PKI / HSM Review)</option>
              </select>
            </div>
            <div className="ent-field"><label>Application / System</label><input value={form.application} onChange={(e) => setForm({ ...form, application: e.target.value })} placeholder="e.g. Core Banking Gateway" /></div>
            <div className="ent-field"><label>Vendor / Product *</label><input required value={form.vendor_product} onChange={(e) => setForm({ ...form, vendor_product: e.target.value })} placeholder="e.g. Thales Luna HSM / F5 BIG-IP / nginx" /></div>
            <div className="ent-field"><label>Product / Firmware Version</label><input value={form.product_version} onChange={(e) => setForm({ ...form, product_version: e.target.value })} placeholder="e.g. v7.8.4 / OpenSSL 3.5" /></div>
            <div className="ent-field"><label>1. Algorithm Replacement Agility</label><input value={form.algorithm_replacement} onChange={(e) => setForm({ ...form, algorithm_replacement: e.target.value })} /></div>
            <div className="ent-field"><label>2. Library / Firmware / Protocol Upgrades</label><input value={form.library_firmware_protocol_upgrades} onChange={(e) => setForm({ ...form, library_firmware_protocol_upgrades: e.target.value })} /></div>
            <div className="ent-field"><label>3. Certificate Replacement (ACME/Chain Size)</label><input value={form.certificate_replacement} onChange={(e) => setForm({ ...form, certificate_replacement: e.target.value })} /></div>
            <div className="ent-field"><label>4. PKI / KMS / HSM Migration</label><input value={form.pki_kms_hsm_migration} onChange={(e) => setForm({ ...form, pki_kms_hsm_migration: e.target.value })} /></div>
            <div className="ent-field"><label>5. Vendor PQC Support</label><input value={form.vendor_support} onChange={(e) => setForm({ ...form, vendor_support: e.target.value })} /></div>
            <div className="ent-field"><label>6. Hardware / Software Dependencies</label><input value={form.hw_sw_dependencies} onChange={(e) => setForm({ ...form, hw_sw_dependencies: e.target.value })} placeholder="e.g. Requires ASIC gen-4 card / glibc 2.38" /></div>
            <div className="ent-field">
              <label>7. End-of-Life (EOL) Status</label>
              <select value={form.eol_status} onChange={(e) => setForm({ ...form, eol_status: e.target.value })}>
                <option value="Active Support">Active Support</option>
                <option value="Approaching EOS/EOL (<12m)">Approaching EOS/EOL (&lt;12m)</option>
                <option value="End-of-Life (Replacement Required)">End-of-Life (Replacement Required)</option>
                <option value="Unknown">Unknown</option>
              </select>
            </div>
            <div className="ent-field"><label>8. Migration Blockers</label><input value={form.blockers} onChange={(e) => setForm({ ...form, blockers: e.target.value })} placeholder="e.g. Legacy mobile SDK pins RSA-2048 root" /></div>
            <div className="ent-field"><label>Assessment Owner *</label><input required value={form.owner} onChange={(e) => setForm({ ...form, owner: e.target.value })} placeholder="e.g. PKI Lead" /></div>
            <div className="ent-field"><label>Upload Evidence Artifact (JSON/TXT/MD/CSV)</label><input type="file" onChange={handleFileChange} /></div>
            <div className="ent-field"><label>Vendor Advisory / Reference URL</label><input value={form.evidence_url} onChange={(e) => setForm({ ...form, evidence_url: e.target.value })} placeholder="https://vendor.example/pqc-advisory" /></div>
          </div>
          <div style={{ marginTop: 12 }}><button type="submit" className="ent-btn-primary">Save Assessment & Hash Evidence</button></div>
        </form>
      )}

      <div className="ent-pill-tabs">
        {[
          ['deployed_evidence', `1. Deployed Evidence (${data.deployed_evidence.length})`],
          ['vendor_claims', `2. Vendor Claims (${data.vendor_claims.length})`],
          ['manual_assessments', `3. Manual Assessments (${data.manual_assessments.length})`],
          ['all', `Combined View (${data.all.length})`],
        ].map(([k, lbl]) => (
          <button
            key={k}
            type="button"
            className={`ent-pill-tab ${tierTab === k ? 'ent-pill-tab-active' : ''}`}
            onClick={() => setTierTab(k)}
          >
            {lbl}
          </button>
        ))}
      </div>

      <EnterpriseDataTable
        tableId={`agility-vendor-8dom-${mode}-${tierTab}`}
        rows={rows}
        columns={cols}
        loading={loading}
        filters={[{ key: 'review_status', label: 'Review Status' }, { key: 'eol_status', label: 'EOL Status' }]}
        exportFilename={`zeno-${mode}-${tierTab}.csv`}
      />
    </div>
  );
}

// ============================================================================
// SECTION 21: Versioned Compliance Baselines (NCA ECC/NCS, SAMA, NIST, Custom)
// ============================================================================
function complianceBadgeTone(st) {
  if (st === 'compliant') return 'valid';
  if (st === 'partially_compliant' || st === 'not_verified') return 'warning';
  if (st === 'non_compliant') return 'critical';
  return 'unknown'; // not_applicable | not_assessed -> gray
}

export function EnterpriseComplianceAndBaselinesView({ enterpriseData, viewMode = 'compliance', onRefresh }) {
  const [payload, setPayload] = useState({ baselines: [], evaluations: [] });
  const [loading, setLoading] = useState(true);
  const [validatingBaseline, setValidatingBaseline] = useState(null);
  const [valForm, setValForm] = useState({ applicability_confirmed: false, protection_level: 'High', sector_scope: '' });
  const [customFormOpen, setCustomFormOpen] = useState(false);
  const [customForm, setCustomForm] = useState({ name: '', framework_code: '', version: '1.0', jurisdiction: 'Organization', requirement_summary: '' });
  const [errMsg, setErrMsg] = useState('');

  const loadCompliance = async () => {
    setLoading(true);
    try {
      const res = await apiFetch('/api/enterprise/compliance');
      setPayload(res);
    } catch {
      // ignore
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadCompliance();
  }, [enterpriseData]);

  const handleActivateBaseline = async (e) => {
    e.preventDefault();
    setErrMsg('');
    try {
      await apiFetch(`/api/enterprise/baselines/${encodeURIComponent(validatingBaseline.id)}/validate-activate`, {
        method: 'POST',
        body: JSON.stringify({
          ...valForm,
          is_active: true,
        }),
      });
      setValidatingBaseline(null);
      await loadCompliance();
      if (onRefresh) onRefresh();
    } catch (err) {
      setErrMsg(err.message);
    }
  };

  const handleDeactivate = async (b) => {
    await apiFetch(`/api/enterprise/baselines/${encodeURIComponent(b.id)}/validate-activate`, {
      method: 'POST',
      body: JSON.stringify({ is_active: false, applicability_confirmed: b.is_validated }),
    });
    await loadCompliance();
  };

  const handleCreateCustom = async (e) => {
    e.preventDefault();
    await apiFetch('/api/enterprise/baselines', { method: 'POST', body: JSON.stringify(customForm) });
    setCustomFormOpen(false);
    setCustomForm({ name: '', framework_code: '', version: '1.0', jurisdiction: 'Organization', requirement_summary: '' });
    await loadCompliance();
  };

  return (
    <div className="ent-page">
      <div className="ent-page-head">
        <div>
          <h1>{viewMode === 'baselines' ? 'Regulatory & Organizational Baselines Catalog' : 'Compliance Assessment (NCA ECC/NCS, SAMA, NIST & Custom)'}</h1>
          <p>
            Validates exact requirements and applicability before baseline activation. Evaluates controls across 6 strict statuses (<code>compliant</code>, <code>partially_compliant</code>, <code>non_compliant</code>, <code>not_applicable</code>, <code>not_assessed</code>, <code>not_verified</code>) and keeps classical compliance independent of quantum exposure.
          </p>
        </div>
        <button type="button" className="ent-btn-primary" onClick={() => setCustomFormOpen((v) => !v)}>
          {customFormOpen ? 'Cancel' : '+ Create Organizational Baseline'}
        </button>
      </div>

      {customFormOpen && (
        <form onSubmit={handleCreateCustom} className="ent-table-card">
          <h3>Author Organizational Cryptographic Baseline (Requires Validation Before Activation)</h3>
          <div className="ent-form-grid">
            <div className="ent-field"><label>Baseline Name *</label><input required value={customForm.name} onChange={(e) => setCustomForm({ ...customForm, name: e.target.value })} placeholder="e.g. Group Enterprise TLS & PKI Policy 2026" /></div>
            <div className="ent-field"><label>Code</label><input value={customForm.framework_code} onChange={(e) => setCustomForm({ ...customForm, framework_code: e.target.value })} placeholder="e.g. CORP-CRYPTO-V3" /></div>
            <div className="ent-field"><label>Version</label><input value={customForm.version} onChange={(e) => setCustomForm({ ...customForm, version: e.target.value })} /></div>
            <div className="ent-field"><label>Core Control Requirement</label><input value={customForm.requirement_summary} onChange={(e) => setCustomForm({ ...customForm, requirement_summary: e.target.value })} placeholder="Enforce TLS 1.2/1.3 AEAD and >=2048-bit SHA-256 certs" /></div>
          </div>
          <div style={{ marginTop: 10 }}><button type="submit" className="ent-btn-primary">Save Draft Baseline</button></div>
        </form>
      )}

      {/* Versioned Baselines Activation & Applicability Cards */}
      <div className="ent-dims-grid">
        {payload.baselines.map((b) => (
          <div key={b.id} className="ent-dim-card">
            <div className="ent-dim-top">
              <strong>{b.framework_code}</strong>
              <SemanticBadge status={b.is_active ? 'valid' : 'unknown'}>
                {b.is_active ? 'Validated & Active' : 'Inactive (Not Applicable)'}
              </SemanticBadge>
            </div>
            <div style={{ fontSize: 12, fontWeight: 600, color: 'var(--text-secondary)' }}>{b.authority} • {b.version}</div>
            <p style={{ fontSize: 12, color: 'var(--text-muted)', margin: '6px 0 10px' }}>{b.applicability_notes}</p>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <span style={{ fontSize: 11.5 }}>{(b.controls || []).length} controls • {b.applicability_scope?.quantum_independent !== false ? 'Quantum-Independent' : 'PQC Target'}</span>
              {b.is_active ? (
                <button type="button" className="ent-btn-secondary" onClick={() => handleDeactivate(b)}>Deactivate</button>
              ) : (
                <button
                  type="button"
                  className="ent-btn-primary"
                  onClick={() => {
                    setErrMsg('');
                    setValidatingBaseline(b);
                    setValForm({ applicability_confirmed: false, protection_level: 'High', sector_scope: b.jurisdiction });
                  }}
                >
                  Validate & Activate
                </button>
              )}
            </div>
          </div>
        ))}
      </div>

      <EnterpriseDataTable
        tableId="compliance-6status-controls"
        title="Control-by-Control Compliance Evaluation Ledger"
        rows={payload.evaluations}
        loading={loading}
        columns={[
          { key: 'baseline_name', label: 'Baseline / Version' },
          { key: 'control', label: 'Control ID', render: (r) => <code>{r.control}</code> },
          { key: 'requirement', label: 'Requirement' },
          { key: 'affected_assets_count', label: 'Impacted Assets', render: (r) => (r.affected_assets_count > 0 ? `${r.affected_assets_count} (${r.affected_assets.slice(0, 3).join(', ')})` : '0') },
          { key: 'status', label: '6-State Verdict', render: (r) => <SemanticBadge status={complianceBadgeTone(r.status)}>{r.status}</SemanticBadge> },
          { key: 'observations', label: 'Observations' },
          { key: 'evidence', label: 'Evidence' },
          { key: 'gaps', label: 'Gaps' },
          { key: 'actions', label: 'Required Actions' },
        ]}
        filters={[{ key: 'status', label: 'Status' }, { key: 'baseline_name', label: 'Baseline' }]}
        exportFilename="zeno-compliance-controls.csv"
      />

      {validatingBaseline && (
        <div className="ent-modal-backdrop" onClick={() => setValidatingBaseline(null)}>
          <form className="ent-modal-panel" onClick={(e) => e.stopPropagation()} onSubmit={handleActivateBaseline}>
            <h3>Pre-Activation Requirement & Applicability Validation — {validatingBaseline.framework_code}</h3>
            <p style={{ fontSize: 13, color: 'var(--text-secondary)' }}>{validatingBaseline.applicability_notes}</p>
            {errMsg && <div className="ent-state-box ent-state-error" style={{ marginBottom: 10 }}>{errMsg}</div>}
            <div style={{ maxHeight: 160, overflowY: 'auto', padding: 10, background: 'var(--bg-elevated)', borderRadius: 8, marginBottom: 12, fontSize: 12 }}>
              {(validatingBaseline.controls || []).map((c) => (
                <div key={c.control_id} style={{ marginBottom: 6 }}>
                  <strong><code>{c.control_id}</code>:</strong> {c.requirement}
                </div>
              ))}
            </div>
            <div className="ent-form-grid">
              <div className="ent-field"><label>Applicable Sector / Entity Scope</label><input value={valForm.sector_scope} onChange={(e) => setValForm({ ...valForm, sector_scope: e.target.value })} /></div>
              <div className="ent-field"><label>Protection Tier / Parameter Profile</label><input value={valForm.protection_level} onChange={(e) => setValForm({ ...valForm, protection_level: e.target.value })} /></div>
            </div>
            <label style={{ display: 'flex', gap: 8, alignItems: 'flex-start', marginTop: 12, fontSize: 12.5 }}>
              <input type="checkbox" checked={valForm.applicability_confirmed} onChange={(e) => setValForm({ ...valForm, applicability_confirmed: e.target.checked })} style={{ marginTop: 3 }} />
              <span>I have verified the exact control requirements, version ({validatingBaseline.version}), and organizational applicability for activation.</span>
            </label>
            <div style={{ marginTop: 14, display: 'flex', gap: 8 }}>
              <button type="submit" className="ent-btn-primary">Confirm Validation & Activate Baseline</button>
              <button type="button" className="ent-btn-secondary" onClick={() => setValidatingBaseline(null)}>Cancel</button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}

// ============================================================================
// SECTION 22: 17-Attribute Migration Roadmap, Table & Kanban + Reassessment
// ============================================================================
const KANBAN_COLUMNS = [
  { id: 'planned', title: 'Planned' },
  { id: 'blocked', title: 'Blocked / Prerequisites' },
  { id: 'in_progress', title: 'In Progress' },
  { id: 'implemented', title: 'Implemented (Pending Reassessment)' },
  { id: 'verified', title: 'Verified by Evidence' },
  { id: 'risk_accepted', title: 'Risk Accepted' },
];

export function EnterpriseMigrationAndRemediationView({ enterpriseData, defaultDisplay = 'roadmap' }) {
  const [tasks, setTasks] = useState([]);
  const [displayMode, setDisplayMode] = useState(defaultDisplay); // roadmap | table | kanban
  const [loading, setLoading] = useState(true);
  const [editingTask, setEditingTask] = useState(null);
  const [form, setForm] = useState({});
  const [banner, setBanner] = useState('');
  const [errMsg, setErrMsg] = useState('');

  const loadTasks = async () => {
    setLoading(true);
    try {
      const list = await apiFetch('/api/enterprise/migration-tasks');
      setTasks(list);
    } catch {
      // ignore
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    setDisplayMode(defaultDisplay);
  }, [defaultDisplay]);

  useEffect(() => {
    loadTasks();
  }, [enterpriseData]);

  const openTaskModal = (t) => {
    setErrMsg('');
    setEditingTask(t);
    setForm({
      ...t,
      owner: t.owner || '',
      target_date: t.target_date || '',
      dependencies_csv: (t.dependencies || []).join(', '),
      ra_justification: t.risk_acceptance?.justification || '',
      ra_expiry: t.risk_acceptance?.expiry_date || '',
      ev_note: t.evidence?.note || '',
    });
  };

  const handleSaveTask = async (e) => {
    e.preventDefault();
    setErrMsg('');
    try {
      await apiFetch(`/api/enterprise/migration-tasks/${encodeURIComponent(editingTask.id)}`, {
        method: 'PUT',
        body: JSON.stringify({
          ...form,
          dependencies: form.dependencies_csv.split(',').map((s) => s.trim()).filter(Boolean),
          risk_acceptance:
            form.implementation_status === 'risk_accepted'
              ? { justification: form.ra_justification, expiry_date: form.ra_expiry }
              : editingTask.risk_acceptance,
          evidence: form.ev_note ? { note: form.ev_note } : editingTask.evidence,
        }),
      });
      setEditingTask(null);
      await loadTasks();
    } catch (err) {
      setErrMsg(err.message);
    }
  };

  const handleTriggerReassess = async (t) => {
    const [hostPart, portPart] = String(t.service_endpoint || t.asset_id).split(':');
    const res = await apiFetch('/api/enterprise/reassess', {
      method: 'POST',
      body: JSON.stringify({ host: hostPart, port: portPart ? Number(portPart) : 0, application: t.application, environment: t.environment }),
    });
    setBanner(`Queued reassessment scan ${res.scan_id} for task ${t.id} (${t.service_endpoint}). Validation status will turn Verified only after scan evidence confirms remediation.`);
  };

  const wavesGrouped = useMemo(() => {
    const m = new Map();
    for (const t of tasks) {
      const w = t.wave || 'Wave 2';
      if (!m.has(w)) m.set(w, []);
      m.get(w).push(t);
    }
    return Array.from(m.entries());
  }, [tasks]);

  const cols17 = [
    { key: 'id', label: '1. Task ID', render: (r) => <code>{r.id}</code> },
    { key: 'application', label: '2. App / Env', render: (r) => `${r.application} (${r.environment})` },
    { key: 'service_endpoint', label: '3. Asset / Service', render: (r) => <code>{r.service_endpoint}</code> },
    { key: 'current_mechanism', label: '4. Current Mechanism & Purpose', render: (r) => <div><strong>{r.current_mechanism}</strong><div style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>{r.purpose} • {r.protocol}</div></div> },
    { key: 'quantum_concern', label: '5. Quantum Concern' },
    { key: 'classical_concern', label: '6. Classical Concern' },
    { key: 'treatment_target', label: '7. Compatible Target Mechanism' },
    { key: 'dependencies', label: '8. Dependencies', render: (r) => (r.dependencies || []).join(', ') || 'None' },
    { key: 'vendor_capability', label: '9. Vendor Capability' },
    { key: 'prerequisites', label: '10. Prerequisites', render: (r) => (r.prerequisites || []).join('; ') || 'None' },
    { key: 'validation_tests', label: '11. Validation Tests', defaultHidden: true, render: (r) => (r.validation_tests || []).join('; ') },
    { key: 'priority', label: '12. Priority', render: (r) => <SemanticBadge status={r.priority}>{r.priority}</SemanticBadge> },
    { key: 'owner', label: '13. Owner', render: (r) => r.owner || 'Unassigned' },
    { key: 'target_date', label: '14. Target Date', render: (r) => r.target_date || 'Unscheduled' },
    { key: 'implementation_status', label: '15. Implementation Status', render: (r) => <SemanticBadge status={r.implementation_status === 'implemented' ? 'info' : 'warning'}>{r.implementation_status}</SemanticBadge> },
    { key: 'validation_status', label: '16. Evidence Validation Status', render: (r) => <SemanticBadge status={r.validation_status === 'verified_by_evidence' ? 'valid' : 'unknown'}>{r.validation_status}</SemanticBadge> },
    {
      key: 'actions',
      label: '17. Actions & Reassess',
      sortable: false,
      render: (r) => (
        <div style={{ display: 'flex', gap: 5 }} onClick={(e) => e.stopPropagation()}>
          <button type="button" className="ent-btn-secondary" onClick={() => openTaskModal(r)}>Assign / Update</button>
          <button type="button" className="ent-btn-primary" onClick={() => handleTriggerReassess(r)}>Reassess</button>
        </div>
      ),
    },
  ];

  return (
    <div className="ent-page">
      <div className="ent-page-head">
        <div>
          <h1>Quantum Migration Roadmap & Remediation Execution</h1>
          <p>
            17-attribute engineering tasks tailored strictly to cryptographic purpose, protocol, and verified product compatibility. Keeps <strong>Implementation Status</strong> separate from <strong>Evidence Validation Status</strong> across Roadmap, Table, and Kanban views.
          </p>
        </div>
        <div className="ent-pill-tabs" style={{ marginBottom: 0 }}>
          {[
            ['roadmap', 'Roadmap Waves'],
            ['table', '17-Col Task Table'],
            ['kanban', 'Kanban Board'],
          ].map(([m, lbl]) => (
            <button
              key={m}
              type="button"
              className={`ent-pill-tab ${displayMode === m ? 'ent-pill-tab-active' : ''}`}
              onClick={() => setDisplayMode(m)}
            >
              {lbl}
            </button>
          ))}
        </div>
      </div>

      {banner && (
        <div className="ent-table-card" style={{ background: 'var(--sem-blue-bg)', borderColor: 'var(--sem-blue-bd)' }}>
          <strong>{banner}</strong>
        </div>
      )}

      {displayMode === 'roadmap' && (
        <div>
          {wavesGrouped.length === 0 ? (
            <div className="ent-state-box">No cryptographic remediation tasks generated yet. Run a discovery scan to populate purpose-compatible migration tasks.</div>
          ) : (
            wavesGrouped.map(([waveTitle, list]) => (
              <div key={waveTitle} className="ent-table-card">
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 10 }}>
                  <h3 style={{ margin: 0 }}>{waveTitle}</h3>
                  <SemanticBadge status="info">{list.length} task(s)</SemanticBadge>
                </div>
                {list.slice(0, 12).map((t) => (
                  <div key={t.id} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 10, padding: '8px 0', borderBottom: '1px solid var(--border-subtle)', fontSize: 12.5, flexWrap: 'wrap' }}>
                    <div>
                      <code>{t.id}</code> • <strong>{t.current_mechanism}</strong> ({t.purpose}) @ <code>{t.service_endpoint}</code> → {t.treatment_target}
                    </div>
                    <div style={{ display: 'flex', gap: 6, alignItems: 'center' }}>
                      <SemanticBadge status={t.priority}>{t.priority}</SemanticBadge>
                      <SemanticBadge status="info">Impl: {t.implementation_status}</SemanticBadge>
                      <SemanticBadge status={t.validation_status === 'verified_by_evidence' ? 'valid' : 'unknown'}>Val: {t.validation_status}</SemanticBadge>
                      <button type="button" className="ent-btn-secondary" onClick={() => openTaskModal(t)}>Manage</button>
                    </div>
                  </div>
                ))}
              </div>
            ))
          )}
        </div>
      )}

      {displayMode === 'table' && (
        <EnterpriseDataTable
          tableId="migration-tasks-17col"
          title="Migration & Remediation Tasks (All 17 Attributes)"
          rows={tasks}
          columns={cols17}
          loading={loading}
          filters={[{ key: 'priority', label: 'Priority' }, { key: 'purpose', label: 'Purpose' }, { key: 'implementation_status', label: 'Impl Status' }, { key: 'validation_status', label: 'Validation' }]}
          onRowClick={openTaskModal}
          exportFilename="zeno-migration-tasks.csv"
        />
      )}

      {displayMode === 'kanban' && (
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(235px, 1fr))', gap: 12 }}>
          {KANBAN_COLUMNS.map((col) => {
            const bucketTasks = tasks.filter((t) =>
              col.id === 'verified'
                ? t.validation_status === 'verified_by_evidence'
                : t.validation_status !== 'verified_by_evidence' && t.implementation_status === col.id
            );
            return (
              <div key={col.id} className="ent-table-card" style={{ padding: 12 }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 10 }}>
                  <strong style={{ fontSize: 13 }}>{col.title}</strong>
                  <span className="ent-count-pill">{bucketTasks.length}</span>
                </div>
                <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                  {bucketTasks.map((t) => (
                    <div
                      key={t.id}
                      style={{ padding: 10, borderRadius: 8, background: 'var(--bg-elevated)', border: '1px solid var(--border-subtle)', fontSize: 12, cursor: 'pointer' }}
                      onClick={() => openTaskModal(t)}
                    >
                      <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 4 }}>
                        <code>{t.id}</code>
                        <SemanticBadge status={t.priority}>{t.priority}</SemanticBadge>
                      </div>
                      <strong>{t.current_mechanism}</strong>
                      <div style={{ color: 'var(--text-muted)', marginTop: 2 }}>{t.service_endpoint} ({t.application})</div>
                      <div style={{ marginTop: 6, fontSize: 11 }}>Owner: <strong>{t.owner || 'Unassigned'}</strong> • Due: {t.target_date || '—'}</div>
                    </div>
                  ))}
                </div>
              </div>
            );
          })}
        </div>
      )}

      {editingTask && (
        <div className="ent-modal-backdrop" onClick={() => setEditingTask(null)}>
          <form className="ent-modal-panel" onClick={(e) => e.stopPropagation()} onSubmit={handleSaveTask}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 12 }}>
              <h3 style={{ margin: 0 }}>Manage Task {editingTask.id} — {editingTask.service_endpoint}</h3>
              <button type="button" className="ent-btn-secondary" onClick={() => setEditingTask(null)}>Close ✕</button>
            </div>
            {errMsg && <div className="ent-state-box ent-state-error" style={{ marginBottom: 10 }}>{errMsg}</div>}
            <p style={{ fontSize: 12.5 }}><strong>Compatible Target:</strong> {editingTask.treatment_target}</p>
            <div className="ent-form-grid">
              <div className="ent-field"><label>Assigned Owner</label><input value={form.owner} onChange={(e) => setForm({ ...form, owner: e.target.value })} placeholder="e.g. TLS Platform Engineer" /></div>
              <div className="ent-field"><label>Target Date</label><input type="date" value={form.target_date} onChange={(e) => setForm({ ...form, target_date: e.target.value })} /></div>
              <div className="ent-field">
                <label>Implementation Status</label>
                <select value={form.implementation_status} onChange={(e) => setForm({ ...form, implementation_status: e.target.value })}>
                  <option value="planned">planned</option>
                  <option value="blocked">blocked</option>
                  <option value="in_progress">in_progress</option>
                  <option value="implemented">implemented (Awaits Reassessment Validation)</option>
                  <option value="risk_accepted">risk_accepted (Requires Justification & Expiry)</option>
                </select>
              </div>
              <div className="ent-field"><label>Dependencies / Blocked-By Task IDs</label><input value={form.dependencies_csv} onChange={(e) => setForm({ ...form, dependencies_csv: e.target.value })} placeholder="e.g. TASK-A1B2, Enable TLS 1.3" /></div>
              <div className="ent-field"><label>Change Ticket / Evidence Note</label><input value={form.ev_note} onChange={(e) => setForm({ ...form, ev_note: e.target.value })} placeholder="e.g. CHG-99412 deployed nginx PQC config" /></div>
            </div>

            {form.implementation_status === 'risk_accepted' && (
              <div className="ent-form-grid" style={{ marginTop: 12, padding: 10, background: 'var(--sem-amber-bg)', borderRadius: 8 }}>
                <div className="ent-field"><label>Risk Acceptance Justification *</label><input required value={form.ra_justification} onChange={(e) => setForm({ ...form, ra_justification: e.target.value })} placeholder="Compensating air-gap / EOL retirement approved" /></div>
                <div className="ent-field"><label>Acceptance Expiry Date *</label><input type="date" required value={form.ra_expiry} onChange={(e) => setForm({ ...form, ra_expiry: e.target.value })} /></div>
              </div>
            )}

            <div style={{ marginTop: 14, display: 'flex', gap: 8 }}>
              <button type="submit" className="ent-btn-primary">Save Task Assignment & Status</button>
              <button type="button" className="ent-btn-secondary" onClick={() => handleTriggerReassess(editingTask)}>Trigger Reassessment Scan</button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}
