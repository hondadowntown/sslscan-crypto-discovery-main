import React, { useEffect, useMemo, useState } from 'react';
import { apiFetch } from '../api.js';
import EnterpriseDataTable, { SemanticBadge } from '../components/EnterpriseDataTable.jsx';
import '../enterprise-drawer.css';

// ============================================================================
// SECTION 9: 23-Attribute Cryptographic Asset Register & 5 Separated Views
// ============================================================================
export function CryptoRegisterView({ enterpriseData, loading }) {
  const [subView, setSubView] = useState('implementations');
  const [selectedEvidence, setSelectedEvidence] = useState(null);
  const reg = enterpriseData?.crypto_register || {};

  const implColumns23 = [
    { key: 'component_id', label: 'Component ID', render: (r) => <code>{r.component_id}</code> },
    { key: 'implementation_id', label: 'Implementation ID', render: (r) => <code>{r.implementation_id}</code> },
    { key: 'application', label: 'Application' },
    { key: 'environment', label: 'Environment' },
    { key: 'asset_name', label: 'Asset' },
    { key: 'service_id', label: 'Service ID', defaultHidden: true, render: (r) => <code>{r.service_id || '—'}</code> },
    { key: 'endpoint', label: 'Endpoint', render: (r) => <code>{r.endpoint}</code> },
    { key: 'protocol_version', label: 'Protocol / Version' },
    { key: 'algorithm', label: 'Algorithm', render: (r) => <strong>{r.algorithm}</strong> },
    { key: 'purpose', label: 'Purpose' },
    { key: 'key_length', label: 'Key Length', render: (r) => (r.key_length ? `${r.key_length}-bit` : '—') },
    { key: 'parameter_set', label: 'Parameters' },
    { key: 'cipher_suite', label: 'Cipher Suite', defaultHidden: true },
    { key: 'named_group', label: 'Named Group', defaultHidden: true },
    { key: 'pk_or_sig_algorithm', label: 'PK / Sig Algorithm', defaultHidden: true },
    { key: 'protection_state', label: 'Protection State' },
    { key: 'claim_type', label: 'Claim Type', render: (r) => <SemanticBadge status={r.claim_type}>{r.claim_type}</SemanticBadge> },
    { key: 'discovery_method', label: 'Discovery Method', defaultHidden: true },
    { key: 'tool_version', label: 'Tool / Version', defaultHidden: true },
    { key: 'observed_at', label: 'Observed Timestamp', defaultHidden: true, render: (r) => (r.observed_at ? new Date(r.observed_at).toLocaleString() : '—') },
    { key: 'confidence', label: 'Confidence', render: (r) => `${Math.round((r.confidence || 0) * 100)}%` },
    { key: 'classical_security', label: 'Classical Security', render: (r) => <SemanticBadge status={r.classical_security}>{r.classical_security}</SemanticBadge> },
    { key: 'quantum_classification', label: 'Quantum Classification', render: (r) => <SemanticBadge status={r.quantum_classification}>{r.quantum_classification}</SemanticBadge> },
    { key: 'pqc_status', label: 'PQC Status', render: (r) => <SemanticBadge status={r.pqc_status}>{r.pqc_status}</SemanticBadge> },
    { key: 'compliance_status', label: 'Compliance', render: (r) => <SemanticBadge status={r.compliance_status}>{r.compliance_status}</SemanticBadge> },
    { key: 'migration_priority', label: 'Migration Priority', render: (r) => <SemanticBadge status={r.migration_priority}>{r.migration_priority}</SemanticBadge> },
  ];

  const uniqueCompCols = [
    { key: 'component_id', label: 'Component ID', render: (r) => <code>{r.component_id}</code> },
    { key: 'algorithm', label: 'Algorithm', render: (r) => <strong>{r.algorithm}</strong> },
    { key: 'family', label: 'Family' },
    { key: 'purpose', label: 'Function Group' },
    { key: 'parameter_set', label: 'Parameters' },
    { key: 'classical_security', label: 'Classical Security', render: (r) => <SemanticBadge status={r.classical_security}>{r.classical_security}</SemanticBadge> },
    { key: 'quantum_classification', label: 'Quantum Classification', render: (r) => <SemanticBadge status={r.quantum_classification}>{r.quantum_classification}</SemanticBadge> },
    { key: 'pqc_status', label: 'PQC Status', render: (r) => <SemanticBadge status={r.pqc_status}>{r.pqc_status}</SemanticBadge> },
    { key: 'migration_priority', label: 'Migration Priority', render: (r) => <SemanticBadge status={r.migration_priority}>{r.migration_priority}</SemanticBadge> },
    { key: 'implementation_count', label: 'Implementations' },
    { key: 'affected_assets_count', label: 'Affected Assets' },
    { key: 'affected_applications_count', label: 'Affected Apps' },
  ];

  const algSummaryCols = [
    { key: 'name', label: 'Algorithm', render: (r) => <strong>{r.name}</strong> },
    { key: 'function_group', label: 'Function Group' },
    { key: 'parameter_set', label: 'Parameter Set' },
    { key: 'classical_status', label: 'Classical Status', render: (r) => <SemanticBadge status={r.classical_status}>{r.classical_status}</SemanticBadge> },
    { key: 'quantum_status', label: 'Quantum Status', render: (r) => <SemanticBadge status={r.quantum_status}>{r.quantum_status}</SemanticBadge> },
    { key: 'affected_applications_count', label: 'Apps' },
    { key: 'affected_assets_count', label: 'Assets' },
    { key: 'affected_services_count', label: 'Services' },
    { key: 'observation_count', label: 'Observations' },
    { key: 'migration_direction', label: 'Migration Direction' },
  ];

  const affectedAssetsCols = [
    { key: 'display_name', label: 'Asset', render: (r) => <strong>{r.display_name}</strong> },
    { key: 'host', label: 'IP / FQDN', render: (r) => <code>{r.host}</code> },
    { key: 'application', label: 'Application' },
    { key: 'environment', label: 'Environment' },
    { key: 'implementation_count', label: 'Implementations' },
    { key: 'classical_weakness_count', label: 'Classical Weaknesses' },
    { key: 'shor_vulnerable_count', label: 'Shor Vulnerable' },
    { key: 'hybrid_pqc_count', label: 'Hybrid PQC' },
    { key: 'quantum_exposure', label: 'Quantum Exposure', render: (r) => <SemanticBadge status={r.quantum_exposure}>{r.quantum_exposure}</SemanticBadge> },
  ];

  return (
    <div className="eng-shell">
      <section className="eng-hero">
        <div className="eng-hero-grid" aria-hidden="true" />
        <div className="eng-hero-top">
          <div className="eng-hero-copy">
            <span className="eng-kicker">
              <span className="eng-kicker-dot" />
              03 CRYPTOGRAPHIC INVENTORY · ASSET REGISTER
            </span>
            <h2>Cryptographic Asset Register</h2>
          </div>
          <div className="diw-hero-actions">
            <div className="diw-hero-meta">
              <span className="diw-hero-pill">{(reg.unique_components || []).length} Unique Components</span>
              <span className="diw-hero-pill">{(reg.implementations || []).length} Implementations</span>
              <span className="diw-hero-pill">{(reg.endpoint_observations || []).length} Observations</span>
              <span className="diw-hero-pill">{(reg.affected_assets || []).length} Affected Assets</span>
            </div>
          </div>
        </div>
      </section>

      <section className="ov-kpi-grid" style={{ gridTemplateColumns: 'repeat(4, minmax(0, 1fr))' }}>
        <div className="ov-kpi-card ov-kpi-blue">
          <div className="ov-kpi-top"><span className="ov-kpi-label">Unique Components</span><span className="ov-kpi-tag">Deduplicated</span></div>
          <strong className="ov-kpi-val">{(reg.unique_components || []).length}</strong>
          <small className="ov-kpi-sub">Distinct cryptographic primitives</small>
        </div>
        <div className="ov-kpi-card ov-kpi-blue">
          <div className="ov-kpi-top"><span className="ov-kpi-label">Implementations</span><span className="ov-kpi-tag">23 Attrs</span></div>
          <strong className="ov-kpi-val">{(reg.implementations || []).length}</strong>
          <small className="ov-kpi-sub">Protocol &amp; endpoint bindings</small>
        </div>
        <div className="ov-kpi-card ov-kpi-quantum">
          <div className="ov-kpi-top"><span className="ov-kpi-label">Algorithm Summaries</span><span className="ov-kpi-tag">Groups</span></div>
          <strong className="ov-kpi-val">{(reg.algorithm_summaries || []).length}</strong>
          <small className="ov-kpi-sub">Across 9 crypto function groups</small>
        </div>
        <div className="ov-kpi-card ov-kpi-high">
          <div className="ov-kpi-top"><span className="ov-kpi-label">Affected Assets</span><span className="ov-kpi-tag">Inventory</span></div>
          <strong className="ov-kpi-val">{(reg.affected_assets || []).length}</strong>
          <small className="ov-kpi-sub">Hosts with observed crypto</small>
        </div>
      </section>

      <section className="eng-panel">
        <div className="eng-panel-head">
          <span className="eng-badge-num">01</span>
          <div className="ov-panel-title-wrap">
            <h3>5-View Cryptographic Ledger</h3>
            <p>Switch views below or click any row to inspect raw cryptographic evidence.</p>
          </div>
        </div>

        <div className="ent-pill-tabs" role="tablist">
          {[
            ['unique_components', `1. Unique Components (${(reg.unique_components || []).length})`],
            ['implementations', `2. Implementations (${(reg.implementations || []).length})`],
            ['endpoint_observations', `3. Endpoint Observations (${(reg.endpoint_observations || []).length})`],
            ['algorithm_summaries', `4. Algorithm Summaries (${(reg.algorithm_summaries || []).length})`],
            ['affected_assets', `5. Affected Assets (${(reg.affected_assets || []).length})`],
          ].map(([k, lbl]) => (
            <button
              key={k}
              type="button"
              className={`ent-pill-tab ${subView === k ? 'ent-pill-tab-active' : ''}`}
              onClick={() => setSubView(k)}
            >
              {lbl}
            </button>
          ))}
        </div>

        {subView === 'unique_components' && (
          <EnterpriseDataTable
            tableId="crypto-reg-unique-comps"
            title="1. Deduplicated Unique Cryptographic Components"
            rows={reg.unique_components || []}
            columns={uniqueCompCols}
            loading={loading}
            filters={[{ key: 'purpose', label: 'Function' }, { key: 'quantum_classification', label: 'Quantum Status' }]}
            onRowClick={setSelectedEvidence}
            exportFilename="zeno-unique-crypto-components.csv"
          />
        )}

        {(subView === 'implementations' || subView === 'endpoint_observations') && (
          <EnterpriseDataTable
            tableId={`crypto-reg-${subView}`}
            title={subView === 'implementations' ? '2. Cryptographic Implementations (All 23 Attributes — Use Columns ▾ to Toggle)' : '3. Timestamped Endpoint Cryptographic Observations'}
            rows={subView === 'implementations' ? (reg.implementations || []) : (reg.endpoint_observations || [])}
            columns={implColumns23}
            loading={loading}
            filters={[
              { key: 'application', label: 'Application' },
              { key: 'purpose', label: 'Purpose' },
              { key: 'classical_security', label: 'Classical' },
              { key: 'quantum_classification', label: 'Quantum' },
              { key: 'migration_priority', label: 'Priority' },
            ]}
            onRowClick={setSelectedEvidence}
            exportFilename={`zeno-crypto-${subView}.csv`}
          />
        )}

        {subView === 'algorithm_summaries' && (
          <EnterpriseDataTable
            tableId="crypto-reg-alg-summaries"
            title="4. Algorithm Summaries"
            rows={reg.algorithm_summaries || []}
            columns={algSummaryCols}
            loading={loading}
            filters={[{ key: 'function_group', label: 'Group' }, { key: 'quantum_status', label: 'Quantum Status' }]}
            onRowClick={setSelectedEvidence}
            exportFilename="zeno-algorithm-summaries.csv"
          />
        )}

        {subView === 'affected_assets' && (
          <EnterpriseDataTable
            tableId="crypto-reg-affected-assets"
            title="5. Affected Infrastructure Assets"
            rows={reg.affected_assets || []}
            columns={affectedAssetsCols}
            loading={loading}
            filters={[{ key: 'quantum_exposure', label: 'Exposure' }, { key: 'application', label: 'Application' }]}
            exportFilename="zeno-affected-crypto-assets.csv"
          />
        )}
      </section>

      {selectedEvidence && (
        <div className="ent-modal-backdrop" onClick={() => setSelectedEvidence(null)}>
          <div className="ent-modal-panel" onClick={(e) => e.stopPropagation()}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 12 }}>
              <h3 style={{ margin: 0 }}>Cryptographic Evidence Drill-Down</h3>
              <button type="button" className="button" onClick={() => setSelectedEvidence(null)}>Close ✕</button>
            </div>
            <pre style={{ background: 'var(--bg-elevated)', padding: 12, borderRadius: 8, overflowX: 'auto', fontSize: 12 }}>
              {JSON.stringify(selectedEvidence, null, 2)}
            </pre>
          </div>
        </div>
      )}
    </div>
  );
}

// ============================================================================
// SECTION 10: Algorithm Inventory (9 Function Groups & Endpoint Drill-Down)
// ============================================================================
const NINE_ALGORITHM_GROUPS = [
  'ALL',
  'Key Establishment',
  'Public-Key Encryption',
  'Signatures',
  'Symmetric Encryption',
  'Hashes',
  'MAC',
  'Derivation',
  'Wrapping',
  'Other',
];

export function AlgorithmInventoryView({ enterpriseData, loading }) {
  const [selectedGroup, setSelectedGroup] = useState('ALL');
  const [drillAlg, setDrillAlg] = useState(null);
  const inv = enterpriseData?.algorithm_inventory || { groups: {}, all: [] };
  const rows = selectedGroup === 'ALL' ? (inv.all || []) : (inv.groups?.[selectedGroup] || []);

  const cols = [
    { key: 'name', label: 'Algorithm', render: (r) => <strong>{r.name}</strong> },
    { key: 'family', label: 'Family' },
    { key: 'function_group', label: 'Function Group' },
    { key: 'parameter_set', label: 'Parameter Set' },
    { key: 'key_length', label: 'Key Length', render: (r) => (r.key_length ? `${r.key_length}-bit` : '—') },
    { key: 'classical_status', label: 'Classical Status', render: (r) => <SemanticBadge status={r.classical_status}>{r.classical_status}</SemanticBadge> },
    { key: 'quantum_status', label: 'Quantum Status', render: (r) => <SemanticBadge status={r.quantum_status}>{r.quantum_status}</SemanticBadge> },
    { key: 'affected_applications_count', label: 'Affected Apps' },
    { key: 'affected_assets_count', label: 'Affected Assets' },
    { key: 'affected_services_count', label: 'Affected Services' },
    { key: 'observation_count', label: 'Observations' },
    { key: 'evidence_types', label: 'Evidence Type', render: (r) => (r.evidence_types || []).join(', ') },
    { key: 'migration_direction', label: 'Migration Direction' },
  ];

  const allAlgs = inv.all || [];
  const shorCount = allAlgs.filter((a) => String(a.quantum_status || '').toLowerCase().includes('shor')).length;
  const weakCount = allAlgs.filter((a) => /(broken|weak|deprecated)/i.test(String(a.classical_status || ''))).length;
  const safeCount = allAlgs.filter((a) => /(resistant|adequate|hybrid)/i.test(String(a.quantum_status || ''))).length;

  return (
    <div className="eng-shell">
      <section className="eng-hero">
        <div className="eng-hero-grid" aria-hidden="true" />
        <div className="eng-hero-top">
          <div className="eng-hero-copy">
            <span className="eng-kicker">
              <span className="eng-kicker-dot" />
              03 CRYPTOGRAPHIC INVENTORY · ALGORITHM INVENTORY
            </span>
            <h2>Cryptographic Algorithm Inventory</h2>
          </div>
          <div className="diw-hero-actions">
            <div className="diw-hero-meta">
              <span className="diw-hero-pill">{allAlgs.length} Total Algorithms</span>
              <span className="diw-hero-pill">{shorCount} Shor-Vulnerable</span>
              <span className="diw-hero-pill">{weakCount} Weak / Broken</span>
              <span className="diw-hero-pill">{safeCount} Quantum-Adequate</span>
            </div>
          </div>
        </div>
      </section>

      <section className="eng-panel">
        <div className="eng-panel-head">
          <span className="eng-badge-num">01</span>
          <div className="ov-panel-title-wrap">
            <h3>9 Cryptographic Function Groups</h3>
            <p>Separates affected application, asset, service, and observation counts. Click any algorithm to drill down to endpoints.</p>
          </div>
        </div>

        <div className="ent-pill-tabs">
          {NINE_ALGORITHM_GROUPS.map((grp) => {
            const cnt = grp === 'ALL' ? allAlgs.length : (inv.groups?.[grp] || []).length;
            return (
              <button
                key={grp}
                type="button"
                className={`ent-pill-tab ${selectedGroup === grp ? 'ent-pill-tab-active' : ''}`}
                onClick={() => setSelectedGroup(grp)}
              >
                {grp} ({cnt})
              </button>
            );
          })}
        </div>

        <EnterpriseDataTable
          tableId="alg-inventory-9groups"
          title={`Algorithms — ${selectedGroup}`}
          rows={rows}
          columns={cols}
          loading={loading}
          filters={[{ key: 'classical_status', label: 'Classical' }, { key: 'quantum_status', label: 'Quantum' }]}
          onRowClick={setDrillAlg}
          exportFilename="zeno-algorithm-inventory.csv"
        />
      </section>

      {drillAlg && (
        <div className="ent-modal-backdrop" onClick={() => setDrillAlg(null)}>
          <div className="ent-modal-panel" onClick={(e) => e.stopPropagation()}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 10 }}>
              <h3 style={{ margin: 0 }}>{drillAlg.name} ({drillAlg.parameter_set}) — Endpoint Drill-Down</h3>
              <button type="button" className="button" onClick={() => setDrillAlg(null)}>Close ✕</button>
            </div>
            <p style={{ fontSize: 13 }}><strong>Migration Direction:</strong> {drillAlg.migration_direction}</p>
            <div style={{ fontSize: 13 }}>
              <strong>Observed Endpoints ({(drillAlg.endpoints || []).length}):</strong>
              <ul>
                {(drillAlg.endpoints || []).map((ep) => (
                  <li key={ep}><code>{ep}</code></li>
                ))}
              </ul>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

// ============================================================================
// SECTION 11: Certificate Inventory (DER/SPKI vs Provisional ID, Date Basis & Chains)
// ============================================================================
export function CertificateInventoryView({ enterpriseData, loading }) {
  const [dateBasis, setDateBasis] = useState('report');
  const [certPayload, setCertPayload] = useState(null);
  const [selectedCert, setSelectedCert] = useState(null);

  useEffect(() => {
    apiFetch(`/api/enterprise/certificates?date_basis=${dateBasis}`)
      .then(setCertPayload)
      .catch(() => setCertPayload(null));
  }, [dateBasis, enterpriseData]);

  const data = certPayload || enterpriseData?.certificates || { items: [], spki_key_reuse: [] };
  const certs = data.items || [];

  const cols = [
    { key: 'subject', label: 'Subject DN', render: (r) => <strong>{r.subject}</strong> },
    { key: 'issuer', label: 'Issuer DN' },
    { key: 'serial_number', label: 'Serial' },
    {
      key: 'der_sha256',
      label: 'Verified DER SHA-256 / Provisional ID',
      render: (r) =>
        r.fingerprint_verified ? (
          <span title={r.der_sha256}><SemanticBadge status="valid">DER Verified</SemanticBadge> <code>{r.der_sha256.slice(0, 16)}…</code></span>
        ) : (
          <span title="Raw DER/PEM was absent; provisional metadata identifier assigned"><SemanticBadge status="unknown">Provisional</SemanticBadge> <code>{r.provisional_metadata_id}</code></span>
        ),
    },
    {
      key: 'spki_sha256',
      label: 'SPKI Public Key Fingerprint',
      render: (r) => (r.spki_sha256 ? <code>{r.spki_sha256.slice(0, 16)}…</code> : 'Unverified (No PEM)'),
    },
    { key: 'sans', label: 'SANs', render: (r) => (r.sans || []).slice(0, 3).join(', ') || '—' },
    { key: 'pk_algorithm', label: 'Public Key', render: (r) => `${r.pk_algorithm}${r.pk_bits ? `-${r.pk_bits}` : ''}` },
    { key: 'signature_algorithm', label: 'Signature' },
    {
      key: 'raw_not_valid_after',
      label: 'Raw Validity (Unaltered)',
      render: (r) => (
        <span style={{ fontSize: 12 }}>
          {r.raw_not_valid_before || '?'} → <strong>{r.raw_not_valid_after || '?'}</strong>
        </span>
      ),
    },
    {
      key: 'days_remaining',
      label: 'Days Remaining',
      render: (r) => {
        if (r.days_remaining === null || r.days_remaining === undefined) return '—';
        if (r.days_remaining < 0) return `Expired ${-r.days_remaining}d ago`;
        return `${r.days_remaining}d`;
      },
    },
    {
      key: 'validity_status',
      label: `Validity (${dateBasis} basis)`,
      render: (r) =>
        r.validity_status === 'suspicious_metadata' ? (
          <span title={(r.suspicious_flags || []).join(', ')}>
            <SemanticBadge status="suspicious">Invalid dates</SemanticBadge>
            <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>
              {(r.suspicious_flags || []).includes('EPOCH_DEFAULT_TIMESTAMP_1970')
                ? 'Issued with a 1970 clock; clients treat it as expired'
                : 'Validity window is inconsistent'}
            </div>
          </span>
        ) : (
          <SemanticBadge status={r.validity_status}>{r.validity_status}</SemanticBadge>
        ),
    },
    { key: 'trust_status', label: 'Trust / Chain', render: (r) => <SemanticBadge status={r.trust_status}>{r.trust_status}</SemanticBadge> },
    { key: 'quantum_status', label: 'Quantum Status', render: (r) => <SemanticBadge status={r.quantum_status}>{r.quantum_status}</SemanticBadge> },
    {
      key: 'associated_assets_count',
      label: 'Assets / Svcs / Apps',
      render: (r) => `${r.associated_assets_count}A / ${r.associated_services_count}S / ${r.associated_applications_count}App`,
    },
  ];

  const verifiedCerts = certs.filter((c) => c.fingerprint_verified).length;
  const expiredCerts = certs.filter((c) => c.validity_status === 'expired').length;
  const expiringCerts = certs.filter((c) => c.validity_status === 'expiring').length;
  const invalidDateCerts = certs.filter((c) => c.validity_status === 'suspicious_metadata').length;
  const reusedKeys = (data.spki_key_reuse || []).filter((k) => k.reused).length;

  return (
    <div className="eng-shell">
      <section className="eng-hero">
        <div className="eng-hero-grid" aria-hidden="true" />
        <div className="eng-hero-top">
          <div className="eng-hero-copy">
            <span className="eng-kicker">
              <span className="eng-kicker-dot" />
              03 CRYPTOGRAPHIC INVENTORY · X.509 CERTIFICATES
            </span>
            <h2>X.509 Certificate Inventory &amp; Chain Analysis</h2>
          </div>
          <div className="diw-hero-actions">
            <div className="diw-hero-meta">
              <span className="diw-hero-pill">{certs.length} Certificates</span>
              <span className="diw-hero-pill">{verifiedCerts} DER Verified</span>
              <span className="diw-hero-pill">{expiredCerts} Expired</span>
              <span className="diw-hero-pill">{expiringCerts} Expiring Soon</span>
              {invalidDateCerts > 0 && <span className="diw-hero-pill">{invalidDateCerts} Invalid Dates</span>}
            </div>
          </div>
        </div>
      </section>

      <section className="ov-control-bar">
        <div className="ov-control-left">
          <span className="ov-control-label">Validity Date Basis</span>
          <div className="ov-seg-toggle" role="group" aria-label="Certificate validity date basis">
            <button
              type="button"
              className={`ov-seg-btn ${dateBasis === 'report' ? 'active' : ''}`}
              onClick={() => setDateBasis('report')}
            >
              Report Date (Current UTC)
            </button>
            <button
              type="button"
              className={`ov-seg-btn ${dateBasis === 'observation' ? 'active' : ''}`}
              onClick={() => setDateBasis('observation')}
            >
              Scan Observation Date
            </button>
          </div>
        </div>
        <div className="ov-control-stats">
          <span className="ov-stat-pill"><strong>{certs.length}</strong> total certs</span>
          <span className="ov-stat-pill"><strong>{verifiedCerts}</strong> DER verified</span>
          <span className="ov-stat-pill" title="Public keys used by more than one certificate or endpoint"><strong>{reusedKeys}</strong> reused keys</span>
        </div>
      </section>

      <section className="eng-panel">
        <div className="eng-panel-head">
          <span className="eng-badge-num">01</span>
          <div className="ov-panel-title-wrap">
            <h3>Observed X.509 Certificates</h3>
            <p>Evaluated against {dateBasis.toUpperCase()} date basis ({data.date_basis_iso || 'UTC'}). Click any row for chain visualization &amp; SPKI reuse.</p>
          </div>
        </div>

        <EnterpriseDataTable
          tableId="cert-inventory-table"
          rows={certs}
          columns={cols}
          loading={loading}
          filters={[
            { key: 'validity_status', label: 'Validity State' },
            { key: 'trust_status', label: 'Trust' },
            { key: 'pk_algorithm', label: 'Public Key Alg' },
          ]}
          onRowClick={setSelectedCert}
          exportFilename="zeno-certificate-inventory.csv"
        />
      </section>

      {selectedCert && (
        <div className="ent-modal-backdrop" onClick={() => setSelectedCert(null)}>
          <div className="ent-modal-panel" onClick={(e) => e.stopPropagation()}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 12 }}>
              <h3 style={{ margin: 0 }}>Certificate Chain &amp; Fingerprint Evidence</h3>
              <button type="button" className="button" onClick={() => setSelectedCert(null)}>Close ✕</button>
            </div>
            <div style={{ fontSize: 13, lineHeight: 1.7 }}>
              <div><strong>Subject:</strong> {selectedCert.subject}</div>
              <div><strong>Issuer:</strong> {selectedCert.issuer}</div>
              <div><strong>Verified DER SHA-256:</strong> <code>{selectedCert.der_sha256 || 'Not Available (PEM not captured)'}</code></div>
              <div><strong>Verified SPKI SHA-256:</strong> <code>{selectedCert.spki_sha256 || 'Not Available'}</code></div>
              {selectedCert.provisional_metadata_id && (
                <div><strong>Provisional Metadata Identifier:</strong> <code>{selectedCert.provisional_metadata_id}</code></div>
              )}
              <div><strong>Public Key Reuse Across Endpoints:</strong> {selectedCert.public_key_reused ? `Yes (${selectedCert.public_key_reuse_endpoints} endpoints)` : 'No verified SPKI reuse detected'}</div>
              {(selectedCert.suspicious_flags || []).length > 0 && (
                <div style={{ marginTop: 6 }}>
                  <SemanticBadge status="suspicious">Suspicious Metadata Flags</SemanticBadge> {(selectedCert.suspicious_flags || []).join(', ')}
                </div>
              )}
            </div>

            <h4 style={{ marginTop: 16, marginBottom: 8 }}>Certificate Chain Hierarchy</h4>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
              {(selectedCert.chain_peers?.length ? selectedCert.chain_peers : [{ id: selectedCert.id, role: selectedCert.chain_role, subject: selectedCert.subject, issuer: selectedCert.issuer, pk: `${selectedCert.pk_algorithm}-${selectedCert.pk_bits || '?'}`, sig: selectedCert.signature_algorithm, validity_status: selectedCert.validity_status }]).map((node, idx) => (
                <div key={idx} style={{ padding: '10px 12px', border: '1px solid var(--border-strong)', borderRadius: 8, marginLeft: idx * 18 }}>
                  <div><SemanticBadge status="info">{String(node.role || 'cert').toUpperCase()}</SemanticBadge> <strong>{node.subject}</strong></div>
                  <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>Issued by: {node.issuer} • Key: {node.pk} • Sig: {node.sig}</div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

export function CryptographicKeysView({ enterpriseData, loading }) {
  const spki = enterpriseData?.certificates?.spki_key_reuse || [];
  // One row per endpoint + key: the register has a row per cipher suite, which repeats the same key many times.
  // Certificate signature algorithms (sha256WithRSAEncryption, ecdsa-with-SHA256) describe a signature, not a key.
  const keyImpls = useMemo(() => {
    const isKey = (i) =>
      i.purpose === 'Key Establishment' ||
      i.purpose === 'Public-Key Encryption' ||
      (/Certificate|Host Identity/.test(i.protection_state || '') && !/with|^ecdsa-sha|^rsa-sha/i.test(i.algorithm));
    const rows = new Map();
    for (const i of enterpriseData?.crypto_register?.implementations || []) {
      if (!isKey(i)) continue;
      const k = `${i.endpoint}|${i.algorithm}|${i.parameter_set}|${i.purpose}`;
      const row = rows.get(k) || { ...i, protocols: new Set(), suite_count: 0 };
      row.protocols.add(i.protocol_version);
      row.suite_count += 1;
      rows.set(k, row);
    }
    return Array.from(rows.values()).map((r) => ({ ...r, protocols: Array.from(r.protocols).sort().join(', ') }));
  }, [enterpriseData]);

  const spkiCols = [
    { key: 'spki_sha256', label: 'Verified SPKI SHA-256', render: (r) => <code>{r.spki_sha256}</code> },
    { key: 'pk_algorithm', label: 'Key Algorithm' },
    { key: 'pk_bits', label: 'Key Size (bits)' },
    { key: 'certificate_count', label: 'Certificates Sharing Key' },
    { key: 'endpoint_count', label: 'Endpoints Sharing Key' },
    { key: 'reused', label: 'Key Reuse Status', render: (r) => <SemanticBadge status={r.reused ? 'warning' : 'valid'}>{r.reused ? 'Reused Public Key' : 'Unique Public Key'}</SemanticBadge> },
    { key: 'endpoints', label: 'Endpoints', render: (r) => (r.endpoints || []).join(', ') },
  ];

  const reusedCount = spki.filter((k) => k.reused).length;

  return (
    <div className="eng-shell">
      <section className="eng-hero">
        <div className="eng-hero-grid" aria-hidden="true" />
        <div className="eng-hero-top">
          <div className="eng-hero-copy">
            <span className="eng-kicker">
              <span className="eng-kicker-dot" />
              03 CRYPTOGRAPHIC INVENTORY · CRYPTOGRAPHIC KEYS
            </span>
            <h2>Cryptographic Keys &amp; Public Key Reuse Catalog</h2>
          </div>
          <div className="diw-hero-actions">
            <div className="diw-hero-meta">
              <span className="diw-hero-pill">{spki.length} Certificate Keys</span>
              <span className="diw-hero-pill">{reusedCount} Reused Keys</span>
              <span className="diw-hero-pill">{keyImpls.length} Key Observations</span>
            </div>
          </div>
        </div>
      </section>

      {spki.length > 0 && (
        <section className="eng-panel">
          <div className="eng-panel-head">
            <span className="eng-badge-num">01</span>
            <div className="ov-panel-title-wrap">
              <h3>Verified SPKI Public Keys &amp; Reuse Analysis</h3>
              <p>Cross-endpoint SubjectPublicKeyInfo (SPKI) SHA-256 fingerprint clustering.</p>
            </div>
          </div>
          <EnterpriseDataTable
            tableId="spki-key-clusters"
            rows={spki}
            columns={spkiCols}
            loading={loading}
            exportFilename="zeno-spki-public-keys.csv"
          />
        </section>
      )}

      <section className="eng-panel">
        <div className="eng-panel-head">
          <span className="eng-badge-num">{spki.length > 0 ? '02' : '01'}</span>
          <div className="ov-panel-title-wrap">
            <h3>Observed Asymmetric &amp; Ephemeral Key Material</h3>
            <p>Key sizes, named curves, classical security posture, and quantum migration priority.</p>
          </div>
        </div>
        <EnterpriseDataTable
          tableId="key-material-observations"
          rows={keyImpls}
          columns={[
            { key: 'endpoint', label: 'Endpoint', render: (r) => <code>{r.endpoint}</code> },
            { key: 'algorithm', label: 'Algorithm', render: (r) => <strong>{r.algorithm}</strong> },
            { key: 'purpose', label: 'Key Function' },
            { key: 'parameter_set', label: 'Key Size / Curve' },
            { key: 'protocols', label: 'Protocols' },
            { key: 'protection_state', label: 'Used For' },
            { key: 'classical_security', label: 'Classical Security', render: (r) => <SemanticBadge status={r.classical_security}>{r.classical_security}</SemanticBadge> },
            { key: 'quantum_classification', label: 'Quantum Status', render: (r) => <SemanticBadge status={r.quantum_classification}>{r.quantum_classification}</SemanticBadge> },
            { key: 'migration_priority', label: 'Migration Priority', render: (r) => <SemanticBadge status={r.migration_priority}>{r.migration_priority}</SemanticBadge> },
          ]}
          loading={loading}
          exportFilename="zeno-key-material.csv"
        />
      </section>
    </div>
  );
}

// ============================================================================
// SECTION 14: Interactive Dependency Graph & Migration Impact Analysis
// ============================================================================
const LAYER_X = {
  application: 90,
  environment: 230,
  asset: 390,
  service: 560,
  protocol: 740,
  certificate: 740,
  public_key: 920,
  pki_ca: 920,
  library: 920,
  software: 920,
  algorithm: 1100,
};

const NODE_COLORS = {
  application: '#2563eb',
  environment: '#0891b2',
  asset: '#4f46e5',
  service: '#0d9488',
  protocol: '#6366f1',
  certificate: '#d97706',
  public_key: '#9333ea',
  pki_ca: '#be185d',
  library: '#475569',
  software: '#475569',
  algorithm: '#dc2626',
};

export function DependencyGraphView({ enterpriseData }) {
  const graph = enterpriseData?.dependency_graph || { nodes: [], edges: [] };
  const [search, setSearch] = useState('');
  const [relFilter, setRelFilter] = useState('ALL');
  const [confFilter, setConfFilter] = useState('ALL');
  const [zoom, setZoom] = useState(1);
  const [pan, setPan] = useState({ x: 0, y: 0 });
  const [selectedNodeId, setSelectedNodeId] = useState('');
  const [impact, setImpact] = useState(null);

  useEffect(() => {
    if (!selectedNodeId) {
      setImpact(null);
      return;
    }
    apiFetch(`/api/enterprise/dependency-graph?impact_node=${encodeURIComponent(selectedNodeId)}`)
      .then((res) => setImpact(res.impact || null))
      .catch(() => setImpact(null));
  }, [selectedNodeId]);

  const filteredGraph = useMemo(() => {
    const q = search.trim().toLowerCase();
    const validEdges = (graph.edges || []).filter((e) => {
      if (relFilter !== 'ALL' && e.relationship !== relFilter) return false;
      if (confFilter !== 'ALL' && e.confidence_type !== confFilter) return false;
      return true;
    });
    const activeIds = new Set();
    validEdges.forEach((e) => {
      activeIds.add(e.source);
      activeIds.add(e.target);
    });
    const nodes = (graph.nodes || []).filter((n) => {
      if (validEdges.length > 0 && !activeIds.has(n.id) && relFilter !== 'ALL') return false;
      if (!q) return true;
      return n.label.toLowerCase().includes(q) || n.type.toLowerCase().includes(q);
    });
    const nodeSet = new Set(nodes.map((n) => n.id));

    // Compute layered coordinates
    const byCol = new Map();
    for (const n of nodes) {
      const x = LAYER_X[n.type] || 600;
      if (!byCol.has(x)) byCol.set(x, []);
      byCol.get(x).push(n);
    }
    const positioned = new Map();
    for (const [x, list] of byCol.entries()) {
      list.slice(0, 28).forEach((n, idx) => {
        positioned.set(n.id, { ...n, x, y: 45 + idx * 44 });
      });
    }

    return {
      nodes: Array.from(positioned.values()),
      posMap: positioned,
      edges: validEdges.filter((e) => positioned.has(e.source) && positioned.has(e.target) && nodeSet.has(e.source)),
    };
  }, [graph, search, relFilter, confFilter]);

  const impactedSet = useMemo(
    () => new Set([selectedNodeId, ...((impact?.impacted_nodes || []).map((n) => n.id))].filter(Boolean)),
    [selectedNodeId, impact]
  );

  const relTypes = Array.from(new Set((graph.edges || []).map((e) => e.relationship))).sort();

  const confirmedEdgesCount = (graph.edges || []).filter((e) => e.confidence_type === 'confirmed').length;
  const inferredEdgesCount = (graph.edges || []).filter((e) => e.confidence_type !== 'confirmed').length;

  return (
    <div className="eng-shell">
      <section className="eng-hero">
        <div className="eng-hero-grid" aria-hidden="true" />
        <div className="eng-hero-top">
          <div className="eng-hero-copy">
            <span className="eng-kicker">
              <span className="eng-kicker-dot" />
              03 CRYPTOGRAPHIC INVENTORY · DEPENDENCIES &amp; BLAST RADIUS
            </span>
            <h2>Cryptographic Dependency Graph &amp; Migration Impact</h2>
          </div>
          <div className="diw-hero-actions">
            <div className="diw-hero-meta">
              <span className="diw-hero-pill">{(graph.nodes || []).length} Graph Nodes</span>
              <span className="diw-hero-pill">{confirmedEdgesCount} Confirmed Edges</span>
              <span className="diw-hero-pill">{inferredEdgesCount} Inferred Edges</span>
            </div>
          </div>
        </div>
      </section>

      <section className="eng-panel">
        <div className="eng-panel-head">
          <span className="eng-badge-num">01</span>
          <div className="ov-panel-title-wrap">
            <h3>Interactive Dependency Topology</h3>
            <p>
              Solid lines denote <strong>confirmed</strong> evidence; dashed lines denote <strong>inferred</strong> relationships. Click any node to run Migration Impact / Blast Radius analysis.
            </p>
          </div>
        </div>

        <div className="ent-table-toolbar">
          <div className="ent-table-filters">
            <input className="ent-search-input" placeholder="Search graph nodes (e.g. RSA, TLS 1.3, host)..." value={search} onChange={(e) => setSearch(e.target.value)} />
            <select className="ent-filter-select" value={relFilter} onChange={(e) => setRelFilter(e.target.value)}>
              <option value="ALL">Relationship: All</option>
              {relTypes.map((r) => <option key={r} value={r}>{r}</option>)}
            </select>
            <select className="ent-filter-select" value={confFilter} onChange={(e) => setConfFilter(e.target.value)}>
              <option value="ALL">Confidence: Confirmed + Inferred</option>
              <option value="confirmed">Confirmed Only (Solid)</option>
              <option value="inferred">Inferred Only (Dashed)</option>
            </select>
          </div>
          <div style={{ display: 'flex', gap: 6 }}>
            <button type="button" className="button" onClick={() => setZoom((z) => Math.min(2, +(z + 0.2).toFixed(1)))}>Zoom +</button>
            <button type="button" className="button" onClick={() => setZoom((z) => Math.max(0.5, +(z - 0.2).toFixed(1)))}>Zoom −</button>
            <button type="button" className="button" onClick={() => setPan((p) => ({ ...p, y: p.y - 80 }))}>Pan ↓</button>
            <button type="button" className="button" onClick={() => setPan((p) => ({ ...p, y: p.y + 80 }))}>Pan ↑</button>
            <button type="button" className="button" onClick={() => { setZoom(1); setPan({ x: 0, y: 0 }); setSelectedNodeId(''); }}>Reset</button>
          </div>
        </div>

        {filteredGraph.nodes.length === 0 ? (
          <div className="ov-empty-state">
            <strong>No dependency graph nodes match current filters</strong>
            <p>Run a discovery scan or import a CycloneDX 1.7 CBOM to populate topology.</p>
          </div>
        ) : (
          <div className="ent-graph-canvas-wrap">
            <svg width="100%" height="100%" viewBox="0 0 1240 620">
              <g transform={`translate(${pan.x}, ${pan.y}) scale(${zoom})`}>
                {filteredGraph.edges.map((e) => {
                  const s = filteredGraph.posMap.get(e.source);
                  const t = filteredGraph.posMap.get(e.target);
                  if (!s || !t) return null;
                  const dimmed = selectedNodeId && (!impactedSet.has(e.source) || !impactedSet.has(e.target));
                  return (
                    <line
                      key={e.id}
                      x1={s.x}
                      y1={s.y}
                      x2={t.x}
                      y2={t.y}
                      stroke={e.confidence_type === 'confirmed' ? '#3b82f6' : '#f59e0b'}
                      strokeWidth={selectedNodeId && !dimmed ? 2.4 : 1.3}
                      strokeDasharray={e.confidence_type === 'inferred' ? '6 4' : undefined}
                      opacity={dimmed ? 0.16 : 0.78}
                    >
                      <title>{`${e.relationship} (${e.confidence_type}) — ${e.evidence}`}</title>
                    </line>
                  );
                })}
                {filteredGraph.nodes.map((n) => {
                  const isSelected = n.id === selectedNodeId;
                  const dimmed = selectedNodeId && !impactedSet.has(n.id);
                  return (
                    <g
                      key={n.id}
                      transform={`translate(${n.x}, ${n.y})`}
                      style={{ cursor: 'pointer', opacity: dimmed ? 0.22 : 1 }}
                      onClick={() => setSelectedNodeId(isSelected ? '' : n.id)}
                    >
                      <circle r={isSelected ? 11 : 8} fill={NODE_COLORS[n.type] || '#64748b'} stroke="#fff" strokeWidth={2} />
                      <text x={13} y={4} fontSize="11" fill="currentColor" fontWeight={isSelected ? '700' : '500'}>
                        {n.label.length > 26 ? `${n.label.slice(0, 25)}…` : n.label}
                      </text>
                      <title>{`${n.type.toUpperCase()}: ${n.label} (Click for Migration Impact Analysis)`}</title>
                    </g>
                  );
                })}
              </g>
            </svg>
          </div>
        )}

        {impact && impact.target && (
          <div className="eng-infra-card" style={{ marginTop: 14, marginBottom: 0 }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <strong>Migration Impact / Blast Radius for {impact.target.type.toUpperCase()}: {impact.target.label}</strong>
              <button type="button" className="button" onClick={() => setSelectedNodeId('')}>Clear Selection</button>
            </div>
            <p style={{ fontSize: 13, margin: '6px 0 0' }}>
              Total Upstream Dependent Nodes: <strong>{impact.impacted_count}</strong> ({impact.confirmed_impacted_count} confirmed, {impact.inferred_impacted_count} inferred) — Breakdown:{' '}
              {Object.entries(impact.by_type || {}).map(([k, v]) => `${v} ${k}(s)`).join(', ') || 'None'}
            </p>
          </div>
        )}
      </section>
    </div>
  );
}

// ============================================================================
// SECTION 15: CycloneDX 1.7 CBOM Lifecycle, Validation, Consolidation & Diff
// ============================================================================
export function CbomLifecycleView({ enterpriseData }) {
  const [level, setLevel] = useState('organization');
  const [scopeRef, setScopeRef] = useState('');
  const [specVer, setSpecVer] = useState('1.7');
  const [consolidated, setConsolidated] = useState(null);
  const [snapshots, setSnapshots] = useState([]);
  const [ingestOpen, setIngestOpen] = useState(false);
  const [ingestJson, setIngestJson] = useState('');
  const [ingestLabel, setIngestLabel] = useState('');
  const [ingestResult, setIngestResult] = useState(null);
  const [ingestError, setIngestError] = useState('');
  const [diffLeft, setDiffLeft] = useState('');
  const [diffRight, setDiffRight] = useState('');
  const [diffOut, setDiffOut] = useState(null);

  const loadCbomData = async () => {
    try {
      const [cons, snaps] = await Promise.all([
        apiFetch(`/api/cbom/consolidate?level=${level}&ref=${encodeURIComponent(scopeRef)}&version=${specVer}`),
        apiFetch('/api/cbom/snapshots'),
      ]);
      setConsolidated(cons);
      setSnapshots(snaps);
    } catch {
      // ignore
    }
  };

  useEffect(() => {
    loadCbomData();
  }, [level, scopeRef, specVer, enterpriseData]);

  const handleIngest = async (e) => {
    e.preventDefault();
    setIngestError('');
    setIngestResult(null);
    try {
      const parsed = JSON.parse(ingestJson);
      const res = await apiFetch('/api/cbom/ingest', {
        method: 'POST',
        body: JSON.stringify({
          cbom: parsed,
          scope_level: level,
          scope_ref: scopeRef || 'imported',
          label: ingestLabel.trim() || 'Imported CycloneDX CBOM',
        }),
      });
      setIngestResult(res);
      await loadCbomData();
    } catch (err) {
      setIngestError(err.message);
    }
  };

  const handleCompareSnapshots = async () => {
    if (!diffLeft || !diffRight) return;
    const res = await apiFetch(`/api/cbom/compare?left=${encodeURIComponent(diffLeft)}&right=${encodeURIComponent(diffRight)}`);
    setDiffOut(res);
  };

  const downloadConsolidatedJson = () => {
    if (!consolidated?.cbom) return;
    const blob = new Blob([JSON.stringify(consolidated.cbom, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `zeno-cbom-${specVer}-${level}.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  const components = consolidated?.cbom?.components || [];
  const val = consolidated?.validation || {};

  return (
    <div className="ent-page">
      <div className="ent-page-head">
        <div>
          <h1>CycloneDX 1.7 CBOM Lifecycle, Schema Validation & Consolidation</h1>
          <p>
            Official CycloneDX 1.7 / 1.6 ingestion & export, reference/dependency integrity verification, document-local <code>bom-ref</code> reconciliation, multi-level consolidation, and snapshot comparison. Schema validity is strictly separated from completeness.
          </p>
        </div>
        <div style={{ display: 'flex', gap: 8 }}>
          <button type="button" className="ent-btn-secondary" onClick={() => setIngestOpen((v) => !v)}>
            {ingestOpen ? 'Close Import' : '↑ Ingest CycloneDX CBOM'}
          </button>
          <button type="button" className="ent-btn-primary" onClick={downloadConsolidatedJson}>
            ↓ Export CycloneDX {specVer} JSON
          </button>
        </div>
      </div>

      {ingestOpen && (
        <form onSubmit={handleIngest} className="ent-table-card">
          <h3>Ingest & Reconcile External CycloneDX 1.7 / 1.6 CBOM</h3>
          <p className="ent-table-subtitle" style={{ marginBottom: 10 }}>
            Validates against official CycloneDX 1.7 JSON schema + semantic reference checks, reconciles document-local <code>bom-ref</code>s into canonical deduplicated Zeno IDs, and preserves endpoint occurrences.
          </p>
          <div className="ent-field" style={{ maxWidth: 420, marginBottom: 10 }}>
            <label>Snapshot Label</label>
            <input value={ingestLabel} onChange={(e) => setIngestLabel(e.target.value)} placeholder="e.g. Payment Gateway Container CBOM v1.7" />
          </div>
          <div className="ent-field">
            <label>Paste CycloneDX JSON Document</label>
            <textarea rows={6} value={ingestJson} onChange={(e) => setIngestJson(e.target.value)} placeholder='{"bomFormat":"CycloneDX","specVersion":"1.7","version":1,"components":[...]}' />
          </div>
          <button type="submit" className="ent-btn-primary" style={{ marginTop: 10 }}>Validate, Reconcile & Store Snapshot</button>
          {ingestError && <div className="ent-state-box ent-state-error" style={{ marginTop: 10 }}>{ingestError}</div>}
          {ingestResult && (
            <div style={{ marginTop: 12, fontSize: 13 }}>
              <SemanticBadge status={ingestResult.reconciled_validation.schema_valid ? 'valid' : 'critical'}>
                Schema Valid: {String(ingestResult.reconciled_validation.schema_valid)}
              </SemanticBadge>{' '}
              <SemanticBadge status={ingestResult.reconciled_validation.semantic_valid ? 'valid' : 'warning'}>
                Semantic Integrity: {String(ingestResult.reconciled_validation.semantic_valid)}
              </SemanticBadge>{' '}
              <SemanticBadge status="info">Completeness: {ingestResult.reconciled_validation.completeness_pct}%</SemanticBadge> — Reconciled {ingestResult.reconciled_ref_count} refs into {ingestResult.deduplicated_component_count} canonical components.
            </div>
          )}
        </form>
      )}

      <div className="ent-table-card">
        <div style={{ display: 'flex', gap: 10, alignItems: 'center', flexWrap: 'wrap', marginBottom: 12 }}>
          <select className="ent-filter-select" value={level} onChange={(e) => setLevel(e.target.value)}>
            <option value="organization">Consolidation: Organization</option>
            <option value="application">Consolidation: Application</option>
            <option value="environment">Consolidation: Environment</option>
          </select>
          {level !== 'organization' && (
            <input className="ent-search-input" placeholder={`Enter ${level} name...`} value={scopeRef} onChange={(e) => setScopeRef(e.target.value)} />
          )}
          <select className="ent-filter-select" value={specVer} onChange={(e) => setSpecVer(e.target.value)}>
            <option value="1.7">CycloneDX 1.7</option>
            <option value="1.6">CycloneDX 1.6</option>
          </select>

          <SemanticBadge status={val.schema_valid ? 'valid' : 'critical'}>
            Official Schema Valid: {val.schema_valid ? 'Yes' : 'No'}
          </SemanticBadge>
          <SemanticBadge status={val.semantic_valid ? 'valid' : 'warning'}>
            Ref/Dependency Integrity: {val.semantic_valid ? 'Verified' : 'Issues'}
          </SemanticBadge>
          <SemanticBadge status={val.completeness_pct >= 80 ? 'info' : 'warning'}>
            Evidence Completeness: {val.completeness_pct ?? 0}% (Separate from Schema Validity)
          </SemanticBadge>
        </div>

        {(val.completeness_notes || []).length > 0 && (
          <div style={{ fontSize: 12, color: 'var(--text-muted)', marginBottom: 8 }}>
            Completeness Notes: {(val.completeness_notes || []).join(' • ')}
          </div>
        )}
      </div>

      <EnterpriseDataTable
        tableId="cbom-components-table"
        title={`Consolidated CycloneDX ${specVer} Cryptographic Components (${components.length})`}
        subtitle="Includes deduplicated Algorithms, Protocols (with cipherSuites), Certificates, and Related Cryptographic Material."
        rows={components.map((c) => ({
          id: c['bom-ref'],
          bom_ref: c['bom-ref'],
          name: c.name,
          asset_type: c.cryptoProperties?.assetType || c.type,
          primitive_or_format:
            c.cryptoProperties?.algorithmProperties?.primitive ||
            c.cryptoProperties?.protocolProperties?.version ||
            c.cryptoProperties?.certificateProperties?.certificateFormat ||
            c.cryptoProperties?.relatedCryptoMaterialProperties?.type ||
            '—',
          occurrences: (c.evidence?.occurrences || []).map((o) => o.location).join(', ') || '—',
        }))}
        columns={[
          { key: 'bom_ref', label: 'Canonical bom-ref', render: (r) => <code>{r.bom_ref}</code> },
          { key: 'name', label: 'Component Name', render: (r) => <strong>{r.name}</strong> },
          { key: 'asset_type', label: 'CycloneDX cryptoProperties.assetType', render: (r) => <SemanticBadge status="info">{r.asset_type}</SemanticBadge> },
          { key: 'primitive_or_format', label: 'Primitive / Version / Format' },
          { key: 'occurrences', label: 'Observed Service Endpoints' },
        ]}
        filters={[{ key: 'asset_type', label: 'Asset Type' }]}
        exportFilename="zeno-cbom-components.csv"
      />

      <div className="ent-table-card">
        <h3>Historical CBOM Snapshots & Diff Comparison ({snapshots.length})</h3>
        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginTop: 8, marginBottom: 12 }}>
          <select className="ent-filter-select" value={diffLeft} onChange={(e) => setDiffLeft(e.target.value)}>
            <option value="">Baseline Snapshot…</option>
            {snapshots.map((s) => <option key={s.id} value={s.id}>{s.label} ({s.component_count} comps)</option>)}
          </select>
          <select className="ent-filter-select" value={diffRight} onChange={(e) => setDiffRight(e.target.value)}>
            <option value="">Target Snapshot…</option>
            {snapshots.map((s) => <option key={s.id} value={s.id}>{s.label} ({s.component_count} comps)</option>)}
          </select>
          <button type="button" className="ent-btn-secondary" disabled={!diffLeft || !diffRight} onClick={handleCompareSnapshots}>
            Compare Snapshots
          </button>
        </div>
        {diffOut && (
          <div style={{ fontSize: 13 }}>
            Added: <strong>{diffOut.diff.added_count}</strong> • Removed: <strong>{diffOut.diff.removed_count}</strong> • Unchanged: <strong>{diffOut.diff.unchanged_count}</strong>
          </div>
        )}
      </div>
    </div>
  );
}
