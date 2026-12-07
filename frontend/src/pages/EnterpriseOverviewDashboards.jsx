import React, { useEffect, useState } from 'react';
import { apiFetch } from '../api.js';
import EnterpriseDataTable, { SemanticBadge } from '../components/EnterpriseDataTable.jsx';

function BarListChart({ title, items = [], colorMode = 'blue', emptyLabel = 'No telemetry observed yet', onBarClick }) {
  const maxVal = Math.max(1, ...items.map((i) => Number(i.count || 0)));
  return (
    <div className="ent-chart-card">
      <h3>{title}</h3>
      {items.length === 0 ? (
        <div style={{ fontSize: 12.5, color: 'var(--text-muted)', padding: '14px 0' }}>{emptyLabel}</div>
      ) : (
        items.slice(0, 8).map((item) => {
          const pct = Math.max(3, Math.round(((item.count || 0) / maxVal) * 100));
          let fill = 'var(--brand-primary)';
          const low = String(item.name || '').toLowerCase();
          if (colorMode === 'semantic') {
            if (low.includes('expired') || low.includes('p1') || low.includes('failed') || low.includes('broken')) fill = '#dc2626';
            else if (low.includes('expiring') || low.includes('suspicious') || low.includes('p2') || low.includes('unsupported')) fill = '#d97706';
            else if (low.includes('ml-kem') || low.includes('ml-dsa') || low.includes('slh-dsa') || low.includes('hybrid') || low === 'valid' || low.includes('confirmed_tls') || low.includes('confirmed_ssh')) fill = '#059669';
            else if (low.includes('unknown') || low.includes('not_assessed') || low.includes('open_port')) fill = '#64748b';
          }
          return (
            <div
              key={item.name}
              className="ent-bar-row"
              style={{ cursor: onBarClick ? 'pointer' : 'default' }}
              onClick={onBarClick ? () => onBarClick(item) : undefined}
              title={`${item.name}: ${item.count}`}
            >
              <span className="ent-bar-label">{item.name}</span>
              <div className="ent-bar-track">
                <div className="ent-bar-fill" style={{ width: `${pct}%`, background: fill }} />
              </div>
              <strong style={{ fontSize: 12, minWidth: 28, textAlign: 'right' }}>{item.count}</strong>
            </div>
          );
        })
      )}
    </div>
  );
}

function HistoryTrendChart({ series = [] }) {
  return (
    <div className="ent-chart-card">
      <h3>12. Historical Assessment & Exposure Trend</h3>
      {series.length === 0 ? (
        <div style={{ fontSize: 12.5, color: 'var(--text-muted)', padding: '14px 0' }}>
          Historical trend points populate automatically as scan snapshots complete.
        </div>
      ) : (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 7 }}>
          {series.slice(-7).map((pt, idx) => {
            const ts = pt.label || (pt.timestamp ? new Date(pt.timestamp).toLocaleDateString() : `Point ${idx + 1}`);
            return (
              <div key={idx} style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12, padding: '5px 8px', background: 'var(--bg-elevated)', borderRadius: 6 }}>
                <span><strong>{ts}</strong></span>
                <span>Assessed: <strong>{pt.assessed_assets ?? 0}</strong> assets</span>
                <span>Vulnerable: <strong style={{ color: 'var(--sem-red-fg)' }}>{pt.vulnerable_implementations ?? 0}</strong> impls</span>
                <span>Hybrid: <strong style={{ color: 'var(--sem-green-fg)' }}>{pt.hybrid_implementations ?? 0}</strong></span>
                <span>Coverage: <strong>{pt.coverage_pct ?? 0}%</strong></span>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}

export function ExecutiveDashboardView({ enterpriseData, loading, onNavigate }) {
  const kpis = enterpriseData?.kpis || {};
  const charts = enterpriseData?.charts || {};
  const readiness = enterpriseData?.readiness || {};

  const kpiOrder = [
    'applications',
    'environments',
    'scopes',
    'providers',
    'subnets',
    'discovered_assets',
    'assessed_assets',
    'unassessed_assets',
    'total_services',
    'confirmed_crypto_services',
    'unique_components',
    'implementations',
    'observations',
    'certificates',
    'public_keys',
    'dependencies',
    'expired_certificates',
    'expiring_certificates',
    'vulnerable_implementations',
    'classically_broken_implementations',
    'resistant_primitives',
    'pqc_capable_services',
    'hybrid_implementations',
    'validated_readiness_assets',
    'unknown_status_assets',
    'p1_migration_items',
    'hndl_exposed_assets',
    'discovery_coverage_pct',
  ];

  return (
    <div className="ent-page">
      <div className="ent-page-head">
        <div>
          <h1>Executive Cryptographic & Quantum Posture Dashboard</h1>
          <p>
            Real-time database telemetry with strict unit separation ({enterpriseData?.methodology?.version || 'Zeno-QRM-v2.0'} • Ruleset v{enterpriseData?.methodology?.ruleset_version || '2.0.0'}). Click any KPI card to drill down.
          </p>
        </div>
        <div style={{ display: 'flex', gap: 8 }}>
          <button type="button" className="ent-btn-secondary" onClick={() => onNavigate('quantum_readiness')}>
            9-Dimension Readiness
          </button>
          <button type="button" className="ent-btn-primary" onClick={() => onNavigate('create_assessment')}>
            + Create Assessment
          </button>
        </div>
      </div>

      {readiness.overall_suppressed && (
        <div className="ent-suppression-banner" role="status">
          <strong>Overall Quantum Readiness Score Suppressed (Evidence Gate Active):</strong>{' '}
          {(readiness.suppression_reasons || []).join(' ')} Unknown or unassessed endpoints are never counted as quantum-ready.
        </div>
      )}

      <div className="ent-kpi-grid" aria-label="Enterprise Key Performance Indicators">
        {kpiOrder.map((key) => {
          const item = kpis[key] || { value: 0, unit: '', label: key, drill_view: 'infrastructure_inventory' };
          const isAlert = ['expired_certificates', 'vulnerable_implementations', 'classically_broken_implementations', 'p1_migration_items', 'hndl_exposed_assets'].includes(key) && item.value > 0;
          const isVerifiedGreen = ['validated_readiness_assets', 'pqc_capable_services', 'hybrid_implementations'].includes(key) && item.value > 0;
          return (
            <div
              key={key}
              className="ent-kpi-card"
              role="button"
              tabIndex={0}
              onClick={() => onNavigate(item.drill_view, { sourceKpi: key })}
              onKeyDown={(e) => e.key === 'Enter' && onNavigate(item.drill_view, { sourceKpi: key })}
              title={`Drill down into ${item.label}`}
            >
              <div className="ent-kpi-label">{item.label}</div>
              <div className="ent-kpi-val-row">
                <span
                  className="ent-kpi-val"
                  style={{
                    color: isAlert ? 'var(--sem-red-fg)' : isVerifiedGreen ? 'var(--sem-green-fg)' : 'var(--text-primary)',
                  }}
                >
                  {loading && !enterpriseData ? '…' : item.value}
                </span>
                <span className="ent-kpi-unit">{item.unit}</span>
              </div>
            </div>
          );
        })}
      </div>

      <h2 style={{ marginBottom: 12 }}>Multi-Dimensional Telemetry Breakdowns (12 Dimensions)</h2>
      <div className="ent-charts-grid">
        <BarListChart title="1. Assets by Application" items={charts.by_application} onBarClick={() => onNavigate('applications')} />
        <BarListChart title="2. Assets by Environment" items={charts.by_environment} onBarClick={() => onNavigate('environments')} />
        <BarListChart title="3. Hosting & Cloud Providers" items={charts.by_hosting} onBarClick={() => onNavigate('cloud_resources')} />
        <BarListChart title="4. Infrastructure Asset Categories" items={charts.by_asset_category} onBarClick={() => onNavigate('infrastructure_inventory')} />
        <BarListChart title="5. Top Observed Cryptographic Algorithms" items={charts.by_algorithm} onBarClick={() => onNavigate('algorithm_inventory')} />
        <BarListChart title="6. Key Length Distribution" items={charts.by_key_length} onBarClick={() => onNavigate('crypto_register')} />
        <BarListChart title="7. Observed TLS / SSH Protocol Versions" items={charts.by_tls_version} onBarClick={() => onNavigate('services_protocols')} />
        <BarListChart title="8. Certificate Validity & Hygiene" items={charts.by_certificate_expiry} colorMode="semantic" onBarClick={() => onNavigate('certificate_inventory')} />
        <BarListChart title="9. PQC & Hybrid Mechanism Adoption" items={charts.by_pqc_adoption} colorMode="semantic" onBarClick={() => onNavigate('pqc_discovery')} />
        <BarListChart title="10. Implementations by Migration Priority" items={charts.by_migration_priority} colorMode="semantic" onBarClick={() => onNavigate('migration_roadmap')} />
        <BarListChart title="11. Service Crypto Verification Coverage" items={charts.by_coverage} colorMode="semantic" onBarClick={() => onNavigate('assessment_coverage')} />
        <HistoryTrendChart series={charts.by_history} />
      </div>
    </div>
  );
}

export function QuantumReadinessDashboardView({ enterpriseData, loading, onNavigate, mode = 'dashboard' }) {
  const readiness = enterpriseData?.readiness || {};
  const dims = readiness.dimensions || [];
  const appComp = readiness.application_comparison || [];
  const meth = enterpriseData?.methodology || {};

  const appCols = [
    { key: 'application', label: 'Application' },
    { key: 'criticality', label: 'Criticality', render: (r) => <SemanticBadge status={r.criticality}>{r.criticality}</SemanticBadge> },
    { key: 'confidentiality_lifetime', label: 'Confidentiality Lifetime' },
    { key: 'asset_count', label: 'Assets' },
    { key: 'assessed_count', label: 'Assessed Assets' },
    { key: 'coverage_pct', label: 'Discovery Coverage', render: (r) => `${r.coverage_pct}%` },
    { key: 'implementation_count', label: 'Implementations' },
    { key: 'vulnerable_count', label: 'Shor / Classical Vulnerable', render: (r) => <strong style={{ color: r.vulnerable_count > 0 ? 'var(--sem-red-fg)' : 'inherit' }}>{r.vulnerable_count}</strong> },
    { key: 'pqc_hybrid_count', label: 'Hybrid / PQC Impls', render: (r) => <strong style={{ color: r.pqc_hybrid_count > 0 ? 'var(--sem-green-fg)' : 'inherit' }}>{r.pqc_hybrid_count}</strong> },
    { key: 'readiness_state', label: 'Validated Readiness Status', render: (r) => <SemanticBadge status={r.readiness_state}>{r.readiness_state}</SemanticBadge> },
  ];

  return (
    <div className="ent-page">
      <div className="ent-page-head">
        <div>
          <h1>{mode === 'assessment' ? 'Quantum Readiness Methodology & Dimension Assessment' : 'Quantum Readiness Dashboard'}</h1>
          <p>
            Methodology <strong>{meth.version || 'Zeno-QRM-v2.0'}</strong> • Authoritative Ruleset <strong>v{meth.ruleset_version || '2.0.0'}</strong> • Separates 9 readiness dimensions and suppresses composite scores when minimum evidence gates are unmet.
          </p>
        </div>
        <div style={{ display: 'flex', gap: 8 }}>
          <button type="button" className="ent-btn-secondary" onClick={() => onNavigate('baselines')}>
            Configure Methodology Gates
          </button>
          <button type="button" className="ent-btn-primary" onClick={() => onNavigate('pqc_discovery')}>
            Inspect PQC Evidence
          </button>
        </div>
      </div>

      {readiness.overall_suppressed ? (
        <div className="ent-suppression-banner" role="alert">
          <div style={{ fontSize: 15, fontWeight: 700, marginBottom: 4 }}>
            Overall Readiness Score: SUPPRESSED (Insufficient Verified Evidence)
          </div>
          <ul style={{ margin: '4px 0 0 18px', padding: 0, fontSize: 13 }}>
            {(readiness.suppression_reasons || []).map((reason, idx) => (
              <li key={idx}>{reason}</li>
            ))}
          </ul>
          <div style={{ fontSize: 12, marginTop: 6 }}>
            Evidence Completeness: <strong>{readiness.evidence_completeness_pct ?? 0}%</strong> • PQC Probe Completion: <strong>{readiness.pqc_probe_completion_pct ?? 0}%</strong>
          </div>
        </div>
      ) : (
        <div className="ent-table-card" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 16 }}>
          <div>
            <div style={{ fontSize: 12, color: 'var(--text-muted)', fontWeight: 600 }}>COMPOSITE EVIDENCE-BACKED READINESS INDEX</div>
            <div style={{ fontSize: 32, fontWeight: 800, color: 'var(--text-primary)' }}>{readiness.overall_score}/100</div>
          </div>
          <div style={{ display: 'flex', gap: 20, fontSize: 13 }}>
            <div>Discovery Coverage: <strong>{readiness.evidence_completeness_pct}%</strong></div>
            <div>PQC Capability Probes: <strong>{readiness.pqc_probe_completion_pct}%</strong></div>
          </div>
        </div>
      )}

      <h2 style={{ marginBottom: 10 }}>9 Separated Quantum Readiness & Governance Dimensions</h2>
      <div className="ent-dims-grid">
        {dims.map((d) => (
          <div key={d.id} className="ent-dim-card">
            <div className="ent-dim-top">
              <strong>{d.title}</strong>
              {d.suppressed ? (
                <SemanticBadge status="unknown">Score Suppressed</SemanticBadge>
              ) : (
                <span
                  className="ent-dim-score"
                  style={{
                    color: d.score >= 80 && d.id.includes('pqc')
                      ? 'var(--sem-green-fg)'
                      : d.score >= 70
                        ? 'var(--sem-blue-fg)'
                        : d.score >= 40
                          ? 'var(--sem-amber-fg)'
                          : 'var(--sem-red-fg)',
                  }}
                >
                  {d.score}%
                </span>
              )}
            </div>
            <p style={{ fontSize: 12.5, color: 'var(--text-secondary)', margin: '4px 0 8px' }}>
              {d.suppressed ? d.suppression_reason : d.summary}
            </p>
            <div className="ent-dim-meta">
              <span>Evidence Completeness: <strong>{d.evidence_completeness_pct}%</strong></span>
              <span>Scope Coverage: <strong>{d.coverage_pct}%</strong></span>
            </div>
          </div>
        ))}
      </div>

      <EnterpriseDataTable
        tableId="readiness-app-comparison"
        title="Application Quantum Readiness Comparison"
        subtitle="Compares discovery coverage, Shor/classical exposure, and verified PQC/hybrid adoption across registered applications."
        rows={appComp}
        columns={appCols}
        loading={loading}
        filters={[{ key: 'readiness_state', label: 'Readiness Status' }, { key: 'criticality', label: 'Criticality' }]}
        exportFilename="zeno-application-readiness-comparison.csv"
      />
    </div>
  );
}

const NINE_COVERAGE_SLICES = [
  ['app', 'By Application'],
  ['environment', 'By Environment'],
  ['provider', 'By Provider'],
  ['scope', 'By Scope'],
  ['subnet', 'By Subnet'],
  ['asset', 'By Asset'],
  ['service', 'By Service'],
  ['engine', 'By Engine'],
  ['check', 'By Check'],
];

export function AssessmentCoverageDashboardView({ enterpriseData, loading, onNavigate }) {
  const [covData, setCovData] = useState(null);
  const [sliceKey, setSliceKey] = useState('app');
  const [reassessMsg, setReassessMsg] = useState('');

  const loadCoverage = () => {
    apiFetch('/api/enterprise/coverage').then(setCovData).catch(() => {});
  };

  useEffect(() => {
    loadCoverage();
  }, [enterpriseData]);

  const handleResolveWarning = async (w, nextStatus) => {
    await apiFetch(`/api/enterprise/warnings/${encodeURIComponent(w.id)}`, {
      method: 'PATCH',
      body: JSON.stringify({ ...w, resolution_status: nextStatus }),
    });
    loadCoverage();
  };

  const handleQueueReassess = async (cand) => {
    const res = await apiFetch('/api/enterprise/reassess', {
      method: 'POST',
      body: JSON.stringify({ host: cand.host, port: cand.port, application: cand.application }),
    });
    setReassessMsg(`Queued reassessment job ${res.scan_id} for ${cand.endpoint}.`);
  };

  const sliceRows = covData?.slices?.[sliceKey] || [];
  const warnings = covData?.warning_register || [];
  const candidates = covData?.reassessment_candidates || [];
  const disclosure = covData?.denominator_disclosure || {};

  const sliceCols = [
    { key: 'label', label: 'Slice Target', render: (r) => <strong>{r.label}</strong> },
    { key: 'planned', label: 'Planned' },
    { key: 'attempted', label: 'Attempted' },
    { key: 'completed', label: 'Completed' },
    { key: 'failed', label: 'Failed' },
    { key: 'timeout', label: 'Timeout' },
    { key: 'unsupported', label: 'Unsupported' },
    { key: 'denied', label: 'Denied' },
    { key: 'excluded', label: 'Excluded' },
    { key: 'not_assessed', label: 'Not Assessed' },
    { key: 'not_applicable', label: 'Not Applicable' },
    { key: 'unverified', label: 'Unverified' },
    { key: 'effective_denominator', label: 'Effective Denom' },
    {
      key: 'coverage_pct',
      label: 'Coverage %',
      render: (r) => (r.coverage_pct !== null && r.coverage_pct !== undefined ? <SemanticBadge status={r.coverage_pct >= 80 ? 'info' : 'warning'}>{r.coverage_pct}%</SemanticBadge> : <SemanticBadge status="unknown">N/A (0 Denom)</SemanticBadge>),
    },
  ];

  const warningCols = [
    { key: 'id', label: 'Warning ID', render: (r) => <code>{r.id}</code> },
    { key: 'scan_id', label: 'Job', render: (r) => <code>{r.scan_id || '—'}</code> },
    { key: 'asset_id', label: 'Asset' },
    { key: 'endpoint', label: 'Endpoint', render: (r) => <code>{r.endpoint}</code> },
    { key: 'stage', label: 'Stage' },
    { key: 'collector', label: 'Collector' },
    { key: 'category', label: 'Category' },
    { key: 'description', label: 'Description' },
    { key: 'created_at', label: 'Timestamp', render: (r) => (r.created_at ? new Date(r.created_at).toLocaleString() : '—') },
    { key: 'assessment_impact', label: 'Assessment Impact' },
    {
      key: 'resolution_status',
      label: 'Resolution',
      render: (r) => (
        <div style={{ display: 'flex', gap: 6, alignItems: 'center' }}>
          <SemanticBadge status={r.resolution_status === 'resolved' ? 'valid' : r.resolution_status === 'acknowledged' ? 'info' : 'warning'}>
            {r.resolution_status}
          </SemanticBadge>
          {r.resolution_status === 'open' && (
            <button type="button" className="ent-btn-ghost" onClick={() => handleResolveWarning(r, 'acknowledged')}>Ack</button>
          )}
          {r.resolution_status !== 'resolved' && (
            <button type="button" className="ent-btn-ghost" onClick={() => handleResolveWarning(r, 'resolved')}>Resolve</button>
          )}
        </div>
      ),
    },
  ];

  return (
    <div className="ent-page">
      <div className="ent-page-head">
        <div>
          <h1>Assessment Coverage Dashboard, 11-State Accounting & Warning Register</h1>
          <p>Separates all 11 execution & exclusion states across 9 architectural dimensions, discloses exact denominator rules, tracks operational warnings, and identifies reassessment candidates.</p>
        </div>
        <button type="button" className="ent-btn-primary" onClick={() => onNavigate('create_assessment')}>
          + Expand Discovery Scope
        </button>
      </div>

      {/* Explicit Denominator & Calculation Rules Disclosure (Section 18) */}
      <div className="ent-table-card" style={{ background: 'var(--bg-elevated)' }}>
        <h3 style={{ margin: '0 0 6px' }}>Denominator & Coverage Calculation Rules Disclosure</h3>
        <div style={{ fontSize: 13, fontWeight: 700, marginBottom: 6 }}>
          <code>{disclosure.formula || 'Coverage % = Completed / (Planned - Excluded - Not Applicable) × 100'}</code>
        </div>
        <ul style={{ margin: '0 0 0 18px', padding: 0, fontSize: 12.5, color: 'var(--text-secondary)' }}>
          {(disclosure.rules || []).map((rule, idx) => (
            <li key={idx}>{rule}</li>
          ))}
        </ul>
      </div>

      {reassessMsg && (
        <div className="ent-table-card" style={{ borderColor: 'var(--sem-green-bd)', background: 'var(--sem-green-bg)' }}>
          <strong>{reassessMsg}</strong>
        </div>
      )}

      {/* 9-Dimension Coverage Slice Switcher */}
      <div className="ent-pill-tabs">
        {NINE_COVERAGE_SLICES.map(([k, lbl]) => (
          <button
            key={k}
            type="button"
            className={`ent-pill-tab ${sliceKey === k ? 'ent-pill-tab-active' : ''}`}
            onClick={() => setSliceKey(k)}
          >
            {lbl} ({(covData?.slices?.[k] || []).length})
          </button>
        ))}
      </div>

      <EnterpriseDataTable
        tableId={`coverage-11state-${sliceKey}`}
        title={`11-State Coverage Accounting — ${NINE_COVERAGE_SLICES.find((x) => x[0] === sliceKey)?.[1]}`}
        subtitle="Separates Planned, Attempted, Completed, Failed, Timeout, Unsupported, Denied, Excluded, Not Assessed, Not Applicable, and Unverified counts."
        rows={sliceRows}
        columns={sliceCols}
        loading={loading && !covData}
        exportFilename={`zeno-coverage-${sliceKey}.csv`}
      />

      <EnterpriseDataTable
        tableId="enterprise-warning-register-11col"
        title="Operational Warning Register (11-Column Impact & Resolution Ledger)"
        rows={warnings}
        columns={warningCols}
        filters={[{ key: 'resolution_status', label: 'Resolution' }, { key: 'category', label: 'Category' }]}
        exportFilename="zeno-warning-register.csv"
      />

      <EnterpriseDataTable
        tableId="reassessment-candidates-queue"
        title={`Reassessment Candidates (${candidates.length})`}
        subtitle="Endpoints with failed handshakes, timeouts, unsupported raw TLS wire protocols, unverified open ports, or missing PQC group enumeration."
        rows={candidates}
        columns={[
          { key: 'endpoint', label: 'Endpoint', render: (r) => <code>{r.endpoint}</code> },
          { key: 'application', label: 'Application' },
          { key: 'reason', label: 'Gap / Reassessment Trigger', render: (r) => <SemanticBadge status="warning">{r.reason}</SemanticBadge> },
          { key: 'recommended_action', label: 'Recommended Next Step' },
          {
            key: 'action',
            label: 'Action',
            sortable: false,
            render: (r) => (
              <button type="button" className="ent-btn-primary" onClick={() => handleQueueReassess(r)}>
                Queue Reassessment
              </button>
            ),
          },
        ]}
        exportFilename="zeno-reassessment-candidates.csv"
      />
    </div>
  );
}
