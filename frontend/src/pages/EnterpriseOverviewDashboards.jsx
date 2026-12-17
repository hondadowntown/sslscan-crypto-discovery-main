import React, { useEffect, useMemo, useState } from 'react';
import { apiFetch } from '../api.js';
import {
  READINESS_TARGET,
  appCoverageBelowGate,
  formatAppCoverage,
  formatEvidenceUtc,
  scoreTone,
} from '../utils/uiHelpers.js';
import EnterpriseDataTable, { SemanticBadge } from '../components/EnterpriseDataTable.jsx';
import '../enterprise-drawer.css';
import '../stitch-dashboards.css';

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

const FALLBACK_9_DIMENSIONS = [
  { id: 'discovery_coverage', title: 'Cryptographic Discovery Coverage', suppressed: true, score: null, coverage_pct: 0, suppression_reason: 'No target assets or scopes have been discovered yet.' },
  { id: 'exposure', title: 'Shor / Classical Exposure', suppressed: true, score: null, coverage_pct: 0, suppression_reason: 'Suppressed: Zero cryptographic implementations observed.' },
  { id: 'pqc_capability_negotiation', title: 'PQC Capability & Negotiation', suppressed: true, score: null, coverage_pct: 0, suppression_reason: 'Zero PQC capability probes have completed.' },
  { id: 'hybrid_implementation', title: 'Hybrid PQC Implementation', suppressed: true, score: null, coverage_pct: 0, suppression_reason: 'No hybrid key exchange mechanisms observed yet.' },
  { id: 'crypto_agility', title: 'Crypto-Agility Readiness', suppressed: true, score: null, coverage_pct: 0, suppression_reason: 'No confirmed TLS/SSH services evaluated for agility yet.' },
  { id: 'vendor_readiness', title: 'Vendor PQC Readiness', suppressed: true, score: null, coverage_pct: 0, suppression_reason: 'Vendor PQC attestations have not been uploaded yet.' },
  { id: 'hndl_risk', title: 'HNDL Exposure Window', suppressed: true, score: null, coverage_pct: 0, suppression_reason: 'Confidentiality lifetime (X) context has not been supplied yet.' },
  { id: 'migration_execution', title: 'Migration Execution', suppressed: true, score: null, coverage_pct: 0, suppression_reason: 'No risk register or migration roadmap items tracked yet.' },
  { id: 'governance_compliance', title: 'Governance & Baseline Policy', suppressed: true, score: null, coverage_pct: 0, suppression_reason: 'No cryptographic evidence evaluated against baseline rules yet.' },
];

const DIM_ROUTES = {
  discovery_coverage: ['assessment_coverage', 'Inspect →'],
  exposure: ['quantum_vulnerabilities', 'Inspect →'],
  pqc_capability_negotiation: ['pqc_discovery', 'Inspect →'],
  hybrid_implementation: ['pqc_discovery', 'Inspect →'],
  crypto_agility: ['architecture', 'Inspect →'],
  vendor_readiness: ['cbom', 'Open CBOM Library →'],
  hndl_risk: ['hndl_assessment', 'Set Priorities →'],
  migration_execution: ['migration_roadmap', 'Open Roadmap →'],
  governance_compliance: ['compliance', 'Target Requirements →'],
};

export function QuantumReadinessDashboardView({
  enterpriseData,
  workers = [],
  scans = [],
  loading,
  onNavigate,
  mode = 'dashboard',
}) {
  const [searchQ, setSearchQ] = useState('');
  const [statusFilter, setStatusFilter] = useState('all');
  const [critFilter, setCritFilter] = useState('all');
  const [showAllCols, setShowAllCols] = useState(true);

  const k = enterpriseData?.kpis || {};
  const readiness = enterpriseData?.readiness || {};
  const rawDims = Array.isArray(readiness.dimensions) && readiness.dimensions.length > 0 ? readiness.dimensions : FALLBACK_9_DIMENSIONS;
  const appComp = Array.isArray(readiness.application_comparison) ? readiness.application_comparison : [];
  const historyTrends = Array.isArray(readiness.historical_trends) ? readiness.historical_trends : [];
  const meth = enterpriseData?.methodology || {};
  const assets = Array.isArray(enterpriseData?.assets) ? enterpriseData.assets : [];
  const implementations = Array.isArray(enterpriseData?.crypto_register?.implementations)
    ? enterpriseData.crypto_register.implementations
    : [];
  const pqcFunnel = enterpriseData?.pqc_discovery?.funnel || {};

  const minCovGate = meth.config?.minimum_evidence_gates?.min_discovery_coverage_pct ?? 50;

  // Fleet & Sync
  const onlineWorkersList = (workers || []).filter((w) =>
    typeof w.connected === 'boolean' ? w.connected : String(w.status || '').toLowerCase() === 'online'
  );
  const offlineWorkersList = (workers || []).filter(
    (w) => !(typeof w.connected === 'boolean' ? w.connected : String(w.status || '').toLowerCase() === 'online')
  );
  const latestCompletedScan = (scans || []).find(
    (s) => s.completed_at || String(s.status || '').toLowerCase().includes('completed')
  );
  // Age of the evidence = latest completed scan, never the server's "now".
  const lastSyncUtc = formatEvidenceUtc(meth.last_evidence_at || latestCompletedScan?.completed_at) || 'No completed scan yet';

  // Composite Readiness Index & Gates
  const totalGates = rawDims.length || 9;
  const metGates = rawDims.filter((d) => !d.suppressed && d.score !== null).length;
  const suppressedDims = rawDims.filter((d) => d.suppressed);
  const overallSuppressed = Boolean(readiness.overall_suppressed) || readiness.overall_score == null;
  const compositeScore = !overallSuppressed ? readiness.overall_score : null;
  const compositeTone = scoreTone(compositeScore);

  // Service-level effective coverage, identical to the Assessment Coverage dashboard.
  const discoveredEndpoints = k.discovered_assets?.value ?? assets.length;
  const assessedEndpoints = k.assessed_assets?.value ?? assets.filter((a) => a.is_assessed).length;
  const effCov = k.effective_crypto_coverage_pct || null;
  const coveragePct = effCov?.value ?? 0;
  const coverageNumerator = effCov?.numerator ?? 0;
  const coverageDenominator = effCov?.denominator ?? 0;
  const minGatePassed = coverageDenominator > 0 && coveragePct >= minCovGate;

  const pqcProbePct = readiness.pqc_probe_completion_pct ?? 0;
  const pqcCapableCount = k.pqc_capable_services?.value ?? 0;

  // Dimension Classification Counts
  const dimBuckets = useMemo(() => {
    let verified = 0;
    let hybrid = 0;
    let exposed = 0;
    let suppressed = 0;
    for (const d of rawDims) {
      if (d.suppressed || d.score == null) suppressed += 1;
      else if (d.score >= 75) verified += 1;
      else if (d.score >= 45) hybrid += 1;
      else exposed += 1;
    }
    return { verified, hybrid, exposed, suppressed };
  }, [rawDims]);

  // Enrich Application Comparison Rows from Live DB
  const enrichedApps = useMemo(() => {
    return appComp.map((app) => {
      const appAssets = assets.filter((a) => a.application === app.application);
      const primaryAsset = appAssets[0];
      const endpointLabel = primaryAsset
        ? `${primaryAsset.host}${primaryAsset.port ? `:${primaryAsset.port}` : ''}`
        : `${app.asset_count} scoped target(s)`;

      const appImpls = implementations.filter((i) => i.application === app.application);
      const shorImpls = appImpls.filter((i) => String(i.quantum_classification || '').includes('Shor'));
      const hybridImpls = appImpls.filter(
        (i) => i.family === 'Hybrid PQC KEM' || ['ML-KEM', 'ML-DSA', 'SLH-DSA'].includes(i.family)
      );

      // Summarize Shor algorithm string
      let shorSummary = 'Pending Probe';
      if (app.readiness_state === 'Unknown (0 Live Hosts)') {
        shorSummary = '0 Live Hosts';
      } else if (app.assessed_count > 0) {
        if ((app.implementation_count ?? appImpls.length) === 0) {
          shorSummary = 'No TLS/SSH Observed';
        } else if (shorImpls.length === 0) {
          shorSummary = '0 RSA/ECDSA';
        } else {
          const topShorAlg = shorImpls[0].algorithm || 'RSA/ECDHE';
          shorSummary = `${topShorAlg} (${shorImpls.length})`;
        }
      }

      // Summarize PQC / TLS string
      let pqcSummary = 'Unverified';
      if (app.readiness_state === 'Unknown (0 Live Hosts)') {
        pqcSummary = 'Subnet Empty';
      } else if (hybridImpls.length > 0) {
        pqcSummary = hybridImpls[0].named_group && hybridImpls[0].named_group !== '—'
          ? hybridImpls[0].named_group
          : hybridImpls[0].algorithm;
      } else if (app.assessed_count > 0 && (app.implementation_count ?? appImpls.length) === 0) {
        pqcSummary = 'Plaintext / Non-TLS';
      } else if (app.assessed_count > 0) {
        const topProto = appImpls.find((i) => i.protocol_version)?.protocol_version || 'Classical TLS';
        pqcSummary = `Classic ${topProto}`;
      }

      // Bucket status & score
      let statusKey = 'unmet';
      let statusLabel = 'Gate Unmet';
      let pillClass = 'zd-pill-neutral';
      let appScore = null;

      if (app.readiness_state === 'Unknown (0 Live Hosts)') {
        statusKey = 'unmet';
        statusLabel = '0 Live Hosts';
        pillClass = 'zd-pill-neutral';
      } else if (app.assessed_count === 0 || appCoverageBelowGate(app, minCovGate)) {
        statusKey = 'unmet';
        statusLabel = 'Gate Unmet';
        pillClass = 'zd-pill-neutral';
      } else if ((app.implementation_count ?? appImpls.length) === 0 || String(app.readiness_state || '').startsWith('Unknown')) {
        statusKey = 'unmet';
        statusLabel = 'No Crypto Observed';
        pillClass = 'zd-pill-neutral';
      } else if (app.readiness_state === 'Verified Hybrid/PQC') {
        statusKey = 'verified';
        statusLabel = 'PQC Verified';
        pillClass = 'zd-pill-success';
        appScore = Math.min(100, Math.round(75 + (app.coverage_pct || 0) * 0.25));
      } else if (String(app.readiness_state || '').includes('Transitioning') || (app.pqc_hybrid_count || 0) > 0) {
        statusKey = 'hybrid';
        statusLabel = 'Hybrid / Partial';
        pillClass = 'zd-pill-warning';
        appScore = app.implementation_count > 0
          ? Math.max(0, Math.round(100 - (app.vulnerable_count / app.implementation_count) * 100))
          : 50;
      } else {
        statusKey = 'exposed';
        statusLabel = 'Shor Exposed';
        pillClass = 'zd-pill-error';
        appScore = app.implementation_count > 0
          ? Math.max(0, Math.round(100 - (app.vulnerable_count / app.implementation_count) * 100))
          : 0;
      }

      const rawCrit = String(app.criticality || 'Unknown');
      const critLow = rawCrit.toLowerCase();
      const critKey = critLow === 'critical' ? 'tier1' : critLow === 'high' ? 'tier2' : 'tier3';
      const critDisplay =
        critLow === 'critical'
          ? 'Tier-1 Critical'
          : critLow === 'high'
            ? 'Tier-2 High'
            : rawCrit === 'Unknown'
              ? 'Unclassified'
              : `Tier-3 ${rawCrit}`;

      return {
        ...app,
        endpointLabel,
        shorSummary,
        shorCount: shorImpls.length,
        pqcSummary,
        statusKey,
        statusLabel,
        pillClass,
        appScore,
        critKey,
        critDisplay,
      };
    });
  }, [appComp, assets, implementations, minCovGate]);

  const filteredApps = useMemo(() => {
    const q = searchQ.trim().toLowerCase();
    return enrichedApps.filter((row) => {
      if (statusFilter !== 'all' && row.statusKey !== statusFilter) return false;
      if (critFilter !== 'all' && row.critKey !== critFilter) return false;
      if (q) {
        const hay = `${row.application} ${row.endpointLabel} ${row.critDisplay} ${row.shorSummary} ${row.pqcSummary} ${row.statusLabel}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [enrichedApps, searchQ, statusFilter, critFilter]);

  if (loading && !enterpriseData) {
    return (
      <div className="z-dash">
        <div className="zd-card-lg" style={{ textAlign: 'center', padding: 36 }}>
          <p className="zd-subtitle">Loading quantum readiness dimensions…</p>
        </div>
      </div>
    );
  }

  return (
    <div className="z-dash">
      {/* Page Title & Methodology Controls */}
      <section className="zd-top-row">
        <div className="zd-title-wrap">
          <h1 className="zd-h1">
            {mode === 'assessment' ? 'Quantum Readiness Methodology & Dimension Assessment' : 'Quantum Readiness Dashboard'}
          </h1>
          <p className="zd-subtitle">
            Methodology <span className="zd-mono" style={{ color: 'var(--zd-on-surface)' }}>{meth.version || 'Zeno-QRM-v2.0'}</span> •
            Authoritative Ruleset <span className="zd-mono" style={{ color: 'var(--zd-on-surface)' }}>v{meth.ruleset_version || '2.0.0'}</span> •
            Separates 9 readiness dimensions and suppresses composite scores when minimum evidence gates are unmet.
          </p>
        </div>

        <div className="zd-actions">
          <button type="button" className="zd-btn-secondary" onClick={() => onNavigate?.('hndl_assessment')}>
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
              <line x1="4" y1="21" x2="4" y2="14" /><line x1="4" y1="10" x2="4" y2="3" />
              <line x1="12" y1="21" x2="12" y2="12" /><line x1="12" y1="8" x2="12" y2="3" />
              <line x1="20" y1="21" x2="20" y2="16" /><line x1="20" y1="12" x2="20" y2="3" />
              <line x1="1" y1="14" x2="7" y2="14" /><line x1="9" y1="8" x2="15" y2="8" /><line x1="17" y1="16" x2="23" y2="16" />
            </svg>
            <span>Set Business Priorities (HNDL)</span>
          </button>

          <button type="button" className="zd-btn-primary" onClick={() => onNavigate?.('pqc_discovery')}>
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
              <path d="M9 11l3 3L22 4" />
              <path d="M21 12v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11" />
            </svg>
            <span>Inspect PQC Evidence</span>
          </button>
        </div>
      </section>

      {/* Composite Evidence-Backed Readiness Index & Admin Gate Summary */}
      <section className="zd-split-12">
        {/* Left 7: Composite Score Card */}
        <article className="zd-card-lg zd-col-7">
          <header className="zd-card-head">
            <div>
              <p className="zd-kicker">Composite Evidence-Backed Readiness Index</p>
              <div className="zd-kpi-val-row" style={{ marginTop: 6 }}>
                <p className="zd-display-val">
                  {compositeScore != null ? compositeScore : '—'}
                  <span className="zd-display-unit">/100</span>
                </p>
                <span className={`zd-pill ${compositeTone.pill}`}>{compositeTone.label}</span>
              </div>
            </div>

            <span className={`zd-pill ${metGates === totalGates ? 'zd-pill-success' : 'zd-pill-warning'}`}>
              <span
                style={{
                  width: 6,
                  height: 6,
                  borderRadius: '50%',
                  background: metGates === totalGates ? 'var(--zd-success)' : 'var(--zd-warning)',
                }}
              />
              <span>{metGates}/{totalGates} Evidence Gates Met</span>
            </span>
          </header>

          {/* Progress Bar vs Policy Target */}
          <div>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', fontSize: 12, color: 'var(--zd-on-surface-variant)', marginBottom: 6 }}>
              <span>Current Verified Index</span>
              <span className="zd-mono">Policy Target: {READINESS_TARGET}/100</span>
            </div>
            <div className="zd-progress-track-lg">
              <div
                style={{
                  width: `${compositeScore != null ? Math.min(100, Math.max(0, compositeScore)) : 0}%`,
                  height: '100%',
                  borderRadius: 9999,
                  background: 'var(--zd-primary)',
                }}
              />
            </div>
          </div>

          {/* Key Telemetry Strip */}
          <div className="zd-3col-strip">
            <div>
              <p className="zd-kpi-foot">Effective Crypto Coverage</p>
              <p className="zd-h2 zd-tabular">{coveragePct}%</p>
              <p className="zd-mono" style={{ color: 'var(--zd-on-surface-variant)', marginTop: 2 }}>
                {coverageNumerator} / {coverageDenominator} services • {assessedEndpoints}/{discoveredEndpoints} assets
              </p>
            </div>
            <div>
              <p className="zd-kpi-foot">PQC Capability Probes</p>
              <p className="zd-h2 zd-tabular">{pqcProbePct}%</p>
              <p className="zd-mono" style={{ color: 'var(--zd-on-surface-variant)', marginTop: 2 }}>
                {pqcFunnel.completed ?? 0}/{pqcFunnel.requested ?? 0} checks • {pqcCapableCount} Hybrid Active
              </p>
            </div>
            <div>
              <p className="zd-kpi-foot">Score Suppression</p>
              <p className={`zd-h2 zd-tabular ${suppressedDims.length > 0 ? 'zd-tone-warning' : ''}`}>
                {suppressedDims.length} {suppressedDims.length === 1 ? 'Gate' : 'Gates'} Unmet
              </p>
              <p className="zd-mono" style={{ color: 'var(--zd-on-surface-variant)', marginTop: 2 }}>
                {suppressedDims.length > 0
                  ? suppressedDims.slice(0, 2).map((d) => d.title.split(' ')[0]).join(' & ')
                  : 'All 9 gates active'}
              </p>
            </div>
          </div>
        </article>

        {/* Right 5: Admin Evidence Gate & Fleet Health Card */}
        <article className="zd-card-lg zd-col-5">
          <header className="zd-card-head" style={{ alignItems: 'center' }}>
            <div>
              <p className="zd-kicker">Admin Gate &amp; Fleet Controls</p>
              <h2 className="zd-h2" style={{ fontSize: 16 }}>Evidence Gate Enforcement</h2>
            </div>
            <span className="zd-mono zd-chip-box">Strict Mode</span>
          </header>

          <dl className="zd-dl">
            <div className="zd-dl-row">
              <dt className="zd-dl-dt">Minimum Discovery Gate (≥{minCovGate}%)</dt>
              <dd className="zd-mono" style={{ color: minGatePassed ? 'var(--zd-success)' : 'var(--zd-warning)' }}>
                {minGatePassed ? `Passed (${coveragePct}%)` : `Unmet (${coveragePct}%)`}
              </dd>
            </div>
            <div className="zd-dl-row">
              <dt className="zd-dl-dt">Scanner Fleet Telemetry</dt>
              <dd className="zd-mono" style={{ color: 'var(--zd-on-surface)' }}>
                {onlineWorkersList.length} Online • {offlineWorkersList.length} Offline
              </dd>
            </div>
            <div className="zd-dl-row">
              <dt className="zd-dl-dt">Latest Evidence (Scan Completed)</dt>
              <dd className="zd-mono" style={{ color: 'var(--zd-on-surface)' }}>{lastSyncUtc}</dd>
            </div>
          </dl>

          <footer style={{ paddingTop: 12, borderTop: '1px solid var(--zd-outline-variant)', display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, flexWrap: 'wrap' }}>
            <span className="zd-kpi-foot">
              {offlineWorkersList.length > 0 ? (
                <>Offline node: <span className="zd-mono" style={{ color: 'var(--zd-on-surface)' }}>{offlineWorkersList[0].id}</span></>
              ) : onlineWorkersList.length > 0 ? (
                <>Active node: <span className="zd-mono" style={{ color: 'var(--zd-on-surface)' }}>{onlineWorkersList[0].id}</span></>
              ) : (
                'No scanner worker enrolled'
              )}
            </span>
            <button type="button" className="zd-link-btn" onClick={() => onNavigate?.('scan_jobs')}>
              Run Scan / Scopes
            </button>
          </footer>
        </article>
      </section>

      {/* 9 Separated Quantum Readiness & Governance Dimensions */}
      <section style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
        <div className="zd-card-head" style={{ alignItems: 'center' }}>
          <div>
            <h2 className="zd-h2">9 Separated Quantum Readiness &amp; Governance Dimensions</h2>
            <p className="zd-kpi-foot" style={{ marginTop: 2 }}>
              Each dimension is scored independently against authoritative evidence gates.
            </p>
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
            <span className="zd-pill zd-pill-success">{dimBuckets.verified} Verified</span>
            <span className="zd-pill zd-pill-warning">{dimBuckets.hybrid} Moderate</span>
            <span className="zd-pill zd-pill-error">{dimBuckets.exposed} Exposed</span>
            <span className="zd-pill zd-pill-neutral">{dimBuckets.suppressed} Suppressed</span>
          </div>
        </div>

        <div className="zd-dim-grid">
          {rawDims.map((d, idx) => {
            const isSup = Boolean(d.suppressed) || d.score == null;
            const sc = Number(d.score ?? 0);
            const barColor = isSup
              ? 'var(--zd-outline)'
              : sc >= 75
                ? 'var(--zd-success)'
                : sc >= 45
                  ? 'var(--zd-warning)'
                  : 'var(--zd-error)';
            const statusText = isSup
              ? 'Evidence Gate Unmet'
              : sc >= 75
                ? 'Gate Verified'
                : sc >= 45
                  ? 'Moderate Posture'
                  : 'Action Required';
            const barPct = isSup ? Math.min(100, Number(d.evidence_completeness_pct || d.coverage_pct || 0)) : Math.min(100, Math.max(0, sc));
            const [targetView, ctaLabel] = DIM_ROUTES[d.id] || ['crypto_register', 'Inspect →'];

            return (
              <button
                key={d.id}
                type="button"
                className="zd-dim-card"
                onClick={() => onNavigate?.(targetView)}
              >
                <div style={{ display: 'flex', alignItems: 'flex-start', justifyContent: 'space-between', gap: 8, width: '100%' }}>
                  <h3 style={{ fontSize: 15, lineHeight: '20px', fontWeight: 700, color: 'var(--zd-on-surface)' }}>
                    {idx + 1}. {d.title}
                  </h3>
                  <span className="zd-mono" style={{ color: barColor, flexShrink: 0 }}>
                    {isSup ? 'Suppressed' : `${sc}/100`}
                  </span>
                </div>

                <p className="zd-kpi-foot" style={{ lineHeight: '17px' }}>
                  {isSup ? (d.suppression_reason || d.summary) : d.summary}
                </p>

                <div style={{ width: '100%', display: 'flex', flexDirection: 'column', gap: 6 }}>
                  <div className="zd-progress-track">
                    <div style={{ width: `${barPct}%`, height: '100%', borderRadius: 9999, background: barColor }} />
                  </div>
                  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', width: '100%' }}>
                    <span style={{ fontSize: 11, fontWeight: 600, color: barColor }}>{statusText}</span>
                    <span style={{ fontSize: 11, fontWeight: 600, color: 'var(--zd-primary)' }}>{ctaLabel}</span>
                  </div>
                </div>
              </button>
            );
          })}
        </div>
      </section>

      {/* Application Quantum Readiness Comparison Table */}
      <section className="zd-table-panel">
        <div style={{ padding: '20px 22px', borderBottom: '1px solid var(--zd-outline-variant)' }}>
          <div className="zd-card-head">
            <div>
              <h2 className="zd-h2">Application Quantum Readiness Comparison</h2>
              <p className="zd-kpi-foot" style={{ marginTop: 4 }}>
                Compares discovery coverage, Shor/classical exposure, and verified PQC/hybrid adoption across registered applications.
              </p>
            </div>
            <span className="zd-mono zd-chip-box">
              {filteredApps.length} {filteredApps.length === 1 ? 'record' : 'records'}
            </span>
          </div>

          <div className="zd-filter-bar">
            <div className="zd-filter-group">
              <input
                type="search"
                className="zd-input"
                placeholder="Search records, endpoints, algo..."
                aria-label="Search application readiness records"
                value={searchQ}
                onChange={(e) => setSearchQ(e.target.value)}
              />
              <select
                className="zd-select"
                aria-label="Filter by Readiness Status"
                value={statusFilter}
                onChange={(e) => setStatusFilter(e.target.value)}
              >
                <option value="all">Readiness Status: All</option>
                <option value="verified">PQC Verified</option>
                <option value="hybrid">Hybrid / Partial</option>
                <option value="exposed">Shor Exposed</option>
                <option value="unmet">Gate Unmet</option>
              </select>
              <select
                className="zd-select"
                aria-label="Filter by Criticality"
                value={critFilter}
                onChange={(e) => setCritFilter(e.target.value)}
              >
                <option value="all">Criticality: All</option>
                <option value="tier1">Tier-1 Critical</option>
                <option value="tier2">Tier-2 High</option>
                <option value="tier3">Tier-3 Standard / Unclassified</option>
              </select>
            </div>

            <button
              type="button"
              className="zd-btn-secondary"
              style={{ padding: '6px 12px', fontSize: 12.5 }}
              onClick={() => setShowAllCols((v) => !v)}
            >
              <span>Columns ({showAllCols ? '7/7' : '5/7'})</span>
            </button>
          </div>
        </div>

        <div className="zd-table-scroll">
          <table className="zd-table">
            <thead>
              <tr>
                <th scope="col">Application &amp; Endpoint</th>
                {showAllCols && <th scope="col">Criticality</th>}
                <th scope="col">Discovery</th>
                <th scope="col">Shor Exposure</th>
                {showAllCols && <th scope="col">Verified PQC / Hybrid</th>}
                <th scope="col" style={{ color: 'var(--zd-primary)' }}>Readiness Index</th>
                <th scope="col" style={{ textAlign: 'right' }}>Action</th>
              </tr>
            </thead>
            <tbody>
              {filteredApps.length === 0 ? (
                <tr>
                  <td colSpan={showAllCols ? 7 : 5} style={{ textAlign: 'center', padding: '24px 16px', color: 'var(--zd-on-surface-variant)' }}>
                    {enrichedApps.length === 0
                      ? 'No registered applications found in database yet. Save an Engagement Scope to populate application readiness.'
                      : 'No applications match the active search or filter criteria.'}
                  </td>
                </tr>
              ) : (
                filteredApps.map((row) => (
                  <tr key={row.application}>
                    <td>
                      <p style={{ fontWeight: 600, fontSize: 13 }}>{row.application}</p>
                      <p className="zd-mono" style={{ color: 'var(--zd-on-surface-variant)', marginTop: 2 }}>{row.endpointLabel}</p>
                    </td>
                    {showAllCols && (
                      <td style={{ fontSize: 12, fontWeight: 600 }}>{row.critDisplay}</td>
                    )}
                    <td>
                      <span
                        className="zd-mono"
                        title={`${row.crypto_services_verified ?? 0}/${row.crypto_services_total ?? 0} crypto services verified • ${row.assessed_count}/${row.asset_count} assets scanned`}
                        style={{ color: appCoverageBelowGate(row, minCovGate) ? 'var(--zd-error)' : 'var(--zd-on-surface)' }}
                      >
                        {formatAppCoverage(row)}
                      </span>
                    </td>
                    <td>
                      <span
                        className="zd-mono"
                        style={{
                          color:
                            row.statusKey === 'unmet'
                              ? 'var(--zd-on-surface-variant)'
                              : row.shorCount === 0
                                ? 'var(--zd-success)'
                                : row.statusKey === 'exposed'
                                  ? 'var(--zd-error)'
                                  : 'var(--zd-warning)',
                        }}
                      >
                        {row.shorSummary}
                      </span>
                    </td>
                    {showAllCols && (
                      <td>
                        <span className="zd-mono" style={{ color: row.pqc_hybrid_count > 0 ? 'var(--zd-on-surface)' : 'var(--zd-on-surface-variant)' }}>
                          {row.pqcSummary}
                        </span>
                      </td>
                    )}
                    <td>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                        <span
                          className="zd-mono"
                          style={{
                            color:
                              row.appScore == null
                                ? 'var(--zd-on-surface-variant)'
                                : row.statusKey === 'exposed'
                                  ? 'var(--zd-error)'
                                  : 'var(--zd-on-surface)',
                          }}
                        >
                          {row.appScore != null ? `${row.appScore}/100` : 'Suppressed'}
                        </span>
                        <span className={`zd-pill ${row.pillClass}`}>{row.statusLabel}</span>
                      </div>
                    </td>
                    <td style={{ textAlign: 'right' }}>
                      <button
                        type="button"
                        className="zd-link-btn"
                        onClick={() =>
                          onNavigate?.(
                            row.statusKey === 'exposed'
                              ? 'migration_roadmap'
                              : row.statusKey === 'hybrid'
                                ? 'pqc_discovery'
                                : row.statusLabel === '0 Live Hosts'
                                  ? 'create_assessment'
                                  : row.statusLabel === 'No Crypto Observed'
                                    ? 'infrastructure_inventory'
                                    : 'scan_jobs'
                          )
                        }
                      >
                        {row.statusKey === 'exposed'
                          ? 'Remediate'
                          : row.statusKey === 'hybrid'
                            ? 'Inspect PQC'
                            : row.statusLabel === '0 Live Hosts'
                              ? 'Edit Scope'
                              : row.statusLabel === 'No Crypto Observed'
                                ? 'Inspect'
                                : 'Run Probe'}
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>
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

const COVERAGE_REFRESH_MS = 30000;

export function AssessmentCoverageDashboardView({ enterpriseData, loading, onNavigate }) {
  const [covData, setCovData] = useState(null);
  const [sliceKey, setSliceKey] = useState('app');
  const [reassessMsg, setReassessMsg] = useState('');
  const [queueBusy, setQueueBusy] = useState(false);

  // Accounting filters & column mode
  const [accSearch, setAccSearch] = useState('');
  const [expandAll14, setExpandAll14] = useState(false);

  // Warning filters & column mode
  const [warnSearch, setWarnSearch] = useState('');
  const [warnResFilter, setWarnResFilter] = useState('all');
  const [warnCatFilter, setWarnCatFilter] = useState('all');
  const [expandWarn11, setExpandWarn11] = useState(false);

  const loadCoverage = () => {
    apiFetch('/api/enterprise/coverage').then(setCovData).catch(() => {});
  };

  // Keep coverage in step with the other Overview dashboards; skip while the tab is hidden.
  useEffect(() => {
    loadCoverage();
    const timer = setInterval(() => {
      if (document.visibilityState === 'visible') loadCoverage();
    }, COVERAGE_REFRESH_MS);
    return () => clearInterval(timer);
  }, []);

  const handleResolveWarning = async (w, nextStatus) => {
    try {
      await apiFetch(`/api/enterprise/warnings/${encodeURIComponent(w.id)}`, {
        method: 'PATCH',
        body: JSON.stringify({ ...w, resolution_status: nextStatus }),
      });
      loadCoverage();
    } catch (err) {
      setReassessMsg(`Failed to update warning ${w.id}: ${err.message}`);
    }
  };

  const handleQueueReassess = async (cand) => {
    try {
      const res = await apiFetch('/api/enterprise/reassess', {
        method: 'POST',
        body: JSON.stringify({ host: cand.host, port: cand.port, application: cand.application }),
      });
      setReassessMsg(`Queued reassessment job ${res.scan_id} for ${cand.endpoint}.`);
      loadCoverage();
    } catch (err) {
      setReassessMsg(`Failed to queue reassessment for ${cand.endpoint}: ${err.message}`);
    }
  };

  const handleQueueAllCandidates = async () => {
    if (!candidates.length || queueBusy) return;
    setQueueBusy(true);
    try {
      let queued = 0;
      for (const cand of candidates) {
        await apiFetch('/api/enterprise/reassess', {
          method: 'POST',
          body: JSON.stringify({ host: cand.host, port: cand.port, application: cand.application }),
        });
        queued += 1;
      }
      setReassessMsg(`Queued ${queued} reassessment job(s) across open coverage gaps.`);
    } catch (err) {
      setReassessMsg(`Partial queue error: ${err.message}`);
    } finally {
      setQueueBusy(false);
      loadCoverage();
    }
  };

  const sliceRows = covData?.slices?.[sliceKey] || [];
  const warnings = covData?.warning_register || [];
  const candidates = covData?.reassessment_candidates || [];
  const disclosure = covData?.denominator_disclosure || {};

  // Aggregate overall 11-state totals from the Service slice (or Asset slice if no services yet)
  const totals11 = useMemo(() => {
    const baseRows =
      (covData?.slices?.service && covData.slices.service.length > 0)
        ? covData.slices.service
        : (covData?.slices?.asset || []);

    const sum = (field) => baseRows.reduce((acc, r) => acc + Number(r[field] || 0), 0);
    const planned = sum('planned');
    const attempted = sum('attempted');
    const completed = sum('completed');
    const failed = sum('failed');
    const timeout = sum('timeout');
    const unsupported = sum('unsupported');
    const denied = sum('denied');
    const excluded = sum('excluded');
    const notAssessed = sum('not_assessed');
    const notApplicable = sum('not_applicable');
    const unverified = sum('unverified');

    const effectiveDenom = Math.max(0, planned - excluded - notApplicable);
    const effectivePct = effectiveDenom > 0 ? +((completed / effectiveDenom) * 100).toFixed(1) : 0;
    const rawPct = planned > 0 ? +((completed / planned) * 100).toFixed(1) : 0;

    const failedBucket = failed + timeout;
    const deniedUnverBucket = denied + unsupported + unverified + notAssessed;
    const exclNaBucket = excluded + notApplicable;

    const barPct = (n) => (planned > 0 ? +((n / planned) * 100).toFixed(1) : 0);

    return {
      planned,
      attempted,
      completed,
      failed,
      timeout,
      unsupported,
      denied,
      excluded,
      notAssessed,
      notApplicable,
      unverified,
      effectiveDenom,
      effectivePct,
      rawPct,
      failedBucket,
      deniedUnverBucket,
      exclNaBucket,
      completedBarPct: barPct(completed),
      failedBarPct: barPct(failedBucket),
      warnBarPct: barPct(deniedUnverBucket),
      exclBarPct: barPct(exclNaBucket),
    };
  }, [covData]);

  const currentSliceTitle = NINE_COVERAGE_SLICES.find((x) => x[0] === sliceKey)?.[1] || 'By Application';
  const currentSliceColHeader = currentSliceTitle.replace(/^By\s+/i, '');

  const filteredSliceRows = useMemo(() => {
    const q = accSearch.trim().toLowerCase();
    if (!q) return sliceRows;
    return sliceRows.filter((r) => `${r.label} ${r.key || ''}`.toLowerCase().includes(q));
  }, [sliceRows, accSearch]);

  const warningCategories = useMemo(
    () => Array.from(new Set(warnings.map((w) => w.category).filter(Boolean))).sort(),
    [warnings]
  );

  const filteredWarnings = useMemo(() => {
    const q = warnSearch.trim().toLowerCase();
    return warnings.filter((w) => {
      if (warnResFilter !== 'all' && String(w.resolution_status || '').toLowerCase() !== warnResFilter) return false;
      if (warnCatFilter !== 'all' && w.category !== warnCatFilter) return false;
      if (q) {
        const hay = `${w.id} ${w.scan_id || ''} ${w.endpoint || ''} ${w.asset_id || ''} ${w.category || ''} ${w.description || ''} ${w.assessment_impact || ''}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [warnings, warnSearch, warnResFilter, warnCatFilter]);

  if (loading && !covData && !enterpriseData) {
    return (
      <div className="z-dash">
        <div className="zd-card-lg" style={{ textAlign: 'center', padding: 36 }}>
          <p className="zd-subtitle">Loading 11-state coverage accounting &amp; warning register…</p>
        </div>
      </div>
    );
  }

  return (
    <div className="z-dash">
      {/* Page Title & Action */}
      <section className="zd-top-row">
        <div className="zd-title-wrap">
          <h1 className="zd-h1">
            Assessment Coverage Dashboard, 11-State Accounting &amp; Warning Register
          </h1>
          <p className="zd-subtitle">
            Separates all 11 execution &amp; exclusion states across 9 architectural dimensions, discloses exact denominator rules, tracks operational warnings, and identifies reassessment candidates.
          </p>
        </div>

        <div className="zd-actions">
          <button type="button" className="zd-btn-primary" onClick={() => onNavigate?.('create_assessment')}>
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
              <line x1="12" y1="5" x2="12" y2="19" />
              <line x1="5" y1="12" x2="19" y2="12" />
            </svg>
            <span>Expand Discovery Scope</span>
          </button>
        </div>
      </section>

      {reassessMsg && (
        <div className="zd-card" style={{ padding: '12px 16px', flexDirection: 'row', alignItems: 'center', justifyContent: 'space-between', borderColor: 'var(--zd-success)' }}>
          <strong style={{ fontSize: 13 }}>{reassessMsg}</strong>
          <button type="button" className="zd-link-btn" onClick={() => setReassessMsg('')}>Dismiss</button>
        </div>
      )}

      {/* Effective Coverage Summary & Denominator Rules Disclosure */}
      <section className="zd-split-12">
        {/* Left 7: Effective Coverage Summary Card */}
        <article className="zd-card-lg zd-col-7">
          <header className="zd-card-head">
            <div>
              <p className="zd-kicker">Effective Service Crypto Coverage</p>
              <div className="zd-kpi-val-row" style={{ marginTop: 6 }}>
                <p className="zd-display-val">
                  {totals11.effectivePct}
                  <span className="zd-display-unit">%</span>
                </p>
                <span className={`zd-pill ${totals11.effectiveDenom > 0 ? 'zd-pill-success' : 'zd-pill-neutral'}`}>
                  {totals11.completed} / {totals11.effectiveDenom} Crypto Services
                </span>
                {enterpriseData?.kpis?.discovered_assets && (
                  <span className="zd-pill zd-pill-secondary">
                    Assets scanned: {enterpriseData.kpis.assessed_assets?.value ?? 0}/{enterpriseData.kpis.discovered_assets?.value ?? 0} ({enterpriseData.kpis.discovery_coverage_pct?.value ?? 0}%)
                  </span>
                )}
              </div>
            </div>

            <span className={`zd-pill ${candidates.length > 0 ? 'zd-pill-warning' : 'zd-pill-success'}`}>
              <span
                style={{
                  width: 6,
                  height: 6,
                  borderRadius: '50%',
                  background: candidates.length > 0 ? 'var(--zd-warning)' : 'var(--zd-success)',
                }}
              />
              <span>{candidates.length} Reassessment {candidates.length === 1 ? 'Candidate' : 'Candidates'}</span>
            </span>
          </header>

          {/* 11-State Execution Breakdown Bar */}
          <div>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', fontSize: 12, color: 'var(--zd-on-surface-variant)', marginBottom: 6 }}>
              <span>11-State Execution Distribution ({totals11.planned} Planned)</span>
              <span className="zd-mono">{totals11.rawPct}% Raw • {totals11.effectivePct}% Effective</span>
            </div>
            <div className="zd-stack-bar" style={{ height: 10 }}>
              {totals11.completedBarPct > 0 && (
                <div style={{ width: `${totals11.completedBarPct}%`, background: 'var(--zd-success)' }} title={`Completed: ${totals11.completed}`} />
              )}
              {totals11.failedBarPct > 0 && (
                <div style={{ width: `${totals11.failedBarPct}%`, background: 'var(--zd-error)' }} title={`Failed / Timeout: ${totals11.failedBucket}`} />
              )}
              {totals11.warnBarPct > 0 && (
                <div style={{ width: `${totals11.warnBarPct}%`, background: 'var(--zd-warning)' }} title={`Unsupported / Denied / Unverified / Not Assessed: ${totals11.deniedUnverBucket}`} />
              )}
              {totals11.exclBarPct > 0 && (
                <div style={{ width: `${totals11.exclBarPct}%`, background: 'var(--zd-outline)' }} title={`Excluded / Not Applicable: ${totals11.exclNaBucket}`} />
              )}
            </div>
          </div>

          {/* Execution & Exclusion Totals */}
          <div className="zd-4col-strip">
            <div>
              <p className="zd-kpi-foot">Completed</p>
              <p className="zd-h2 zd-tabular zd-tone-success">{totals11.completed}</p>
            </div>
            <div>
              <p className="zd-kpi-foot">Failed / Timeout</p>
              <p className={`zd-h2 zd-tabular ${totals11.failedBucket > 0 ? 'zd-tone-error' : ''}`}>
                {totals11.failedBucket}
              </p>
            </div>
            <div>
              <p className="zd-kpi-foot">Denied / Unverified</p>
              <p className={`zd-h2 zd-tabular ${totals11.deniedUnverBucket > 0 ? 'zd-tone-warning' : ''}`}>
                {totals11.deniedUnverBucket}
              </p>
            </div>
            <div>
              <p className="zd-kpi-foot">Excluded / N/A</p>
              <p className="zd-h2 zd-tabular zd-tone-muted">{totals11.exclNaBucket}</p>
            </div>
          </div>
        </article>

        {/* Right 5: Denominator & Coverage Calculation Rules Disclosure */}
        <article className="zd-card-lg zd-col-5">
          <header>
            <p className="zd-kicker">Denominator &amp; Coverage Calculation Rules Disclosure</p>
            <div className="zd-formula-box zd-mono">
              {disclosure.formula || 'Coverage % = Completed / (Planned - Excluded - Not Applicable) × 100'}
            </div>
          </header>

          <dl className="zd-dl">
            <div className="zd-dl-row">
              <dt className="zd-dl-dt">Planned Targets / Services</dt>
              <dd className="zd-mono">{totals11.planned}</dd>
            </div>
            <div className="zd-dl-row">
              <dt className="zd-dl-dt">Excluded (Maintenance / Out-of-Scope)</dt>
              <dd className="zd-mono" style={{ color: 'var(--zd-on-surface-variant)' }}>−{totals11.excluded}</dd>
            </div>
            <div className="zd-dl-row">
              <dt className="zd-dl-dt">Not Applicable (Non-Crypto / Plaintext)</dt>
              <dd className="zd-mono" style={{ color: 'var(--zd-on-surface-variant)' }}>−{totals11.notApplicable}</dd>
            </div>
          </dl>

          <footer style={{ paddingTop: 12, borderTop: '1px solid var(--zd-outline-variant)', display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, flexWrap: 'wrap' }}>
            <span className="zd-kpi-foot">Effective Denominator</span>
            <span className="zd-mono" style={{ color: 'var(--zd-primary)' }}>
              {totals11.effectiveDenom} targets ({totals11.completed} / {totals11.effectiveDenom} = {totals11.effectivePct}%)
            </span>
          </footer>
        </article>
      </section>

      {/* 9 Architectural Dimension Tabs + 11-State Coverage Accounting Table */}
      <section style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
        <div className="zd-dim-tabs" role="tablist" aria-label="Coverage accounting dimensions">
          {NINE_COVERAGE_SLICES.map(([k, lbl]) => {
            const cnt = (covData?.slices?.[k] || []).length;
            const active = sliceKey === k;
            return (
              <button
                key={k}
                type="button"
                role="tab"
                aria-selected={active}
                className={`zd-dim-tab ${active ? 'active' : ''}`}
                onClick={() => setSliceKey(k)}
              >
                {lbl} ({cnt})
              </button>
            );
          })}
        </div>

        <div className="zd-table-panel">
          <div style={{ padding: '20px 22px', borderBottom: '1px solid var(--zd-outline-variant)' }}>
            <div className="zd-card-head">
              <div>
                <h2 className="zd-h2">11-State Coverage Accounting — {currentSliceTitle}</h2>
                <p className="zd-kpi-foot" style={{ marginTop: 4 }}>
                  Separates Planned, Attempted, Completed, Failed, Timeout, Unsupported, Denied, Excluded, Not Assessed, Not Applicable, and Unverified counts.
                </p>
              </div>
              <span className="zd-mono zd-chip-box">
                {filteredSliceRows.length} {filteredSliceRows.length === 1 ? 'record' : 'records'}
              </span>
            </div>

            <div className="zd-filter-bar">
              <div className="zd-filter-group">
                <input
                  type="search"
                  className="zd-input"
                  placeholder="Search records, endpoints, algo..."
                  aria-label="Search 11-state coverage records"
                  value={accSearch}
                  onChange={(e) => setAccSearch(e.target.value)}
                />
              </div>
              <button
                type="button"
                className="zd-btn-secondary"
                style={{ padding: '6px 12px', fontSize: 12.5 }}
                onClick={() => setExpandAll14((v) => !v)}
              >
                <span>Columns ({expandAll14 ? '14/14' : '9/14'})</span>
              </button>
            </div>
          </div>

          <div className="zd-table-scroll">
            <table className="zd-table">
              <thead>
                <tr>
                  <th scope="col">{currentSliceColHeader}</th>
                  <th scope="col" style={{ textAlign: 'right' }}>Planned</th>
                  <th scope="col" style={{ textAlign: 'right' }}>Attempted</th>
                  <th scope="col" style={{ textAlign: 'right' }}>Completed</th>
                  {expandAll14 ? (
                    <>
                      <th scope="col" style={{ textAlign: 'right' }}>Failed</th>
                      <th scope="col" style={{ textAlign: 'right' }}>Timeout</th>
                      <th scope="col" style={{ textAlign: 'right' }}>Unsupported</th>
                      <th scope="col" style={{ textAlign: 'right' }}>Denied</th>
                      <th scope="col" style={{ textAlign: 'right' }}>Excluded</th>
                      <th scope="col" style={{ textAlign: 'right' }}>Not Assessed</th>
                      <th scope="col" style={{ textAlign: 'right' }}>Not Applicable</th>
                      <th scope="col" style={{ textAlign: 'right' }}>Unverified</th>
                      <th scope="col" style={{ textAlign: 'right' }}>Eff. Denom</th>
                    </>
                  ) : (
                    <>
                      <th scope="col" style={{ textAlign: 'right' }}>Failed / Timeout</th>
                      <th scope="col" style={{ textAlign: 'right' }}>Unsupported / Denied</th>
                      <th scope="col" style={{ textAlign: 'right' }}>Excluded / N/A</th>
                      <th scope="col" style={{ textAlign: 'right' }}>Unverified</th>
                    </>
                  )}
                  <th scope="col" style={{ textAlign: 'right', color: 'var(--zd-primary)' }}>Coverage %</th>
                </tr>
              </thead>
              <tbody>
                {filteredSliceRows.length === 0 ? (
                  <tr>
                    <td colSpan={expandAll14 ? 14 : 9} style={{ textAlign: 'center', padding: '24px 16px', color: 'var(--zd-on-surface-variant)' }}>
                      No 11-state coverage records found for this dimension yet.
                    </td>
                  </tr>
                ) : (
                  filteredSliceRows.map((r, idx) => {
                    const pct = r.coverage_pct;
                    const pillCls =
                      pct == null
                        ? 'zd-pill-neutral'
                        : pct >= 90
                          ? 'zd-pill-success'
                          : pct >= 70
                            ? 'zd-pill-warning'
                            : 'zd-pill-error';
                    const failSum = Number(r.failed || 0) + Number(r.timeout || 0);
                    const unsupSum = Number(r.unsupported || 0) + Number(r.denied || 0);
                    const unvSum = Number(r.unverified || 0) + Number(r.not_assessed || 0);
                    return (
                      <tr key={r.key || `${r.label}-${idx}`}>
                        <td>
                          <p style={{ fontWeight: 600, fontSize: 13 }}>{r.label}</p>
                          {r.key && r.key !== r.label && (
                            <p className="zd-mono" style={{ color: 'var(--zd-on-surface-variant)', marginTop: 2 }}>{r.key}</p>
                          )}
                        </td>
                        <td className="zd-mono" style={{ textAlign: 'right' }}>{r.planned ?? 0}</td>
                        <td className="zd-mono" style={{ textAlign: 'right' }}>{r.attempted ?? 0}</td>
                        <td className="zd-mono" style={{ textAlign: 'right', color: 'var(--zd-success)' }}>{r.completed ?? 0}</td>
                        {expandAll14 ? (
                          <>
                            <td className="zd-mono" style={{ textAlign: 'right' }}>{r.failed ?? 0}</td>
                            <td className="zd-mono" style={{ textAlign: 'right' }}>{r.timeout ?? 0}</td>
                            <td className="zd-mono" style={{ textAlign: 'right' }}>{r.unsupported ?? 0}</td>
                            <td className="zd-mono" style={{ textAlign: 'right' }}>{r.denied ?? 0}</td>
                            <td className="zd-mono" style={{ textAlign: 'right' }}>{r.excluded ?? 0}</td>
                            <td className="zd-mono" style={{ textAlign: 'right' }}>{r.not_assessed ?? 0}</td>
                            <td className="zd-mono" style={{ textAlign: 'right' }}>{r.not_applicable ?? 0}</td>
                            <td className="zd-mono" style={{ textAlign: 'right' }}>{r.unverified ?? 0}</td>
                            <td className="zd-mono" style={{ textAlign: 'right' }}>{r.effective_denominator ?? 0}</td>
                          </>
                        ) : (
                          <>
                            <td className="zd-mono" style={{ textAlign: 'right', color: failSum > 0 ? 'var(--zd-error)' : 'var(--zd-on-surface-variant)' }}>
                              {r.failed ?? 0} / {r.timeout ?? 0}
                            </td>
                            <td className="zd-mono" style={{ textAlign: 'right', color: unsupSum > 0 ? 'var(--zd-warning)' : 'var(--zd-on-surface-variant)' }}>
                              {r.unsupported ?? 0} / {r.denied ?? 0}
                            </td>
                            <td className="zd-mono" style={{ textAlign: 'right', color: 'var(--zd-on-surface-variant)' }}>
                              {r.excluded ?? 0} / {r.not_applicable ?? 0}
                            </td>
                            <td className="zd-mono" style={{ textAlign: 'right', color: unvSum > 0 ? 'var(--zd-warning)' : 'var(--zd-on-surface-variant)' }}>
                              {unvSum}
                            </td>
                          </>
                        )}
                        <td style={{ textAlign: 'right' }}>
                          <span className={`zd-pill zd-mono ${pillCls}`}>
                            {pct !== null && pct !== undefined ? `${pct}%` : 'N/A'}
                          </span>
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </div>
      </section>

      {/* Operational Warning Register */}
      <section className="zd-table-panel">
        <div style={{ padding: '20px 22px', borderBottom: '1px solid var(--zd-outline-variant)' }}>
          <div className="zd-card-head">
            <div>
              <h2 className="zd-h2">Operational Warning Register (11-Column Impact &amp; Resolution Ledger)</h2>
              <p className="zd-kpi-foot" style={{ marginTop: 4 }}>
                Tracks scanner timeouts, mTLS denials, and unsupported wire protocols impacting effective denominator coverage.
              </p>
            </div>
            <span className="zd-mono zd-chip-box">
              {filteredWarnings.length} {filteredWarnings.length === 1 ? 'record' : 'records'}
            </span>
          </div>

          <div className="zd-filter-bar">
            <div className="zd-filter-group">
              <input
                type="search"
                className="zd-input"
                placeholder="Search warnings, endpoints..."
                aria-label="Search operational warnings"
                value={warnSearch}
                onChange={(e) => setWarnSearch(e.target.value)}
              />
              <select
                className="zd-select"
                aria-label="Filter warnings by resolution"
                value={warnResFilter}
                onChange={(e) => setWarnResFilter(e.target.value)}
              >
                <option value="all">Resolution: All</option>
                <option value="open">Open</option>
                <option value="acknowledged">Acknowledged</option>
                <option value="resolved">Resolved</option>
              </select>
              <select
                className="zd-select"
                aria-label="Filter warnings by category"
                value={warnCatFilter}
                onChange={(e) => setWarnCatFilter(e.target.value)}
              >
                <option value="all">Category: All</option>
                {warningCategories.map((cat) => (
                  <option key={cat} value={cat}>{cat}</option>
                ))}
              </select>
            </div>

            <button
              type="button"
              className="zd-btn-secondary"
              style={{ padding: '6px 12px', fontSize: 12.5 }}
              onClick={() => setExpandWarn11((v) => !v)}
            >
              <span>Columns ({expandWarn11 ? '11/11' : '5/11'})</span>
            </button>
          </div>
        </div>

        <div className="zd-table-scroll">
          <table className="zd-table">
            <thead>
              <tr>
                <th scope="col">Warning ID &amp; Scanner</th>
                <th scope="col">Target Endpoint</th>
                {expandWarn11 && (
                  <>
                    <th scope="col">Scan Job</th>
                    <th scope="col">Asset</th>
                    <th scope="col">Stage</th>
                  </>
                )}
                <th scope="col">Category</th>
                {expandWarn11 && <th scope="col">Description</th>}
                <th scope="col">Coverage Impact</th>
                {expandWarn11 && <th scope="col">Timestamp</th>}
                <th scope="col">Resolution</th>
              </tr>
            </thead>
            <tbody>
              {filteredWarnings.length === 0 ? (
                <tr>
                  <td colSpan={expandWarn11 ? 10 : 5} style={{ textAlign: 'center', padding: '24px 16px', color: 'var(--zd-on-surface-variant)' }}>
                    {warnings.length === 0
                      ? 'Zero operational warnings recorded across completed scans.'
                      : 'No warnings match the selected filters.'}
                  </td>
                </tr>
              ) : (
                filteredWarnings.map((w) => {
                  const resLow = String(w.resolution_status || 'open').toLowerCase();
                  const pillCls =
                    resLow === 'resolved'
                      ? 'zd-pill-success'
                      : resLow === 'acknowledged'
                        ? 'zd-pill-warning'
                        : 'zd-pill-error';
                  return (
                    <tr key={w.id}>
                      <td>
                        <p className="zd-mono">{w.id}</p>
                        <p className="zd-mono" style={{ color: 'var(--zd-on-surface-variant)', marginTop: 2 }}>
                          {w.collector || 'sslscan'}
                        </p>
                      </td>
                      <td className="zd-mono">{w.endpoint || w.asset_id || '—'}</td>
                      {expandWarn11 && (
                        <>
                          <td className="zd-mono">{w.scan_id || '—'}</td>
                          <td>{w.asset_id || '—'}</td>
                          <td>{w.stage || 'collect'}</td>
                        </>
                      )}
                      <td style={{ fontSize: 12, fontWeight: 600, color: resLow === 'open' ? 'var(--zd-warning)' : undefined }}>
                        {w.category}
                      </td>
                      {expandWarn11 && (
                        <td style={{ fontSize: 12.5, color: 'var(--zd-on-surface-variant)' }}>{w.description}</td>
                      )}
                      <td style={{ fontSize: 12.5, color: 'var(--zd-on-surface-variant)' }}>
                        {expandWarn11 ? w.assessment_impact : (w.description || w.assessment_impact)}
                      </td>
                      {expandWarn11 && (
                        <td className="zd-mono" style={{ color: 'var(--zd-on-surface-variant)' }}>
                          {w.created_at ? new Date(w.created_at).toLocaleString() : '—'}
                        </td>
                      )}
                      <td>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                          <span className={`zd-pill ${pillCls}`}>{w.resolution_status || 'open'}</span>
                          {resLow === 'open' && (
                            <button type="button" className="zd-link-btn" style={{ fontSize: 12 }} onClick={() => handleResolveWarning(w, 'acknowledged')}>
                              Ack
                            </button>
                          )}
                          {resLow !== 'resolved' && (
                            <button type="button" className="zd-link-btn" style={{ fontSize: 12 }} onClick={() => handleResolveWarning(w, 'resolved')}>
                              Resolve
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </section>

      {/* Reassessment Candidates */}
      <section className="zd-table-panel">
        <div className="zd-table-head">
          <div>
            <h2 className="zd-h2">Reassessment Candidates ({candidates.length})</h2>
            <p className="zd-kpi-foot" style={{ marginTop: 4 }}>
              Endpoints with failed handshakes, timeouts, unsupported raw TLS wire protocols, unverified open ports, or missing PQC group enumeration.
            </p>
          </div>
          {candidates.length > 0 && (
            <button type="button" className="zd-btn-secondary" disabled={queueBusy} onClick={handleQueueAllCandidates}>
              <span>{queueBusy ? 'Queueing…' : 'Queue All Candidates'}</span>
            </button>
          )}
        </div>

        <div className="zd-table-scroll">
          <table className="zd-table">
            <thead>
              <tr>
                <th scope="col">Endpoint</th>
                <th scope="col">Application</th>
                <th scope="col">Failure Reason</th>
                <th scope="col">Recommended Next Step</th>
                <th scope="col" style={{ textAlign: 'right' }}>Action</th>
              </tr>
            </thead>
            <tbody>
              {candidates.length === 0 ? (
                <tr>
                  <td colSpan={5} style={{ textAlign: 'center', padding: '24px 16px', color: 'var(--zd-on-surface-variant)' }}>
                    Zero reassessment candidates pending right now.
                  </td>
                </tr>
              ) : (
                candidates.map((cand) => (
                  <tr key={cand.id || cand.endpoint}>
                    <td className="zd-mono">{cand.endpoint}</td>
                    <td>{cand.application || 'Unassigned'}</td>
                    <td style={{ fontSize: 12, fontWeight: 600, color: 'var(--zd-warning)' }}>{cand.reason}</td>
                    <td style={{ fontSize: 12.5, color: 'var(--zd-on-surface-variant)' }}>{cand.recommended_action || 'Re-run targeted discovery probe'}</td>
                    <td style={{ textAlign: 'right' }}>
                      <button type="button" className="zd-link-btn" onClick={() => handleQueueReassess(cand)}>
                        Reassess
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
