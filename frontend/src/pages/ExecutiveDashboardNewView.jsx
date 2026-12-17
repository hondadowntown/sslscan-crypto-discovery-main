import React, { useMemo } from 'react';
import { apiDownload } from '../api.js';
import {
  READINESS_TARGET,
  appCoverageBelowGate,
  formatAppCoverage,
  formatEvidenceUtc,
  scoreTone,
} from '../utils/uiHelpers.js';
import '../stitch-dashboards.css';

export default function ExecutiveDashboardNewView({
  enterpriseData,
  workers = [],
  scans = [],
  loading = false,
  onNavigate,
}) {
  const k = enterpriseData?.kpis || {};
  const meth = enterpriseData?.methodology || {};
  const readiness = enterpriseData?.readiness || {};
  const dimensions = Array.isArray(readiness.dimensions) ? readiness.dimensions : [];
  const appComparison = Array.isArray(readiness.application_comparison) ? readiness.application_comparison : [];
  const historyTrends = Array.isArray(readiness.historical_trends) ? readiness.historical_trends : [];
  const assets = Array.isArray(enterpriseData?.assets) ? enterpriseData.assets : [];
  const services = Array.isArray(enterpriseData?.services) ? enterpriseData.services : [];
  const certs = Array.isArray(enterpriseData?.certificates?.items) ? enterpriseData.certificates.items : [];
  const cbomSnaps = Array.isArray(enterpriseData?.cbom_snapshots_summary) ? enterpriseData.cbom_snapshots_summary : [];

  const minCovGate = meth.config?.minimum_evidence_gates?.min_discovery_coverage_pct ?? 50;

  // Timestamp & Fleet
  const latestCompletedScan = (scans || []).find(
    (s) => s.completed_at || String(s.status || '').toLowerCase().includes('completed')
  );
  // Age of the evidence = latest completed scan, never the server's "now".
  const asOfUtc = formatEvidenceUtc(meth.last_evidence_at || latestCompletedScan?.completed_at) || 'no completed scan yet';

  const onlineWorkersList = (workers || []).filter((w) =>
    typeof w.connected === 'boolean' ? w.connected : String(w.status || '').toLowerCase() === 'online'
  );
  const offlineWorkersList = (workers || []).filter(
    (w) => !(typeof w.connected === 'boolean' ? w.connected : String(w.status || '').toLowerCase() === 'online')
  );

  // KPI 1: Composite Readiness Index
  const totalGates = dimensions.length || 9;
  const metGates = dimensions.filter((d) => !d.suppressed && d.score !== null).length;
  const overallSuppressed = Boolean(readiness.overall_suppressed) || readiness.overall_score == null;
  const compositeScore = !overallSuppressed ? readiness.overall_score : null;
  const compositeTone = scoreTone(compositeScore);

  // KPI 2: Effective Discovery Coverage — service-level, identical to the Assessment Coverage dashboard
  // (Completed TLS/SSH services / (Planned - Not Applicable)). Asset counts are shown as context only.
  const discoveredTargets = k.discovered_assets?.value ?? assets.length;
  const assessedTargets = k.assessed_assets?.value ?? assets.filter((a) => a.is_assessed).length;
  const effCov = k.effective_crypto_coverage_pct || null;
  const coveragePct = effCov?.value ?? 0;
  const coverageNumerator = effCov?.numerator ?? 0;
  const coverageDenominator = effCov?.denominator ?? 0;
  const coverageGatePassed = coverageDenominator > 0 && coveragePct >= minCovGate;

  // KPI 3: Tier-1 Critical PQC & Hybrid Adoption
  const tier1Apps = useMemo(() => {
    const crit = appComparison.filter((a) => ['critical', 'high'].includes(String(a.criticality || '').toLowerCase()));
    return crit.length > 0 ? crit : appComparison;
  }, [appComparison]);

  const tier1CryptoApps = useMemo(
    () => tier1Apps.filter((a) => (a.implementation_count ?? 0) > 0),
    [tier1Apps]
  );
  const tier1ReadyCount = tier1CryptoApps.filter((a) => a.readiness_state === 'Verified Hybrid/PQC').length;
  const tier1HybridCount = tier1CryptoApps.filter(
    (a) => a.readiness_state !== 'Verified Hybrid/PQC' && ((a.pqc_hybrid_count || 0) > 0 || String(a.readiness_state || '').includes('Transitioning'))
  ).length;
  const tier1PqcAdoptedCount = tier1ReadyCount + tier1HybridCount;
  // "No-Crypto" only for apps that were actually assessed; unassessed apps (e.g. 0 live hosts) are counted separately.
  const tier1NoCryptoCount = tier1Apps.filter((a) => (a.assessed_count ?? 0) > 0 && (a.implementation_count ?? 0) === 0).length;
  const tier1UnassessedCount = tier1Apps.filter((a) => (a.assessed_count ?? 0) === 0).length;
  const tier1ShorExposed = tier1CryptoApps.filter((a) => a.vulnerable_count > 0 && a.pqc_hybrid_count === 0);
  const topExposedApp = useMemo(() => {
    if (!appComparison.length) return null;
    return [...appComparison].sort((a, b) => (b.vulnerable_count || 0) - (a.vulnerable_count || 0))[0];
  }, [appComparison]);

  // KPI 4: Operational & Gate Blockers (Reconciled 1:1 with Assessment Coverage Dashboard)
  const failedOrUnsupServices = services.filter((s) =>
    /(unsupported|failed|open_port|not_assessed)/i.test(String(s.crypto_status || '')) ||
    (s.crypto_status === 'identified_service' && ![80, 8080, 8000].includes(Number(s.port)))
  );
  const pqcMissingServices = services.filter(
    (s) => s.crypto_status === 'confirmed_tls' && s.pqc_status === 'unknown'
  );
  const reassessmentCandidates = failedOrUnsupServices.length + pqcMissingServices.length;
  const suppressedGatesCount = dimensions.filter((d) => d.suppressed).length;

  // Portfolio Migration Posture (4 Tiers)
  const portfolioTiers = useMemo(() => {
    const verified = [];
    const hybrid = [];
    const shor = [];
    const unmet = [];

    for (const app of appComparison) {
      const st = String(app.readiness_state || '');
      if (
        st.startsWith('Unknown') ||
        app.assessed_count === 0 ||
        (app.implementation_count ?? 0) === 0 ||
        appCoverageBelowGate(app, minCovGate)
      ) {
        unmet.push(app);
      } else if (st === 'Verified Hybrid/PQC') {
        verified.push(app);
      } else if (st.includes('Transitioning') || (app.pqc_hybrid_count || 0) > 0) {
        // "Classical Adequate (No PQC)" has no hybrid/PQC evidence, so it is NOT Hybrid/Partial;
        // it falls through to the exposed tier, matching the Quantum Readiness table.
        hybrid.push(app);
      } else {
        shor.push(app);
      }
    }

    const total = appComparison.length;
    const pct = (n) => (total > 0 ? +((n / total) * 100).toFixed(1) : 0);

    return {
      total,
      verified,
      hybrid,
      shor,
      unmet,
      verifiedPct: pct(verified.length),
      hybridPct: pct(hybrid.length),
      shorPct: pct(shor.length),
      unmetPct: pct(unmet.length),
    };
  }, [appComparison, minCovGate]);

  // Governance Milestones (Right 5 Card)
  const findDim = (id) => dimensions.find((d) => d.id === id) || null;
  const dimAgility = findDim('crypto_agility');
  const dimVendor = findDim('vendor_readiness');
  const dimGov = findDim('governance_compliance');

  const confirmedServicesCount = k.confirmed_crypto_services?.value ?? services.filter((s) => ['confirmed_tls', 'confirmed_ssh'].includes(s.crypto_status)).length;
  const tls13ServicesCount = services.filter((s) => (s.tls_ssh_versions || []).includes('TLS 1.3')).length;
  const validCertsCount = certs.filter((c) => c.validity_status === 'valid').length;
  const certScore = certs.length > 0 ? Math.round((validCertsCount / certs.length) * 100) : null;
  const populatedCbomCount = cbomSnaps.filter((s) => Number(s.completeness_pct || 0) > 0).length;
  const latestCbomCompleteness = cbomSnaps.length > 0
    ? Math.round(cbomSnaps.reduce((acc, s) => acc + Number(s.completeness_pct || 0), 0) / cbomSnaps.length)
    : null; // No snapshots = no CBOM evidence; never substitute discovery coverage for CBOM completeness.

  // Executive Priority & Remediation Queue (Live DB Rows)
  const priorityQueue = useMemo(() => {
    const rows = [];

    // 1. Shor-exposed applications
    const sortedApps = [...appComparison].sort((a, b) => (b.vulnerable_count || 0) - (a.vulnerable_count || 0));
    for (const app of sortedApps) {
      if ((app.vulnerable_count || 0) > 0) {
        const sampleAsset = assets.find((a) => a.application === app.application);
        const appScore = app.implementation_count > 0
          ? Math.max(0, Math.round(100 - (app.vulnerable_count / app.implementation_count) * 100))
          : 0;
        rows.push({
          id: `app-shor-${app.application}`,
          title: app.application,
          sub: sampleAsset ? `${sampleAsset.host}${sampleAsset.port ? `:${sampleAsset.port}` : ''}` : `${app.asset_count} scoped asset(s)`,
          tier: app.criticality && app.criticality !== 'Unknown' ? `Tier · ${app.criticality}` : 'Registered Application',
          evidence: `${app.vulnerable_count} Shor/classical vulnerable implementation(s) (${app.pqc_hybrid_count} PQC hybrid)`,
          badge: (app.pqc_hybrid_count || 0) > 0 ? `${appScore}/100 • Partial Hybrid` : `${appScore}/100 • Shor Exposed`,
          tone: (app.pqc_hybrid_count || 0) > 0 ? 'warning' : 'error',
          actionLabel: (app.pqc_hybrid_count || 0) > 0 ? 'Inspect PQC' : 'Remediate',
          actionView: (app.pqc_hybrid_count || 0) > 0 ? 'pqc_discovery' : 'migration_roadmap',
        });
      } else if ((app.implementation_count ?? 0) === 0 && app.assessed_count > 0) {
        const sampleAsset = assets.find((a) => a.application === app.application);
        rows.push({
          id: `app-nocrypto-${app.application}`,
          title: app.application,
          sub: sampleAsset ? `${sampleAsset.host}${sampleAsset.port ? `:${sampleAsset.port}` : ''}` : `${app.asset_count} scoped asset(s)`,
          tier: 'Crypto Channel Gate',
          evidence: `0 TLS/SSH crypto channels observed across ${app.assessed_count} assessed host(s) (HTTP/non-TLS only)`,
          badge: 'Suppressed • No Crypto',
          tone: 'neutral',
          actionLabel: 'Edit Scope',
          actionView: 'create_assessment',
        });
      } else if (app.assessed_count === 0 || appCoverageBelowGate(app, minCovGate)) {
        const sampleAsset = assets.find((a) => a.application === app.application);
        rows.push({
          id: `app-unmet-${app.application}`,
          title: app.application,
          sub: sampleAsset ? `${sampleAsset.host}` : `${app.asset_count} scoped asset(s)`,
          tier: 'Coverage Gate',
          evidence: `${formatAppCoverage(app)} effective crypto coverage (${app.crypto_services_verified ?? 0}/${app.crypto_services_total ?? 0} services verified, ${app.assessed_count}/${app.asset_count} assets scanned)`,
          badge: 'Suppressed • Gate Unmet',
          tone: 'neutral',
          actionLabel: 'Run Probe',
          actionView: 'scan_jobs',
        });
      }
    }

    // 2. Services with handshake / protocol warnings
    for (const svc of failedOrUnsupServices.slice(0, 2)) {
      rows.push({
        id: `svc-${svc.id || svc.endpoint}`,
        title: svc.application_name && svc.application_name !== 'Unassigned' ? svc.application_name : svc.address,
        sub: svc.endpoint,
        tier: 'Operational Probe',
        evidence: svc.limitations || `Service status: ${svc.crypto_status} (${svc.detected_protocol})`,
        badge: svc.crypto_status === 'unsupported_protocol' ? 'Unsupported Protocol' : 'Probe Required',
        tone: 'warning',
        actionLabel: 'Run Probe',
        actionView: 'scan_jobs',
      });
    }

    // 3. Suppressed Readiness Dimensions
    const dimRouteMap = {
      discovery_coverage: ['assessment_coverage', 'Run Discovery'],
      exposure: ['quantum_vulnerabilities', 'Inspect Exposure'],
      pqc_capability_negotiation: ['pqc_discovery', 'Run PQC Probe'],
      hybrid_implementation: ['pqc_discovery', 'Plan Hybrid'],
      crypto_agility: ['architecture', 'Review Agility'],
      vendor_readiness: ['cbom', 'Open CBOM Library'],
      hndl_risk: ['hndl_assessment', 'Set Business Priorities'],
      migration_execution: ['migration_roadmap', 'Open Roadmap'],
      governance_compliance: ['compliance', 'Target Requirements'],
    };

    for (const dim of dimensions) {
      if (dim.suppressed) {
        const [view, actLbl] = dimRouteMap[dim.id] || ['quantum_readiness', 'Inspect Gate'];
        rows.push({
          id: `dim-${dim.id}`,
          title: dim.title,
          sub: `Dimension Gate • ${meth.version || 'Zeno-QRM-v2.0'}`,
          tier: 'Governance Gate',
          evidence: dim.suppression_reason || dim.summary,
          badge: 'Suppressed • Gate Unmet',
          tone: 'neutral',
          actionLabel: actLbl,
          actionView: view,
        });
      }
    }

    return rows.slice(0, 8);
  }, [appComparison, assets, failedOrUnsupServices, dimensions, minCovGate, meth.version]);

  const handleDownloadBrief = () => {
    apiDownload(
      '/api/enterprise/reports/generate?type=executive_readiness&format=pdf',
      'zeno-executive-board-brief.pdf'
    ).catch(() => {
      onNavigate?.('reports_exports');
    });
  };

  if (loading && !enterpriseData) {
    return (
      <div className="z-dash">
        <div className="zd-card-lg" style={{ textAlign: 'center', padding: 36 }}>
          <p className="zd-subtitle">Loading executive posture telemetry…</p>
        </div>
      </div>
    );
  }

  const formatAppList = (list) => {
    if (!list.length) return 'No applications in this tier yet';
    return list
      .slice(0, 3)
      .map((a) => `${a.application} (${formatAppCoverage(a)} cov, ${a.vulnerable_count} vuln)`)
      .join(' • ');
  };

  return (
    <div className="z-dash">
      {/* Page Title & Actions */}
      <section className="zd-top-row">
        <div className="zd-title-wrap">
          <h1 className="zd-h1">Executive Posture &amp; Quantum Risk Summary</h1>
          <p className="zd-subtitle">
            Authoritative synthesis of{' '}
            <span className="zd-mono" style={{ color: 'var(--zd-on-surface)' }}>
              {meth.version || 'Zeno-QRM-v2.0'}
            </span>{' '}
            readiness, effective discovery coverage across{' '}
            <strong className="zd-tabular">{discoveredTargets}</strong> target(s), Tier-1 Shor exposure, and CNSA 2.0 governance milestones as of{' '}
            <span className="zd-mono" style={{ color: 'var(--zd-on-surface)' }}>{asOfUtc}</span>.
          </p>
        </div>

        <div className="zd-actions">
          <button type="button" className="zd-btn-secondary" onClick={handleDownloadBrief}>
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
              <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" />
              <polyline points="14 2 14 8 20 8" />
              <line x1="16" y1="13" x2="8" y2="13" />
              <line x1="16" y1="17" x2="8" y2="17" />
            </svg>
            <span>Download Board Brief</span>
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

      {/* 4 Executive KPI Cards */}
      <section className="zd-kpi-grid" aria-label="Executive key performance indicators">
        {/* KPI 1: Composite Readiness */}
        <article className="zd-card" style={{ cursor: 'pointer' }} onClick={() => onNavigate?.('quantum_readiness')}>
          <p className="zd-kicker">Composite Readiness Index</p>
          <div className="zd-kpi-val-row">
            <p className="zd-display-val">
              {compositeScore != null ? compositeScore : '—'}
              <span className="zd-display-unit">/100</span>
            </p>
            <span className={`zd-pill ${compositeTone.pill}`}>{compositeTone.label}</span>
          </div>
          <p className="zd-kpi-foot zd-tabular">
            {metGates}/{totalGates} evidence gates met • Target {READINESS_TARGET}/100
          </p>
        </article>

        {/* KPI 2: Effective Discovery Coverage */}
        <article className="zd-card" style={{ cursor: 'pointer' }} onClick={() => onNavigate?.('assessment_coverage')}>
          <p className="zd-kicker">Effective Discovery Coverage</p>
          <div className="zd-kpi-val-row">
            <p className="zd-display-val">
              {coveragePct}
              <span className="zd-display-unit">%</span>
            </p>
            <span className={`zd-pill ${coverageGatePassed ? 'zd-pill-success' : coverageDenominator === 0 ? 'zd-pill-neutral' : 'zd-pill-warning'}`}>
              {coverageGatePassed ? 'Gate Passed' : coverageDenominator === 0 ? 'No Crypto Services' : `Gate < ${minCovGate}%`}
            </span>
          </div>
          <p className="zd-kpi-foot zd-tabular">
            {coverageNumerator} / {coverageDenominator} crypto services verified • {assessedTargets}/{discoveredTargets} assets scanned
          </p>
        </article>

        {/* KPI 3: Tier-1 Critical Posture */}
        <article className="zd-card" style={{ cursor: 'pointer' }} onClick={() => onNavigate?.('pqc_discovery')}>
          <p className="zd-kicker">Tier-1 PQC &amp; Hybrid Readiness</p>
          <div className="zd-kpi-val-row">
            <p className="zd-display-val">
              {tier1PqcAdoptedCount}
              <span className="zd-display-unit">/{tier1CryptoApps.length || tier1Apps.length}</span>
            </p>
            <span className={`zd-pill ${tier1ShorExposed.length > 0 ? 'zd-pill-error' : 'zd-pill-success'}`}>
              {tier1HybridCount > 0 && tier1ReadyCount === 0
                ? `${tier1HybridCount} Hybrid • ${tier1ShorExposed.length} Shor`
                : `${tier1ShorExposed.length} Shor Exposed`}
            </span>
          </div>
          <p className="zd-kpi-foot">
            {topExposedApp
              ? `${tier1ReadyCount} Full PQC • ${tier1NoCryptoCount} No-Crypto${tier1UnassessedCount > 0 ? ` • ${tier1UnassessedCount} Unassessed` : ''} • Top: ${topExposedApp.application} (${topExposedApp.vulnerable_count} vuln)`
              : 'No registered applications evaluated yet'}
          </p>
        </article>

        {/* KPI 4: Open Operational Blockers */}
        <article className="zd-card" style={{ cursor: 'pointer' }} onClick={() => onNavigate?.('scan_history')}>
          <p className="zd-kicker">Operational &amp; Gate Blockers</p>
          <div className="zd-kpi-val-row">
            <p className="zd-display-val" style={{ color: reassessmentCandidates + suppressedGatesCount > 0 ? 'var(--zd-warning)' : undefined }}>
              {reassessmentCandidates}
              <span className="zd-display-unit"> / {suppressedGatesCount}</span>
            </p>
            <span className={`zd-pill ${reassessmentCandidates + suppressedGatesCount > 0 ? 'zd-pill-warning' : 'zd-pill-success'}`}>
              {reassessmentCandidates + suppressedGatesCount > 0 ? 'Action Needed' : 'All Clear'}
            </span>
          </div>
          <p className="zd-kpi-foot zd-tabular">
            {reassessmentCandidates} reassessment candidates • {suppressedGatesCount} suppressed gates
          </p>
        </article>
      </section>

      {/* Migration Posture & Governance Milestones */}
      <section className="zd-split-12">
        {/* Left 7: Application Portfolio Migration Posture */}
        <article className="zd-card-lg zd-col-7">
          <header className="zd-card-head">
            <div>
              <p className="zd-kicker">Portfolio Migration Posture</p>
              <h2 className="zd-h2">
                {portfolioTiers.total} Registered Application{portfolioTiers.total === 1 ? '' : 's'} by Readiness Tier
              </h2>
            </div>
            <span className="zd-mono" style={{ color: 'var(--zd-on-surface-variant)' }}>
              {readiness.pqc_probe_completion_pct ?? 0}% PQC Probe Rate
            </span>
          </header>

          {/* Stacked Distribution Bar */}
          <div>
            <div className="zd-stack-bar">
              {portfolioTiers.verifiedPct > 0 && (
                <div
                  style={{ width: `${portfolioTiers.verifiedPct}%`, background: 'var(--zd-success)' }}
                  title={`PQC Verified: ${portfolioTiers.verified.length}`}
                />
              )}
              {portfolioTiers.hybridPct > 0 && (
                <div
                  style={{ width: `${portfolioTiers.hybridPct}%`, background: 'var(--zd-warning)' }}
                  title={`Hybrid / Partial: ${portfolioTiers.hybrid.length}`}
                />
              )}
              {portfolioTiers.shorPct > 0 && (
                <div
                  style={{ width: `${portfolioTiers.shorPct}%`, background: 'var(--zd-error)' }}
                  title={`Shor Exposed: ${portfolioTiers.shor.length}`}
                />
              )}
              {portfolioTiers.unmetPct > 0 && (
                <div
                  style={{ width: `${portfolioTiers.unmetPct}%`, background: 'var(--zd-outline)' }}
                  title={`Gate Unmet: ${portfolioTiers.unmet.length}`}
                />
              )}
            </div>
            <div className="zd-stack-legend">
              <span>PQC Verified ({portfolioTiers.verified.length})</span>
              <span>Hybrid / Partial ({portfolioTiers.hybrid.length})</span>
              <span>Shor Exposed ({portfolioTiers.shor.length})</span>
              <span>Gate Unmet ({portfolioTiers.unmet.length})</span>
            </div>
          </div>

          {/* Tier Breakdown List */}
          <div className="zd-tier-grid">
            <div className="zd-tier-box">
              <p className="zd-tier-title" style={{ color: 'var(--zd-on-success-container)' }}>
                PQC Verified ({portfolioTiers.verifiedPct}%)
              </p>
              <p className="zd-tier-body">{formatAppList(portfolioTiers.verified)}</p>
            </div>
            <div className="zd-tier-box">
              <p className="zd-tier-title" style={{ color: 'var(--zd-on-warning-container)' }}>
                Hybrid / Partial ({portfolioTiers.hybridPct}%)
              </p>
              <p className="zd-tier-body">{formatAppList(portfolioTiers.hybrid)}</p>
            </div>
            <div className="zd-tier-box zd-tier-box-error">
              <p className="zd-tier-title" style={{ color: 'var(--zd-error)' }}>
                Shor Exposed ({portfolioTiers.shorPct}%)
              </p>
              <p className="zd-tier-body">{formatAppList(portfolioTiers.shor)}</p>
            </div>
            <div className="zd-tier-box">
              <p className="zd-tier-title" style={{ color: 'var(--zd-on-surface-variant)' }}>
                Gate Unmet ({portfolioTiers.unmetPct}%)
              </p>
              <p className="zd-tier-body">{formatAppList(portfolioTiers.unmet)}</p>
            </div>
          </div>
        </article>

        {/* Right 5: CNSA 2.0 & Governance Milestones */}
        <article className="zd-card-lg zd-col-5">
          <header className="zd-card-head" style={{ alignItems: 'center' }}>
            <div>
              <p className="zd-kicker">CNSA 2.0 &amp; Policy Alignment</p>
              <h2 className="zd-h2">Governance Milestones</h2>
            </div>
            <span className="zd-mono zd-chip-box">v{meth.ruleset_version || '2.0.0'}</span>
          </header>

          <dl className="zd-dl">
            <div className="zd-dl-row">
              <dt className="zd-dl-dt">Crypto-Agility &amp; Rotation</dt>
              <dd className="zd-mono" style={{ color: dimAgility && !dimAgility.suppressed ? 'var(--zd-success)' : 'var(--zd-on-surface-variant)' }}>
                {dimAgility && !dimAgility.suppressed && dimAgility.score != null
                  ? `${dimAgility.score}/100 (${tls13ServicesCount}/${confirmedServicesCount} TLS 1.3)`
                  : 'Suppressed (No TLS 1.3 data)'}
              </dd>
            </div>
            <div className="zd-dl-row">
              <dt className="zd-dl-dt">Certificate &amp; Key Lifecycle</dt>
              <dd className="zd-mono" style={{ color: certScore != null && certScore >= 70 ? 'var(--zd-success)' : 'var(--zd-warning)' }}>
                {certScore != null
                  ? `${certScore}/100 (${validCertsCount}/${certs.length} valid)`
                  : 'Suppressed (0 certs)'}
              </dd>
            </div>
            <div className="zd-dl-row">
              <dt className="zd-dl-dt">CBOM Completeness (CycloneDX 1.7)</dt>
              <dd className="zd-mono" style={{ color: latestCbomCompleteness != null ? 'var(--zd-success)' : 'var(--zd-on-surface-variant)' }}>
                {latestCbomCompleteness != null
                  ? `${latestCbomCompleteness}/100 (${populatedCbomCount}/${cbomSnaps.length || 1} populated)`
                  : 'Suppressed (0 snapshots)'}
              </dd>
            </div>
            <div className="zd-dl-row">
              <dt className="zd-dl-dt">Vendor PQC Attestations</dt>
              <dd className="zd-mono" style={{ color: dimVendor && !dimVendor.suppressed ? 'var(--zd-success)' : 'var(--zd-on-surface-variant)' }}>
                {dimVendor && !dimVendor.suppressed && dimVendor.score != null
                  ? `${dimVendor.score}/100`
                  : 'Suppressed (Unverified)'}
              </dd>
            </div>
            <div className="zd-dl-row">
              <dt className="zd-dl-dt">Governance &amp; Baseline Compliance</dt>
              <dd className="zd-mono" style={{ color: dimGov && !dimGov.suppressed ? 'var(--zd-success)' : 'var(--zd-on-surface-variant)' }}>
                {dimGov && !dimGov.suppressed && dimGov.score != null
                  ? `${dimGov.score}/100 (${k.classically_broken_implementations?.value ?? 0} weak)`
                  : 'Suppressed (Pending scan)'}
              </dd>
            </div>
          </dl>

          <footer style={{ paddingTop: 12, borderTop: '1px solid var(--zd-outline-variant)', display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, flexWrap: 'wrap' }}>
            <span style={{ fontSize: 12, color: 'var(--zd-on-surface-variant)' }}>
              Fleet:{' '}
              <span className="zd-mono" style={{ color: 'var(--zd-on-surface)' }}>
                {onlineWorkersList.length}/{workers.length} Online
              </span>
            </span>
            <span className="zd-mono" style={{ color: offlineWorkersList.length > 0 ? 'var(--zd-warning)' : 'var(--zd-success)' }}>
              {workers.length === 0
                ? 'No scanners enrolled'
                : offlineWorkersList.length > 0
                  ? `${offlineWorkersList[0].id} offline`
                  : 'All active probes healthy'}
            </span>
          </footer>
        </article>
      </section>

      {/* Executive Remediation & Sign-Off Queue */}
      <section className="zd-table-panel">
        <div className="zd-table-head">
          <div>
            <h2 className="zd-h2">Executive Priority &amp; Remediation Queue</h2>
            <p className="zd-kpi-foot" style={{ marginTop: 4 }}>
              Highest-impact Shor exposures, suppressed evidence gates, and operational warnings requiring immediate Admin or Executive action.
            </p>
          </div>
          <span className="zd-mono zd-chip-box">
            {priorityQueue.length} {priorityQueue.length === 1 ? 'priority' : 'priorities'}
          </span>
        </div>

        <div className="zd-table-scroll">
          <table className="zd-table">
            <thead>
              <tr>
                <th scope="col">Target / Dimension</th>
                <th scope="col">Severity / Tier</th>
                <th scope="col">Correlated Evidence &amp; Warning</th>
                <th scope="col">Current Status</th>
                <th scope="col" style={{ textAlign: 'right' }}>Next Action</th>
              </tr>
            </thead>
            <tbody>
              {priorityQueue.length === 0 ? (
                <tr>
                  <td colSpan={5} style={{ textAlign: 'center', padding: '24px 16px', color: 'var(--zd-on-surface-variant)' }}>
                    {discoveredTargets === 0
                      ? 'No discovery scans have completed yet. Create an assessment scope to populate executive priorities.'
                      : 'All readiness gates and discovery probes are healthy with zero critical blockers.'}
                  </td>
                </tr>
              ) : (
                priorityQueue.map((row) => (
                  <tr key={row.id}>
                    <td>
                      <p style={{ fontWeight: 600, fontSize: 13 }}>{row.title}</p>
                      <p className="zd-mono" style={{ color: 'var(--zd-on-surface-variant)', marginTop: 2 }}>{row.sub}</p>
                    </td>
                    <td style={{ fontSize: 12, fontWeight: 600 }}>{row.tier}</td>
                    <td style={{ fontSize: 12.5, color: 'var(--zd-on-surface-variant)' }}>{row.evidence}</td>
                    <td>
                      <span
                        className={`zd-pill ${
                          row.tone === 'error'
                            ? 'zd-pill-error'
                            : row.tone === 'warning'
                              ? 'zd-pill-warning'
                              : row.tone === 'success'
                                ? 'zd-pill-success'
                                : 'zd-pill-neutral'
                        }`}
                      >
                        {row.badge}
                      </span>
                    </td>
                    <td style={{ textAlign: 'right' }}>
                      <button type="button" className="zd-link-btn" onClick={() => onNavigate?.(row.actionView)}>
                        {row.actionLabel}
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
