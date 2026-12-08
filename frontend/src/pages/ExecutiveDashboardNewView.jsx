import React, { useMemo, useState } from 'react';

const ACCENT = '#6638c3';

function classifyAlgorithmGroup(impl) {
  const cs = String(impl.classical_security || '').toLowerCase();
  const qc = String(impl.quantum_classification || '').toLowerCase();
  const alg = String(impl.algorithm || '').toUpperCase();
  if (cs.includes('broken') || cs.includes('weak') || /^(MD5|SHA-?1|RC4|DES|3DES|NULL)/.test(alg)) {
    return { g: 'weak', label: 'Classically weak', bg: '#FEE4E2', fg: '#912018', bar: '#B42318' };
  }
  if (qc.includes('shor') || qc.includes('vulnerable') || /^(RSA|DSA|DHE|ECDHE|ECDSA|DH\b)/.test(alg)) {
    return { g: 'qv', label: 'Quantum-vulnerable', bg: '#EDE7FB', fg: '#4B2A9B', bar: '#6638C3' };
  }
  if (alg.includes('128') || alg.includes('CBC') || qc.includes('grover')) {
    return { g: 'watch', label: 'Monitor', bg: '#FEF0C7', fg: '#7A4100', bar: '#D9922B' };
  }
  return { g: 'ok', label: 'Adequate', bg: '#DCFCE7', fg: '#14532D', bar: '#2E8B57' };
}

export default function ExecutiveDashboardNewView({
  enterpriseData,
  workers = [],
  scans = [],
  userRole = 'admin',
  loading = false,
  onNavigate,
}) {
  const [algFilter, setAlgFilter] = useState('all');

  const k = enterpriseData?.kpis || {};
  const assets = enterpriseData?.assets || [];
  const services = enterpriseData?.services || [];
  const implementations = enterpriseData?.crypto_register?.implementations || [];
  const certs = enterpriseData?.certificates?.items || [];
  const pqcItems = enterpriseData?.pqc_discovery?.items || [];

  const onlineWorkers = (workers || []).filter((w) => w.connected || w.status === 'online').length;
  const lastScanTs = scans?.[0]?.completed_at || scans?.[0]?.created_at || null;
  const lastScanDateStr = lastScanTs
    ? new Date(lastScanTs).toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' })
    : 'No completed assessment yet';

  // Hero KPIs from canonical DB
  const totalImpls = implementations.length;
  const qvCount = implementations.filter((i) => String(i.quantum_classification || '').toLowerCase().includes('vulnerable')).length;
  const qvPct = totalImpls > 0 ? Math.round((qvCount / totalImpls) * 100) : 0;

  // Migration priority counts
  const prioCounts = useMemo(() => {
    let p1 = 0;
    let p2 = 0;
    let p3 = 0;
    let p4 = 0;
    let retain = 0;
    for (const impl of implementations) {
      const p = String(impl.migration_priority || '').toUpperCase();
      if (p.startsWith('P1')) p1 += 1;
      else if (p.startsWith('P2')) p2 += 1;
      else if (p.startsWith('P3')) p3 += 1;
      else if (p.startsWith('P4')) p4 += 1;
      else retain += 1;
    }
    return { p1, p2, p3, p4, retain };
  }, [implementations]);

  const pqcCapableServices = pqcItems.filter((p) => {
    const s = String(p.status || '').toLowerCase();
    return s.includes('negotiated') || s.includes('hybrid') || s.includes('supported') || s.includes('ready');
  }).length;
  const unknownPqcServices = Math.max(
    0,
    pqcItems.filter((p) => String(p.status || '').toLowerCase() === 'unknown').length || (services.length - pqcItems.length)
  );

  const assessedAssets = assets.filter((a) => a.services_count > 0 || a.pqc_status !== 'Unknown').length;
  const coveragePct = assets.length > 0 ? Math.round((assessedAssets / assets.length) * 100) : 0;
  const unknownPostureAssets = Math.max(0, assets.length - assessedAssets);

  // Protocol versions in use
  const protoCounts = useMemo(() => {
    const map = { 'SSL 3.0': 0, 'TLS 1.0': 0, 'TLS 1.1': 0, 'TLS 1.2': 0, 'TLS 1.3': 0 };
    const chartProtos = enterpriseData?.charts?.protocol_versions || [];
    if (chartProtos.length > 0) {
      for (const row of chartProtos) {
        const lbl = String(row.label || row.name || '').replace(/v/i, ' ').replace(/\s+/g, ' ').trim().toUpperCase();
        const cnt = Number(row.value || row.count || 0);
        if (lbl.includes('SSL') && lbl.includes('3')) map['SSL 3.0'] += cnt;
        else if (lbl.includes('1.0')) map['TLS 1.0'] += cnt;
        else if (lbl.includes('1.1')) map['TLS 1.1'] += cnt;
        else if (lbl.includes('1.2')) map['TLS 1.2'] += cnt;
        else if (lbl.includes('1.3')) map['TLS 1.3'] += cnt;
      }
    } else {
      for (const s of services) {
        for (const pv of s.tls_versions || []) {
          const u = String(pv).toUpperCase();
          if (u.includes('SSL') && u.includes('3')) map['SSL 3.0'] += 1;
          else if (u.includes('1.0')) map['TLS 1.0'] += 1;
          else if (u.includes('1.1')) map['TLS 1.1'] += 1;
          else if (u.includes('1.2')) map['TLS 1.2'] += 1;
          else if (u.includes('1.3')) map['TLS 1.3'] += 1;
        }
      }
    }
    const list = [
      { label: 'SSL 3.0', count: map['SSL 3.0'], color: '#9F1D14' },
      { label: 'TLS 1.0', count: map['TLS 1.0'], color: '#9F1D14' },
      { label: 'TLS 1.1', count: map['TLS 1.1'], color: '#E8892B' },
      { label: 'TLS 1.2', count: map['TLS 1.2'], color: '#7C55D6' },
      { label: 'TLS 1.3', count: map['TLS 1.3'], color: '#2E8B57' },
    ];
    const total = list.reduce((s, r) => s + r.count, 0);
    const max = Math.max(1, ...list.map((r) => r.count));
    const deprecated = map['SSL 3.0'] + map['TLS 1.0'] + map['TLS 1.1'];
    return { list, total, max, deprecated, tls13: map['TLS 1.3'] };
  }, [enterpriseData, services]);

  // Certificates & Service verification
  const certStats = useMemo(() => {
    const expiredOrSoon = certs.filter((c) => {
      const st = String(c.validity_status || c.status || '').toLowerCase();
      return st.includes('expired') || st.includes('expiring');
    }).length;
    const suspicious = certs.filter((c) => {
      const st = String(c.validity_status || '').toLowerCase();
      return st.includes('suspicious') || st.includes('epoch') || String(c.id || '').startsWith('PROV-CERT');
    }).length;
    return { total: certs.length, expiredOrSoon, suspicious };
  }, [certs]);

  const svcVerif = useMemo(() => {
    let confirmed = 0;
    let identified = 0;
    let unsupported = 0;
    let failed = 0;
    let openOnly = 0;
    for (const s of services) {
      const st = String(s.crypto_state || s.status || '').toLowerCase();
      if (st.includes('confirmed_tls') || st.includes('confirmed_ssh') || st.includes('confirmed_crypto')) confirmed += 1;
      else if (st.includes('unsupported')) unsupported += 1;
      else if (st.includes('failed')) failed += 1;
      else if (st.includes('open_port')) openOnly += 1;
      else identified += 1;
    }
    return { confirmed, identified, unsupported, failed, openOnly, total: services.length };
  }, [services]);

  // Top 7 algorithms normalized (deduped by uppercase name)
  const topAlgorithms = useMemo(() => {
    const counts = new Map();
    for (const impl of implementations) {
      const name = String(impl.algorithm || '').trim();
      if (!name) continue;
      const key = name.toUpperCase();
      const prev = counts.get(key);
      if (prev) {
        prev.count += 1;
      } else {
        counts.set(key, { name, count: 1, ...classifyAlgorithmGroup(impl) });
      }
    }
    return Array.from(counts.values())
      .sort((a, b) => b.count - a.count)
      .slice(0, 7);
  }, [implementations]);

  const algFilterDefs = [
    { id: 'all', label: 'All' },
    { id: 'weak', label: 'Weak' },
    { id: 'qv', label: 'Quantum-vulnerable' },
    { id: 'watch', label: 'Monitor' },
    { id: 'ok', label: 'Adequate' },
  ];

  const visibleAlgs = topAlgorithms.filter((a) => algFilter === 'all' || a.g === algFilter);
  const maxAlgCount = Math.max(1, ...topAlgorithms.map((a) => a.count));

  // Suggested next actions (dynamically grounded in live DB counts)
  const sha1Count = topAlgorithms.find((a) => a.name.toUpperCase().includes('SHA-1') || a.name.toUpperCase() === 'SHA1')?.count || 0;
  const rsaDheCount = topAlgorithms
    .filter((a) => /RSA|DHE/i.test(a.name))
    .reduce((sum, a) => sum + a.count, 0);

  const nextActions = [
    {
      n: 1,
      title: 'Retire SSL 3.0, TLS 1.0 and TLS 1.1',
      desc: protoCounts.deprecated > 0
        ? `${protoCounts.deprecated} observation(s) use deprecated protocols. Raise the minimum to TLS 1.2, then enable TLS 1.3.`
        : 'Verify TLS 1.2 minimum policy and plan TLS 1.3 rollout across all endpoints.',
      view: 'services_protocols',
    },
    {
      n: 2,
      title: 'Replace SHA-1 and classically weak primitives',
      desc: sha1Count > 0 ? `SHA-1 observed in ${sha1Count} implementation(s). Migrate signatures and hashes to SHA-256/SHA-384.` : 'Monitor algorithm inventory for any legacy SHA-1, MD5, RC4, or 3DES usage.',
      view: 'algorithm_inventory',
    },
    {
      n: 3,
      title: `Work through the ${prioCounts.p1} P1 immediate implementations`,
      desc: 'Group findings by asset so each maintenance window resolves multiple classical weaknesses at once.',
      view: 'migration_roadmap',
    },
    {
      n: 4,
      title: `Review ${certStats.suspicious} certificate(s) with suspicious or provisional metadata`,
      desc: `${certStats.expiredOrSoon} expired or expiring within 30 days. Verify DER/SPKI provenance and CA trust chains.`,
      view: 'certificate_inventory',
    },
    {
      n: 5,
      title: 'Plan hybrid PQC for RSA and DHE',
      desc: `${rsaDheCount || qvCount} implementation(s) rely on Shor-vulnerable asymmetric mechanisms. Prioritize long-lived HNDL services first.`,
      view: 'pqc_discovery',
    },
  ];

  // Dynamic data quality checks
  const dqItems = useMemo(() => {
    const out = [];
    const hndlCount = k.hndl_high_risk?.value ?? 0;
    if (qvCount > 0 && hndlCount === 0) {
      out.push({
        title: 'HNDL exposure shows 0 high-risk assets',
        desc: `${qvCount} implementations are quantum-vulnerable; verify data-lifetime (X) and migration-duration (Y) inputs in the HNDL view.`,
        view: 'hndl_assessment',
      });
    }
    if (unknownPqcServices > 0) {
      out.push({
        title: `PQC status unknown for ${unknownPqcServices} service(s)`,
        desc: `${pqcCapableServices} PQC-capable confirmed so far; unverified services mean PQC readiness may be understated.`,
        view: 'pqc_discovery',
      });
    }
    if (certStats.suspicious > 0) {
      out.push({
        title: `${certStats.suspicious} certificate(s) flagged for metadata verification`,
        desc: 'Provisional IDs or suspicious epoch dates require raw PEM/DER verification during the next authorized scan.',
        view: 'certificate_inventory',
      });
    }
    if (enterpriseData?.readiness?.overall_suppressed) {
      out.push({
        title: 'Overall readiness score is suppressed',
        desc: (enterpriseData.readiness.suppression_reasons || [])[0] || 'Minimum evidence and coverage gates have not yet been satisfied.',
        view: 'quantum_readiness',
      });
    }
    if (out.length === 0) {
      out.push({
        title: assets.length === 0 ? 'No assessment telemetry ingested yet' : 'No critical data-quality anomalies detected',
        desc: assets.length === 0
          ? 'Create an assessment and connect an authorized scanner to populate real cryptographic posture.'
          : 'Counts across canonical database, dashboards, and exports are reconciled.',
        view: assets.length === 0 ? 'create_assessment' : 'assessment_coverage',
      });
    }
    return out;
  }, [k, qvCount, unknownPqcServices, pqcCapableServices, certStats.suspicious, enterpriseData, assets.length]);

  const prioTotal = Math.max(1, prioCounts.p1 + prioCounts.p2 + prioCounts.p3 + prioCounts.p4 + prioCounts.retain);

  if (loading && !enterpriseData) {
    return <div className="ent-page"><div className="ent-table-card" style={{ padding: 32, textAlign: 'center', color: 'var(--text-muted)' }}>Loading executive posture…</div></div>;
  }

  return (
    <div className="ent-page" style={{ display: 'flex', flexDirection: 'column', gap: 22 }}>
      {/* Top Bar */}
      <div style={{ display: 'flex', flexWrap: 'wrap', gap: 12, alignItems: 'center', justifyContent: 'space-between' }}>
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 10, alignItems: 'center' }}>
          <span style={{ fontSize: 13, color: 'var(--text-muted)' }}>Overview / Executive dashboard</span>
          <span
            onClick={() => onNavigate?.('scanner_fleet')}
            style={{
              display: 'inline-flex',
              alignItems: 'center',
              gap: 8,
              padding: '5px 12px',
              borderRadius: 999,
              background: onlineWorkers > 0 ? '#DCFCE7' : '#FEF0C7',
              color: onlineWorkers > 0 ? '#14532D' : '#7A4100',
              fontSize: 12.5,
              fontWeight: 600,
              cursor: 'pointer',
            }}
          >
            <span style={{ width: 8, height: 8, borderRadius: '50%', background: onlineWorkers > 0 ? '#16A34A' : '#B54708' }} />
            {onlineWorkers > 0 ? `${onlineWorkers} Scanner Online` : 'Scanner offline'}
          </span>
          <span
            style={{
              display: 'inline-flex',
              alignItems: 'center',
              padding: '5px 12px',
              borderRadius: 999,
              background: 'var(--bg-surface)',
              border: '1px solid var(--border-subtle)',
              color: 'var(--text-muted)',
              fontSize: 12.5,
            }}
          >
            Your role: {String(userRole).charAt(0).toUpperCase() + String(userRole).slice(1)}
          </span>
        </div>

        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 10 }}>
          <button
            type="button"
            onClick={() => onNavigate?.('cbom')}
            style={{
              minHeight: 40,
              padding: '0 16px',
              borderRadius: 10,
              border: '1px solid var(--border-strong)',
              background: 'var(--bg-surface)',
              color: 'var(--text-primary)',
              fontSize: 13.5,
              fontWeight: 600,
              cursor: 'pointer',
            }}
          >
            Export CBOM
          </button>
          <button
            type="button"
            onClick={() => onNavigate?.('reports_exports')}
            style={{
              minHeight: 40,
              padding: '0 16px',
              borderRadius: 10,
              border: '1px solid var(--border-strong)',
              background: 'var(--bg-surface)',
              color: 'var(--text-primary)',
              fontSize: 13.5,
              fontWeight: 600,
              cursor: 'pointer',
            }}
          >
            Export report
          </button>
          <button
            type="button"
            onClick={() => onNavigate?.('create_assessment')}
            style={{
              minHeight: 40,
              padding: '0 16px',
              borderRadius: 10,
              border: 0,
              background: ACCENT,
              color: '#fff',
              fontSize: 13.5,
              fontWeight: 600,
              cursor: 'pointer',
            }}
          >
            + Create assessment
          </button>
        </div>
      </div>

      {/* Title */}
      <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
        <h1 style={{ margin: 0, fontSize: 32, lineHeight: 1.15, fontWeight: 700 }}>Cryptographic &amp; quantum posture</h1>
        <p style={{ margin: 0, fontSize: 14.5, color: 'var(--text-muted)' }}>
          {k.applications?.value ?? 0} application(s) · {assets.length} asset(s) · {services.length} service(s) · Ruleset Zeno-QRM v2.0.0
        </p>
      </div>

      {/* Freshness / Offline Notice */}
      <div
        style={{
          display: 'flex',
          flexWrap: 'wrap',
          gap: 12,
          alignItems: 'center',
          justifyContent: 'space-between',
          padding: '14px 18px',
          borderRadius: 12,
          background: onlineWorkers > 0 ? 'var(--bg-elevated)' : '#FFF7E0',
          border: `1px solid ${onlineWorkers > 0 ? 'var(--border-subtle)' : '#F3D68A'}`,
        }}
      >
        <p style={{ margin: 0, fontSize: 13.5, color: onlineWorkers > 0 ? 'var(--text-primary)' : '#5C3600', flex: '1 1 360px' }}>
          <strong>Figures reflect the last completed assessment ({lastScanDateStr}).</strong>{' '}
          {onlineWorkers > 0
            ? `${onlineWorkers} scanner(s) currently connected for scheduled or on-demand reassessment.`
            : 'The scanner fleet is offline, so nothing here has been re-checked since.'}
        </p>
        <button
          type="button"
          onClick={() => onNavigate?.('scanner_fleet')}
          style={{
            background: 'transparent',
            border: 0,
            padding: 0,
            fontSize: 13.5,
            fontWeight: 600,
            color: onlineWorkers > 0 ? ACCENT : '#7A4100',
            textDecoration: 'underline',
            cursor: 'pointer',
          }}
        >
          Open scanner fleet
        </button>
      </div>

      {/* 4 Hero KPIs */}
      <section aria-label="Headline indicators" style={{ display: 'flex', flexWrap: 'wrap', gap: 16 }}>
        <div
          className="ent-table-card"
          onClick={() => onNavigate?.('quantum_vulnerabilities')}
          style={{ flex: '1 1 220px', borderRadius: 16, padding: 20, display: 'flex', flexDirection: 'column', gap: 6, cursor: 'pointer' }}
        >
          <span style={{ fontSize: 13, fontWeight: 600, color: 'var(--text-muted)' }}>Quantum-vulnerable</span>
          <span style={{ fontSize: 44, fontWeight: 700, lineHeight: 1, color: qvCount > 0 ? '#912018' : 'var(--text-primary)' }}>{qvCount}</span>
          <span style={{ fontSize: 12.5, color: 'var(--text-muted)' }}>of {totalImpls} implementations · {qvPct}%</span>
        </div>

        <div
          className="ent-table-card"
          onClick={() => onNavigate?.('migration_roadmap')}
          style={{ flex: '1 1 220px', borderRadius: 16, padding: 20, display: 'flex', flexDirection: 'column', gap: 6, cursor: 'pointer' }}
        >
          <span style={{ fontSize: 13, fontWeight: 600, color: 'var(--text-muted)' }}>Fix now (P1)</span>
          <span style={{ fontSize: 44, fontWeight: 700, lineHeight: 1, color: prioCounts.p1 > 0 ? '#912018' : 'var(--text-primary)' }}>{prioCounts.p1}</span>
          <span style={{ fontSize: 12.5, color: 'var(--text-muted)' }}>classically weak or broken implementations</span>
        </div>

        <div
          className="ent-table-card"
          onClick={() => onNavigate?.('pqc_discovery')}
          style={{ flex: '1 1 220px', borderRadius: 16, padding: 20, display: 'flex', flexDirection: 'column', gap: 6, cursor: 'pointer' }}
        >
          <span style={{ fontSize: 13, fontWeight: 600, color: 'var(--text-muted)' }}>PQC-capable services</span>
          <span style={{ fontSize: 44, fontWeight: 700, lineHeight: 1 }}>
            {pqcCapableServices}
            <span style={{ fontSize: 22, color: 'var(--text-muted)' }}> / {services.length}</span>
          </span>
          <span style={{ fontSize: 12.5, color: 'var(--text-muted)' }}>
            {pqcCapableServices > 0 ? 'ML-KEM / ML-DSA / hybrid observed' : 'no ML-KEM, ML-DSA or hybrid observed'}
          </span>
        </div>

        <div
          className="ent-table-card"
          onClick={() => onNavigate?.('assessment_coverage')}
          style={{ flex: '1 1 220px', borderRadius: 16, padding: 20, display: 'flex', flexDirection: 'column', gap: 6, cursor: 'pointer' }}
        >
          <span style={{ fontSize: 13, fontWeight: 600, color: 'var(--text-muted)' }}>Assessment coverage</span>
          <span style={{ fontSize: 44, fontWeight: 700, lineHeight: 1, color: coveragePct >= 80 ? '#14532D' : 'var(--text-primary)' }}>{coveragePct}%</span>
          <span style={{ fontSize: 12.5, color: 'var(--text-muted)' }}>
            {assessedAssets} of {assets.length} assets · {unknownPostureAssets} with unknown posture
          </span>
        </div>
      </section>

      {/* Row 1: Migration Priority + Protocol Versions */}
      <div style={{ display: 'flex', flexWrap: 'wrap', gap: 16 }}>
        <section className="ent-table-card" style={{ flex: '1 1 460px', borderRadius: 16, padding: 22, display: 'flex', flexDirection: 'column', gap: 14 }}>
          <div>
            <h2 style={{ margin: 0, fontSize: 19 }}>Migration priority</h2>
            <p style={{ margin: '4px 0 0', fontSize: 12.5, color: 'var(--text-muted)' }}>{totalImpls} implementations by recommended action</p>
          </div>
          <div style={{ display: 'flex', height: 18, borderRadius: 9, overflow: 'hidden', gap: 2, background: 'var(--bg-subtle)' }}>
            {prioCounts.p1 > 0 && <div style={{ flex: `${prioCounts.p1} 1 0`, background: '#9F1D14' }} />}
            {prioCounts.p2 > 0 && <div style={{ flex: `${prioCounts.p2} 1 0`, background: '#E8892B' }} />}
            {prioCounts.p3 > 0 && <div style={{ flex: `${prioCounts.p3} 1 0`, background: '#7C55D6' }} />}
            {prioCounts.p4 > 0 && <div style={{ flex: `${prioCounts.p4} 1 0`, background: '#3B82C4' }} />}
            {prioCounts.retain > 0 && <div style={{ flex: `${prioCounts.retain} 1 0`, background: '#B9B5C7' }} />}
          </div>
          <div style={{ display: 'flex', flexDirection: 'column' }}>
            {[
              { color: '#9F1D14', label: 'P1 · Immediate', note: 'Replace weak or broken crypto', count: prioCounts.p1 },
              { color: '#E8892B', label: 'P2 · Short-term (HNDL)', note: 'Long-lived data at harvest risk', count: prioCounts.p2 },
              { color: '#7C55D6', label: 'P3 · Hybrid / PQC', note: 'Plan hybrid or PQC migration', count: prioCounts.p3 },
              { color: '#3B82C4', label: 'P4 · Crypto-agility', note: 'Make algorithms swappable', count: prioCounts.p4 },
              { color: '#B9B5C7', label: 'Retain / monitor', note: 'No action now', count: prioCounts.retain },
            ].map((row) => (
              <div
                key={row.label}
                style={{ display: 'flex', alignItems: 'center', gap: 12, padding: '10px 0', borderTop: '1px solid var(--border-subtle)', fontSize: 13.5 }}
              >
                <span style={{ width: 12, height: 12, borderRadius: 3, background: row.color, flexShrink: 0 }} />
                <span style={{ flex: 1, fontWeight: 600 }}>{row.label}</span>
                <span style={{ color: 'var(--text-muted)', fontSize: 12.5 }}>{row.note}</span>
                <span style={{ width: 48, textAlign: 'right', fontWeight: 700 }}>{row.count}</span>
              </div>
            ))}
          </div>
        </section>

        <section className="ent-table-card" style={{ flex: '1 1 360px', borderRadius: 16, padding: 22, display: 'flex', flexDirection: 'column', gap: 14 }}>
          <div>
            <h2 style={{ margin: 0, fontSize: 19 }}>Protocol versions in use</h2>
            <p style={{ margin: '4px 0 0', fontSize: 12.5, color: 'var(--text-muted)' }}>{protoCounts.total} confirmed or identified TLS observations</p>
          </div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 13 }}>
            {protoCounts.list.map((p) => (
              <div key={p.label} style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
                <span style={{ flex: '0 0 74px', fontSize: 13.5 }}>{p.label}</span>
                <div style={{ flex: 1, height: 10, background: 'var(--bg-subtle)', borderRadius: 5, overflow: 'hidden' }}>
                  {p.count > 0 && <div style={{ width: `${Math.max(4, Math.round((p.count / protoCounts.max) * 100))}%`, height: '100%', background: p.color, borderRadius: 5 }} />}
                </div>
                <span style={{ width: 32, textAlign: 'right', fontWeight: 700, fontSize: 13.5 }}>{p.count}</span>
              </div>
            ))}
          </div>
          <p
            style={{
              margin: 0,
              padding: '12px 14px',
              borderRadius: 10,
              background: protoCounts.deprecated > 0 ? '#FEE4E2' : '#DCFCE7',
              color: protoCounts.deprecated > 0 ? '#7A1A12' : '#14532D',
              fontSize: 12.5,
            }}
          >
            <strong>{protoCounts.deprecated} of {protoCounts.total}</strong> observations use SSL 3.0, TLS 1.0 or TLS 1.1.{' '}
            {protoCounts.tls13 === 0 ? 'TLS 1.3 was not observed.' : `TLS 1.3 observed on ${protoCounts.tls13} endpoint(s).`}
          </p>
        </section>
      </div>

      {/* Row 2: Suggested Next Actions + Certificates & Verification */}
      <div style={{ display: 'flex', flexWrap: 'wrap', gap: 16 }}>
        <section className="ent-table-card" style={{ flex: '1 1 460px', borderRadius: 16, padding: 22, display: 'flex', flexDirection: 'column', gap: 10 }}>
          <div>
            <h2 style={{ margin: 0, fontSize: 19 }}>Suggested next actions</h2>
            <p style={{ margin: '4px 0 0', fontSize: 12.5, color: 'var(--text-muted)' }}>Ordered by risk reduction per effort</p>
          </div>
          {nextActions.map((act) => (
            <div
              key={act.n}
              onClick={() => onNavigate?.(act.view)}
              style={{ display: 'flex', gap: 14, padding: '12px 0', borderTop: '1px solid var(--border-subtle)', cursor: 'pointer' }}
            >
              <span
                style={{
                  flex: '0 0 28px',
                  height: 28,
                  borderRadius: '50%',
                  background: '#EDE7FB',
                  color: '#4B2A9B',
                  fontWeight: 700,
                  fontSize: 13.5,
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'center',
                }}
              >
                {act.n}
              </span>
              <div style={{ flex: 1 }}>
                <div style={{ fontSize: 14.5, fontWeight: 600 }}>{act.title}</div>
                <div style={{ fontSize: 12.5, color: 'var(--text-muted)', marginTop: 2 }}>{act.desc}</div>
              </div>
            </div>
          ))}
        </section>

        <section className="ent-table-card" style={{ flex: '1 1 360px', borderRadius: 16, padding: 22, display: 'flex', flexDirection: 'column', gap: 18 }}>
          <div>
            <h2 style={{ margin: 0, fontSize: 19 }}>Certificates &amp; verification</h2>
            <p style={{ margin: '4px 0 0', fontSize: 12.5, color: 'var(--text-muted)' }}>How much of the estate was actually confirmed</p>
          </div>
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 10 }}>
            <div style={{ flex: '1 1 90px', padding: 12, borderRadius: 12, background: 'var(--bg-subtle)' }}>
              <div style={{ fontSize: 26, fontWeight: 700 }}>{certStats.total}</div>
              <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>certificates</div>
            </div>
            <div style={{ flex: '1 1 90px', padding: 12, borderRadius: 12, background: certStats.expiredOrSoon > 0 ? '#FEE4E2' : '#DCFCE7' }}>
              <div style={{ fontSize: 26, fontWeight: 700, color: certStats.expiredOrSoon > 0 ? '#912018' : '#14532D' }}>{certStats.expiredOrSoon}</div>
              <div style={{ fontSize: 12, color: certStats.expiredOrSoon > 0 ? '#912018' : '#14532D' }}>expired or expiring</div>
            </div>
            <div style={{ flex: '1 1 90px', padding: 12, borderRadius: 12, background: '#FEF0C7' }}>
              <div style={{ fontSize: 26, fontWeight: 700, color: '#7A4100' }}>{certStats.suspicious}</div>
              <div style={{ fontSize: 12, color: '#7A4100' }}>suspicious metadata</div>
            </div>
          </div>
          <div>
            <div style={{ fontSize: 13.5, fontWeight: 600, marginBottom: 8 }}>Service verification · {svcVerif.total} services</div>
            <div style={{ display: 'flex', height: 15, borderRadius: 8, overflow: 'hidden', gap: 2, background: 'var(--bg-subtle)' }}>
              {svcVerif.confirmed > 0 && <div style={{ flex: `${svcVerif.confirmed} 1 0`, background: '#2E8B57' }} />}
              {svcVerif.identified > 0 && <div style={{ flex: `${svcVerif.identified} 1 0`, background: '#7C55D6' }} />}
              {svcVerif.unsupported > 0 && <div style={{ flex: `${svcVerif.unsupported} 1 0`, background: '#B9B5C7' }} />}
              {svcVerif.failed > 0 && <div style={{ flex: `${svcVerif.failed} 1 0`, background: '#E8892B' }} />}
              {svcVerif.openOnly > 0 && <div style={{ flex: `${svcVerif.openOnly} 1 0`, background: '#9F1D14' }} />}
            </div>
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: '6px 14px', marginTop: 10, fontSize: 12.5, color: 'var(--text-muted)' }}>
              <span>{svcVerif.confirmed} confirmed TLS/SSH</span>
              <span>{svcVerif.identified} identified</span>
              <span>{svcVerif.unsupported} unsupported protocol</span>
              <span>{svcVerif.failed} failed handshake</span>
              <span>{svcVerif.openOnly} open port only</span>
            </div>
          </div>
        </section>
      </div>

      {/* Algorithms in Use */}
      <section className="ent-table-card" style={{ borderRadius: 16, padding: 22, display: 'flex', flexDirection: 'column', gap: 14 }}>
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 12, alignItems: 'center', justifyContent: 'space-between' }}>
          <div>
            <h2 style={{ margin: 0, fontSize: 19 }}>Algorithms in use</h2>
            <p style={{ margin: '4px 0 0', fontSize: 12.5, color: 'var(--text-muted)' }}>Top seven by implementation count · Ruleset Zeno-QRM v2.0.0</p>
          </div>
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }} role="group" aria-label="Filter algorithms">
            {algFilterDefs.map((f) => {
              const n = f.id === 'all' ? topAlgorithms.length : topAlgorithms.filter((a) => a.g === f.id).length;
              const on = algFilter === f.id;
              return (
                <button
                  key={f.id}
                  type="button"
                  aria-pressed={on}
                  onClick={() => setAlgFilter(f.id)}
                  style={{
                    minHeight: 38,
                    padding: '0 14px',
                    borderRadius: 999,
                    fontSize: 13,
                    fontWeight: 600,
                    cursor: 'pointer',
                    border: `1px solid ${on ? ACCENT : 'var(--border-strong)'}`,
                    background: on ? ACCENT : 'var(--bg-surface)',
                    color: on ? '#fff' : 'var(--text-primary)',
                  }}
                >
                  {f.label} <span style={{ opacity: 0.8 }}>{n}</span>
                </button>
              );
            })}
          </div>
        </div>
        <div style={{ display: 'flex', flexDirection: 'column' }}>
          {visibleAlgs.map((r) => (
            <div
              key={r.name}
              style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: '10px 16px', padding: '11px 0', borderTop: '1px solid var(--border-subtle)' }}
            >
              <div style={{ flex: '0 0 150px', fontSize: 14.5, fontWeight: 600 }}>{r.name}</div>
              <div style={{ flex: '1 1 200px', height: 10, background: 'var(--bg-subtle)', borderRadius: 5, overflow: 'hidden' }}>
                <div style={{ height: '100%', borderRadius: 5, width: `${Math.max(4, Math.round((r.count / maxAlgCount) * 100))}%`, background: r.bar }} />
              </div>
              <div style={{ flex: '0 0 42px', textAlign: 'right', fontWeight: 700 }}>{r.count}</div>
              <div style={{ flex: '0 0 165px' }}>
                <span style={{ display: 'inline-block', padding: '4px 12px', borderRadius: 999, fontSize: 12.5, fontWeight: 600, background: r.bg, color: r.fg }}>
                  {r.label}
                </span>
              </div>
            </div>
          ))}
          {visibleAlgs.length === 0 && (
            <div style={{ padding: '16px 0', color: 'var(--text-muted)', fontSize: 13 }}>
              No algorithms match this filter yet.
            </div>
          )}
        </div>
        <button
          type="button"
          onClick={() => onNavigate?.('algorithm_inventory')}
          style={{ alignSelf: 'flex-start', background: 'transparent', border: 0, padding: 0, fontSize: 13.5, fontWeight: 600, color: ACCENT, textDecoration: 'underline', cursor: 'pointer' }}
        >
          Open full algorithm inventory
        </button>
      </section>

      {/* Data Quality Review */}
      <section className="ent-table-card" style={{ borderRadius: 16, padding: 22, display: 'flex', flexDirection: 'column', gap: 14 }}>
        <div>
          <h2 style={{ margin: 0, fontSize: 19 }}>Needs review before you rely on these numbers</h2>
          <p style={{ margin: '4px 0 0', fontSize: 12.5, color: 'var(--text-muted)' }}>Items in the current posture that need human verification or additional evidence.</p>
        </div>
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 12 }}>
          {dqItems.map((item, idx) => (
            <div
              key={idx}
              onClick={() => onNavigate?.(item.view)}
              style={{ flex: '1 1 260px', padding: 16, borderRadius: 12, background: '#FFF7E0', border: '1px solid #F3D68A', cursor: 'pointer' }}
            >
              <div style={{ fontSize: 13.5, fontWeight: 700, color: '#5C3600' }}>{item.title}</div>
              <p style={{ margin: '6px 0 0', fontSize: 12.5, color: '#5C3600', lineHeight: 1.5 }}>{item.desc}</p>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
