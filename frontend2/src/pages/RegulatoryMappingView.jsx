import React, { useEffect, useMemo, useState } from 'react';
import { apiDownload, apiFetch } from '../api.js';

const ACCENT = '#6638c3';

function mapEvaluationBadge(rawStatus) {
  const s = String(rawStatus || '').toLowerCase();
  if (s === 'non_compliant') return { bucket: 'gap', label: 'Gap found', bg: '#FEE4E2', fg: '#912018' };
  if (s === 'partially_compliant') return { bucket: 'rev', label: 'Needs review', bg: '#FEF0C7', fg: '#7A4100' };
  if (s === 'not_verified' || s === 'not_assessed') return { bucket: 'evi', label: 'Evidence needed', bg: '#E0ECFB', fg: '#1E4E8C' };
  if (s === 'not_applicable') return { bucket: 'rev', label: 'Awaiting baseline activation', bg: '#FEF0C7', fg: '#7A4100' };
  if (s === 'compliant') return { bucket: 'ok', label: 'No scan gap observed', bg: '#DCFCE7', fg: '#14532D' };
  return { bucket: 'evi', label: rawStatus || 'Evidence needed', bg: '#E0ECFB', fg: '#1E4E8C' };
}

export default function RegulatoryMappingView({ enterpriseData, scans = [], onNavigate }) {
  const [tab, setTab] = useState('all');
  const [openId, setOpenId] = useState(null);
  const [loading, setLoading] = useState(true);
  const [errorMsg, setErrorMsg] = useState('');
  const [complianceData, setComplianceData] = useState({ baselines: [], evaluations: [] });
  const [exporting, setExporting] = useState(false);

  const loadCompliance = async () => {
    setLoading(true);
    setErrorMsg('');
    try {
      const res = await apiFetch('/api/enterprise/compliance');
      setComplianceData({
        baselines: Array.isArray(res?.baselines) ? res.baselines : [],
        evaluations: Array.isArray(res?.evaluations) ? res.evaluations : [],
      });
    } catch (err) {
      setErrorMsg(err.message || 'Failed to load regulatory baselines from database.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadCompliance();
  }, []);

  const assets = enterpriseData?.assets || [];
  const implementations = enterpriseData?.crypto_register?.implementations || [];
  const pqcItems = enterpriseData?.pqc_discovery?.items || [];

  const qvCount = implementations.filter((i) => String(i.quantum_classification || '').toLowerCase().includes('vulnerable')).length;
  const pqcCapable = pqcItems.filter((p) => {
    const s = String(p.status || '').toLowerCase();
    return s.includes('negotiated') || s.includes('hybrid') || s.includes('supported') || s.includes('ready');
  }).length;

  const lastScanTs = scans?.[0]?.completed_at || scans?.[0]?.created_at || null;
  const formattedDate = lastScanTs
    ? new Date(lastScanTs).toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' })
    : 'No completed assessment yet';

  const hasAssessmentData = assets.length > 0 || implementations.length > 0 || (scans || []).length > 0;

  // 100% DB-driven evaluations from `compliance_baselines` (only mapped once assessment data exists!)
  const controls = useMemo(() => {
    if (!hasAssessmentData) return [];
    return (complianceData.evaluations || []).map((ev) => {
      const badge = mapEvaluationBadge(ev.status);
      return {
        id: ev.id,
        baselineId: ev.baseline_id,
        fw: ev.baseline_name || ev.authority || 'Baseline',
        ctl: ev.control || '—',
        title: ev.requirement || 'Control requirement',
        bucket: badge.bucket,
        badge,
        found: [
          ev.evidence || '',
          ev.gaps && ev.gaps !== 'None' ? `Gaps: ${ev.gaps}` : '',
          ev.affected_assets_count > 0 ? `Affected assets: ${ev.affected_assets_count}` : '',
        ]
          .filter(Boolean)
          .join(' '),
        needed: ev.actions || 'Confirm applicability and attach organizational policy or key-custody attestation.',
      };
    });
  }, [complianceData.evaluations, hasAssessmentData]);

  // Dynamic framework filter tabs directly from DB baselines
  const frameworkTabs = useMemo(() => {
    const seen = new Map();
    for (const c of controls) {
      seen.set(c.fw, (seen.get(c.fw) || 0) + 1);
    }
    return [
      { id: 'all', label: 'All', count: controls.length },
      ...Array.from(seen.entries()).map(([fw, count]) => ({ id: fw, label: fw, count })),
    ];
  }, [controls]);

  const rows = controls.filter((c) => tab === 'all' || c.fw === tab);
  const countBucket = (b) => controls.filter((c) => c.bucket === b).length;
  const activeFrameworksLine = (complianceData.baselines || []).map((b) => `${b.framework_code} (${b.version})`).join(', ') || 'No baselines configured in DB';

  const handleExportEvidencePack = async () => {
    setExporting(true);
    try {
      await apiDownload('/api/enterprise/reports/generate?type=compliance&format=pdf&download=true', 'zeno-regulatory-evidence-pack.pdf');
    } finally {
      setExporting(false);
    }
  };

  return (
    <div className="ent-page" style={{ display: 'flex', flexDirection: 'column', gap: 22 }}>
      {/* Top Bar */}
      <div style={{ display: 'flex', flexWrap: 'wrap', gap: 12, alignItems: 'center', justifyContent: 'space-between' }}>
        <span style={{ fontSize: 13, color: 'var(--text-muted)' }}>Readiness / Regulatory Mapping</span>
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 10 }}>
          <button
            type="button"
            onClick={() => onNavigate?.('baselines')}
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
            Manage Baselines ({complianceData.baselines.length})
          </button>
          <button
            type="button"
            onClick={() => onNavigate?.('executive_dashboard')}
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
            Back to dashboard
          </button>
          <button
            type="button"
            disabled={exporting}
            onClick={handleExportEvidencePack}
            style={{
              minHeight: 40,
              padding: '0 18px',
              borderRadius: 10,
              border: 0,
              background: ACCENT,
              color: '#fff',
              fontSize: 13.5,
              fontWeight: 600,
              cursor: 'pointer',
            }}
          >
            {exporting ? 'Exporting…' : 'Export evidence pack'}
          </button>
        </div>
      </div>

      {/* Title */}
      <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
        <h1 style={{ margin: 0, fontSize: 32, lineHeight: 1.15, fontWeight: 700 }}>Regulatory Mapping</h1>

      </div>

      {/* How to read this callout */}
      <div style={{ padding: '14px 18px', borderRadius: 12, background: '#F4F0FD', border: '1px solid #D9CEF5' }}>
        <p style={{ margin: 0, fontSize: 13.5, color: '#33206B', lineHeight: 1.55 }}>
          <strong>How to read this.</strong> Every control and status below is loaded live from your database&apos;s{' '}
          <code>compliance_baselines</code> and evaluated against canonical scan evidence. A scan can show a gap but cannot prove a control is met,
          so confirm applicability in <strong>Manage Baselines</strong> and validate with your assessor.
        </p>
      </div>

      {errorMsg && (
        <div className="ent-table-card" style={{ borderLeft: '4px solid #B42318', padding: 14, fontSize: 13.5 }}>
          {errorMsg}
        </div>
      )}

      {/* 4 Summary KPI Cards */}
      <section aria-label="Summary" style={{ display: 'flex', flexWrap: 'wrap', gap: 16 }}>
        <div className="ent-table-card" style={{ flex: '1 1 190px', borderRadius: 16, padding: 20, display: 'flex', flexDirection: 'column', gap: 6 }}>
          <span style={{ fontSize: 13, fontWeight: 600, color: 'var(--text-muted)' }}>Controls mapped</span>
          <span style={{ fontSize: 42, fontWeight: 700, lineHeight: 1 }}>{controls.length}</span>
        </div>
        <div className="ent-table-card" style={{ flex: '1 1 190px', borderRadius: 16, padding: 20, display: 'flex', flexDirection: 'column', gap: 6 }}>
          <span style={{ fontSize: 13, fontWeight: 600, color: '#912018' }}>Gap found</span>
          <span style={{ fontSize: 42, fontWeight: 700, lineHeight: 1, color: '#912018' }}>{countBucket('gap')}</span>
        </div>
        <div className="ent-table-card" style={{ flex: '1 1 190px', borderRadius: 16, padding: 20, display: 'flex', flexDirection: 'column', gap: 6 }}>
          <span style={{ fontSize: 13, fontWeight: 600, color: '#7A4100' }}>Needs review</span>
          <span style={{ fontSize: 42, fontWeight: 700, lineHeight: 1, color: '#7A4100' }}>{countBucket('rev')}</span>
        </div>
        <div className="ent-table-card" style={{ flex: '1 1 190px', borderRadius: 16, padding: 20, display: 'flex', flexDirection: 'column', gap: 6 }}>
          <span style={{ fontSize: 13, fontWeight: 600, color: '#1E4E8C' }}>Evidence needed</span>
          <span style={{ fontSize: 42, fontWeight: 700, lineHeight: 1, color: '#1E4E8C' }}>{countBucket('evi')}</span>
        </div>
      </section>

      {/* Controls List & Dynamic Framework Filter Pills */}
      <section className="ent-table-card" style={{ borderRadius: 16, padding: 22, display: 'flex', flexDirection: 'column', gap: 14 }}>
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 12, alignItems: 'center', justifyContent: 'space-between' }}>
          <h2 style={{ margin: 0, fontSize: 19 }}>Controls and what the scan found</h2>
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }} role="group" aria-label="Filter by framework">
            {frameworkTabs.map((d) => {
              const on = tab === d.id;
              return (
                <button
                  key={d.id}
                  type="button"
                  aria-pressed={on}
                  onClick={() => {
                    setTab(d.id);
                    setOpenId(null);
                  }}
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
                  {d.label} <span style={{ opacity: 0.8 }}>{d.count}</span>
                </button>
              );
            })}
          </div>
        </div>

        {loading ? (
          <div style={{ padding: 20, color: 'var(--text-muted)', fontSize: 13.5 }}>Loading controls from database…</div>
        ) : rows.length === 0 ? (
          <div style={{ padding: 24, textAlign: 'center', color: 'var(--text-muted)', fontSize: 13.5, display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 12 }}>
            <div>
              {!hasAssessmentData
                ? 'No scan or assessment data in the database yet. Run an assessment to map live findings against your configured regulatory baselines.'
                : 'No regulatory baselines found in database. Open Manage Baselines to add or activate frameworks.'}
            </div>
            <div style={{ display: 'flex', gap: 10 }}>
              <button
                type="button"
                onClick={() => onNavigate?.('create_assessment')}
                style={{ minHeight: 38, padding: '0 16px', borderRadius: 10, border: 0, background: ACCENT, color: '#fff', fontSize: 13, fontWeight: 600, cursor: 'pointer' }}
              >
                + Create assessment
              </button>
              <button
                type="button"
                onClick={() => onNavigate?.('baselines')}
                style={{ minHeight: 38, padding: '0 16px', borderRadius: 10, border: '1px solid var(--border-strong)', background: 'var(--bg-surface)', color: 'var(--text-primary)', fontSize: 13, fontWeight: 600, cursor: 'pointer' }}
              >
                Manage Baselines ({complianceData.baselines.length})
              </button>
            </div>
          </div>
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column' }}>
            {rows.map((r) => {
              const open = openId === r.id;
              return (
                <div key={r.id} style={{ borderTop: '1px solid var(--border-subtle)', padding: '14px 0', display: 'flex', flexDirection: 'column', gap: 12 }}>
                  <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: '10px 16px' }}>
                    <div style={{ flex: '0 0 175px' }}>
                      <div style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>{r.fw}</div>
                      <div style={{ fontSize: 14.5, fontWeight: 700 }}>{r.ctl}</div>
                    </div>
                    <div style={{ flex: '1 1 260px', fontSize: 14.5, fontWeight: 600 }}>{r.title}</div>
                    <span
                      style={{
                        display: 'inline-block',
                        padding: '5px 12px',
                        borderRadius: 999,
                        fontSize: 12.5,
                        fontWeight: 600,
                        background: r.badge.bg,
                        color: r.badge.fg,
                      }}
                    >
                      {r.badge.label}
                    </span>
                    <button
                      type="button"
                      aria-expanded={open}
                      onClick={() => setOpenId(open ? null : r.id)}
                      style={{
                        minHeight: 38,
                        padding: '0 14px',
                        borderRadius: 10,
                        border: '1px solid var(--border-strong)',
                        background: 'var(--bg-surface)',
                        color: 'var(--text-primary)',
                        fontSize: 13,
                        fontWeight: 600,
                        cursor: 'pointer',
                      }}
                    >
                      {open ? 'Hide details' : 'Show details'}
                    </button>
                  </div>

                  {open && (
                    <div style={{ display: 'flex', flexWrap: 'wrap', gap: 16, padding: 16, borderRadius: 12, background: 'var(--bg-subtle)' }}>
                      <div style={{ flex: '1 1 280px' }}>
                        <div style={{ fontSize: 11.5, fontWeight: 700, color: 'var(--text-muted)', marginBottom: 4 }}>WHAT THE SCAN FOUND</div>
                        <div style={{ fontSize: 13.5, lineHeight: 1.55 }}>{r.found || 'No technical scan evidence observed for this control yet.'}</div>
                      </div>
                      <div style={{ flex: '1 1 280px' }}>
                        <div style={{ fontSize: 11.5, fontWeight: 700, color: 'var(--text-muted)', marginBottom: 4 }}>STILL NEEDED FROM YOU</div>
                        <div style={{ fontSize: 13.5, lineHeight: 1.55 }}>{r.needed}</div>
                      </div>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </section>

      {/* Independent Post-Quantum Readiness Context Card */}
      <section className="ent-table-card" style={{ borderRadius: 16, padding: 22, display: 'flex', flexDirection: 'column', gap: 8 }}>
        <h2 style={{ margin: 0, fontSize: 19 }}>Post-quantum readiness</h2>
        <p style={{ margin: 0, fontSize: 13.5, color: 'var(--text-muted)', lineHeight: 1.55 }}>
          No PQC-specific requirement is mixed into classical compliance gaps. The <strong>{qvCount}</strong> quantum-vulnerable implementation(s) and{' '}
          <strong>{pqcCapable}</strong> PQC-capable service(s) are tracked separately as readiness context.
        </p>
        <button
          type="button"
          onClick={() => onNavigate?.('executive_dashboard')}
          style={{
            alignSelf: 'flex-start',
            background: 'transparent',
            border: 0,
            padding: 0,
            fontSize: 13.5,
            fontWeight: 600,
            color: ACCENT,
            textDecoration: 'underline',
            cursor: 'pointer',
          }}
        >
          See the readiness numbers on the dashboard
        </button>
      </section>
    </div>
  );
}
