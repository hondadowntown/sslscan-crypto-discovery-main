import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { apiFetch } from '../api.js';
import EnterpriseDataTable from '../components/EnterpriseDataTable.jsx';
import RecordDrawer from '../components/RecordDrawer.jsx';
import { PageHeader } from './dashboardShared.jsx';
import { exportRowsCsv } from '../utils/tableExport.js';
import {
  AVAILABILITY_LABEL,
  METRIC_COLUMNS,
  METRIC_FIELDS,
  attentionList,
  attentionNote,
  blockerText,
  formatCoverage,
  formatDate,
  formatFraction,
  formatScore,
  formatValue,
  gaugeBands,
  gaugeValue,
  heatColor,
  instrumentTone,
  limitsOf,
  readinessLabel,
  scorePct,
  toneOf,
} from '../utils/zeiView.js';
import '../stitch-dashboards.css';
import '../executive-intelligence.css';

// Executive Intelligence: the ZENO Executive Intelligence model (8 perspectives, 24 metrics)
// scored on this instance's own evidence by GET /api/enterprise/executive-intelligence.
// The page only shows what the API returned. A metric without enough evidence is withheld,
// never shown as zero, and the overall score appears only when all eight perspectives are scored.
// The page sends no write request.

// The drawer shows the metric as the API sent it, without the page's own helper fields.
const drawerRow = ({ tone, why, fraction, ...m }) => m;

export const ZEI_PATH = '/api/enterprise/executive-intelligence';

const TICKS = Array.from({ length: 100 }, (_, i) => i);
const pt = (cx, cy, r, a) => [cx + r * Math.cos(a), cy + r * Math.sin(a)].map((v) => v.toFixed(2));

function StatusChip({ status }) {
  return <span className={`zei-chip zei-tone-${toneOf(status)}`}>{status || 'Withheld'}</span>;
}

// Full readiness dial: 100 ticks around a filled disc, coloured by the model's bands.
function ReadinessDial({ score, t }) {
  const known = scorePct(score) !== null;
  const n = known ? scorePct(score) : 0;
  const lit = Math.round(n);
  const centre = known ? heatColor(n, t) : 'var(--zei-g-dim)';
  const label = readinessLabel(score, t);
  return (
    <svg className="zei-dial" viewBox="0 0 300 300" role="img"
      aria-label={known ? `Overall score ${formatScore(score)} of 100, ${label}` : 'Overall score: not scored'}>
      <defs>
        <radialGradient id="zei-dial-heat" cx="32%" cy="19%" r="95%">
          <stop offset="0%" stopColor={centre} />
          <stop offset="100%" stopColor={`color-mix(in srgb, ${centre} 48%, #102032)`} />
        </radialGradient>
      </defs>
      <circle cx="150" cy="150" r="118" fill="none" className="zei-dial-ring" />
      <circle cx="150" cy="150" r="111" fill="url(#zei-dial-heat)" stroke={centre} strokeWidth="1.2" />
      {TICKS.map((i) => {
        const a = -Math.PI / 2 + ((i + 0.5) * Math.PI * 2) / 100;
        const [x1, y1] = pt(150, 150, 127, a); const [x2, y2] = pt(150, 150, 142, a);
        return <line key={i} className={`zei-full-tick ${known && i < lit ? 'is-lit' : 'is-dim'}`} x1={x1} y1={y1} x2={x2} y2={y2} stroke={heatColor(i + 0.5, t)} />;
      })}
      <text className="zei-dial-number" x="150" y="160" textAnchor="middle">{known ? Math.round(n) : 'n.a.'}</text>
      <text className="zei-dial-label" x="150" y="190" textAnchor="middle">{known ? label : 'Not scored'}</text>
    </svg>
  );
}

// Fixed 100 cells, one per percentage point; only whole cells light up.
function SegmentedMeter({ score, status }) {
  const pct = scorePct(score);
  const lit = pct === null ? 0 : Math.round(pct);
  return (
    <span className={`zei-meter zei-meter-${instrumentTone(status)}${pct === null ? ' is-withheld' : ''}`} aria-hidden="true">
      <i style={{ width: `${lit}%` }} />
    </span>
  );
}

const arc = (cx, cy, r, from, to) => {
  const [ax, ay] = pt(cx, cy, r, Math.PI + (from * Math.PI) / 100);
  const [bx, by] = pt(cx, cy, r, Math.PI + (to * Math.PI) / 100);
  return `M${ax} ${ay} A${r} ${r} 0 0 1 ${bx} ${by}`;
};

// Half gauge for one metric on its raw percentage, with the model's bands (reversed where lower
// is better) and a needle. A withheld metric shows no needle and no lit ticks.
function HalfGauge({ m, t }) {
  const v = gaugeValue(m);
  const known = v !== null;
  const lit = known ? Math.round(v) : 0;
  const norm = (x) => (m.polarity === 'lower' ? 100 - x : x);
  return (
    <svg className="zei-half" viewBox="0 0 220 137" role="img"
      aria-label={known ? `${m.name}: ${formatValue(m)}, ${m.status}; ${m.polarity === 'lower' ? 'lower is better' : 'higher is better'}` : `${m.name}: withheld, ${m.evidenceGate}`}>
      {gaugeBands(t, m.polarity).map(([from, to, colour]) => (
        <path key={from} className="zei-half-band" d={arc(110, 112, 97, from, to)} stroke={colour} />
      ))}
      {TICKS.map((i) => {
        const a = Math.PI + ((i + 0.5) * Math.PI) / 100;
        const [x1, y1] = pt(110, 112, i % 10 === 0 ? 76 : 80, a); const [x2, y2] = pt(110, 112, 89, a);
        return <line key={i} className={`zei-half-tick ${known && i < lit ? 'is-lit' : 'is-dim'}`} x1={x1} y1={y1} x2={x2} y2={y2} stroke={heatColor(norm(i + 0.5), t)} />;
      })}
      <text x="110" y="83" textAnchor="middle" className={`zei-half-number${known ? '' : ' is-withheld'}`}>{known ? Math.round(v) : 'Withheld'}</text>
      {known && (
        <g className="zei-needle" style={{ '--zei-needle': `${v * 1.8}deg` }}>
          <path d="M114 110 L25 112 L114 114 Z" />
          <circle cx="110" cy="112" r="4.5" />
        </g>
      )}
      <text x="12" y="132" className="zei-half-end">0</text>
      <text x="208" y="132" textAnchor="end" className="zei-half-end">100</text>
    </svg>
  );
}

function Bands({ t }) {
  if (!t) return null;
  return (
    <ul className="zei-bands" aria-label="Priority bands">
      <li><span className="zei-swatch zei-tone-low" aria-hidden="true" />Low priority: {t.g} or more</li>
      <li><span className="zei-swatch zei-tone-medium" aria-hidden="true" />Medium priority: {t.a} to under {t.g}</li>
      <li><span className="zei-swatch zei-tone-high" aria-hidden="true" />High priority: under {t.a}</li>
      <li><span className="zei-swatch zei-tone-gap" aria-hidden="true" />Withheld: not enough evidence</li>
    </ul>
  );
}

export default function ExecutiveIntelligencePage() {
  const [state, setState] = useState({ data: null, loading: true, error: '' });
  const load = useCallback(async () => {
    setState((s) => ({ ...s, loading: true, error: '' }));
    // A failed refresh keeps the last result on screen, with the error above it.
    try { setState({ data: await apiFetch(ZEI_PATH), loading: false, error: '' }); }
    catch (err) { setState((s) => ({ data: s.data, loading: false, error: err.message || 'Request failed' })); }
  }, []);
  useEffect(() => { load(); }, [load]);
  return <ZeiDashboard state={state} onRefresh={load} />;
}

// The page body for a given API state ({ data, loading, error }); separate so it can be rendered
// with synthetic data in tests.
export function ZeiDashboard({ state, onRefresh }) {
  const load = onRefresh;
  const [persp, setPersp] = useState('ALL');
  const [open, setOpen] = useState(null);
  const z = state.data;
  const metrics = useMemo(() => (Array.isArray(z?.metrics) ? z.metrics : []), [z]);
  const perspectives = useMemo(() => (Array.isArray(z?.perspectives) ? z.perspectives : []), [z]);
  const attention = useMemo(() => attentionList(metrics, 10), [metrics]);
  const rows = useMemo(() => metrics
    .filter((m) => persp === 'ALL' || m.perspectiveId === persp)
    .map((m) => ({ ...m, fraction: formatFraction(m) })), [metrics, persp]);

  const columns = useMemo(() => METRIC_COLUMNS.map((c) => {
    if (c.key === 'value') return { ...c, render: (r) => formatValue(r) };
    if (c.key === 'coverage') return { ...c, render: (r) => formatCoverage(r) };
    if (c.key === 'status') return { ...c, render: (r) => <StatusChip status={r.status} /> };
    if (c.key === 'availability') return { ...c, render: (r) => AVAILABILITY_LABEL[r.availability] || r.availability };
    if (c.key === 'observedScore') return { ...c, render: (r) => formatScore(r.observedScore) };
    if (c.key === 'evidenceAge') return { ...c, render: (r) => (r.evidenceAge ?? '—') };
    return c;
  }), []);

  const showPerspective = (id) => {
    setPersp(id);
    if (typeof document !== 'undefined') document.getElementById('zei-metrics')?.scrollIntoView({ behavior: 'smooth', block: 'start' });
  };

  if (state.loading && !z) {
    return <div className="z-dash zei-page"><p className="zei-state" role="status">Loading executive intelligence…</p></div>;
  }
  if (!z) {
    return (
      <div className="z-dash zei-page">
        <div className="zei-state zei-error" role="alert">
          <p>Executive intelligence could not be loaded: {state.error}</p>
          <button type="button" className="zd-btn-secondary" onClick={load}>Try again</button>
        </div>
      </div>
    );
  }

  const ov = z.overall || {};
  const tOverall = limitsOf(z.thresholds, 'OVERALL');
  const scorable = perspectives.filter((p) => p.score !== null && p.score !== undefined).length;
  const outcome = ['BIM-001', 'BIM-002', 'REG-001', 'MIG-002'].map((id) => metrics.find((m) => m.id === id)).filter(Boolean);

  return (
    <div className="z-dash zei-page">
      <PageHeader
        subtitle={(
          <>
            {z.model} · thresholds {String(z.thresholdStatus || '').toLowerCase()} · {z.lastEvidenceAt ? <>last evidence <span className="zd-mono">{formatDate(z.lastEvidenceAt)}</span></> : 'no evidence date recorded'}
          </>
        )}
      >
        <button type="button" className="zd-btn-secondary" onClick={load} disabled={state.loading}>{state.loading ? 'Refreshing…' : 'Refresh'}</button>
        <button type="button" className="zd-btn-primary" onClick={() => exportRowsCsv('zeno-executive-intelligence.csv', METRIC_COLUMNS, metrics.map((m) => ({ ...m, fraction: formatFraction(m) })))}>Export CSV</button>
      </PageHeader>
      {state.error && <p className="zei-state zei-error" role="alert">Refresh failed: {state.error}. Showing the last result.</p>}

      <section className="zei-top">
        <article className="zei-card zei-hero" aria-labelledby="zei-hero-h">
          <h2 id="zei-hero-h" className="zei-card-title">Quantum readiness (%)</h2>
          <div className="zei-hero-dial"><ReadinessDial score={ov.score} t={tOverall} /></div>
          {ov.score === null || ov.score === undefined ? <p className="zei-note zei-hero-note">{ov.note}</p> : null}
          <div className="zei-hero-stats">
            <div><span>Scoring eligibility</span><strong>{ov.readyMetrics ?? 0} / {ov.scoredMetrics ?? 0}</strong></div>
            <div><span>Perspectives scorable</span><strong>{scorable} / {perspectives.length}</strong></div>
          </div>
        </article>

        <article className="zei-card" aria-labelledby="zei-sc-h">
          <h2 id="zei-sc-h" className="zei-card-title">Executive balanced scorecard (%)</h2>
          <p className="zei-card-sub">Composite KPI/KRI scores · select a perspective to see its metrics</p>
          <div className="zei-scorecard">
            {perspectives.map((p) => (
              <button key={p.id} type="button" className={`zei-sc-row zei-sc-${instrumentTone(p.status)}`} onClick={() => showPerspective(p.id)}
                aria-label={`Show ${p.name} metrics: ${p.score === null ? 'score withheld' : `${formatScore(p.score)} percent`}, ${p.status}`}>
                <span className="zei-sc-name" id={`zei-p-${p.id}`}>
                  {p.name}
                  {p.blockers?.length > 0 && (
                    <small className="zei-sc-block">{p.blockers.map((b) => `${b.id} ${b.gate}`).join(' · ')}</small>
                  )}
                </span>
                <SegmentedMeter score={p.score} status={p.status} />
                <span className="zei-sc-measure">
                  <strong>{p.score === null || p.score === undefined ? '—' : Math.round(p.score)}</strong>
                  <span className="zei-sc-status">{p.status}</span>
                </span>
              </button>
            ))}
          </div>
          <Bands t={tOverall} />
        </article>
      </section>

      <section className="zei-card" aria-labelledby="zei-att-h">
        <h2 id="zei-att-h" className="zei-card-title">Executive attention (%)</h2>
        <p className="zei-card-sub">Top {attention.length} concerns · evidence gaps first, then remediation priority</p>
        {attention.length === 0 ? (
          <p className="zei-note">No weighted metric is High or Medium priority, and none is missing evidence.</p>
        ) : (
          <ol className="zei-attention">
            {attention.map((m) => (
              <li key={m.id} className="zei-att-card">
                <button type="button" className="zei-link zei-att-title" aria-haspopup="dialog" onClick={() => setOpen(m)}>
                  {m.name} ({m.type})
                </button>
                <HalfGauge m={m} t={limitsOf(z.thresholds, m.id)} />
                <StatusChip status={m.status} />
                <p className="zei-meta">{attentionNote(m, perspectives)}</p>
              </li>
            ))}
          </ol>
        )}
      </section>

      <section className="zei-card" aria-labelledby="zei-ev-h">
        <h2 id="zei-ev-h" className="zei-card-title">Evidence behind the metrics</h2>
        <div className="zei-ev-grid">
          <dl className="zei-avail">
            <div><dt>Measured</dt><dd>{z.availability?.measured ?? 0}</dd><small>Counted directly from Zeno records</small></div>
            <div><dt>Proxy</dt><dd>{z.availability?.proxy ?? 0}</dd><small>The closest record Zeno keeps; basis shown per metric</small></div>
            <div><dt>Not available</dt><dd>{z.availability?.notAvailable ?? 0}</dd><small>Zeno does not record this yet; withheld</small></div>
          </dl>
          {outcome.length > 0 && (
            <ul className="zei-outcomes" aria-label="Business outcomes">
              {outcome.map((m) => {
                const pct = m.value === null || m.value === undefined ? null : scorePct(m.value * 100);
                return (
                  <li key={m.id}>
                    <div><span className="zei-mono">{m.id}</span> {m.name}</div>
                    <div className="zei-score-row">
                      <strong>{formatValue(m)}</strong>
                      <span className="zei-bar" aria-hidden="true">
                        {pct !== null && <span className={`zei-bar-fill zei-tone-${toneOf(m.status)}`} style={{ width: `${pct}%` }} />}
                      </span>
                      <StatusChip status={m.status} />
                    </div>
                  </li>
                );
              })}
            </ul>
          )}
        </div>
      </section>

      <section id="zei-metrics" aria-label="All metrics">
        <div className="zei-filter">
          <label>
            <span>Perspective</span>
            <select value={persp} onChange={(e) => setPersp(e.target.value)}>
              <option value="ALL">All perspectives</option>
              {perspectives.map((p) => <option key={p.id} value={p.id}>{p.id}: {p.name}</option>)}
            </select>
          </label>
        </div>
        <EnterpriseDataTable
          key={persp}
          tableId="zei-metrics"
          title="All metrics"
          subtitle="Value, coverage and evidence gate for each metric. Open a row for its definition."
          rows={rows}
          columns={columns}
          filters={[
            { key: 'status', label: 'Status' },
            { key: 'availability', label: 'Source', accessor: (r) => AVAILABILITY_LABEL[r.availability] || r.availability },
          ]}
          defaultPageSize={25}
          onRowClick={(r) => setOpen(r)}
          rowLabel={(r) => `${r.id} ${r.name}`}
          exportFilename="zeno-executive-intelligence-metrics.csv"
          exportColumns={METRIC_COLUMNS}
        />
      </section>

      {open && (
        <RecordDrawer
          row={drawerRow(open)}
          fields={METRIC_FIELDS}
          title={`${open.id} ${open.name}`}
          kicker="Executive intelligence metric"
          raw={null}
          onClose={() => setOpen(null)}
        >
          {blockerText(open) && (
            <section className="cbx-sect"><h3>Why it is withheld</h3><p>{blockerText(open)}</p></section>
          )}
        </RecordDrawer>
      )}
    </div>
  );
}
