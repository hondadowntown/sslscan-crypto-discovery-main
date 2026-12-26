import React from 'react';
import { overviewModel, ringDash, BANDS_NOTE } from '../utils/executiveOverviewView.js';

// Executive Dashboard: "Quantum readiness at a glance". Every value comes from
// /api/enterprise/dashboard via utils/executiveOverviewView.js; a missing value shows as
// "Not scored" or "Not reported", never as 0.

const fmt = (v) => (v === null || v === undefined ? '—' : typeof v === 'number' ? v.toLocaleString('en-US') : String(v));

function Gauge({ g }) {
  const { c, dash } = ringDash(g.score);
  const label = g.eligible ? `Readiness ${g.score} out of 100, ${g.priority.label.toLowerCase()}` : 'Readiness not scored';
  return (
    <div className="exo-gauge-row">
      <svg className="exo-ring" viewBox="0 0 160 160" role="img" aria-label={label}>
        <circle className="exo-ring-track" cx="80" cy="80" r="66" />
        {g.eligible && <circle className="exo-ring-fill" cx="80" cy="80" r="66" strokeDasharray={dash} strokeDashoffset="0" transform="rotate(-90 80 80)" data-c={c.toFixed(1)} />}
        <text x="80" y="82" textAnchor="middle" className="exo-ring-value">{g.eligible ? g.score : '—'}</text>
        <text x="80" y="108" textAnchor="middle" className="exo-ring-unit">{g.eligible ? '/ 100' : 'not scored'}</text>
      </svg>
      <div className="exo-gauge-side">
        <span className={`exo-pill ${g.priority.cls}`}><span aria-hidden="true">●</span> {g.priority.label}</span>
        <p className="exo-muted">{g.label}</p>
        {!g.eligible && g.reasons.length > 0 && (
          <ul className="exo-reasons">{g.reasons.map((r) => <li key={r}>{r}</li>)}</ul>
        )}
      </div>
    </div>
  );
}

function Metric({ m, onNavigate }) {
  const value = m.value === null || m.value === undefined ? (m.note && !m.of ? 'Not scored' : 'Not reported') : fmt(m.value);
  const body = (
    <>
      <span className="exo-metric-label">{m.label}</span>
      <span className={`exo-metric-value${m.bad ? ' exo-bad' : ''}${m.value === null || m.value === undefined ? ' exo-none' : ''}`}>
        {value}{m.unit && m.value !== null && m.value !== undefined ? <small> {m.unit}</small> : null}
        {m.of !== undefined && m.of !== null && m.value !== null && m.value !== undefined ? <small> of {fmt(m.of)}{m.share ? ` (${m.share.pct}%)` : ''}</small> : null}
      </span>
      {m.note ? <span className="exo-metric-note">{m.note}</span> : null}
    </>
  );
  return m.view && onNavigate
    ? <button type="button" className="exo-metric" onClick={() => onNavigate(m.view)} aria-label={`${m.label}: ${value}${m.of != null && m.value != null ? ` of ${fmt(m.of)}` : ''}. Open details`}>{body}</button>
    : <div className="exo-metric">{body}</div>;
}

export default function ExecutiveOverview({ data, onNavigate }) {
  if (!data) return null;
  const m = overviewModel(data);
  if (m.empty) {
    return (
      <section className="exo" aria-labelledby="exo-title">
        <div className="exo-head"><h2 id="exo-title">Quantum readiness at a glance</h2></div>
        <div className="exo-card exo-empty">No readiness data yet. Run a scan to see the readiness of your encrypted services.</div>
      </section>
    );
  }
  const { gauge: g, attention: a } = m;
  return (
    <section className="exo" aria-labelledby="exo-title">
      <div className="exo-head">
        <h2 id="exo-title">Quantum readiness at a glance</h2>
        <p className="exo-source">
          <span className="exo-dot" aria-hidden="true" />
          {m.source.version ? `Model ${m.source.version}` : 'Model not reported'}{m.source.ruleset ? ` · rules ${m.source.ruleset}` : ''}
          <br />
          {m.source.evidenceAt ? `Latest evidence ${m.source.evidenceAt}` : 'No evidence time reported'}{m.source.reportAt ? ` · report ${m.source.reportAt}` : ''}
        </p>
      </div>

      <dl className="exo-card exo-context">
        {m.context.map(([k, v]) => <div key={k}><dt>{k}</dt><dd>{v === null || v === undefined ? 'Not reported' : fmt(v)}</dd></div>)}
      </dl>

      <div className="exo-row exo-row-top">
        <div className="exo-card exo-gauge">
          <h3 className="exo-h">Quantum readiness</h3>
          <Gauge g={g} />
          <dl className="exo-foot">
            <div><dt>Areas scored</dt><dd>{g.scored} / {g.total}</dd></div>
            <div><dt>Evidence completeness</dt><dd>{g.completeness === null ? 'Not reported' : `${g.completeness}%`}</dd></div>
          </dl>
        </div>

        <div className="exo-card exo-attention">
          <h3 className="exo-h">Executive attention</h3>
          <p className="exo-sub">Areas without enough evidence first, then the lowest scores</p>
          <div className="exo-att-head">
            {/* With no scored area there is no count to show, not a reassuring 0. */}
            <span className={`exo-att-n${a.highCount > 0 ? '' : ' exo-p-none'}`}>{a.scoredCount ? a.highCount : '—'}</span>
            <span><strong>High-priority areas</strong><small>{a.line}</small></span>
          </div>
          <ul className="exo-att-list">
            {a.items.map((it) => (
              <li key={it.id}>
                <span><strong>{it.name}</strong><small>{it.finding}</small></span>
                <span className={`exo-att-val ${it.priority.cls}`}>{it.scored ? it.score : 'Not scored'}</span>
              </li>
            ))}
          </ul>
          <a className="exo-link" href="#exo-scorecard" onClick={(e) => { e.preventDefault(); const el = document.getElementById('exo-scorecard'); el?.scrollIntoView({ behavior: 'smooth', block: 'start' }); el?.focus({ preventScroll: true }); }}>
            View all {a.total} areas
          </a>
        </div>
      </div>

      <div className="exo-card" id="exo-scorecard" tabIndex={-1} aria-labelledby="exo-sc-title">
        <h3 className="exo-h" id="exo-sc-title">Readiness scorecard</h3>
        <p className="exo-sub">Score out of 100 per area · select an area to see its evidence</p>
        <ul className="exo-grid">
          {m.scorecard.map((s) => {
            const inner = (
              <>
                <span className="exo-sc-name">{s.name}</span>
                <span className="exo-sc-line">
                  <span className={`exo-sc-score${s.scored ? '' : ' exo-none'}`}>{s.scored ? s.score : 'Not scored'}</span>
                  {s.scored && <span className={`exo-sc-prio ${s.priority.cls}`}>{s.priority.label}</span>}
                </span>
                <span className="exo-bar" aria-hidden="true"><span className={s.priority.cls} style={{ width: `${s.scored ? s.score : 0}%` }} /></span>
                {!s.scored && <span className="exo-metric-note">{s.finding}</span>}
              </>
            );
            return (
              <li key={s.id}>
                {s.route && onNavigate
                  ? <button type="button" className="exo-sc" onClick={() => onNavigate(s.route.tab)} aria-label={`${s.name}: ${s.scored ? `${s.score} out of 100, ${s.priority.label.toLowerCase()}` : 'not scored'}. Open ${s.route.label}`}>{inner}</button>
                  : <div className="exo-sc">{inner}</div>}
              </li>
            );
          })}
        </ul>
        <p className="exo-note">{BANDS_NOTE}</p>
      </div>

      <div className="exo-row">
        <div className="exo-card">
          <h3 className="exo-h">Business exposure</h3>
          <div className="exo-metrics">{m.exposure.map((x) => <Metric key={x.id} m={x} onNavigate={onNavigate} />)}</div>
        </div>
        <div className="exo-card">
          <h3 className="exo-h">Migration performance</h3>
          <div className="exo-metrics">{m.migration.map((x) => <Metric key={x.id} m={x} onNavigate={onNavigate} />)}</div>
        </div>
      </div>
      <p className="exo-note exo-foot-note">
        <span>Scores come from scan evidence only; this is not a regulatory determination.</span>
        <span>Missing evidence is not zero: areas that are not scored are left out of the average.</span>
      </p>
    </section>
  );
}
