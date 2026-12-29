import React from 'react';
import { overviewModel, BANDS_NOTE, openAreaScores } from '../utils/executiveOverviewView.js';
import { Gauge, PriorityChip, ScoreDial, TickBar } from '../pages/dashVisuals.jsx';

// Executive Dashboard: "Executive summary". Only the headline readiness, the areas that need
// attention first, business exposure and migration progress. The score of every area belongs to
// the Quantum Readiness Dashboard ("Score by area"), which the summary links to.
// Every value comes from /api/enterprise/dashboard via utils/executiveOverviewView.js; a missing
// value shows as "Not scored" or "Not reported", never as 0.

const fmt = (v) => (v === null || v === undefined ? '—' : typeof v === 'number' ? v.toLocaleString('en-US') : String(v));

// Priority class of the model -> colour band of the visuals.
const TONE = { 'exo-p-high': 'bad', 'exo-p-mid': 'mid', 'exo-p-low': 'good', 'exo-p-none': 'none' };

function Readiness({ g }) {
  const label = g.eligible ? `Readiness ${g.score} out of 100, ${g.priority.label.toLowerCase()}` : 'Readiness not scored';
  return (
    <div className="exo-gauge-row">
      <ScoreDial score={g.eligible ? g.score : null} caption={g.eligible ? '/ 100' : 'not scored'} label={label} />
      <div className="exo-gauge-side">
        <PriorityChip tone={TONE[g.priority.cls]}>{g.priority.label}</PriorityChip>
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
  // A bar only where the value is a share: "x of y" (its own percentage) or an area score out of 100.
  const bar = m.share ? m.share.pct : m.unit === '/ 100' && Number.isFinite(m.value) ? m.value : null;
  const body = (
    <>
      <span className="exo-metric-label">{m.label}</span>
      <span className={`exo-metric-value${m.bad ? ' exo-bad' : ''}${m.value === null || m.value === undefined ? ' exo-none' : ''}`}>
        {value}{m.unit && m.value !== null && m.value !== undefined ? <small> {m.unit}</small> : null}
        {m.of !== undefined && m.of !== null && m.value !== null && m.value !== undefined ? <small> of {fmt(m.of)}{m.share ? ` (${m.share.pct}%)` : ''}</small> : null}
      </span>
      {bar !== null && <TickBar value={bar} tone={m.bad ? 'bad' : 'violet'} ticks={36} />}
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
        <div className="exo-head"><h2 id="exo-title">Executive summary</h2></div>
        <div className="exo-card exo-empty">No readiness data yet. Run a scan to see the readiness of your encrypted services.</div>
      </section>
    );
  }
  const { gauge: g, attention: a } = m;
  return (
    <section className="exo" aria-labelledby="exo-title">
      <div className="exo-head">
        <h2 id="exo-title">Executive summary</h2>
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
          <Readiness g={g} />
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
          <ul className="exo-att-list zv-gauge-grid">
            {a.items.map((it) => (
              <li key={it.id} className="zv-gauge-card">
                <strong className="zv-gauge-title">{it.name}</strong>
                <Gauge
                  pct={it.scored ? it.score : null}
                  value={it.scored ? it.score : '—'}
                  label={it.scored ? `${it.name}: ${it.score} out of 100, ${it.priority.label.toLowerCase()}` : `${it.name}: not scored`}
                />
                <PriorityChip tone={TONE[it.priority.cls]}>{it.scored ? it.priority.label : 'Not scored'}</PriorityChip>
                <small className="zv-gauge-note">{it.finding}</small>
              </li>
            ))}
          </ul>
          {onNavigate && (
            <button type="button" className="exo-link" onClick={() => openAreaScores(onNavigate)}>
              See all {a.total} areas in the Quantum Readiness Dashboard
            </button>
          )}
        </div>
      </div>
      <p className="exo-note">{BANDS_NOTE}</p>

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
