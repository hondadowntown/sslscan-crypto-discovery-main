import React from 'react';

// Visual building blocks for the Overview dashboards, in the style of the ZENO executive dashboard
// (score dial, half-circle gauges, tick bars, priority chips). They only draw the numbers they are
// given: no value is computed, estimated or rounded differently here. A missing value (null) draws
// an empty track and the caller shows "Not scored" / "Not reported" in words.

const clamp = (v) => Math.max(0, Math.min(100, v));
const num = (v) => (Number.isFinite(v) ? v : null);

// Same cut points as the readiness bands used across the app (scoreTone: 75 / 45).
// direction 'up': a higher value is better; 'down': a lower value is better (e.g. failed checks).
export function bandOf(pct, direction = 'up') {
  const p = num(pct);
  if (p === null) return 'none';
  const good = direction === 'down' ? 100 - p : p;
  return good >= 75 ? 'good' : good >= 45 ? 'mid' : 'bad';
}

const BAND_COLOR = { good: '#14b8a6', mid: '#f59e0b', bad: '#f43f5e', none: '#64748b', info: '#22d3ee', violet: '#8b5cf6' };

// Colour of a lit tick: from violet at the start to the band colour at the end (as on the reference dashboard).
function mix(a, b, t) {
  const p = (h) => [1, 3, 5].map((i) => parseInt(h.slice(i, i + 2), 16));
  const [x, y] = [p(a), p(b)];
  return `rgb(${x.map((c, i) => Math.round(c + (y[i] - c) * t)).join(',')})`;
}

export function PriorityChip({ tone = 'none', children }) {
  return (
    <span className={`zv-chip zv-${tone}`}>
      <i aria-hidden="true" />
      {children}
    </span>
  );
}

/** Segmented bar: `value` 0–100 lights that share of the ticks. */
export function TickBar({ value, tone = 'violet', ticks = 40, label }) {
  const v = num(value);
  const lit = v === null ? 0 : Math.round((clamp(v) / 100) * ticks);
  const end = BAND_COLOR[tone] || BAND_COLOR.violet;
  return (
    <div
      className="zv-ticks"
      style={{ gridTemplateColumns: `repeat(${ticks}, minmax(0, 1fr))` }}
      role={label ? 'img' : undefined}
      aria-label={label}
      aria-hidden={label ? undefined : 'true'}
    >
      {Array.from({ length: ticks }, (_, i) => (
        <i key={i} className={i < lit ? 'zv-on' : undefined} style={i < lit ? { background: mix(BAND_COLOR.violet, end, lit > 1 ? i / (lit - 1) : 1) } : undefined} />
      ))}
    </div>
  );
}

/** Large readiness dial: a ring of ticks lit up to the score, with the score on a coloured disc. */
export function ScoreDial({ score, caption, label }) {
  const s = num(score);
  const band = s === null ? 'none' : bandOf(s);
  const N = 72;
  const lit = s === null ? 0 : Math.round((clamp(s) / 100) * N);
  const ticks = Array.from({ length: N }, (_, i) => {
    const a = ((-90 + (i * 360) / N) * Math.PI) / 180;
    const r1 = 98;
    const r2 = i % 6 === 0 ? 114 : 110;
    const color = i < lit ? mix('#14b8a6', i / N < 0.5 ? '#f59e0b' : '#f43f5e', i / N < 0.5 ? (i / N) * 2 : (i / N - 0.5) * 2) : undefined;
    return (
      <line
        key={i}
        x1={120 + r1 * Math.cos(a)}
        y1={120 + r1 * Math.sin(a)}
        x2={120 + r2 * Math.cos(a)}
        y2={120 + r2 * Math.sin(a)}
        className={i < lit ? 'zv-dial-tick zv-on' : 'zv-dial-tick'}
        style={color ? { stroke: color } : undefined}
      />
    );
  });
  return (
    <svg className={`zv-dial zv-dial-${band}`} viewBox="0 0 240 240" role="img" aria-label={label}>
      <defs>
        <radialGradient id={`zv-disc-${band}`} cx="40%" cy="35%" r="75%">
          <stop offset="0%" className="zv-disc-a" />
          <stop offset="100%" className="zv-disc-b" />
        </radialGradient>
      </defs>
      {ticks}
      <circle cx="120" cy="120" r="86" className="zv-disc" fill={`url(#zv-disc-${band})`} />
      <text x="120" y={caption ? 128 : 138} textAnchor="middle" className="zv-dial-value">{s === null ? '—' : s}</text>
      {caption && <text x="120" y="158" textAnchor="middle" className="zv-dial-caption">{caption}</text>}
    </svg>
  );
}

const polar = (p, r) => {
  const a = Math.PI * (1 - p / 100);
  return [100 + r * Math.cos(a), 100 - r * Math.sin(a)];
};
const arc = (p0, p1, r) => {
  const [x0, y0] = polar(p0, r);
  const [x1, y1] = polar(p1, r);
  return `M ${x0.toFixed(2)} ${y0.toFixed(2)} A ${r} ${r} 0 0 1 ${x1.toFixed(2)} ${y1.toFixed(2)}`;
};

/**
 * Half-circle gauge. `pct` (0–100) places the needle; `value` is the text in the middle (the real
 * number, e.g. a count), `min`/`max` label the ends of the scale. direction: see bandOf.
 */
export function Gauge({ pct, value, min = '0', max = '100', direction = 'up', label }) {
  const p = num(pct);
  const bands = direction === 'down'
    ? [[0, 25, 'good'], [25, 55, 'mid'], [55, 100, 'bad']]
    : [[0, 45, 'bad'], [45, 75, 'mid'], [75, 100, 'good']];
  const T = 36;
  const ticks = Array.from({ length: T + 1 }, (_, i) => {
    const q = (i / T) * 100;
    const [x1, y1] = polar(q, 62);
    const [x2, y2] = polar(q, i % 6 === 0 ? 72 : 69);
    const band = bands.find(([a, b]) => q >= a && q <= b)[2];
    const on = p !== null && q <= p;
    return <line key={i} x1={x1} y1={y1} x2={x2} y2={y2} className={on ? 'zv-g-tick zv-on' : 'zv-g-tick'} style={on ? { stroke: BAND_COLOR[band] } : undefined} />;
  });
  const [nx, ny] = p === null ? [100, 100] : polar(clamp(p), 46);
  return (
    <svg className="zv-gauge" viewBox="0 0 200 124" role="img" aria-label={label}>
      {bands.map(([a, b, band]) => (
        <path key={a} d={arc(a, b, 82)} className="zv-g-band" style={{ stroke: BAND_COLOR[band] }} />
      ))}
      {ticks}
      {p !== null && <line x1="100" y1="100" x2={nx} y2={ny} className="zv-g-needle" />}
      <circle cx="100" cy="100" r="5.5" className="zv-g-pivot" />
      <text x="100" y="80" textAnchor="middle" className="zv-g-value">{value ?? '—'}</text>
      <text x="20" y="120" textAnchor="middle" className="zv-g-end">{min}</text>
      <text x="180" y="120" textAnchor="middle" className="zv-g-end">{max}</text>
    </svg>
  );
}

/** Small ring for a stat tile: share of `value` in `of` (both real counts). */
export function ShareRing({ value, of, tone }) {
  const v = num(value);
  const o = num(of);
  if (v === null || o === null || o <= 0) return null;
  const share = clamp((v / o) * 100);
  const r = 24;
  const c = 2 * Math.PI * r;
  return (
    <svg className={`zv-ring zv-ring-${tone || 'violet'}`} viewBox="0 0 60 60" aria-hidden="true">
      <circle cx="30" cy="30" r={r} className="zv-ring-track" />
      <circle cx="30" cy="30" r={r} className="zv-ring-fill" strokeDasharray={`${(c * share) / 100} ${c}`} transform="rotate(-90 30 30)" />
      <text x="30" y="34" textAnchor="middle" className="zv-ring-text">{`${Math.round(share)}%`}</text>
    </svg>
  );
}
