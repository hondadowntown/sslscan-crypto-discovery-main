// View helpers for the Executive Intelligence page (ZENO Executive Intelligence model, ZEI).
// The scores come from GET /api/enterprise/executive-intelligence; nothing here computes or
// estimates a score. These helpers only format, sort and label what the API returned.

export const STATUS_TONE = {
  'Low priority': 'low',
  'Medium priority': 'medium',
  'High priority': 'high',
  Informational: 'info',
  Withheld: 'gap',
  'Missing input': 'gap',
  'Insufficient coverage': 'gap',
  'Stale evidence': 'gap',
  'Not scorable': 'gap',
};

export const toneOf = (status) => STATUS_TONE[status] || 'gap';

export const AVAILABILITY_LABEL = {
  measured: 'Measured',
  proxy: 'Proxy',
  not_available: 'Not available',
};

const isNum = (v) => typeof v === 'number' && Number.isFinite(v);

export function formatScore(score) {
  return isNum(score) ? score.toFixed(1) : '—';
}

// A metric's value in its own unit: percent for ratios, a whole number for counts.
export function formatValue(m) {
  if (!m || !isNum(m.value)) return '—';
  if (m.unit === 'percent' || m.unit === 'SAR') return `${(m.value * 100).toFixed(1)}%`;
  return String(Math.round(m.value));
}

// "N of D" for ratios, "N" for counts, "—" when there is no numerator.
export function formatFraction(m) {
  if (!m || !isNum(m.numerator)) return '—';
  return isNum(m.denominator) ? `${m.numerator} of ${m.denominator}` : String(m.numerator);
}

export function formatCoverage(m) {
  if (!m || !isNum(m.coverage)) return '—';
  const pct = `${(m.coverage * 100).toFixed(0)}%`;
  return isNum(m.assessed) && isNum(m.eligible) ? `${pct} (${m.assessed} of ${m.eligible})` : pct;
}

export function formatAge(days) {
  if (!isNum(days)) return '—';
  if (days < 1) return 'Under 1 day';
  const d = Math.floor(days);
  return `${d} day${d === 1 ? '' : 's'}`;
}

export function formatDate(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? '—' : d.toLocaleString();
}

// Short reason why a metric has no weighted score.
export function blockerText(m) {
  if (!m) return '';
  if (m.availability === 'not_available') return m.reason || 'Not available in Zeno.';
  if (m.evidenceGate && m.evidenceGate !== 'Ready') {
    if (m.evidenceGate === 'Insufficient coverage' && isNum(m.coverage)) {
      return `Insufficient coverage: ${(m.coverage * 100).toFixed(0)}% of eligible items assessed, ${(Number(m.minCoverage ?? 0.8) * 100).toFixed(0)}% needed.`;
    }
    if (m.evidenceGate === 'Stale evidence' && isNum(m.evidenceAge)) {
      return `Stale evidence: last evidence ${formatAge(m.evidenceAge)} old, limit ${m.maxAge ?? 30} days.`;
    }
    return m.reason ? `${m.evidenceGate}: ${m.reason}` : m.evidenceGate;
  }
  return '';
}

const RANK = { gap: 0, high: 1, medium: 2, low: 3, info: 4 };

// What needs attention, most urgent first: weighted metrics with an evidence gap (they block a
// perspective score), then High and Medium priority, lowest score first. Low priority and
// informational metrics are left out.
export function attentionList(metrics = [], limit = 8) {
  return metrics
    .filter((m) => Number(m.weight) > 0)
    .map((m) => ({ m, tone: toneOf(m.status) }))
    .filter(({ tone }) => tone === 'gap' || tone === 'high' || tone === 'medium')
    .sort((a, b) => (RANK[a.tone] - RANK[b.tone])
      || ((isNum(a.m.observedScore) ? a.m.observedScore : 101) - (isNum(b.m.observedScore) ? b.m.observedScore : 101))
      || (Number(b.m.weight) - Number(a.m.weight))
      || String(a.m.id).localeCompare(String(b.m.id)))
    .slice(0, limit)
    .map(({ m, tone }) => ({ ...m, tone, why: tone === 'gap' ? blockerText(m) : `${m.status}: score ${formatScore(m.observedScore)}.` }));
}

// Where a score sits on the 0 to 100 scale, for bars and the dial (null when not scored).
export function scorePct(score) {
  return isNum(score) ? Math.max(0, Math.min(100, score)) : null;
}

// ---- Instrument helpers (dial, segmented meter, half gauge) ----------------------------------
// All band boundaries come from the model thresholds the API returned ({ green, amber }); none
// are fixed here. Colours are CSS custom properties set in executive-intelligence.css.

// The model's bands for one score id, or null when they are missing or invalid.
export function limitsOf(thresholds, id) {
  const t = thresholds?.[id];
  const a = Number(t?.amber); const g = Number(t?.green);
  return t && Number.isFinite(a) && Number.isFinite(g) && a >= 0 && g > a && g <= 100 ? { a, g } : null;
}

export function readinessLabel(score, t) {
  if (!isNum(score)) return 'Score withheld';
  if (!t) return 'Thresholds unavailable';
  return score < t.a ? 'Low readiness' : score < t.g ? 'Medium readiness' : 'High readiness';
}

const RED = 'var(--zei-g-red)'; const AMBER = 'var(--zei-g-amber)'; const GREEN = 'var(--zei-g-green)'; const DIM = 'var(--zei-g-dim)';
const mix = (a, b, k) => `color-mix(in srgb, ${a} ${Math.round(100 * (1 - k))}%, ${b})`;

// Colour for a point on the 0 to 100 readiness scale: blended within each band, with a clear
// change at each threshold.
export function heatColor(s, t) {
  if (!t || !isNum(s)) return DIM;
  if (s < t.a) return mix(RED, AMBER, (0.6 * s) / Math.max(1, t.a));
  if (s < t.g) return mix(AMBER, GREEN, (0.55 * (s - t.a)) / Math.max(1, t.g - t.a));
  return mix(GREEN, AMBER, (0.14 * (100 - s)) / Math.max(1, 100 - t.g));
}

// Coloured arcs of a half gauge on the raw value scale. Where lower is better the bands are
// reversed (a low exposure value is green).
export function gaugeBands(t, polarity) {
  if (!t) return [[0, 100, DIM]];
  const bands = polarity === 'lower'
    ? [[0, 100 - t.g, GREEN], [100 - t.g, 100 - t.a, AMBER], [100 - t.a, 100, RED]]
    : [[0, t.a, RED], [t.a, t.g, AMBER], [t.g, 100, GREEN]];
  return bands.filter(([from, to]) => to > from);
}

// The raw percentage a half gauge shows, or null when the metric is withheld or not a percentage.
export function gaugeValue(m) {
  return m && m.evidenceGate === 'Ready' && m.unit === 'percent' && isNum(m.value)
    ? Math.max(0, Math.min(100, m.value * 100)) : null;
}

// Status word to the instrument colour family.
export function instrumentTone(status) {
  return { 'High priority': 'red', 'Medium priority': 'amber', 'Low priority': 'green' }[status] || 'neutral';
}

// One line under an attention gauge: what blocks it, or the perspective's decision focus.
export function attentionNote(m, perspectives = []) {
  if (!m) return '';
  if (m.evidenceGate && m.evidenceGate !== 'Ready') return blockerText(m);
  return perspectives.find((p) => p.id === m.perspectiveId)?.decisionFocus || m.question || '';
}

// Table and CSV columns. The CSV keeps every column, shown or hidden.
export const METRIC_COLUMNS = [
  { key: 'id', label: 'ID', width: '90px' },
  { key: 'name', label: 'Metric', width: '220px' },
  { key: 'perspectiveId', label: 'Perspective', defaultHidden: true },
  { key: 'value', label: 'Value', sortValue: (r) => (isNum(r.value) ? r.value : -1), exportValue: (r) => formatValue(r) },
  { key: 'fraction', label: 'N of D', defaultHidden: true, sortable: false, exportValue: (r) => formatFraction(r) },
  { key: 'coverage', label: 'Coverage', sortValue: (r) => (isNum(r.coverage) ? r.coverage : -1), exportValue: (r) => formatCoverage(r) },
  { key: 'evidenceGate', label: 'Evidence gate' },
  { key: 'status', label: 'Status' },
  { key: 'availability', label: 'Source', exportValue: (r) => AVAILABILITY_LABEL[r.availability] || r.availability },
  { key: 'observedScore', label: 'Score', defaultHidden: true, sortValue: (r) => (isNum(r.observedScore) ? r.observedScore : -1), exportValue: (r) => (isNum(r.observedScore) ? r.observedScore.toFixed(1) : '') },
  { key: 'weight', label: 'Weight', defaultHidden: true },
  { key: 'type', label: 'Type', defaultHidden: true },
  { key: 'polarity', label: 'Better when', defaultHidden: true },
  { key: 'evidenceAge', label: 'Evidence age', defaultHidden: true, exportValue: (r) => formatAge(r.evidenceAge) },
  { key: 'basis', label: 'How Zeno measures it', defaultHidden: true, sortable: false },
  { key: 'reason', label: 'Reason', defaultHidden: true, sortable: false },
];

// Field list for the metric details drawer.
export const METRIC_FIELDS = [
  { key: 'id', label: 'Metric ID', group: 'Metric' },
  { key: 'name', label: 'Name', group: 'Metric' },
  { key: 'question', label: 'Question it answers', group: 'Metric' },
  { key: 'perspectiveId', label: 'Perspective', group: 'Metric' },
  { key: 'type', label: 'Type', group: 'Metric' },
  { key: 'unit', label: 'Unit', group: 'Metric' },
  { key: 'polarity', label: 'Better when', group: 'Metric' },
  { key: 'weight', label: 'Weight in perspective', group: 'Metric' },
  { key: 'value', label: 'Value', group: 'Result', format: (_v, r) => formatValue(r) },
  { key: 'numerator', label: 'Numerator', group: 'Result' },
  { key: 'denominator', label: 'Denominator', group: 'Result' },
  { key: 'assessed', label: 'Assessed items', group: 'Result' },
  { key: 'eligible', label: 'Eligible items', group: 'Result' },
  { key: 'coverage', label: 'Coverage', group: 'Result', format: (_v, r) => formatCoverage(r) },
  { key: 'observedScore', label: 'Score (0 to 100)', group: 'Result', format: (v) => formatScore(v) },
  { key: 'weightedScore', label: 'Weighted score', group: 'Result', format: (v) => formatScore(v) },
  { key: 'evidenceGate', label: 'Evidence gate', group: 'Result' },
  { key: 'status', label: 'Status', group: 'Result' },
  { key: 'evidenceAt', label: 'Last evidence', group: 'Evidence', format: (v) => formatDate(v) },
  { key: 'evidenceAge', label: 'Evidence age', group: 'Evidence', format: (v) => formatAge(v) },
  { key: 'minCoverage', label: 'Coverage needed', group: 'Evidence', format: (v) => `${(Number(v) * 100).toFixed(0)}%` },
  { key: 'maxAge', label: 'Maximum evidence age (days)', group: 'Evidence' },
  { key: 'availability', label: 'Source in Zeno', group: 'Evidence', format: (v) => AVAILABILITY_LABEL[v] || v },
  { key: 'basis', label: 'How Zeno measures it', group: 'Evidence' },
  { key: 'reason', label: 'Reason', group: 'Evidence' },
  { key: 'numeratorDefinition', label: 'Numerator definition', group: 'Definition' },
  { key: 'denominatorDefinition', label: 'Denominator definition', group: 'Definition' },
  { key: 'rule', label: 'Rule', group: 'Definition' },
  { key: 'sourceModule', label: 'Source module', group: 'Definition' },
  { key: 'grain', label: 'Grain', group: 'Definition' },
  { key: 'version', label: 'Version', group: 'Definition' },
];
