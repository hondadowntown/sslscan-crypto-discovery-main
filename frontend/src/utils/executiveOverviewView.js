// Executive Dashboard overview ("Quantum readiness at a glance"). Pure logic over the
// /api/enterprise/dashboard response. It reuses the readiness helpers of the Quantum Readiness
// dashboard and the PQC Readiness page, so the three pages show the same scores, names and bands.
// Nothing is estimated: an area without enough evidence is "Not scored", never 0, and is left out
// of the average (backend: evidenceProcessor.js, overallScore = mean of the scored dimensions).
import { areaRows, eligibility, sourceLine, scoreTone } from './pqcReadinessView.js';
import { hndlCoverage } from './readinessView.js';

// Priority bands use the same cut points as the Quantum Readiness dashboard (scoreTone: 75 / 45).
export const PRIORITY = {
  low: { label: 'High priority', cls: 'exo-p-high' },
  mid: { label: 'Medium priority', cls: 'exo-p-mid' },
  good: { label: 'Lower priority', cls: 'exo-p-low' },
  none: { label: 'Not scored', cls: 'exo-p-none' },
};
export const BANDS_NOTE = 'Priority: below 45 high, 45 to 74 medium, 75 and above lower (the same bands as the Quantum Readiness dashboard).';

export const priorityOf = (score) => PRIORITY[scoreTone(score)];

const num = (v) => (Number.isFinite(v) ? v : null);
const kpi = (data, key) => num(data?.kpis?.[key]?.value);
const plural = (n, one, many) => `${n} ${n === 1 ? one : many}`;

// One percentage with its numerator and denominator; null when either is missing or the denominator is 0.
export function share(part, whole) {
  if (part === null || whole === null || whole <= 0) return null;
  return { part, whole, pct: Math.round((part / whole) * 1000) / 10 };
}

/** Everything the overview shows, from one dashboard payload. */
export function overviewModel(data) {
  const rows = areaRows(data?.readiness);
  const elig = eligibility(data);
  const src = sourceLine(data);
  const scored = rows.filter((r) => r.scored);
  const unscored = rows.filter((r) => !r.scored);
  const high = scored.filter((r) => scoreTone(r.score) === 'low');

  // Attention: areas that could not be scored first (missing evidence), then the lowest scores.
  const attention = [...unscored, ...scored].slice(0, 3);

  const assessed = kpi(data, 'assessed_assets');
  const discovered = kpi(data, 'discovered_assets');
  const impl = kpi(data, 'implementations');
  const vuln = kpi(data, 'vulnerable_implementations');
  const hndl = hndlCoverage(data?.assets, kpi(data, 'hndl_exposed_assets'));
  const migration = rows.find((r) => r.id === 'migration_execution') || null;
  const order = Array.isArray(data?.methodology?.config?.dimensions) && data.methodology.config.dimensions.length ? data.methodology.config.dimensions : ORDER;

  return {
    source: src,
    empty: rows.length === 0,
    gauge: {
      score: elig.score,
      eligible: elig.eligible,
      priority: priorityOf(elig.score),
      scored: elig.scored,
      total: elig.total,
      completeness: elig.evidenceCompleteness,
      reasons: elig.reasons,
      label: elig.eligible ? `Average of the ${elig.scored} scored areas` : 'Not enough evidence for an overall score',
    },
    context: [
      ['Applications', kpi(data, 'applications')],
      ['Environments', kpi(data, 'environments')],
      ['Assets assessed', assessed === null || discovered === null ? null : `${assessed} of ${discovered}`],
      ['Evidence completeness', elig.evidenceCompleteness === null ? null : `${elig.evidenceCompleteness}%`],
      ['PQC checks completed', elig.pqcProbeCompletion === null ? null : `${elig.pqcProbeCompletion}%`],
    ],
    attention: {
      highCount: high.length,
      scoredCount: scored.length,
      line: `${plural(high.length, 'area', 'areas')} below 45, of ${plural(scored.length, 'scored area', 'scored areas')}${unscored.length ? `; ${plural(unscored.length, 'area', 'areas')} not scored` : ''}`,
      items: attention.map((r) => ({ id: r.id, name: r.name, finding: r.finding, score: r.score, scored: r.scored, priority: priorityOf(r.score) })),
      total: rows.length,
    },
    scorecard: rows
      .slice()
      .sort((a, b) => rank(order, a.id) - rank(order, b.id))
      .map((r) => ({ id: r.id, name: r.name, score: r.score, scored: r.scored, priority: priorityOf(r.score), finding: r.finding, route: r.route })),
    exposure: [
      { id: 'vulnerable', label: 'Quantum-vulnerable implementations', value: vuln, of: impl, share: share(vuln, impl), bad: vuln > 0, view: 'quantum_vulnerabilities' },
      { id: 'p1', label: 'P1 immediate remediation items', value: kpi(data, 'p1_migration_items'), bad: kpi(data, 'p1_migration_items') > 0, view: 'migration_roadmap' },
      hndl.state === 'none' || hndl.state === 'unknown'
        ? { id: 'hndl', label: 'Assets exposed to harvest-now-decrypt-later', value: null, note: hndl.state === 'none' ? 'No assets yet' : `Not scored: data lifetime is set on 0 of ${hndl.total} assets`, view: 'hndl_assessment' }
        : { id: 'hndl', label: 'Assets exposed to harvest-now-decrypt-later', value: hndl.exposed, of: hndl.total, note: hndl.state === 'partial' ? `Data lifetime set on ${hndl.withLifetime} of ${hndl.total} assets` : '', bad: hndl.exposed > 0, view: 'hndl_assessment' },
    ],
    migration: [
      { id: 'remediation', label: 'Remediation progress (area score)', value: migration?.scored ? migration.score : null, unit: '/ 100', note: migration ? (migration.scored ? migration.summary : migration.finding) : 'Not reported', bad: migration?.scored && scoreTone(migration.score) === 'low', view: 'migration_roadmap' },
      { id: 'ready', label: 'Validated quantum-ready assets', value: kpi(data, 'validated_readiness_assets'), of: assessed, share: share(kpi(data, 'validated_readiness_assets'), assessed), view: 'quantum_readiness' },
      { id: 'hybrid', label: 'Hybrid PQC implementations', value: kpi(data, 'hybrid_implementations'), view: 'pqc_discovery' },
    ],
  };
}

// The backend's order of the nine areas (methodology config), so the scorecard does not reshuffle.
export const ORDER = ['discovery_coverage', 'exposure', 'pqc_capability_negotiation', 'hybrid_implementation', 'crypto_agility', 'vendor_readiness', 'hndl_risk', 'migration_execution', 'governance_compliance'];

const rank = (order, id) => (order.indexOf(id) === -1 ? order.length : order.indexOf(id));

/** SVG ring geometry for a 0–100 score (null draws only the track). */
export function ringDash(score, r = 66) {
  const c = 2 * Math.PI * r;
  const s = Number.isFinite(score) ? Math.max(0, Math.min(100, score)) : 0;
  return { c, dash: `${(c * s) / 100} ${c}` };
}
