// PAGE-018 PQC Readiness. Every number here comes from the backend's readiness model in
// /api/enterprise/dashboard (readiness, methodology, kpis, crypto_register, algorithm_inventory,
// pqc_discovery). Nothing is estimated: an area without enough evidence is "not scored", never 0.
import { DIMENSION_NAMES, hndlCoverage, sortDimensions, scoredDimensionCount } from './readinessView.js';
import { formatEvidenceUtc } from './uiHelpers.js';

// Where the evidence behind each area is shown (app tab ids, resolved by App's navigate).
export const EVIDENCE_ROUTES = {
  discovery_coverage: { tab: 'analytics', label: 'Coverage & Evidence' },
  exposure: { tab: 'algorithm_inventory', label: 'Algorithm Inventory' },
  pqc_capability_negotiation: { tab: 'quantum_readiness', label: 'Quantum Readiness Dashboard' },
  hybrid_implementation: { tab: 'quantum_readiness', label: 'Quantum Readiness Dashboard' },
  crypto_agility: { tab: 'analytics', label: 'Coverage & Evidence' },
  vendor_readiness: { tab: 'assets', label: 'CBOM Library' },
  hndl_risk: { tab: 'priorities', label: 'Business Priorities' },
  migration_execution: { tab: 'register', label: 'Quantum Risk Register' },
  governance_compliance: { tab: 'requirements', label: 'Target Requirements' },
};

export const isScored = (d) => !d?.suppressed && Number.isFinite(d?.score);
export const scoreTone = (s) => (!Number.isFinite(s) ? 'none' : s >= 75 ? 'good' : s >= 45 ? 'mid' : 'low');

/** One row per readiness area, worst first, unscored last; unscored keeps its reason. */
export function areaRows(readiness) {
  return sortDimensions(readiness?.dimensions).map((d) => {
    const scored = isScored(d);
    return {
      id: d.id,
      name: DIMENSION_NAMES[d.id] || d.title || d.id,
      title: d.title || '',
      score: scored ? d.score : null,
      scored,
      tone: scoreTone(scored ? d.score : null),
      finding: scored ? d.summary || '' : (d.suppression_reason || 'Not enough evidence to score this area.').replace(/^Suppressed:\s*/i, ''),
      summary: d.summary || '',
      coverage: Number.isFinite(d.coverage_pct) ? d.coverage_pct : null,
      completeness: Number.isFinite(d.evidence_completeness_pct) ? d.evidence_completeness_pct : null,
      route: EVIDENCE_ROUTES[d.id] || null,
    };
  });
}

/**
 * Whether an overall score may be shown, gate by gate, from the methodology's own thresholds.
 * `met` is null when the data to check a gate is missing.
 */
export function eligibility(data) {
  const r = data?.readiness || {};
  const k = data?.kpis || {};
  const gates = data?.methodology?.config?.minimum_evidence_gates || {};
  const dims = Array.isArray(r.dimensions) ? r.dimensions : [];
  const num = (x) => (Number.isFinite(x) ? x : Number.isFinite(x?.value) ? x.value : null);
  const assessed = num(k.assessed_assets);
  const coverage = num(k.effective_crypto_coverage_pct);
  const probes = num(data?.pqc_discovery?.funnel?.completed);
  const scored = scoredDimensionCount(dims);
  const list = [];
  const minAssets = gates.min_assessed_assets ?? 1;
  list.push({ id: 'assets', label: `At least ${minAssets} assessed ${minAssets === 1 ? 'asset' : 'assets'}`, actual: assessed == null ? 'Unknown' : `${assessed} assessed`, met: assessed == null ? null : assessed >= minAssets });
  const minCov = gates.min_discovery_coverage_pct ?? 50;
  list.push({ id: 'coverage', label: `Crypto coverage of at least ${minCov}%`, actual: coverage == null ? 'Unknown' : `${coverage}%`, met: coverage == null ? null : coverage >= minCov });
  if (gates.require_pqc_probe_for_readiness_score !== false) {
    list.push({ id: 'pqc_probe', label: 'At least one completed PQC capability check', actual: probes == null ? 'Unknown' : `${probes} completed`, met: probes == null ? null : probes > 0 });
  }
  list.push({ id: 'areas', label: 'At least 3 areas with enough evidence', actual: `${scored} of ${dims.length} scored`, met: scored >= 3 });
  const score = r.overall_suppressed ? null : Number.isFinite(r.overall_score) ? r.overall_score : null;
  return {
    score,
    eligible: score != null,
    scored,
    total: dims.length,
    gates: list,
    reasons: Array.isArray(r.suppression_reasons) ? r.suppression_reasons : [],
    evidenceCompleteness: Number.isFinite(r.evidence_completeness_pct) ? r.evidence_completeness_pct : null,
    pqcProbeCompletion: Number.isFinite(r.pqc_probe_completion_pct) ? r.pqc_probe_completion_pct : null,
  };
}

/** Data-lifetime prerequisite for the long-term data (HNDL) area. */
export function lifetimePrerequisite(data) {
  const h = hndlCoverage(data?.assets, data?.kpis?.hndl_exposed_assets?.value);
  const horizon = data?.methodology?.config?.quantum_horizon_years_default ?? null;
  const required = data?.methodology?.config?.minimum_evidence_gates?.require_confidentiality_lifetime_for_hndl_score !== false;
  return { ...h, horizon, required };
}

export function sourceLine(data) {
  const m = data?.methodology || {};
  return {
    version: m.version || null,
    ruleset: m.ruleset_version || null,
    basis: m.date_basis || null,
    evidenceAt: formatEvidenceUtc(m.last_evidence_at) || null,
    reportAt: formatEvidenceUtc(m.report_date_iso) || null,
  };
}

// Quantum classification groups, in reading order. Raw labels stay visible in the table.
export const EXPOSURE_GROUPS = [
  { id: 'broken', label: 'Classically broken', test: (q) => /classically broken/i.test(q) },
  { id: 'shor', label: 'Quantum-vulnerable (Shor)', test: (q) => /shor/i.test(q) },
  { id: 'grover_weak', label: 'Weakened by Grover', test: (q) => /grover-(reduced|insufficient)/i.test(q) },
  { id: 'adequate', label: 'Adequate (Grover)', test: (q) => /adequate/i.test(q) },
  { id: 'hybrid', label: 'Hybrid classical + PQC', test: (q) => /hybrid/i.test(q) },
  { id: 'pqc', label: 'Post-quantum resistant', test: (q) => /post-quantum/i.test(q) },
  { id: 'unknown', label: 'Unknown / not classified', test: () => true },
];
export function groupOfClassification(q) {
  const s = String(q ?? '').trim();
  if (!s || /^unknown$/i.test(s)) return 'unknown';
  return EXPOSURE_GROUPS.find((g) => g.test(s)).id;
}

/** Implementations by quantum classification: one unit (implementation records) throughout. */
export function exposureDistribution(implementations) {
  const list = Array.isArray(implementations) ? implementations : [];
  const raw = new Map();
  for (const i of list) {
    const q = String(i?.quantum_classification ?? '').trim() || 'Not recorded';
    raw.set(q, (raw.get(q) || 0) + 1);
  }
  const groups = EXPOSURE_GROUPS.map((g) => ({ id: g.id, label: g.label, count: 0, labels: [] }));
  const byId = Object.fromEntries(groups.map((g) => [g.id, g]));
  for (const [q, n] of raw) {
    const g = byId[groupOfClassification(q === 'Not recorded' ? '' : q)];
    g.count += n;
    g.labels.push({ label: q, count: n });
  }
  for (const g of groups) g.labels.sort((a, b) => b.count - a.count);
  return { total: list.length, groups: groups.map((g) => ({ ...g, pct: list.length ? Math.round((g.count / list.length) * 1000) / 10 : 0 })) };
}

// Migration priority as the backend rules set it per implementation (P1 first).
const PRIORITY_ORDER = [/^P1/i, /^P2/i, /^P3/i, /^P4/i, /^Retain/i];
export function priorityDistribution(implementations) {
  const list = Array.isArray(implementations) ? implementations : [];
  const m = new Map();
  for (const i of list) {
    const p = String(i?.migration_priority ?? '').trim() || 'Not set';
    m.set(p, (m.get(p) || 0) + 1);
  }
  const rank = (p) => { const i = PRIORITY_ORDER.findIndex((re) => re.test(p)); return i < 0 ? PRIORITY_ORDER.length : i; };
  return {
    total: list.length,
    rows: [...m.entries()].map(([label, count]) => ({ label, count, pct: list.length ? Math.round((count / list.length) * 1000) / 10 : 0, rank: rank(label) }))
      .sort((a, b) => a.rank - b.rank || a.label.localeCompare(b.label)),
  };
}

// The backend's application readiness states and what evidence each one rests on.
export const APP_STATES = {
  'Verified Hybrid/PQC': { tone: 'good', meaning: 'Assessed; every observed implementation is safe and hybrid or PQC key exchange was seen.', next: 'Keep scanning to confirm; check certificates and signatures for PQC plans.' },
  'Transitioning (Partial Hybrid)': { tone: 'mid', meaning: 'Hybrid or PQC key exchange was seen, but quantum-vulnerable implementations remain.', next: 'Migrate the remaining vulnerable implementations (see Migration roadmap).' },
  'Classical Adequate (No PQC)': { tone: 'mid', meaning: 'No vulnerable implementation was found, but no hybrid or PQC key exchange either.', next: 'Plan hybrid key exchange (ML-KEM) on its TLS services.' },
  'Quantum Vulnerable': { tone: 'low', meaning: 'Quantum-vulnerable implementations were found and no hybrid or PQC key exchange.', next: 'Start with its P1 / P2 items in the roadmap and risk register.' },
  'Unknown (No Crypto Observed)': { tone: 'none', meaning: 'Assessed, but no cryptographic implementation was observed, so readiness is unknown.', next: 'Check Coverage & Evidence for plaintext or unchecked ports.' },
  'Unknown (Unassessed)': { tone: 'none', meaning: 'None of its assets has been scanned, so readiness is unknown.', next: 'Run a scan for the application\u2019s scope.' },
  'Unknown (0 Live Hosts)': { tone: 'none', meaning: 'Its scope was scanned but no live host was found, so readiness is unknown.', next: 'Check the scope addresses, then scan again.' },
};
export function appStateInfo(state) {
  return APP_STATES[state] || { tone: 'none', meaning: `State “${state || 'not recorded'}” is not described on this page.`, next: 'Open the application in the asset register.' };
}
export function applicationRows(readiness) {
  const list = Array.isArray(readiness?.application_comparison) ? readiness.application_comparison : [];
  return list.map((a) => {
    const st = appStateInfo(a.readiness_state);
    return {
      ...a,
      id: a.application,
      state_tone: st.tone,
      state_meaning: st.meaning,
      next_step: st.next,
      unknown: st.tone === 'none',
      coverage_text: Number.isFinite(a.coverage_pct) ? `${a.coverage_pct}%` : 'N/A (no crypto-capable service)',
      assessed_text: `${a.assessed_count ?? 0} of ${a.asset_count ?? 0}`,
    };
  });
}

export const TABS = [
  { id: 'overview', label: 'Overview' },
  { id: 'applications', label: 'Applications' },
  { id: 'exposure', label: 'Exposure' },
  { id: 'roadmap', label: 'Migration roadmap' },
];
const TAB_KEY = 'zeno_pqc_readiness_tab';
export function loadTab(storage) {
  try { const t = storage?.getItem(TAB_KEY); return TABS.some((x) => x.id === t) ? t : 'overview'; } catch { return 'overview'; }
}
export function saveTab(storage, tab) {
  try { storage?.setItem(TAB_KEY, tab); } catch { /* storage unavailable */ }
}
