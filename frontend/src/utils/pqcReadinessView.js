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
  'Verified Hybrid/PQC': { tone: 'good', meaning: 'Assessed; no quantum-vulnerable implementation was observed and hybrid or PQC key exchange was seen. Not proof of quantum safety: see Implementation status.', next: 'Keep scanning to confirm; check certificates and signatures for PQC plans.' },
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

// ---- Implementation status (prompt 14) ------------------------------------------------------
// One status per crypto-capable service, from evidence the scans recorded. Support for a PQC
// algorithm is not counted as quantum safety: only key exchange without a classical fallback
// AND a post-quantum certificate key AND no quantum-vulnerable implementation is "verified".
export const IMPLEMENTATION_STATUSES = [
  { id: 'verified_safe', label: 'Verified quantum-safe', tone: 'pqc2', meaning: 'PQC or hybrid key exchange with no classical fallback, a post-quantum certificate key, and no quantum-vulnerable implementation recorded.' },
  { id: 'hybrid', label: 'Hybrid implementation', tone: 'pqc', meaning: 'Hybrid (classical + PQC) key exchange is enabled, but classical fallback or classical signatures remain. Not counted as quantum-safe.' },
  { id: 'capability', label: 'PQC capability', tone: 'mid', meaning: 'A PQC algorithm is supported (key exchange group or certificate key), but not in a hybrid or PQC-only setup. Support alone does not show quantum safety.' },
  { id: 'conventional', label: 'Conventional implementation', tone: 'low', meaning: 'Only classical key exchange was observed.' },
  { id: 'unknown', label: 'Unknown', tone: 'none', meaning: 'The service was not read, the check is not supported, or key exchange groups were not listed. Missing evidence is not proof either way.' },
];
const STATUS_BY_ID = Object.fromEntries(IMPLEMENTATION_STATUSES.map((s) => [s.id, s]));
const CRYPTO_CAPABLE = new Set(['confirmed_tls', 'confirmed_ssh', 'failed_handshake', 'unsupported_protocol']);
const KEX_CLAIMS = new Set(['advertised_group', 'advertised_kex']);

/** Status of one service from its PQC evidence rows and implementation records. */
export function serviceStatus(svc, items = [], impls = []) {
  if (svc?.crypto_status !== 'confirmed_tls' && svc?.crypto_status !== 'confirmed_ssh') return { status: 'unknown', reason: 'Service not read (handshake failed or check not supported).' };
  const verified = items.filter((i) => /^verified/i.test(String(i.verification_status || '')));
  const kex = verified.filter((i) => KEX_CLAIMS.has(i.claim_type) && (i.family_bucket === 'Hybrids' || i.family_bucket === 'ML-KEM'));
  const hybridKex = kex.filter((i) => i.family_bucket === 'Hybrids');
  const noFallback = kex.length > 0 && kex.every((i) => /only/i.test(String(i.fallback_behavior || '')));
  const cert = verified.filter((i) => i.claim_type === 'present_in_certificate');
  const shor = impls.some((i) => /shor/i.test(String(i.quantum_classification || '')));
  if (kex.length && noFallback && cert.length && !shor) return { status: 'verified_safe', reason: 'PQC/hybrid key exchange only, PQC certificate key, no Shor-vulnerable implementation.' };
  if (hybridKex.length || (!kex.length && svc.pqc_status === 'hybrid_advertised_or_negotiated')) {
    const why = [noFallback ? null : 'classical fallback enabled', cert.length ? null : 'classical certificate key', shor ? 'Shor-vulnerable implementation recorded' : null].filter(Boolean);
    return { status: 'hybrid', reason: `Hybrid key exchange enabled${why.length ? `; ${why.join(', ')}` : ''}.` };
  }
  if (kex.length || cert.length || svc.pqc_status === 'pure_pqc') return { status: 'capability', reason: kex.length ? 'PQC key exchange group supported alongside classical key exchange.' : 'PQC certificate key without PQC key exchange.' };
  if (svc.pqc_status === 'classical_only_observed') return { status: 'conventional', reason: 'Only classical key exchange observed.' };
  return { status: 'unknown', reason: items.some((i) => i.claim_type === 'unknown_not_enumerated') ? 'Key exchange groups were not listed by the scan.' : 'No PQC evidence recorded for this service.' };
}

/** Crypto-capable services by implementation status, with counts that add up to the total. */
export function implementationStatus(data) {
  const services = (Array.isArray(data?.services) ? data.services : []).filter((s) => CRYPTO_CAPABLE.has(s?.crypto_status));
  const items = Array.isArray(data?.pqc_discovery?.items) ? data.pqc_discovery.items : [];
  const impls = Array.isArray(data?.crypto_register?.implementations) ? data.crypto_register.implementations : [];
  const byEndpoint = (list) => { const m = new Map(); for (const x of list) { const k = x?.endpoint; if (!k) continue; if (!m.has(k)) m.set(k, []); m.get(k).push(x); } return m; };
  const itemsAt = byEndpoint(items);
  const implsAt = byEndpoint(impls);
  const rows = services.map((s) => {
    const r = serviceStatus(s, itemsAt.get(s.endpoint) || [], implsAt.get(s.endpoint) || []);
    return { id: s.id || s.endpoint, endpoint: s.endpoint, protocol: s.detected_protocol || '', ...r, status_label: STATUS_BY_ID[r.status].label };
  });
  const total = rows.length;
  const counts = IMPLEMENTATION_STATUSES.map((st) => {
    const count = rows.filter((r) => r.status === st.id).length;
    return { ...st, count, pct: total ? Math.round((count / total) * 1000) / 10 : 0 };
  });
  return { total, counts, rows };
}

/** The four questions of the summary: posture, coverage, deficiencies, evidence confidence. */
export function readinessSummary(data) {
  const elig = eligibility(data);
  const status = implementationStatus(data);
  const exposure = exposureDistribution(data?.crypto_register?.implementations);
  const num = (x) => (Number.isFinite(x) ? x : Number.isFinite(x?.value) ? x.value : null);
  const g = (id) => exposure.groups.find((x) => x.id === id)?.count || 0;
  const met = elig.gates.filter((x) => x.met === true).length;
  const unchecked = elig.gates.filter((x) => x.met === null).length;
  const assetTotal = Array.isArray(data?.assets) ? data.assets.length : null;
  const at = (id) => status.counts.find((c) => c.id === id).count;
  return {
    posture: { eligible: elig.eligible, score: elig.score, safe: at('verified_safe'), hybrid: at('hybrid'), capability: at('capability'), conventional: at('conventional'), unknown: at('unknown'), services: status.total },
    coverage: { assessed: num(data?.kpis?.assessed_assets), assets: assetTotal, crypto: num(data?.kpis?.effective_crypto_coverage_pct) },
    deficiencies: { broken: g('broken'), shor: g('shor'), grover: g('grover_weak'), p1: num(data?.kpis?.p1_migration_items) },
    confidence: { met, gates: elig.gates.length, unchecked, completeness: elig.evidenceCompleteness, pqcChecks: elig.pqcProbeCompletion, level: met === elig.gates.length && elig.gates.length > 0 ? 'Sufficient' : met === 0 ? 'Insufficient' : 'Partial' },
  };
}
