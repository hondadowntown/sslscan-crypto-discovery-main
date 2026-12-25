import { normSeverity, observedInfo, stateKey, SEVERITY_ORDER } from './riskRegisterView.js';

// PAGE-029 Cryptographic Policies: pure view logic (no JSX, so node tests can load it).
// Rules come from GET /api/enterprise/rules (backend services/cryptoRulesEngine.js, shipped with the
// server release). Counts come from GET /api/risk/register rows, matched on rule_id. Nothing here
// changes a rule or a risk.

// The unit every count on the page uses.
export const COUNT_UNIT = 'A finding is one risk register row: one asset, one rule and one affected component.';

// Area labels. A value the server sends that is not listed is shown as the server wrote it.
export const AXES = {
  classical_security: 'Classical security',
  quantum_vulnerability: 'Quantum risk',
  pqc_capability_implementation: 'PQC capability',
  compliance: 'Certificates & compliance',
  migration_readiness: 'Migration readiness',
  confidence: 'Confidence',
  coverage: 'Coverage',
};
export const axisLabel = (a) => AXES[a] || String(a || 'Not recorded');
export const evidenceLabel = (e) => String(e || '').replace(/_/g, ' ');

const SEV_RANK = (s) => { const i = SEVERITY_ORDER.indexOf(normSeverity(s)); return i < 0 ? 99 : i; };

function emptyCounts() {
  return { total: 0, open: 0, openSeen: 0, openUnseen: 0, progress: 0, resolved: 0, other: 0, otherStates: {}, assets: 0, severities: {} };
}

// Counts for one rule's register rows. "Unresolved" = Open + In Progress, the same states the risk
// register treats as untreated or in treatment. Resolved rows and states the page does not set
// ("other", e.g. Accepted) are counted separately and never added to unresolved.
export function countsOf(rows) {
  const c = emptyCounts();
  const assets = new Set();
  for (const r of rows) {
    c.total += 1;
    assets.add(r.asset_id || '');
    const k = stateKey(r.state);
    const seen = observedInfo(r).seen === true;
    if (k === 'open') { c.open += 1; if (seen) c.openSeen += 1; else c.openUnseen += 1; }
    else if (k === 'progress') c.progress += 1;
    else if (k === 'resolved') c.resolved += 1;
    else { c.other += 1; const s = String(r.state || ''); c.otherStates[s] = (c.otherStates[s] || 0) + 1; }
    const sev = normSeverity(r.effective_severity || r.automated_severity);
    c.severities[sev] = (c.severities[sev] || 0) + 1;
  }
  c.assets = rows.length ? assets.size : 0;
  c.unresolved = c.open + c.progress;
  return c;
}

const byRule = (risks) => {
  const m = new Map();
  for (const r of Array.isArray(risks) ? risks : []) {
    const id = String(r?.rule_id || '');
    if (!m.has(id)) m.set(id, []);
    m.get(id).push(r);
  }
  return m;
};

// One row per catalogue rule, in severity order then rule ID. counts is null when the register
// could not be read: a missing count is not a zero.
export function ruleRows(rules, risks, risksOk = true) {
  const m = byRule(risks);
  return (Array.isArray(rules) ? rules : []).map((r) => {
    const rows = m.get(r.rule_id) || [];
    return {
      id: r.rule_id,
      version: r.rule_version || '',
      title: r.title || r.rule_id,
      severity: normSeverity(r.severity),
      axis: r.axis || '',
      area: axisLabel(r.axis),
      category: r.category || '',
      evidence: Array.isArray(r.evidence_required) ? r.evidence_required : [],
      params: Object.entries(r.parameters || {}),
      sources: Array.isArray(r.authoritative_sources) ? r.authoritative_sources : [],
      rationale: r.rationale || '',
      change: r.migration_direction || '',
      counts: risksOk ? countsOf(rows) : null,
      findings: risksOk ? rows : [],
    };
  }).sort((a, b) => SEV_RANK(a.severity) - SEV_RANK(b.severity) || a.id.localeCompare(b.id));
}

// Register rows whose rule_id is not in the catalogue (recorded by the scanner worker under its own
// rule IDs). They have no definition here, so they are listed with what the rows themselves record.
export function uncatalogued(rules, risks) {
  const known = new Set((Array.isArray(rules) ? rules : []).map((r) => r.rule_id));
  const out = [];
  for (const [id, rows] of byRule(risks)) {
    if (known.has(id)) continue;
    const titles = [...new Set(rows.map((r) => String(r?.payload?.title || '').trim()).filter(Boolean))];
    out.push({ id: id || '(no rule ID)', title: titles[0] || '', counts: countsOf(rows) });
  }
  return out.sort((a, b) => b.counts.unresolved - a.counts.unresolved || a.id.localeCompare(b.id));
}

export function sourceText(s) {
  if (typeof s === 'string') return s;
  return [`${s.authority || ''} ${s.document || ''}`.trim(), s.title ? `— ${s.title}` : '', s.version ? `(${s.version})` : '', s.section ? `§${s.section}` : ''].filter(Boolean).join(' ');
}

export function paramText(v) {
  if (Array.isArray(v)) return v.join(', ');
  if (v && typeof v === 'object') return JSON.stringify(v);
  return String(v);
}

export const FINDINGS = {
  ALL: 'Any',
  WITH: 'With unresolved findings',
  NONE: 'No unresolved findings',
};
export const FILTER_DEFAULTS = { q: '', severity: 'ALL', axis: 'ALL', evidence: 'ALL', findings: 'ALL' };

export function facets(rows) {
  const uniq = (xs) => [...new Set(xs)].filter(Boolean);
  return {
    severity: uniq(rows.map((r) => r.severity)).sort((a, b) => SEV_RANK(a) - SEV_RANK(b)),
    axis: uniq(rows.map((r) => r.axis)),
    evidence: uniq(rows.flatMap((r) => r.evidence)).sort(),
  };
}

export function filterRules(rows, f = FILTER_DEFAULTS) {
  const q = String(f.q || '').trim().toLowerCase();
  return rows.filter((r) => {
    if (f.severity !== 'ALL' && r.severity !== f.severity) return false;
    if (f.axis !== 'ALL' && r.axis !== f.axis) return false;
    if (f.evidence !== 'ALL' && !r.evidence.includes(f.evidence)) return false;
    if (f.findings !== 'ALL') {
      if (!r.counts) return false;
      if (f.findings === 'WITH' && !r.counts.unresolved) return false;
      if (f.findings === 'NONE' && r.counts.unresolved) return false;
    }
    if (q) {
      const hay = [r.id, r.title, r.rationale, r.change, r.area, ...r.evidence.map(evidenceLabel), ...r.sources.map(sourceText)].join(' ').toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });
}

export const isFiltered = (f) => Object.keys(FILTER_DEFAULTS).some((k) => (f?.[k] ?? FILTER_DEFAULTS[k]) !== FILTER_DEFAULTS[k]);

// Count text for a list entry; the unit is always named.
export function countLabel(c) {
  if (!c) return 'Findings not loaded';
  return `${c.unresolved} unresolved finding${c.unresolved === 1 ? '' : 's'}`;
}

// What a zero means. A zero is only shown when the register was read.
export function zeroNote(c, registerTotal) {
  if (!c || c.total) return '';
  if (!registerTotal) return 'The risk register has no findings yet, so no rule has any. Run a scan to collect evidence.';
  return 'No risk register row names this rule. Either no scanned asset showed it, or the evidence it needs was not collected; this page cannot tell which.';
}

export function findingRows(rule) {
  return (rule?.findings || []).map((r) => {
    const o = observedInfo(r);
    return {
      id: r.id,
      asset: r.asset_id || '',
      component: r.component || '',
      state: String(r.state || 'Open'),
      seen: o.label,
      severity: normSeverity(r.effective_severity || r.automated_severity),
      last_seen: r.last_seen || '',
    };
  }).sort((a, b) => SEV_RANK(a.severity) - SEV_RANK(b.severity) || a.asset.localeCompare(b.asset) || a.component.localeCompare(b.component));
}

// The page view (selection + filters) survives leaving the page and coming back in the same tab.
const VIEW_KEY = 'zeno_policies_view';
export function loadView(storage) {
  try {
    const v = JSON.parse(storage?.getItem(VIEW_KEY) || 'null');
    if (!v || typeof v !== 'object') return { pick: '', filters: { ...FILTER_DEFAULTS } };
    const filters = { ...FILTER_DEFAULTS };
    for (const k of Object.keys(FILTER_DEFAULTS)) if (typeof v.filters?.[k] === 'string') filters[k] = v.filters[k];
    return { pick: typeof v.pick === 'string' ? v.pick : '', filters };
  } catch { return { pick: '', filters: { ...FILTER_DEFAULTS } }; }
}
export function saveView(storage, view) {
  try { storage?.setItem(VIEW_KEY, JSON.stringify({ pick: view.pick || '', filters: view.filters || FILTER_DEFAULTS })); } catch { /* storage unavailable */ }
}
