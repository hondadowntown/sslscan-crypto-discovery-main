import { formatEvidenceUtc } from './uiHelpers.js';

// PAGE-019 Quantum Risk Register: pure view logic (no JSX, so node tests can load it).
// Everything here is read from GET /api/risk/register rows; nothing is invented. Where a value is
// derived rather than recorded (the channel of a v2 rule), the row says so.

export const SEVERITY_ORDER = ['Critical', 'High', 'Medium', 'Low', 'Info', 'Unknown'];

export function normSeverity(v) {
  const s = String(v || '').trim().toLowerCase();
  if (!s) return 'Unknown';
  if (s === 'informational' || s === 'information') return 'Info';
  const hit = SEVERITY_ORDER.find((x) => x.toLowerCase() === s);
  return hit || 'Unknown';
}

// The states the existing treatment workflow writes (POST /api/risk/treatment). Any other stored
// value is kept as written and grouped as "other", never counted as Open.
export const STATES = {
  open: { label: 'Open', meaning: 'Not yet treated.' },
  progress: { label: 'In Progress', meaning: 'Treatment has started.' },
  resolved: { label: 'Resolved', meaning: 'Marked as treated. A later scan can still observe it again.' },
  other: { label: 'Other', meaning: 'A state this page does not set; shown as stored.' },
};

export function stateKey(state) {
  const s = String(state ?? '').trim().toLowerCase();
  if (!s || s === 'open') return 'open';
  if (s === 'in progress') return 'progress';
  if (s === 'resolved') return 'resolved';
  return 'other';
}

// Transitions this page offers: the same set the page offered before, now with a confirmation.
// Open -> In Progress | Resolved; In Progress -> Resolved; Resolved -> In Progress | Open.
// "other" states get none here: the page does not know what moving them would mean.
export const ACTIONS = {
  start: { to: 'In Progress', label: 'Start treatment', verb: 'Move to In Progress' },
  resolve: { to: 'Resolved', label: 'Resolve', verb: 'Mark as Resolved' },
  reopen: { to: 'Open', label: 'Reopen', verb: 'Reopen' },
};

export function actionsFor(key) {
  if (key === 'open') return ['start', 'resolve'];
  if (key === 'progress') return ['resolve'];
  if (key === 'resolved') return ['start', 'reopen'];
  return [];
}

// Channel: the recorded payload.channel when there is one. v2 rules (rule_version set) do not
// record it; their rule ID family names it in the rules catalogue (backend cryptoRulesEngine:
// QTM-* = quantum_vulnerability, CLS-* = classical_weakness, CERT-* = certificate_hygiene).
const RULE_FAMILY = [
  [/^QTM-/i, 'Quantum'],
  [/^PQC-/i, 'Quantum'],
  [/^CLS-/i, 'Classical'],
  [/^CERT-/i, 'Classical'],
  [/^TLS-/i, 'Classical'],
];

export function channelOf(r) {
  const recorded = String(r?.payload?.channel || r?.channel || '').trim();
  if (recorded) {
    const v = /quantum|pqc|hndl/i.test(recorded) ? 'Quantum' : /classical/i.test(recorded) ? 'Classical' : recorded;
    return { value: v, source: 'recorded', note: 'Recorded by the rule' };
  }
  const fam = RULE_FAMILY.find(([re]) => re.test(String(r?.rule_id || '')));
  if (fam) return { value: fam[1], source: 'rule', note: `From the rule ID family (${String(r.rule_id).split('-')[0]}-)` };
  return { value: 'Not recorded', source: 'none', note: 'The rule records no channel' };
}

export function observedInfo(r) {
  const o = r?.observed;
  if (o === 0 || o === false || o === '0') return { seen: false, label: 'Not seen in latest scan', note: 'The latest scan of this asset did not find it again.' };
  if (o === 1 || o === true || o === '1') return { seen: true, label: 'Seen in latest scan', note: '' };
  return { seen: null, label: 'Not recorded', note: '' };
}

const fmtSources = (s) => (Array.isArray(s) ? s.map((x) => (typeof x === 'string' ? x : [x.authority, x.document, x.version && `(${x.version})`].filter(Boolean).join(' '))).join('; ') : '');

export function riskRows(risks) {
  return (Array.isArray(risks) ? risks : []).map((r) => {
    const p = r.payload || {};
    const t = r.treatment || {};
    const ov = r.severity_override || null;
    const ch = channelOf(r);
    const obs = observedInfo(r);
    const sk = stateKey(r.state);
    const effSev = normSeverity(r.effective_severity || r.automated_severity);
    const autoSev = normSeverity(r.automated_severity);
    return {
      id: r.id,
      asset_id: r.asset_id || '',
      rule_id: r.rule_id || '',
      rule_version: p.rule_version || '',
      title: p.title || p.summary || r.component || r.rule_id || '',
      component: r.component || '',
      channel: ch.value,
      channel_source: ch.note,
      channel_derived: ch.source !== 'recorded',
      severity: effSev,
      severity_rank: SEVERITY_ORDER.indexOf(effSev),
      automated_severity: autoSev,
      override: ov ? `${ov.justification || 'No justification recorded'}${ov.expires_at ? ` (expires ${ov.expires_at})` : ''}` : '',
      state: String(r.state || 'Open'),
      state_key: sk,
      owner: t.owner || '',
      target_date: t.target_date || '',
      notes: t.notes || '',
      updated_by: t.actor || '',
      updated_at: t.updated_at || '',
      observed: obs.label,
      seen: obs.seen,
      // A rescan never changes the state (worker upsert keeps it), so a Resolved risk can be found again.
      still_seen: sk === 'resolved' && obs.seen === true,
      first_seen: r.first_seen || '',
      last_seen: r.last_seen || '',
      rationale: p.rationale || p.description || p.message || '',
      migration_direction: p.migration_direction || p.remediation || p.recommendation || '',
      sources: fmtSources(p.sources),
      impact: p.impact ?? '',
      likelihood: p.likelihood ?? '',
      treatment: t,
      raw: r,
    };
  });
}

export const FILTER_DEFAULTS = { severity: 'ALL', state: 'ALL', channel: 'ALL', seen: 'ALL', q: '' };

const matches = (r, f, skip) => {
  if (skip !== 'severity' && f.severity !== 'ALL' && r.severity !== f.severity) return false;
  if (skip !== 'state' && f.state !== 'ALL' && r.state_key !== f.state) return false;
  if (skip !== 'channel' && f.channel !== 'ALL' && r.channel !== f.channel) return false;
  if (skip !== 'seen' && f.seen !== 'ALL' && String(r.seen) !== f.seen) return false;
  const q = String(f.q || '').trim().toLowerCase();
  if (q) {
    const hay = [r.id, r.asset_id, r.rule_id, r.title, r.component, r.channel, r.severity, r.state, r.owner, r.rationale].join(' ').toLowerCase();
    if (!hay.includes(q)) return false;
  }
  return true;
};

export function filterRisks(rows, f = FILTER_DEFAULTS) {
  return rows.filter((r) => matches(r, { ...FILTER_DEFAULTS, ...f }));
}

// Counts for one filter's options, given every other active filter: the number on an option is
// the number of rows that choosing it would show.
export function facetCounts(rows, f, facet) {
  const ff = { ...FILTER_DEFAULTS, ...f };
  const base = rows.filter((r) => matches(r, ff, facet));
  const field = { severity: 'severity', state: 'state_key', channel: 'channel', seen: 'seen' }[facet];
  const out = { ALL: base.length };
  for (const r of base) { const k = String(r[field]); out[k] = (out[k] || 0) + 1; }
  return out;
}

export function summary(rows) {
  const n = (fn) => rows.filter(fn).length;
  return {
    total: rows.length,
    openSeen: n((r) => r.state_key === 'open' && r.seen === true),
    openUnseen: n((r) => r.state_key === 'open' && r.seen !== true),
    progress: n((r) => r.state_key === 'progress'),
    resolved: n((r) => r.state_key === 'resolved'),
    other: n((r) => r.state_key === 'other'),
    critical: n((r) => r.severity === 'Critical'),
    high: n((r) => r.severity === 'High'),
    quantum: n((r) => r.channel === 'Quantum'),
    quantumDerived: n((r) => r.channel === 'Quantum' && r.channel_derived),
    unseen: n((r) => r.seen === false),
    resolvedStillSeen: n((r) => r.still_seen),
    owned: n((r) => Boolean(r.owner)),
  };
}

// Severity first, then still observed, then most recently seen. State is not a sort key, so a row
// keeps its place after a state change and focus can return to it.
export function sortRisks(rows) {
  return [...rows].sort((a, b) => (a.severity_rank - b.severity_rank)
    || ((b.seen === true) - (a.seen === true))
    || String(b.last_seen).localeCompare(String(a.last_seen))
    || String(a.id).localeCompare(String(b.id)));
}

// The body for POST /api/risk/treatment. The endpoint replaces the whole treatment record, so the
// fields this change does not touch are sent back as they are; otherwise a state change would
// erase the owner, target date and notes.
export function treatmentBody(riskId, state, prev = {}, changes = {}) {
  const p = prev || {};
  const pick = (k) => (Object.prototype.hasOwnProperty.call(changes, k) ? String(changes[k] ?? '') : String(p[k] ?? ''));
  const reason = String(changes.reason ?? '').trim();
  return { risk_id: riskId, state, owner: pick('owner'), target_date: pick('target_date'), notes: pick('notes'), ...(reason ? { reason } : {}) };
}

// Prompt 21: a decided record does not change silently. The server applies the same rules
// (backend changeHistory.js) and keeps the previous values and the reason in the audit log.
export const DECIDED_FINDING_STATES = ['Resolved', 'Accepted', 'Closed'];
export const DECIDED_SCENARIO_STATES = ['Assessed', 'Accepted', 'Treated', 'Closed'];
/** Moving a decided finding to another state reopens the decision: a reason is needed. */
export function reopensFinding(row, toState) {
  return DECIDED_FINDING_STATES.includes(String(row?.state || '')) && String(toState) !== String(row.state);
}
/** An edit that changes the assessment (rating, scores, state or linked findings) of an assessed scenario. */
export function changesScenarioDecision(scenario, form) {
  if (!scenario || !DECIDED_SCENARIO_STATES.includes(scenario.state)) return false;
  const same = (a, b) => String(a ?? '') === String(b ?? '');
  if (['rating', 'likelihood', 'impact', 'state'].some((k) => !same(scenario[k], form[k]))) return true;
  const a = new Set(scenario.finding_ids || []); const b = new Set(form.finding_ids || []);
  return a.size !== b.size || [...a].some((x) => !b.has(x));
}

const fmtDate = (v) => formatEvidenceUtc(v) || String(v);

export const RISK_FIELDS = [
  { key: 'title', label: 'Finding', group: 'Finding' },
  { key: 'severity', label: 'Effective severity', group: 'Finding' },
  { key: 'automated_severity', label: 'Automated severity', group: 'Finding' },
  { key: 'override', label: 'Severity override', group: 'Finding' },
  { key: 'channel', label: 'Channel', group: 'Finding' },
  { key: 'channel_source', label: 'Channel source', group: 'Finding' },
  { key: 'asset_id', label: 'Asset', group: 'Affected entity' },
  { key: 'component', label: 'Component', group: 'Affected entity' },
  { key: 'observed', label: 'Latest scan', group: 'Evidence' },
  { key: 'first_seen', label: 'First seen', group: 'Evidence', format: fmtDate },
  { key: 'last_seen', label: 'Last seen', group: 'Evidence', format: fmtDate },
  { key: 'rationale', label: 'Why it is a risk', group: 'Evidence' },
  { key: 'migration_direction', label: 'Recommended change', group: 'Evidence' },
  { key: 'sources', label: 'Standards cited', group: 'Evidence' },
  { key: 'impact', label: 'Impact (1–5)', group: 'Evidence' },
  { key: 'likelihood', label: 'Likelihood (1–5)', group: 'Evidence' },
  { key: 'state', label: 'State', group: 'Treatment' },
  { key: 'owner', label: 'Owner', group: 'Treatment' },
  { key: 'target_date', label: 'Target date', group: 'Treatment' },
  { key: 'notes', label: 'Notes', group: 'Treatment' },
  { key: 'updated_by', label: 'Last changed by', group: 'Treatment' },
  { key: 'updated_at', label: 'Last changed', group: 'Treatment', format: fmtDate },
  { key: 'id', label: 'Risk ID', group: 'Identifiers' },
  { key: 'rule_id', label: 'Rule', group: 'Identifiers' },
  { key: 'rule_version', label: 'Rule version', group: 'Identifiers' },
];

// The drawer shows these fields only; the raw API record is shown separately.
export function drawerRecord(row) {
  const out = {};
  for (const f of RISK_FIELDS) out[f.key] = row[f.key];
  return out;
}

// ---------------------------------------------------------------------------------------------
// Prompt 11: technical findings vs risk scenarios.
// Every row above is a technical finding: raised automatically when a rule matched scan evidence.
// It is not by itself a business risk. A risk scenario (GET /api/risk/scenarios) is written and
// rated by a person and links one or more findings; the findings keep their ids and treatment.

/** Rule violation, or an informational observation the rules recorded. */
export function findingKind(row) {
  return row.severity === 'Info' ? 'Observation' : 'Rule violation';
}

export const SCENARIO_RATINGS = ['Critical', 'High', 'Medium', 'Low'];
export const SCENARIO_STATES = {
  Draft: 'Written, not yet assessed.',
  Assessed: 'Likelihood, impact and rating agreed.',
  Accepted: 'The risk is accepted as it is.',
  Treated: 'Treatment is in place.',
  Closed: 'No longer relevant.',
};

/** risk id -> scenarios that link it. */
export function scenarioIndex(scenarios) {
  const m = new Map();
  for (const s of Array.isArray(scenarios) ? scenarios : []) {
    for (const id of s.finding_ids || []) {
      if (!m.has(id)) m.set(id, []);
      m.get(id).push({ id: s.id, title: s.title });
    }
  }
  return m;
}

/** Findings rows with the scenarios that link them. */
export function withScenarios(rows, scenarios) {
  const idx = scenarioIndex(scenarios);
  return rows.map((r) => {
    const sc = idx.get(r.id) || [];
    return { ...r, kind: findingKind(r), scenario_ids: sc.map((s) => s.id).join(', '), scenario_count: sc.length };
  });
}

/** Scenario rows: the linked findings (current register rows), and any link to a finding no longer listed. */
export function scenarioRows(scenarios, findingRows) {
  const byId = new Map((findingRows || []).map((r) => [r.id, r]));
  return (Array.isArray(scenarios) ? scenarios : []).map((s) => {
    const ids = s.finding_ids || [];
    const findings = ids.map((id) => byId.get(id)).filter(Boolean);
    const entities = [...new Set(findings.map((f) => f.asset_id).filter(Boolean))].sort();
    const worst = findings.reduce((w, f) => (w === null || f.severity_rank < w ? f.severity_rank : w), null);
    return {
      id: s.id,
      title: s.title || '',
      description: s.description || '',
      rating: SCENARIO_RATINGS.includes(s.rating) ? s.rating : 'Unknown',
      rating_rank: SCENARIO_RATINGS.includes(s.rating) ? SCENARIO_RATINGS.indexOf(s.rating) : SCENARIO_RATINGS.length,
      likelihood: s.likelihood ?? '',
      impact: s.impact ?? '',
      state: s.state || 'Draft',
      owner: s.owner || '',
      created_by: s.created_by || '',
      created_at: s.created_at || '',
      updated_by: s.updated_by || '',
      updated_at: s.updated_at || '',
      finding_ids: ids,
      findings,
      missing_ids: ids.filter((id) => !byId.has(id)),
      finding_count: ids.length,
      entities,
      entity_count: entities.length,
      worst_finding: worst === null ? '' : SEVERITY_ORDER[worst],
      open_findings: findings.filter((f) => f.state_key === 'open' || f.state_key === 'progress').length,
    };
  }).sort((a, b) => a.rating_rank - b.rating_rank || String(b.updated_at).localeCompare(String(a.updated_at)));
}

export function scenarioSummary(rows, findingRows) {
  const linked = new Set(rows.flatMap((s) => s.finding_ids));
  const n = (k) => rows.filter((s) => s.rating === k).length;
  return {
    total: rows.length,
    critical: n('Critical'), high: n('High'),
    draft: rows.filter((s) => s.state === 'Draft').length,
    findings: findingRows.length,
    linked: findingRows.filter((f) => linked.has(f.id)).length,
    unlinked: findingRows.filter((f) => !linked.has(f.id)).length,
  };
}

/** Body for POST /api/risk/scenarios (new) or PATCH /api/risk/scenarios/:id (edit). */
export function scenarioBody(form) {
  const num = (v) => (v === '' || v === null || v === undefined ? null : Number(v));
  return {
    title: String(form.title || '').trim(),
    description: String(form.description || '').trim(),
    rating: form.rating,
    state: form.state || 'Draft',
    likelihood: num(form.likelihood),
    impact: num(form.impact),
    owner: String(form.owner || '').trim(),
    finding_ids: [...new Set(form.finding_ids || [])],
  };
}

/** What stops the form from being sent, in the order the fields appear; '' when it can be sent. */
export function scenarioFormError(form) {
  if (!String(form.title || '').trim()) return 'Give the scenario a title.';
  if (!SCENARIO_RATINGS.includes(form.rating)) return 'Choose a rating.';
  if (!(form.finding_ids || []).length) return 'Link at least one finding.';
  return '';
}

export const SCENARIO_FIELDS = [
  { key: 'title', label: 'Scenario', group: 'Scenario' },
  { key: 'description', label: 'Description', group: 'Scenario' },
  { key: 'service_text', label: 'Affected business services', group: 'Scenario' },
  { key: 'threat_text', label: 'Relevant threats', group: 'Scenario' },
  { key: 'rating', label: 'Rating (assessed)', group: 'Assessment' },
  { key: 'likelihood', label: 'Likelihood (1–5)', group: 'Assessment' },
  { key: 'impact', label: 'Impact (1–5)', group: 'Assessment' },
  { key: 'matrix_score', label: 'Likelihood × impact', group: 'Assessment' },
  { key: 'matrix_rating', label: 'Reference matrix rating', group: 'Assessment' },
  { key: 'state', label: 'State', group: 'Assessment' },
  { key: 'treatment', label: 'Treatment decision', group: 'Assessment' },
  { key: 'owner', label: 'Owner', group: 'Assessment' },
  { key: 'finding_count', label: 'Linked findings', group: 'Findings' },
  { key: 'worst_finding', label: 'Highest finding severity', group: 'Findings' },
  { key: 'entity_count', label: 'Affected entities', group: 'Findings' },
  { key: 'created_by', label: 'Created by', group: 'Record' },
  { key: 'created_at', label: 'Created', group: 'Record', format: fmtDate },
  { key: 'updated_by', label: 'Last changed by', group: 'Record' },
  { key: 'updated_at', label: 'Last changed', group: 'Record', format: fmtDate },
  { key: 'id', label: 'Scenario ID', group: 'Record' },
];
export function scenarioDrawerRecord(row) {
  const out = {};
  for (const f of SCENARIO_FIELDS) out[f.key] = row[f.key];
  return out;
}

// ---------------------------------------------------------------------------------------------
// Prompt 12: recurring findings grouped by rule, affected application, asset type and the
// compatibility criterion the rule checks. Grouping is a view only: every finding stays a row of
// its own, with its id, evidence, state and treatment, and is listed inside its group.

// The criterion each rule checks, from its rule ID (the catalogue names one criterion per rule).
const CRITERIA = [
  [/DNSSEC/i, 'DNSSEC signing'],
  [/KEX|CHANNEL/i, 'Key exchange'],
  [/PROTO|PROTOCOL|TLS-1\.3/i, 'Protocol version'],
  [/CIPHER|SWEET32|GROVER-SYM/i, 'Cipher suite'],
  [/(^|-)SIG(-|$)|SIGNATURE|HASH/i, 'Signature algorithm'], // not SIGNED (self-signed is about trust)
  [/RSA-KEY|PK-WEAK|SHORT-RSA/i, 'Key size'],
  [/^CERT-/i, 'Certificate validity and trust'],
];
export function criterionOf(ruleId) {
  const hit = CRITERIA.find(([re]) => re.test(String(ruleId || '')));
  return hit ? hit[1] : 'Other';
}

// Conventional weakness vs quantum compatibility deficiency, from the finding's channel.
export const FINDING_CLASSES = {
  quantum: { label: 'Quantum compatibility', meaning: 'Not ready for post-quantum cryptography: classical key exchange or signatures a quantum computer could break, no hybrid or PQC option.' },
  conventional: { label: 'Conventional weakness', meaning: 'Weak today, without a quantum computer: deprecated protocols, broken ciphers, certificate problems.' },
  unclassified: { label: 'Not classified', meaning: 'The rule records no channel and its ID does not name one.' },
};
export const classOf = (row) => (row.channel === 'Quantum' ? 'quantum' : row.channel === 'Classical' ? 'conventional' : 'unclassified');

/** asset id -> { application, asset_type } from GET /api/assets. */
export function assetIndex(assets) {
  const m = new Map();
  for (const a of Array.isArray(assets) ? assets : []) {
    const c = a.context || {};
    m.set(a.id, { application: c.application_name || 'Not recorded', asset_type: c.asset_type || 'Not recorded' });
  }
  return m;
}

/** Groups of findings that share rule, application and asset type; most severe, then largest, first. */
export function groupFindings(rows, assets) {
  const idx = assets instanceof Map ? assets : assetIndex(assets);
  const groups = new Map();
  for (const r of rows) {
    const a = idx.get(r.asset_id) || { application: 'Not recorded', asset_type: 'Not recorded' };
    const key = `${r.rule_id}|${a.application}|${a.asset_type}`;
    if (!groups.has(key)) {
      groups.set(key, { key, rule_id: r.rule_id, title: r.title, criterion: criterionOf(r.rule_id), cls: classOf(r), channel_derived: r.channel_derived, application: a.application, asset_type: a.asset_type, findings: [] });
    }
    groups.get(key).findings.push(r);
  }
  return [...groups.values()].map((g) => {
    const f = [...g.findings].sort((x, y) => x.severity_rank - y.severity_rank || String(x.asset_id).localeCompare(String(y.asset_id), undefined, { numeric: true }));
    const rank = Math.min(...f.map((x) => x.severity_rank));
    return {
      ...g,
      findings: f,
      count: f.length,
      assets: [...new Set(f.map((x) => x.asset_id))],
      severity: SEVERITY_ORDER[rank] || 'Unknown',
      severity_rank: rank,
      open: f.filter((x) => x.state_key === 'open' || x.state_key === 'progress').length,
      seen: f.filter((x) => x.seen === true).length,
      in_scenario: f.filter((x) => x.scenario_count).length,
      last_seen: f.reduce((m, x) => (String(x.last_seen) > m ? String(x.last_seen) : m), ''),
      // A rule can carry a different title per occurrence; the group says so rather than pick one silently.
      titles: [...new Set(f.map((x) => x.title))],
    };
  }).sort((a, b) => a.severity_rank - b.severity_rank || b.count - a.count || a.key.localeCompare(b.key));
}

export function groupSummary(groups) {
  const by = (k) => groups.filter((g) => g.cls === k);
  const assetsOf = (list) => new Set(list.flatMap((g) => g.assets)).size;
  const findingsOf = (list) => list.reduce((n, g) => n + g.count, 0);
  return {
    groups: groups.length,
    findings: findingsOf(groups),
    assets: assetsOf(groups),
    classes: Object.fromEntries(Object.keys(FINDING_CLASSES).map((k) => [k, { groups: by(k).length, findings: findingsOf(by(k)), assets: assetsOf(by(k)) }])),
  };
}

// ---------------------------------------------------------------------------------------------
// Prompt 15: compact risk scenario view. Everything below is derived from what is stored: the
// scenario (title, likelihood, impact, rating, state, owner, dates) and its linked findings.
// Nothing here changes a rating; the reference matrix is shown next to the assessor's rating.

// The server's own likelihood x impact bands (backend matrixSeverity, used for the risk heat map).
export const MATRIX_BANDS = [[20, 'Critical'], [12, 'High'], [6, 'Medium'], [1, 'Low']];
export function matrixRating(likelihood, impact) {
  const l = Number(likelihood); const i = Number(impact);
  if (!Number.isInteger(l) || !Number.isInteger(i) || l < 1 || i < 1 || l > 5 || i > 5) return null;
  const score = l * i;
  return { score, rating: MATRIX_BANDS.find(([min]) => score >= min)[1] };
}

// What the state records as the treatment decision. "Assessed" is rated but not yet decided.
export const TREATMENT_BY_STATE = {
  Draft: { decision: 'Not decided', note: 'Not yet assessed.' },
  Assessed: { decision: 'Not decided', note: 'Assessed; a decision to accept or treat is still open.' },
  Accepted: { decision: 'Accept', note: 'The risk is accepted as it is.' },
  Treated: { decision: 'Treat', note: 'Treatment is in place.' },
  Closed: { decision: 'Closed', note: 'No longer relevant.' },
};

// The threat a finding points to, from its class (quantum / conventional) and the criterion it checks.
const THREATS = [
  ['quantum', 'Key exchange', 'Harvest now, decrypt later', 'Recorded traffic decrypted once a quantum computer can run Shor\u2019s algorithm.'],
  ['quantum', 'Signature algorithm', 'Quantum forgery of signatures', 'Signatures and certificates forged with Shor\u2019s algorithm.'],
  ['quantum', 'Key size', 'Quantum forgery of signatures', 'Signatures and certificates forged with Shor\u2019s algorithm.'],
  ['quantum', 'Cipher suite', 'Grover key search', 'Grover\u2019s algorithm reduces the strength of symmetric keys.'],
  ['quantum', '*', 'Future quantum attack', 'Classical public-key cryptography broken by a quantum computer.'],
  ['conventional', 'Protocol version', 'Protocol downgrade attack', 'Known attacks on deprecated SSL/TLS versions.'],
  ['conventional', 'Cipher suite', 'Weak cipher attack', 'Practical attacks on broken or weak ciphers (for example SWEET32).'],
  ['conventional', 'Certificate validity and trust', 'Impersonation (man-in-the-middle)', 'An invalid or untrusted certificate lets an attacker pose as the service.'],
  ['conventional', 'Signature algorithm', 'Signature forgery', 'Weak hash or signature algorithms can be forged today.'],
  ['conventional', 'Key size', 'Key factoring', 'Short keys can be broken with classical computing.'],
  ['conventional', 'DNSSEC signing', 'DNS spoofing', 'Forged DNS answers if signing is weak or missing.'],
  ['*', '*', 'Not classified', 'The rule records no channel, so the threat is not named.'],
];
export function threatOf(row) {
  const cls = classOf(row); const crit = criterionOf(row.rule_id);
  const t = THREATS.find(([c, k]) => (c === cls || c === '*') && (k === crit || k === '*'));
  return { id: `${t[0] === '*' ? cls : t[0]}:${t[2]}`, label: t[2], meaning: t[3] };
}

/** Why a scenario should be looked at again, from its own record and its findings. */
export function reassessmentReasons(s) {
  const out = [];
  if (s.state === 'Draft') out.push('Not yet assessed.');
  if (s.likelihood === '' || s.impact === '') out.push('Likelihood or impact not set.');
  const m = matrixRating(s.likelihood, s.impact);
  if (m && m.rating !== s.rating) out.push(`Assessed rating ${s.rating} differs from the reference matrix (${m.rating}).`);
  if (s.missing_ids.length) out.push(`${s.missing_ids.length} linked ${s.missing_ids.length === 1 ? 'finding is' : 'findings are'} no longer in the register.`);
  const gone = s.findings.filter((f) => f.seen === false || f.state_key === 'resolved').length;
  if (gone) out.push(`${gone} linked ${gone === 1 ? 'finding was' : 'findings were'} resolved or not seen in the latest scan.`);
  const newer = s.findings.filter((f) => f.last_seen && s.updated_at && String(f.last_seen) > String(s.updated_at)).length;
  if (newer && !['Closed'].includes(s.state)) out.push(`New scan evidence on ${newer} linked ${newer === 1 ? 'finding' : 'findings'} since the last change.`);
  return out;
}

/** Scenario rows with affected services and assets, threats, treatment, matrix inputs and reassessment. */
export function scenarioDetails(rows, assets) {
  const idx = assets instanceof Map ? assets : assetIndex(assets);
  return rows.map((s) => {
    const services = [...new Set(s.findings.map((f) => idx.get(f.asset_id)?.application).filter((x) => x && x !== 'Not recorded'))].sort();
    const tmap = new Map();
    for (const f of s.findings) { const t = threatOf(f); if (!tmap.has(t.id)) tmap.set(t.id, { ...t, count: 0 }); tmap.get(t.id).count += 1; }
    const threats = [...tmap.values()].sort((a, b) => b.count - a.count || a.label.localeCompare(b.label));
    const m = matrixRating(s.likelihood, s.impact);
    const tr = TREATMENT_BY_STATE[s.state] || { decision: 'Not recorded', note: `State “${s.state}” is not described.` };
    const reasons = reassessmentReasons(s);
    return {
      ...s,
      services,
      service_text: services.length ? services.join(', ') : 'Not recorded',
      threats,
      threat_text: threats.map((t) => t.label).join(', ') || 'No linked finding',
      matrix_score: m ? m.score : null,
      matrix_rating: m ? m.rating : '',
      rating_matches: m ? m.rating === s.rating : null,
      treatment: tr.decision,
      treatment_note: tr.note,
      reassess: reasons.length > 0,
      reassess_reasons: reasons,
      rules: [...new Set(s.findings.map((f) => f.rule_id).filter(Boolean))].sort(),
    };
  });
}
