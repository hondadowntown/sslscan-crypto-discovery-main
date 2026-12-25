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
  return { risk_id: riskId, state, owner: pick('owner'), target_date: pick('target_date'), notes: pick('notes') };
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
