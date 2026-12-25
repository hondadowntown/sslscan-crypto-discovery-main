// PAGE-030 Assessment Methodology: pure view logic (no JSX, so node tests can load it).
// Versions come from GET /api/enterprise/methodology; the active one is the row with is_active.
// The gates are read by backend services/evidenceProcessor.js on every dashboard request, with the
// active version: scores are not stored, so a change applies to every result shown from then on.
// Saving sends PUT /api/enterprise/methodology with a NEW version label, which the server stores as a
// new row and makes active; older rows stay as history. The preview below only compares the draft
// with values the dashboard already computed; it does not recalculate anything.

// Values the server uses when a gate is missing (evidenceProcessor `?? 1`, `?? 50`).
export const SERVER_FALLBACK = { min_assessed_assets: 1, min_discovery_coverage_pct: 50 };

export const GATES = [
  {
    key: 'min_assessed_assets', kind: 'int', min: 1, max: 100000, unit: 'hosts', label: 'Minimum assessed hosts',
    help: 'How many hosts must have a completed cryptographic assessment.',
    consequence: 'Below this, the overall readiness score is hidden and dashboards show "not enough evidence" with this reason.',
  },
  {
    key: 'min_discovery_coverage_pct', kind: 'int', min: 0, max: 100, unit: '%', label: 'Minimum effective crypto coverage (%)',
    help: 'Share of crypto-capable services with a confirmed TLS or SSH result. Applied only when at least one asset is discovered. 0 turns this check off.',
    consequence: 'Below this, the overall readiness score is hidden with this reason.',
  },
  {
    key: 'require_pqc_probe_for_readiness_score', kind: 'bool', label: 'Require at least one completed post-quantum check',
    help: 'A post-quantum check is a completed named-group or KEM probe on any service.',
    consequence: 'When on and no check has completed, the overall readiness score is hidden with this reason.',
  },
];

// Stored in the config but not read by the server today; shown read-only, kept as stored.
export const UNUSED = [
  { key: 'require_confidentiality_lifetime_for_hndl_score', label: 'HNDL score needs a data lifetime', note: 'The server does not read this setting. The HNDL area is left unscored whenever no application has a data lifetime, whatever this says.' },
];

export const FIXED_RULES = [
  'The overall score is the average of the areas that have a score; areas without enough evidence are left out, not counted as zero.',
  'The overall score is also hidden when fewer than 3 areas have a score. This rule is part of the server and not configurable here.',
];

export const DIMENSION_TEXT = {
  discovery_coverage: 'How much of the scope was actually scanned.',
  exposure: 'Weak protocols, ciphers and certificates found.',
  pqc_capability_negotiation: 'Whether services accept post-quantum key exchange.',
  hybrid_implementation: 'Use of hybrid (classical + ML-KEM) key exchange.',
  crypto_agility: 'How easily algorithms can be swapped.',
  vendor_readiness: 'Vendor support for post-quantum algorithms.',
  hndl_risk: 'Harvest-now-decrypt-later exposure from data lifetime.',
  migration_execution: 'Progress on planned migration actions.',
  governance_compliance: 'Mapping to the active compliance frameworks.',
};
export const dimensionName = (d) => String(d || '').replace(/_/g, ' ').replace(/\bpqc\b/i, 'PQC').replace(/\bhndl\b/i, 'HNDL').replace(/^./, (c) => c.toUpperCase());

export function activeOf(list) {
  const rows = Array.isArray(list) ? list : [];
  return rows.find((m) => m.is_active === true || m.is_active === 1 || m.is_active === '1') || null;
}

export function gatesOf(version) {
  return { ...(version?.config?.minimum_evidence_gates || {}) };
}

// Draft values are kept as typed (strings for numbers) so nothing is silently replaced.
export function draftOf(version) {
  const g = gatesOf(version);
  const d = {};
  for (const x of GATES) d[x.key] = x.kind === 'bool' ? Boolean(g[x.key]) : (g[x.key] === undefined || g[x.key] === null ? '' : String(g[x.key]));
  return d;
}

export function gateError(gate, value) {
  if (gate.kind === 'bool') return '';
  const s = String(value ?? '').trim();
  if (s === '') return 'Enter a whole number.';
  if (!/^\d+$/.test(s)) return 'Use digits only (a whole number).';
  const n = Number(s);
  if (n < gate.min || n > gate.max) return `Use a number from ${gate.min} to ${gate.max}.`;
  return '';
}

export const VERSION_MAX = 32; // methodology_configs.version VARCHAR(32)
export const NAME_MAX = 255; // methodology_configs.name VARCHAR(255)

export function versionError(label, list) {
  const s = String(label ?? '');
  if (!s.trim()) return 'Enter a version label for the new version.';
  if (s !== s.trim()) return 'Remove spaces at the start or end.';
  if (s.length > VERSION_MAX) return `Use at most ${VERSION_MAX} characters.`;
  if ((Array.isArray(list) ? list : []).some((m) => String(m.version).toLowerCase() === s.toLowerCase())) return 'This version already exists. Saving under it would overwrite its stored values; choose a new label.';
  return '';
}

export function nameError(name) {
  const s = String(name ?? '');
  if (!s.trim()) return 'Enter a name.';
  if (s.length > NAME_MAX) return `Use at most ${NAME_MAX} characters.`;
  return '';
}

// Next free label: the last number in the active label goes up by one; otherwise "-2", "-3"...
export function suggestVersion(active, list) {
  const taken = new Set((Array.isArray(list) ? list : []).map((m) => String(m.version).toLowerCase()));
  const base = String(active?.version || 'Methodology-v1');
  const m = base.match(/^(.*?)(\d+)(\D*)$/);
  for (let i = 1; i < 1000; i += 1) {
    const cand = m ? `${m[1]}${Number(m[2]) + i}${m[3]}` : `${base}-${i + 1}`;
    if (cand.length <= VERSION_MAX && !taken.has(cand.toLowerCase())) return cand;
  }
  return '';
}

const show = (gate, v) => {
  if (gate.kind === 'bool') return v ? 'On' : 'Off';
  if (v === undefined || v === null || v === '') return `Not set (server uses ${SERVER_FALLBACK[gate.key]})`;
  return gate.unit === '%' ? `${v}%` : `${v} ${gate.unit}`;
};
export const gateText = show;

export function changes(active, draft) {
  const g = gatesOf(active);
  return GATES.filter((x) => (x.kind === 'bool' ? Boolean(g[x.key]) !== Boolean(draft[x.key]) : String(g[x.key] ?? '') !== String(draft[x.key] ?? '').trim()))
    .map((x) => ({ key: x.key, label: x.label, from: show(x, g[x.key]), to: show(x, x.kind === 'bool' ? draft[x.key] : String(draft[x.key]).trim()) }));
}

// The PUT body: the whole active config (other keys kept), the gates replaced by the draft, a new version.
export function saveBody(active, draft, version, name) {
  const cfg = { ...(active?.config || {}) };
  const gates = { ...(cfg.minimum_evidence_gates || {}) };
  for (const x of GATES) gates[x.key] = x.kind === 'bool' ? Boolean(draft[x.key]) : Number(String(draft[x.key]).trim());
  return { version, name: String(name).trim(), config: { ...cfg, minimum_evidence_gates: gates, version } };
}

const num = (v) => (typeof v === 'number' && Number.isFinite(v) ? v : null);

// Measured values the dashboard already computed. Missing values are null ("unknown"), never 0.
export function measuredOf(dash) {
  if (!dash || typeof dash !== 'object') return null;
  const k = dash.kpis || {};
  const dims = Array.isArray(dash.readiness?.dimensions) ? dash.readiness.dimensions : null;
  return {
    assessed: num(k.assessed_assets?.value),
    discovered: num(k.discovered_assets?.value),
    coverage: num(k.effective_crypto_coverage_pct?.value),
    pqcCompleted: num(dash.pqc_discovery?.funnel?.completed),
    scoredAreas: dims ? dims.filter((d) => !d.suppressed && d.score !== null && d.score !== undefined).length : null,
    overallScore: num(dash.readiness?.overall_score),
    overallShown: dash.readiness ? dash.readiness.overall_suppressed === false && num(dash.readiness.overall_score) !== null : null,
    reasons: Array.isArray(dash.readiness?.suppression_reasons) ? dash.readiness.suppression_reasons : [],
    version: dash.methodology?.version || '',
  };
}

// One check, mirroring the server's comparison. pass: true / false / null (unknown or not applied).
function check(gate, value, m) {
  if (!m) return { pass: null, text: 'Unknown: the dashboard values are not loaded.' };
  if (gate.key === 'min_assessed_assets') {
    if (m.assessed === null) return { pass: null, text: 'Unknown: assessed host count not available.' };
    return { pass: m.assessed >= value, text: `${m.assessed} assessed ${m.assessed === 1 ? 'host' : 'hosts'} ${m.assessed >= value ? 'meets' : 'is below'} ${value}.` };
  }
  if (gate.key === 'min_discovery_coverage_pct') {
    if (m.discovered === 0) return { pass: null, applied: false, text: 'Not applied: no asset is discovered yet.' };
    if (m.coverage === null || m.discovered === null) return { pass: null, text: 'Unknown: coverage not available.' };
    return { pass: m.coverage >= value, text: `Coverage ${m.coverage}% ${m.coverage >= value ? 'meets' : 'is below'} ${value}%.` };
  }
  if (!value) return { pass: null, applied: false, text: 'Not applied: the check is off.' };
  if (m.pqcCompleted === null) return { pass: null, text: 'Unknown: post-quantum check count not available.' };
  return { pass: m.pqcCompleted > 0, text: `${m.pqcCompleted} completed post-quantum ${m.pqcCompleted === 1 ? 'check' : 'checks'}.` };
}

export function preview(gatesLike, m) {
  const rows = GATES.map((x) => {
    const raw = x.kind === 'bool' ? Boolean(gatesLike[x.key]) : (gatesLike[x.key] === '' || gatesLike[x.key] === undefined || gatesLike[x.key] === null ? SERVER_FALLBACK[x.key] : Number(gatesLike[x.key]));
    return { key: x.key, label: x.label, ...check(x, raw, m) };
  });
  const areas = m && m.scoredAreas !== null ? { pass: m.scoredAreas >= 3, text: `${m.scoredAreas} of the areas have a score (3 needed).` } : { pass: null, text: 'Unknown: area scores not available.' };
  let overall;
  if (!m) overall = { state: 'unknown', text: 'Cannot preview: the dashboard values are not loaded. The server applies the version when it next computes the dashboard.' };
  else if (rows.some((r) => r.pass === false) || areas.pass === false) overall = { state: 'hidden', text: 'With these values the overall readiness score would be hidden ("not enough evidence").' };
  else if (rows.some((r) => r.pass === null && r.applied !== false) || areas.pass === null) overall = { state: 'unknown', text: 'Some values are unknown, so whether the score is shown cannot be previewed.' };
  else overall = { state: 'shown', text: m.overallShown ? `With these values the overall readiness score stays shown (now ${m.overallScore}).` : 'With these values the overall readiness score would be shown; the server computes its value after saving.' };
  return { rows, areas, overall };
}

// Permission cue for this page. It does not claim a server check the server does not make.
export function permissionCue(role) {
  if (!role) return { allowed: null, text: 'Changing the methodology is meant for the admin role. This page does not know your role.' };
  if (role === 'admin') return { allowed: true, text: 'You are signed in as admin and can save a new version.' };
  return { allowed: false, text: `You are signed in as ${role}. Only the admin role can save a new version here; you can read everything.` };
}
