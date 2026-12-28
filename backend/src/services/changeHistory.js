// Prompt 21: continuous reassessment. A change to a record that was already decided keeps what it
// replaced: the audit entry records the previous and the new values and the reason. A decided record
// is a finding whose treatment is closed (Resolved, Accepted, Closed) or a risk scenario that has
// been assessed (Assessed, Accepted, Treated, Closed). Reopening or re-rating one needs a reason, so it
// cannot change silently. Nothing here rewrites stored rows: the audit log is append-only.

export const DECIDED_FINDING_STATES = ['Resolved', 'Accepted', 'Closed'];
export const DECIDED_SCENARIO_STATES = ['Assessed', 'Accepted', 'Treated', 'Closed'];
// Scenario fields that carry the assessment decision; the owner and wording do not.
export const DECISION_FIELDS = ['rating', 'likelihood', 'impact', 'state'];
export const MAX_REASON = 500;

export const cleanReason = (v) => String(v ?? '').replace(/\s+/g, ' ').trim().slice(0, MAX_REASON);

const same = (a, b) => String(a ?? '') === String(b ?? '');
const parseJson = (v) => {
  if (!v) return {};
  if (typeof v === 'object') return v;
  try { return JSON.parse(v); } catch { return {}; }
};

/**
 * A treatment change of one finding: what it was, what it becomes, and whether a reason is needed.
 * @param cur  the stored row ({ state, treatment_json })
 * @param next the request ({ state, owner, target_date, notes })
 */
export function treatmentChange(cur, next) {
  const t = parseJson(cur?.treatment_json);
  const from = { state: cur?.state || 'Open', owner: t.owner || '', target_date: t.target_date || '', notes: t.notes || '' };
  const to = { state: next.state || 'Open', owner: next.owner || '', target_date: next.target_date || '', notes: next.notes || '' };
  const changed = Object.keys(to).filter((k) => !same(from[k], to[k]));
  const reopening = DECIDED_FINDING_STATES.includes(from.state) && !same(from.state, to.state);
  return {
    from: Object.fromEntries(changed.map((k) => [k, from[k]])),
    to: Object.fromEntries(changed.map((k) => [k, to[k]])),
    changed,
    reasonRequired: reopening,
    reasonText: reopening ? `This finding is ${from.state}: give a reason to move it to ${to.state}.` : '',
  };
}

/**
 * A change to a risk scenario: previous and new values of the fields that really change, and
 * whether the change reopens an assessed decision (rating, scores, state or linked findings).
 * @param cur    the stored scenario row
 * @param fields the validated, partial update
 * @param links  { before: [...ids], after: [...ids] } or null when the links are not edited
 */
export function scenarioChange(cur, fields, links = null) {
  const keys = Object.keys(fields).filter((k) => k !== 'finding_ids' && !same(cur?.[k], fields[k]));
  const from = Object.fromEntries(keys.map((k) => [k, cur?.[k] ?? null]));
  const to = Object.fromEntries(keys.map((k) => [k, fields[k] ?? null]));
  let linksChanged = false;
  if (links) {
    const a = new Set(links.before); const b = new Set(links.after);
    linksChanged = a.size !== b.size || [...a].some((x) => !b.has(x));
  }
  const decided = DECIDED_SCENARIO_STATES.includes(cur?.state);
  const touchesDecision = keys.some((k) => DECISION_FIELDS.includes(k)) || linksChanged;
  return {
    from,
    to,
    changed: keys,
    reasonRequired: decided && touchesDecision,
    reasonText: decided && touchesDecision ? `Risk scenario ${cur.id} is ${cur.state}: give a reason to change its assessment.` : '',
  };
}

/** Subjects for GET /api/audit?subject=a,b: unique, trimmed, at most 200, each at most 255 chars. */
export function auditSubjects(q) {
  const list = (Array.isArray(q) ? q.join(',') : String(q ?? '')).split(',').map((s) => s.trim().slice(0, 255)).filter(Boolean);
  return [...new Set(list)].slice(0, 200);
}
