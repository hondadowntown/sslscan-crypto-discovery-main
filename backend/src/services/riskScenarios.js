// Risk scenarios (prompt 11). A technical finding is a row of the `risks` table, raised by the rules
// on a scan: its id, state and treatment are unchanged. A risk scenario is a separate record that a
// person writes and rates; it links one or more findings. No finding becomes a scenario by itself,
// and nothing here rates a scenario from its findings: the rating is the assessor's.

export const SCENARIO_RATINGS = ['Critical', 'High', 'Medium', 'Low'];
export const SCENARIO_STATES = ['Draft', 'Assessed', 'Accepted', 'Treated', 'Closed'];
export const MAX_FINDINGS = 200;

const text = (v, max) => String(v ?? '').replace(/\s+/g, ' ').trim().slice(0, max);
const score = (v) => {
  if (v === '' || v === null || v === undefined) return null;
  const n = Number(v);
  return Number.isInteger(n) && n >= 1 && n <= 5 ? n : NaN;
};

/** Unique, trimmed finding ids; non-strings and empties dropped. */
export function cleanIds(list) {
  if (!Array.isArray(list)) return [];
  return [...new Set(list.map((x) => (typeof x === 'string' ? x.trim() : '')).filter(Boolean))];
}

/**
 * Checks a new or edited scenario. Returns { value } or { error }.
 * `partial` (an edit) allows any field to be left out; a new scenario needs a title, a rating and
 * at least one finding.
 */
export function validateScenario(body = {}, { partial = false } = {}) {
  const b = body || {};
  const out = {};
  if (!partial || 'title' in b) {
    out.title = text(b.title, 255);
    if (!out.title) return { error: 'A title is required.' };
  }
  if (!partial || 'description' in b) out.description = String(b.description ?? '').trim().slice(0, 4000);
  if (!partial || 'rating' in b) {
    if (!SCENARIO_RATINGS.includes(b.rating)) return { error: `Rating must be one of ${SCENARIO_RATINGS.join(', ')}.` };
    out.rating = b.rating;
  }
  if (!partial || 'state' in b) {
    const st = b.state === undefined || b.state === '' ? 'Draft' : b.state;
    if (!SCENARIO_STATES.includes(st)) return { error: `State must be one of ${SCENARIO_STATES.join(', ')}.` };
    out.state = st;
  }
  for (const k of ['likelihood', 'impact']) {
    if (!partial || k in b) {
      const s = score(b[k]);
      if (Number.isNaN(s)) return { error: `${k[0].toUpperCase()}${k.slice(1)} must be a whole number from 1 to 5, or left empty.` };
      out[k] = s;
    }
  }
  if (!partial || 'owner' in b) out.owner = text(b.owner, 128);
  if (!partial || 'finding_ids' in b) {
    const ids = cleanIds(b.finding_ids);
    if (!ids.length) return { error: 'Link at least one finding.' };
    if (ids.length > MAX_FINDINGS) return { error: `Link at most ${MAX_FINDINGS} findings.` };
    out.finding_ids = ids;
  }
  return { value: out };
}

/** Which of the requested ids are not findings in the register. */
export function unknownIds(requested, existing) {
  const have = new Set(existing);
  return requested.filter((id) => !have.has(id));
}

/** What a new set of links adds and removes, for the audit record. */
export function linkDiff(before, after) {
  const a = new Set(before); const b = new Set(after);
  return { added: [...b].filter((x) => !a.has(x)), removed: [...a].filter((x) => !b.has(x)) };
}

/** Scenario rows plus their link rows, as the API returns them. */
export function shapeScenarios(rows, links) {
  const by = new Map();
  for (const l of links || []) {
    if (!by.has(l.scenario_id)) by.set(l.scenario_id, []);
    by.get(l.scenario_id).push(l.risk_id);
  }
  return (rows || []).map((r) => ({
    id: r.id,
    title: r.title,
    description: r.description || '',
    rating: r.rating,
    likelihood: r.likelihood ?? null,
    impact: r.impact ?? null,
    state: r.state,
    owner: r.owner || '',
    created_by: r.created_by,
    created_at: r.created_at,
    updated_by: r.updated_by || '',
    updated_at: r.updated_at,
    finding_ids: (by.get(r.id) || []).sort(),
  }));
}
