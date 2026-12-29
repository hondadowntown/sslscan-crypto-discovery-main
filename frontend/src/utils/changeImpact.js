// Prompt 24: one change-impact status for the records of the four modules. Nothing is stored or
// changed here: every status is read from the same sources as the reassessment queue (prompt 21) and
// the execution register (prompt 20), and the audit log keeps every earlier version and decision.
//  - Review Required: an upstream record changed after this one was decided (reassessmentQueue), or a
//    risk scenario behind a migration activity was accepted, closed or changed (traceInitiatives).
//  - Awaiting Validation: its fix is recorded, but no scan has confirmed it yet.
//  - Superseded: an earlier version of a record (an audit entry whose values were changed again later).
//  - Current: none of the above.
import { riskRows, scenarioDetails, scenarioRows, sortRisks } from './riskRegisterView.js';
import { backlogRows, buildInitiatives } from './roadmapView.js';
import { executionRows, reassessmentQueue, traceInitiatives } from './traceView.js';

export const IMPACT = {
  current: { label: 'Current', tone: 'pass', meaning: 'No upstream change waits for it.' },
  review: { label: 'Review Required', tone: 'fail', meaning: 'An upstream record changed after this one was decided. A person reviews it here; nothing was changed automatically.' },
  awaiting_validation: { label: 'Awaiting Validation', tone: 'part', meaning: 'Its fix is recorded, but no scan has confirmed it yet.' },
  superseded: { label: 'Superseded', tone: 'none', meaning: 'An earlier version, replaced by a later change. It is kept in the audit log.' },
};
export const IMPACT_ORDER = ['review', 'awaiting_validation', 'current'];
export const IMPACT_KINDS = {
  asset: ['asset', 'assets'],
  finding: ['finding', 'findings'],
  scenario: ['risk scenario', 'risk scenarios'],
  criterion: ['compatibility criterion', 'compatibility criteria'],
  activity: ['migration activity', 'migration activities'],
};

const entry = (status, kind, id, reasons, link = null) => ({ status, ...IMPACT[status], kind, id, reasons, link });

/**
 * Status of every affected record, keyed `${kind}:${id}`. A record not in the map is Current.
 * @param queue reassessmentQueue items
 * @param exec  executionRows rows (with evidence and lifecycle)
 */
export function impactIndex(queue = [], exec = []) {
  const m = new Map();
  for (const it of queue) m.set(it.key, entry('review', it.kind, it.id, it.reasons, it.link));
  for (const x of exec) {
    const drive = ['treatment', 'activity', x.id];
    for (const v of x.evidence || []) {
      const key = `finding:${v.finding_id}`;
      if (v.key !== 'pending' || m.has(key)) continue;
      m.set(key, entry('awaiting_validation', 'finding', v.finding_id, [{ trigger: 'awaiting_validation', label: IMPACT.awaiting_validation.label, text: v.text, at: '', origin: { label: `Fix recorded in ${x.title} on ${x.system}`, link: drive } }], ['register', 'finding', v.finding_id]));
    }
    const key = `activity:${x.id}`;
    // A linked risk scenario was accepted, closed or changed after the activity was planned (prompt 18).
    const changed = (x.blockers || []).filter((b) => b.kind === 'review').map((b) => ({ trigger: 'scenario_changed', label: 'Risk scenario changed', text: b.text, at: '', origin: { label: `Risk scenario ${b.id}`, link: ['register', 'scenario', b.id] } }));
    if (changed.length) {
      if (m.has(key)) m.get(key).reasons.push(...changed);
      else m.set(key, entry('review', 'activity', x.id, changed, ['roadmap', 'initiative', x.id]));
    }
    if (m.has(key) || !['implemented', 'awaiting_validation'].includes(x.lifecycle)) continue;
    const pending = (x.evidence || []).filter((v) => v.key === 'pending').length;
    m.set(key, entry('awaiting_validation', 'activity', x.id, [{ trigger: 'awaiting_validation', label: IMPACT.awaiting_validation.label, text: `Every action is marked Resolved; ${pending} of ${x.finding_count} still ${pending === 1 ? 'waits' : 'wait'} for a scan.`, at: '', origin: { label: 'Validation in DRIVE', link: drive } }], ['roadmap', 'initiative', x.id]));
  }
  return m;
}

/** The status of one record; Current when nothing affects it. */
export function impactOf(index, kind, id) {
  return index?.get(`${kind}:${id}`) || entry('current', kind, id, []);
}

/** Worst status among several records (for a host with several assets). */
export function worstImpact(list) {
  const rank = (s) => { const i = IMPACT_ORDER.indexOf(s); return i < 0 ? IMPACT_ORDER.length : i; };
  return list.reduce((a, b) => (rank(b.status) < rank(a.status) ? b : a), list[0] || entry('current', '', '', []));
}

/** Counts per status for the given kinds; `totals` gives the number of records of each kind. */
export function impactCounts(index, kinds, totals = {}) {
  const out = {};
  for (const k of kinds) {
    const list = [...(index?.values() || [])].filter((e) => e.kind === k);
    const review = list.filter((e) => e.status === 'review').length;
    const awaiting = list.filter((e) => e.status === 'awaiting_validation').length;
    const total = Number.isFinite(totals[k]) ? totals[k] : null;
    out[k] = { review, awaiting_validation: awaiting, current: total === null ? null : Math.max(0, total - review - awaiting), total };
  }
  return out;
}

/**
 * The whole chain from the raw API rows, for pages that do not build it themselves.
 * @param risks     GET /api/risk/register rows
 * @param assets    GET /api/assets rows
 * @param scenarios GET /api/risk/scenarios rows
 */
export function impactFromSources({ risks = [], assets = [], scenarios = [], scenariosOk = true, catalogue = null, now = new Date() } = {}) {
  const all = backlogRows(sortRisks(riskRows(risks)));
  const initiatives = buildInitiatives(all, assets);
  const scD = scenarioDetails(scenarioRows(scenarios, all), assets);
  const trace = traceInitiatives(initiatives, scD, catalogue, scenariosOk);
  const exec = executionRows(initiatives, trace, now, assets);
  const queue = reassessmentQueue(exec, all, scD, assets);
  return { index: impactIndex(queue, exec), queue, exec, totals: { finding: all.length, scenario: scD.length, activity: exec.length, asset: (Array.isArray(assets) ? assets : []).length } };
}

/**
 * Record versions from the audit log (changeHistory rows, newest first). Per record and field the
 * newest change is Current; an older change of the same field is Superseded, with the change that
 * replaced it. Version 1 is the oldest recorded change of the record.
 */
export function recordVersions(rows) {
  const list = Array.isArray(rows) ? rows : [];
  const seenField = new Map(); // `${subject}|${field}` -> the next newer change of that field
  const seenSubject = new Map(); // subject -> the next newer entry
  const count = new Map();
  for (const e of list) count.set(e.subject, (count.get(e.subject) || 0) + 1);
  const left = new Map(count);
  return list.map((e) => {
    const version = left.get(e.subject); left.set(e.subject, version - 1);
    const fields = e.changes?.length ? e.changes.map((c) => c.field) : null;
    let by = null;
    if (fields) {
      const newer = fields.map((f) => seenField.get(`${e.subject}|${f}`));
      // Superseded once every field it set was set again; the last of those changes replaced it.
      if (newer.every(Boolean)) by = newer.reduce((a, b) => (String(b.at) > String(a.at) ? b : a));
      for (const f of fields) seenField.set(`${e.subject}|${f}`, e);
    } else if (seenSubject.has(e.subject)) by = seenSubject.get(e.subject);
    seenSubject.set(e.subject, e);
    const status = by ? 'superseded' : 'current';
    return { ...e, version, status, status_label: IMPACT[status].label, superseded_by: by ? { id: by.id, at: by.at, actor: by.actor } : null };
  });
}

/** A host's status from the assets recorded on it: the worst status, with every reason. */
export function hostImpact(index, assets, ip) {
  const ids = (Array.isArray(assets) ? assets : []).filter((a) => String(a.host || '').trim() === String(ip || '').trim()).map((a) => a.id);
  const list = ids.map((id) => impactOf(index, 'asset', id));
  const worst = worstImpact(list);
  return { ...worst, kind: 'asset', id: ids.join(', '), reasons: list.flatMap((e) => e.reasons) };
}
