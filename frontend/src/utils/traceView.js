// Prompts 18 and 19: traceability of migration activities and their execution. A migration activity is
// an initiative (roadmapView.buildInitiatives). Its sources are read, never copied: the risk scenarios
// that link its findings (GET /api/risk/scenarios) and the rules catalogue entries of its rules
// (GET /api/enterprise/rules, the documented compatibility requirements).
import { criterionOf } from './riskRegisterView.js';

export const TRACE = {
  both: { label: 'Risk scenario and requirement', meaning: 'Linked to an assessed risk scenario and to a catalogued compatibility requirement.' },
  scenario: { label: 'Risk scenario', meaning: 'Linked to an assessed risk scenario.' },
  requirement: { label: 'Compatibility requirement', meaning: 'Its rules are documented compatibility requirements in the versioned catalogue.' },
  untraced: { label: 'Not traced', meaning: 'No assessed risk scenario links its findings, and its rules are not in the compatibility catalogue.' },
  unknown: { label: 'Not checked', meaning: 'The risk scenarios or the rules catalogue could not be loaded.' },
};
// Assessed or Treated: rated and taken forward for treatment. Draft is not assessed yet; Accepted means
// the risk is accepted as it is; Closed is no longer relevant. The last three put the activity on review.
const ASSESSED = new Set(['Assessed', 'Treated']);

/**
 * @param initiatives roadmapView.buildInitiatives rows
 * @param scenarios   riskRegisterView.scenarioDetails rows (with reassess reasons)
 * @param catalogue   Map rule_id -> catalogue rule, or null when not loaded
 * @param scenariosOk whether the scenarios were loaded
 */
export function traceInitiatives(initiatives, scenarios, catalogue, scenariosOk = true) {
  const byFinding = new Map();
  for (const s of scenarios || []) for (const id of s.finding_ids || []) { if (!byFinding.has(id)) byFinding.set(id, []); byFinding.get(id).push(s); }
  return new Map(initiatives.map((i) => {
    const sc = [...new Map(i.finding_ids.flatMap((id) => byFinding.get(id) || []).map((s) => [s.id, s])).values()];
    const assessed = sc.filter((s) => ASSESSED.has(s.state));
    const reqs = catalogue ? i.rules.filter((r) => catalogue.has(r)).map((r) => { const c = catalogue.get(r); return { rule_id: r, title: c.title || r, version: c.rule_version || '', criterion: criterionOf(r), sources: (c.authoritative_sources || []).map((a) => [a.authority, a.document, a.version && `(${a.version})`].filter(Boolean).join(' ')) }; }) : [];
    const review = [];
    for (const s of sc) {
      if (s.state === 'Accepted') review.push({ scenario: s.id, text: `Risk scenario ${s.id} accepts the risk as it is: confirm this activity is still needed.` });
      else if (s.state === 'Closed') review.push({ scenario: s.id, text: `Risk scenario ${s.id} is closed: confirm this activity is still needed.` });
      else if (s.reassess) review.push({ scenario: s.id, text: `Risk scenario ${s.id} changed: ${s.reassess_reasons.join(' ')}` });
    }
    const known = scenariosOk && catalogue;
    const basis = assessed.length && reqs.length ? 'both' : assessed.length ? 'scenario' : reqs.length ? 'requirement' : known ? 'untraced' : 'unknown';
    return [i.id, { basis, label: TRACE[basis].label, scenarios: sc, assessed, requirements: reqs, review }];
  }));
}

const day = (v) => { const d = String(v || '').slice(0, 10); return /^\d{4}-\d{2}-\d{2}$/.test(d) ? d : ''; };

// Why an activity needs attention, most urgent first.
export const ATTENTION = [
  ['overdue', 'Overdue'],
  ['blocked', 'Blocked'],
  ['failed', 'Validation failed'],
  ['review', 'Review: assessment changed'],
  ['untraced', 'Not traced'],
  ['unowned', 'No owner'],
  ['validation', 'Awaiting validation'],
];

// Prompt 20: implementation completion and successful validation are separate. Implementation is a
// person's record (treatment state Resolved). Validation needs evidence: the latest scan of the host no
// longer finds the weakness. Nothing here is stored; every state is read from the findings, the assets'
// latest scan and the linked risk scenarios.
export const LIFECYCLE = {
  planned: { label: 'Planned', tone: 'none', meaning: 'No action has started yet.' },
  in_progress: { label: 'In Progress', tone: 'part', meaning: 'Work has started, but some actions are not yet marked Resolved.' },
  implemented: { label: 'Implemented', tone: 'part', meaning: 'Every action is marked Resolved, but no scan has checked any of the fixes yet.' },
  awaiting_validation: { label: 'Awaiting Validation', tone: 'part', meaning: 'Every action is marked Resolved; scan evidence is still missing for some, or a scan still finds the weakness.' },
  validated: { label: 'Validated', tone: 'pass', meaning: 'Every action is Resolved and the latest scan of its host no longer finds it.' },
  closed: { label: 'Closed', tone: 'pass', meaning: 'Validated, and every risk scenario linked to it is Closed in DESIGN.' },
};
export const LIFECYCLE_ORDER = Object.keys(LIFECYCLE);
export const VALIDATION_RESULT = {
  validated: 'Validated by scan',
  failed: 'Still found after the fix',
  pending: 'Awaiting a scan',
  not_ready: 'Not implemented yet',
};
export const VALIDATION_TONE = { validated: 'pass', failed: 'fail', pending: 'part', not_ready: 'none' };
const time = (v) => { const t = Date.parse(v || ''); return Number.isFinite(t) ? t : null; };

/** Validation of one finding: evidence from the latest scan of its asset, never from the treatment record alone. */
export function findingValidation(r, scan = {}) {
  const ev = { scan_id: scan.latest_scan_id || '', scanned_at: scan.last_observed || '' };
  if (r.state_key !== 'resolved') return { key: 'not_ready', label: VALIDATION_RESULT.not_ready, text: `Treatment state is ${r.state}; validation starts once it is Resolved.`, ...ev };
  const scanRef = ev.scan_id ? `scan ${ev.scan_id}` : 'the latest scan';
  if (r.seen === false) return { key: 'validated', label: VALIDATION_RESULT.validated, text: `Not found by ${scanRef} of ${r.asset_id}.`, ...ev };
  const scanned = time(ev.scanned_at); const fixed = time(r.updated_at);
  if (r.seen === true && scanned !== null && fixed !== null && scanned > fixed) return { key: 'failed', label: VALIDATION_RESULT.failed, text: `${scanRef} ran after the fix was recorded and still finds it.`, ...ev };
  return { key: 'pending', label: VALIDATION_RESULT.pending, text: r.seen === true ? 'The latest scan ran before the fix was recorded, or its time is not known: scan the host again.' : 'The latest scan has no result for it: scan the host again.', ...ev };
}

export function lifecycleOf(findings, results, scenarios) {
  const n = findings.length;
  const resolved = findings.filter((r) => r.state_key === 'resolved').length;
  if (!n || (!resolved && !findings.some((r) => r.state_key === 'progress'))) return 'planned';
  if (resolved < n) return 'in_progress';
  const ok = results.filter((v) => v.key === 'validated').length;
  if (ok < n) return results.every((v) => v.key === 'pending') ? 'implemented' : 'awaiting_validation';
  return scenarios.length && scenarios.every((s) => s.state === 'Closed') ? 'closed' : 'validated';
}

/** Execution register rows: one per activity, with due date, blockers, ownership, completion and validation. */
export function executionRows(initiatives, trace, now = new Date(), assets = []) {
  const today = now.toISOString().slice(0, 10);
  const byId = new Map(initiatives.map((i) => [i.id, i]));
  const scans = new Map((Array.isArray(assets) ? assets : []).map((a) => [a.id, a]));
  const rows = initiatives.map((i) => {
    const t = trace?.get(i.id) || { basis: 'unknown', label: TRACE.unknown.label, review: [], scenarios: [], assessed: [], requirements: [] };
    const unresolved = i.findings.filter((r) => r.state_key !== 'resolved');
    const dates = unresolved.map((r) => day(r.target_date)).filter(Boolean).sort();
    const overdue = unresolved.filter((r) => day(r.target_date) && day(r.target_date) < today).length;
    const results = i.findings.map((r) => findingValidation(r, scans.get(r.asset_id)));
    const lifecycle = lifecycleOf(i.findings, results, t.scenarios);
    const failed = results.filter((v) => v.key === 'failed').length;
    const validated = results.filter((v) => v.key === 'validated').length;
    const awaiting = results.filter((v) => v.key === 'pending' || v.key === 'failed').length;
    // Evidence is linked to the original finding, its compatibility criterion and its risk scenarios.
    const evidence = i.findings.map((r, k) => ({
      finding_id: r.id, title: r.title, asset_id: r.asset_id, rule_id: r.rule_id, criterion: criterionOf(r.rule_id), state: r.state,
      scenarios: t.scenarios.filter((s) => (s.finding_ids || []).includes(r.id)).map((s) => ({ id: s.id, title: s.title, state: s.state })),
      ...results[k],
    }));
    // A Closed scenario asks for review only while the activity has not been validated.
    const review = ['validated', 'closed'].includes(lifecycle) ? t.review.filter((r) => !/ is closed:/.test(r.text)) : t.review;
    const waits = i.depends_on.map((d) => byId.get(d)).filter((d) => d && d.status !== 'verified' && d.status !== 'done');
    const blockers = [
      ...waits.map((d) => ({ kind: 'dependency', id: d.id, text: `Waits for ${d.title} on ${d.system} (${d.status_label.toLowerCase()}).` })),
      ...review.map((r) => ({ kind: 'review', id: r.scenario, text: r.text })),
    ];
    const done = lifecycle === 'validated' || lifecycle === 'closed';
    const flags = {
      overdue: overdue > 0,
      blocked: waits.length > 0,
      review: review.length > 0,
      failed: failed > 0,
      untraced: t.basis === 'untraced',
      unowned: !i.owner && !done,
      validation: lifecycle === 'implemented' || lifecycle === 'awaiting_validation',
    };
    // A failed validation already says it awaits validation; the reason is not repeated.
    const reasons = ATTENTION.filter(([k]) => flags[k] && !(k === 'validation' && flags.failed)).map(([k, l]) => ({ id: k, label: l }));
    return {
      ...i,
      trace: t,
      trace_label: t.label,
      due: dates[0] || '',
      overdue,
      awaiting,
      failed,
      validated,
      validation_pct: i.finding_count ? Math.round((validated / i.finding_count) * 100) : 0,
      lifecycle,
      lifecycle_label: LIFECYCLE[lifecycle].label,
      evidence,
      blockers,
      flags,
      reasons,
      attention: reasons.length > 0,
      attention_rank: reasons.length ? ATTENTION.findIndex(([k]) => k === reasons[0].id) : ATTENTION.length,
      completion: i.finding_count ? Math.round((i.resolved / i.finding_count) * 100) : 0,
      history: i.findings.filter((r) => r.updated_at).map((r) => ({ id: r.id, at: r.updated_at, by: r.updated_by, state: r.state, asset: r.asset_id })).sort((a, b) => String(b.at).localeCompare(String(a.at))),
    };
  });
  const prank = (x) => Number(String(x.priority).slice(1)) || 9;
  return rows.sort((a, b) => a.attention_rank - b.attention_rank || prank(a) - prank(b) || String(a.due || '9999').localeCompare(String(b.due || '9999')) || b.finding_count - a.finding_count);
}

export function executionSummary(rows) {
  const n = (fn) => rows.filter(fn).length;
  return {
    total: rows.length,
    attention: n((r) => r.attention),
    overdue: n((r) => r.flags.overdue),
    blocked: n((r) => r.flags.blocked),
    review: n((r) => r.flags.review),
    untraced: n((r) => r.flags.untraced),
    unowned: n((r) => r.flags.unowned),
    validation: n((r) => r.flags.validation),
    failed: n((r) => r.flags.failed),
    verified: n((r) => r.lifecycle === 'validated' || r.lifecycle === 'closed'),
    lifecycle: Object.fromEntries(LIFECYCLE_ORDER.map((k) => [k, n((r) => r.lifecycle === k)])),
    overdueFindings: rows.reduce((s, r) => s + r.overdue, 0),
  };
}

// Prompt 21: continuous reassessment. Three triggers put records of earlier modules up for review:
// a validation that failed (a scan after the fix still finds it), an exposure found again after it was
// accepted or closed, and new scan evidence on an assessed risk scenario. Each record appears once,
// with every reason; nothing is changed here: the link opens the record where a person reviews it.
export const REVIEW_TRIGGERS = {
  validation_failed: 'Validation failed',
  reappeared: 'Exposure found again',
  new_evidence: 'New evidence',
};
export const REVIEW_MODULES = [
  ['DISCOVER', 'Assets and their coverage'],
  ['DIAGNOSE', 'Findings, risk scenarios and compatibility criteria'],
  ['DESIGN', 'Migration plan'],
];
const DECIDED_SCENARIO = new Set(['Assessed', 'Accepted', 'Treated', 'Closed']);
const REOPENED_FINDING = new Set(['Accepted', 'Closed']);

/**
 * @param exec      executionRows rows (with evidence)
 * @param findings  backlog rows (riskRows)
 * @param scenarios scenarioDetails rows
 * @param assets    asset list (for the host of an asset)
 */
export function reassessmentQueue(exec, findings, scenarios, assets = []) {
  const host = new Map((Array.isArray(assets) ? assets : []).map((a) => [a.id, a.host || '']));
  const items = new Map();
  // origin: the upstream change that raised the reason (prompt 24), as { label, link } to open it.
  const add = (module, kind, id, label, link, trigger, text, at = '', origin = null) => {
    const key = `${kind}:${id}`;
    if (!items.has(key)) items.set(key, { key, module, kind, id, label, link, reasons: [], latest: '' });
    const it = items.get(key);
    if (it.reasons.some((r) => r.text === text)) return;
    it.reasons.push({ trigger, label: REVIEW_TRIGGERS[trigger], text, at, origin });
    if (String(at) > it.latest) it.latest = String(at);
  };
  const asset = (id, trigger, text, at, o) => add('DISCOVER', 'asset', id, host.get(id) ? `${host.get(id)} (${id})` : id, ['analytics', 'host', host.get(id) || id], trigger, text, at, o);
  const finding = (f, trigger, text, at, o) => add('DIAGNOSE', 'finding', f.id ?? f.finding_id, `${f.title} on ${f.asset_id}`, ['register', 'finding', f.id ?? f.finding_id], trigger, text, at, o);
  const scenario = (s, trigger, text, at, o) => add('DIAGNOSE', 'scenario', s.id, `${s.id}: ${s.title}`, ['register', 'scenario', s.id], trigger, text, at, o);
  const activity = (x, trigger, text, at, o) => add('DESIGN', 'activity', x.id, `${x.title} on ${x.system}`, ['roadmap', 'initiative', x.id], trigger, text, at, o);
  // The originating change: the scan that produced the evidence, or the finding that changed.
  const scanOrigin = (assetId, scanId, at) => ({ label: `${scanId ? `Scan ${scanId}` : 'Latest scan'} of ${host.get(assetId) || assetId}${at ? ` (${String(at).slice(0, 10)})` : ''}`, link: ['history', 'history-host', host.get(assetId) || assetId, 'disc-history'] });
  const findingOrigin = (fid, assetId) => ({ label: `Finding ${fid} on ${assetId}`, link: ['register', 'finding', fid] });
  const actOf = new Map(exec.flatMap((x) => x.finding_ids.map((id) => [id, x])));
  const scOf = new Map();
  for (const s of scenarios || []) for (const id of s.finding_ids || []) { if (!scOf.has(id)) scOf.set(id, []); scOf.get(id).push(s); }

  // 1. Validation failed: a scan after the fix still finds it.
  for (const x of exec) {
    const failed = x.evidence.filter((v) => v.key === 'failed');
    for (const v of failed) {
      const scan = v.scan_id ? `Scan ${v.scan_id}` : 'The latest scan';
      const fo = findingOrigin(v.finding_id, v.asset_id);
      finding(v, 'validation_failed', `${scan} ran after the fix was recorded and still finds it: review the finding and its treatment.`, v.scanned_at, scanOrigin(v.asset_id, v.scan_id, v.scanned_at));
      for (const s of v.scenarios) scenario(s, 'validation_failed', `Its finding ${v.finding_id} on ${v.asset_id} is still found after the fix: review the assessment.`, v.scanned_at, fo);
      add('DIAGNOSE', 'criterion', v.rule_id, `${v.criterion} (${v.rule_id})`, ['compatibility', 'criterion', v.rule_id], 'validation_failed', `A fix for it on ${v.asset_id} did not pass validation: confirm the requirement and its migration direction.`, v.scanned_at, fo);
      asset(v.asset_id, 'validation_failed', `${scan} still finds ${v.rule_id} after the fix: confirm the asset's services and that the scan reached the fixed service.`, v.scanned_at, scanOrigin(v.asset_id, v.scan_id, v.scanned_at));
    }
    if (failed.length) { const last = failed.reduce((a, v) => (String(v.scanned_at) > String(a.scanned_at) ? v : a)); activity(x, 'validation_failed', `${failed.length} of its ${x.finding_count} ${x.finding_count === 1 ? 'action' : 'actions'} failed validation: review the plan before treating it as complete.`, last.scanned_at, findingOrigin(last.finding_id, last.asset_id)); }
  }
  // 2. Exposure found again after it was accepted or closed.
  for (const f of findings) {
    if (!REOPENED_FINDING.has(f.state) || f.seen !== true || !f.updated_at || !f.last_seen || String(f.last_seen) <= String(f.updated_at)) continue;
    const fo = findingOrigin(f.id, f.asset_id);
    const so = scanOrigin(f.asset_id, '', f.last_seen);
    finding(f, 'reappeared', `Found again by a scan on ${String(f.last_seen).slice(0, 10)}, after it was ${f.state} on ${String(f.updated_at).slice(0, 10)}.`, f.last_seen, so);
    for (const s of scOf.get(f.id) || []) scenario(s, 'reappeared', `Its finding ${f.id} on ${f.asset_id} was found again after it was ${f.state}.`, f.last_seen, fo);
    asset(f.asset_id, 'reappeared', `${f.rule_id} was found again after it was ${f.state}.`, f.last_seen, so);
    const x = actOf.get(f.id);
    if (x) activity(x, 'reappeared', `Its finding ${f.id} was found again after it was ${f.state}.`, f.last_seen, fo);
  }
  // 3. New evidence on an assessed scenario: newer scans of its findings, or a new finding on its assets.
  for (const s of scenarios || []) {
    if (!DECIDED_SCENARIO.has(s.state) || !s.updated_at) continue;
    const since = String(s.updated_at);
    const linked = new Set(s.finding_ids || []);
    const newer = (s.findings || []).filter((f) => f.last_seen && String(f.last_seen) > since);
    if (newer.length) { const last = newer.reduce((a, f) => (String(f.last_seen) > String(a.last_seen) ? f : a)); scenario(s, 'new_evidence', `New scan evidence on ${newer.length} linked ${newer.length === 1 ? 'finding' : 'findings'} since it was ${s.state} on ${since.slice(0, 10)}.`, last.last_seen, findingOrigin(last.id, last.asset_id)); }
    const assetIds = new Set((s.findings || []).map((f) => f.asset_id));
    for (const f of findings) {
      if (linked.has(f.id) || !assetIds.has(f.asset_id) || !f.first_seen || String(f.first_seen) <= since) continue;
      scenario(s, 'new_evidence', `New finding ${f.id} (${f.rule_id}) on ${f.asset_id} since it was assessed: decide whether it belongs to this scenario.`, f.first_seen, findingOrigin(f.id, f.asset_id));
      asset(f.asset_id, 'new_evidence', `New finding ${f.rule_id} since risk scenario ${s.id} was assessed.`, f.first_seen, findingOrigin(f.id, f.asset_id));
    }
  }
  const order = new Map(REVIEW_MODULES.map(([m], i) => [m, i]));
  return [...items.values()].sort((a, b) => order.get(a.module) - order.get(b.module) || b.reasons.length - a.reasons.length || b.latest.localeCompare(a.latest));
}

/** Audit entries of one activity's records, newest first, with the previous and new values. */
export function changeHistory(entries) {
  return (Array.isArray(entries) ? entries : []).map((e) => {
    let d = e.details;
    if (typeof d === 'string') { try { d = JSON.parse(d); } catch { d = { text: d }; } }
    d = d && typeof d === 'object' ? d : {};
    const from = d.from && typeof d.from === 'object' ? d.from : null;
    const to = d.to && typeof d.to === 'object' ? d.to : null;
    const changes = from || to ? [...new Set([...Object.keys(from || {}), ...Object.keys(to || {})])].map((k) => ({ field: k, from: from?.[k] ?? '', to: to?.[k] ?? '' })) : [];
    return {
      id: e.id, at: e.created_at, actor: e.actor, action: e.action, subject: e.subject,
      changes,
      summary: changes.length ? '' : d.text || [d.state && `state ${d.state}`, Array.isArray(d.fields) && d.fields.length && `changed ${d.fields.join(', ')}`].filter(Boolean).join('; '),
      reason: d.reason || '',
      recorded_before: !from && !to, // entries written before prompt 21 hold only the new values
    };
  }).sort((a, b) => String(b.at).localeCompare(String(a.at)) || Number(b.id) - Number(a.id));
}
