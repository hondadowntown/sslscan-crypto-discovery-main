import { assetIndex, criterionOf, facetCounts, filterRisks, FILTER_DEFAULTS as RISK_FILTERS } from './riskRegisterView.js';

// PAGE-021 Migration Roadmap: pure view logic (no JSX, so node tests can load it).
// Backlog = the risk register (GET /api/risk/register via riskRegisterView.riskRows). Waves use the
// names of the server's task builder (backend governanceOperationsEngine.buildMigrationTasksFromAnalytics):
// classical issue -> Wave 1; quantum issue in key establishment -> Wave 2; other quantum issue -> Wave 3.
// The server's migration tasks are not sent to the page by any API yet, so the page places each risk
// with the same rule from the risk's channel and rule ID, and shows the basis on every row.

export const WAVES = [
  {
    id: 'wave1',
    name: 'Wave 1 (Immediate Classical Hygiene)',
    short: 'Classical hygiene',
    criteria: 'Risks against classical security: broken, weak or deprecated protocols, ciphers, keys, signatures and certificates. These are exposed today, before any quantum computer.',
    dependencies: 'None recorded by the task builder.',
  },
  {
    id: 'wave2',
    name: 'Wave 2 (Hybrid PQC Key Exchange — HNDL)',
    short: 'Hybrid PQC key exchange',
    criteria: 'Quantum risks in key exchange: classical key establishment that recorded traffic could later be decrypted with (harvest now, decrypt later).',
    dependencies: 'Hybrid ML-KEM needs TLS 1.3 on the service; the task builder adds “Requires TLS 1.3 Protocol Upgrade” where TLS 1.3 is missing.',
  },
  {
    id: 'wave3',
    name: 'Wave 3 (PKI & PQC Signatures)',
    short: 'PKI & PQC signatures',
    criteria: 'Other quantum risks: signatures, certificates and PKI, and symmetric or hash strength.',
    dependencies: 'The CA hierarchy and client trust stores must support FIPS 204 ML-DSA or composite certificates before cut-over.',
  },
];
export const UNASSIGNED = { id: 'unassigned', name: 'Not placed in a wave', short: 'Not placed', criteria: 'The rule records no channel and its rule ID is not in a known family, so the page cannot tell which wave it belongs to.', dependencies: '—' };
export const WAVE_IDS = [...WAVES.map((w) => w.id), UNASSIGNED.id];
export const waveById = (id) => WAVES.find((w) => w.id === id) || UNASSIGNED;

const KEX_RULE = /KEX|KEM|CHANNEL|HYBRID|HNDL/i;

// row: a riskRegisterView.riskRows() row.
export function waveOf(row) {
  if (row.channel === 'Classical') {
    return { wave: 'wave1', basis: `Classical risk (${row.channel_derived ? `rule ID family ${String(row.rule_id).split('-')[0]}-` : 'channel recorded by the rule'})` };
  }
  if (row.channel === 'Quantum') {
    const src = row.channel_derived ? `rule ID family ${String(row.rule_id).split('-')[0]}-` : 'channel recorded by the rule';
    return KEX_RULE.test(row.rule_id)
      ? { wave: 'wave2', basis: `Quantum risk in key exchange (${src}; rule ${row.rule_id})` }
      : { wave: 'wave3', basis: `Quantum risk outside key exchange (${src}; rule ${row.rule_id})` };
  }
  return { wave: 'unassigned', basis: 'No channel recorded and rule ID family unknown' };
}

export function backlogRows(riskRowsList) {
  return riskRowsList.map((r) => {
    const w = waveOf(r);
    return { ...r, wave: w.wave, wave_name: waveById(w.wave).name, wave_basis: w.basis };
  });
}

export const BACKLOG_FILTERS = { ...RISK_FILTERS, wave: 'ALL' };
export function filterBacklog(rows, f = BACKLOG_FILTERS) {
  const ff = { ...BACKLOG_FILTERS, ...f };
  return filterRisks(rows.filter((r) => ff.wave === 'ALL' || r.wave === ff.wave), ff);
}
// Counts for a register filter's options (severity, state, seen) within the chosen wave.
export function backlogFacets(rows, f, facet) {
  const ff = { ...BACKLOG_FILTERS, ...f };
  return facetCounts(rows.filter((r) => ff.wave === 'ALL' || r.wave === ff.wave), ff, facet);
}
export function waveCounts(rows, f = BACKLOG_FILTERS) {
  const base = filterBacklog(rows, { ...f, wave: 'ALL' });
  const out = { ALL: base.length };
  for (const r of base) out[r.wave] = (out[r.wave] || 0) + 1;
  return out;
}

// Progress, with its basis spelled out: "treated" is the register state (a person's record);
// "verified" is a treated risk that the latest scan of its asset no longer finds (scan evidence).
export function progressOf(rows) {
  const n = (fn) => rows.filter(fn).length;
  const total = rows.length;
  const resolved = n((r) => r.state_key === 'resolved');
  const verified = n((r) => r.state_key === 'resolved' && r.seen === false);
  return {
    total,
    open: n((r) => r.state_key === 'open'),
    progress: n((r) => r.state_key === 'progress'),
    resolved,
    other: n((r) => r.state_key === 'other'),
    verified,
    stillSeen: n((r) => r.state_key === 'resolved' && r.seen === true),
    unseenNotTreated: n((r) => r.state_key !== 'resolved' && r.seen === false),
    critical: n((r) => r.severity === 'Critical'),
    assets: new Set(rows.map((r) => r.asset_id).filter(Boolean)).size,
    treatedPct: total ? Math.round((resolved / total) * 100) : null,
    verifiedPct: total ? Math.round((verified / total) * 100) : null,
  };
}

export function waveSummaries(rows) {
  const ids = WAVE_IDS.filter((id) => id !== 'unassigned' || rows.some((r) => r.wave === 'unassigned'));
  return ids.map((id) => {
    const w = waveById(id);
    const own = rows.filter((r) => r.wave === id);
    return { ...w, ...progressOf(own), asset_list: [...new Set(own.map((r) => r.asset_id).filter(Boolean))].sort() };
  });
}

// Wave summary CSV (the roadmap export). The previous columns were Wave, Horizon, Title, Standard,
// Impacted Hosts Count, Impacted Hosts; horizon and standard have no source, the rest is kept.
export const WAVE_EXPORT_COLUMNS = [
  { key: 'name', label: 'Wave' },
  { key: 'criteria', label: 'Criteria' },
  { key: 'dependencies', label: 'Dependencies' },
  { key: 'total', label: 'Backlog Items' },
  { key: 'open', label: 'Open' },
  { key: 'progress', label: 'In Progress' },
  { key: 'resolved', label: 'Resolved (Treated)' },
  { key: 'verified', label: 'Verified by Latest Scan' },
  { key: 'stillSeen', label: 'Resolved but Still Seen' },
  { key: 'assets', label: 'Impacted Hosts Count' },
  { key: 'asset_list', label: 'Impacted Hosts' },
];

// A risk's verification state: treatment (a person's record) against the latest scan (evidence).
export function verificationOf(r) {
  if (r.state_key === 'resolved' && r.seen === false) return { key: 'verified', label: 'Verified: not seen in latest scan' };
  if (r.state_key === 'resolved' && r.seen === true) return { key: 'still', label: 'Resolved, still seen in latest scan' };
  if (r.state_key === 'resolved') return { key: 'unknown', label: 'Resolved, latest scan result not recorded' };
  if (r.seen === false) return { key: 'unseen', label: 'Not seen in latest scan, not yet resolved' };
  return { key: 'pending', label: 'Awaiting fix and a later scan' };
}

// ---------------------------------------------------------------------------------------------
// Prompt 16: migration initiatives. Findings that need the same change are one initiative: same
// treatment objective (wave), same technology (the criterion the rule checks) and same affected
// system (the application recorded on the asset). Everything is derived from the register and the
// asset list; nothing is stored. Effort is a relative size from the scope, not a time estimate.

export const OBJECTIVES = {
  wave1: 'Remove weaknesses exposed today',
  wave2: 'Protect key exchange against harvest-now-decrypt-later (hybrid ML-KEM)',
  wave3: 'Move signatures, certificates and PKI to post-quantum algorithms',
  unassigned: 'Classify the finding before planning a change',
};
export const PRIORITIES = {
  P1: 'Immediate: critical, or a high weakness exposed today.',
  P2: 'Next: key exchange exposed to harvest-now-decrypt-later, or a medium weakness exposed today.',
  P3: 'Planned: signatures and PKI, low weaknesses, or not yet classified.',
};
export const EFFORT = {
  S: 'Small: at most 2 assets and 1 rule.',
  M: 'Medium: at most 10 assets and 3 rules.',
  L: 'Large: more than 10 assets or more than 3 rules.',
};
export const INITIATIVE_STATUS = {
  not_started: 'Not started',
  in_progress: 'In progress',
  done: 'Done, awaiting a later scan',
  verified: 'Verified by latest scan',
};
const SEV_RANK = { Critical: 0, High: 1, Medium: 2, Low: 3, Info: 4 };
const TLS13 = /TLS-1\.3|PROTO|PROTOCOL/i;

export function priorityOf(wave, worst) {
  if (worst === 'Critical') return { priority: 'P1', basis: 'A critical finding.' };
  if (wave === 'wave1' && worst === 'High') return { priority: 'P1', basis: 'A high weakness exposed today.' };
  if (wave === 'wave2') return { priority: 'P2', basis: 'Key exchange exposed to harvest-now-decrypt-later.' };
  if (wave === 'wave1' && worst === 'Medium') return { priority: 'P2', basis: 'A medium weakness exposed today.' };
  if (wave === 'unassigned') return { priority: 'P3', basis: 'Not yet classified.' };
  return { priority: 'P3', basis: wave === 'wave3' ? 'Signatures, certificates and PKI.' : 'Low weaknesses only.' };
}
export function effortOf(assets, rules) {
  const size = assets <= 2 && rules <= 1 ? 'S' : assets <= 10 && rules <= 3 ? 'M' : 'L';
  return { effort: size, basis: `${assets} ${assets === 1 ? 'asset' : 'assets'}, ${rules} ${rules === 1 ? 'rule' : 'rules'}. ${EFFORT[size]} Relative size from the scope, not a time estimate.` };
}
export function statusOf(findings) {
  const n = findings.length;
  const resolved = findings.filter((r) => r.state_key === 'resolved');
  if (n && resolved.length === n) return resolved.every((r) => r.seen === false) ? 'verified' : 'done';
  if (resolved.length || findings.some((r) => r.state_key === 'progress')) return 'in_progress';
  return 'not_started';
}

/** Initiatives from backlog rows (backlogRows) and the asset list; highest priority first. */
export function buildInitiatives(rows, assets) {
  const idx = assets instanceof Map ? assets : assetIndex(assets);
  const groups = new Map();
  for (const r of rows) {
    const technology = criterionOf(r.rule_id);
    const system = idx.get(r.asset_id)?.application || 'Not recorded';
    const key = `${r.wave}|${technology}|${system}`;
    if (!groups.has(key)) groups.set(key, { key, wave: r.wave, technology, system, findings: [] });
    groups.get(key).findings.push(r);
  }
  const list = [...groups.values()].map((g) => {
    const f = g.findings;
    const worst = f.reduce((w, r) => (SEV_RANK[r.severity] ?? 5) < (SEV_RANK[w] ?? 5) ? r.severity : w, 'Info');
    const assetIds = [...new Set(f.map((r) => r.asset_id).filter(Boolean))].sort();
    const rules = [...new Set(f.map((r) => r.rule_id).filter(Boolean))].sort();
    const owners = [...new Set(f.map((r) => r.owner).filter(Boolean))].sort();
    const p = priorityOf(g.wave, worst);
    const e = effortOf(assetIds.length, rules.length);
    const status = statusOf(f);
    const acts = new Map();
    for (const r of f) {
      const step = r.migration_direction || `Remediate ${r.rule_id}`;
      if (!acts.has(step)) acts.set(step, { step, rules: new Set(), assets: new Set(), findings: 0 });
      const a = acts.get(step); a.rules.add(r.rule_id); a.assets.add(r.asset_id); a.findings += 1;
    }
    return {
      id: g.key,
      title: `${g.technology}: ${OBJECTIVES[g.wave] ? waveById(g.wave).short : 'Not placed'}`,
      wave: g.wave,
      wave_name: waveById(g.wave).name,
      objective: OBJECTIVES[g.wave] || OBJECTIVES.unassigned,
      technology: g.technology,
      system: g.system,
      priority: p.priority,
      priority_basis: p.basis,
      worst,
      effort: e.effort,
      effort_basis: e.basis,
      status,
      status_label: INITIATIVE_STATUS[status],
      owner: owners.length ? owners.join(', ') : '',
      owners,
      asset_ids: assetIds,
      asset_count: assetIds.length,
      rules,
      finding_ids: f.map((r) => r.id),
      finding_count: f.length,
      open: f.filter((r) => r.state_key === 'open').length,
      resolved: f.filter((r) => r.state_key === 'resolved').length,
      verified: f.filter((r) => r.state_key === 'resolved' && r.seen === false).length,
      activities: [...acts.values()].map((a) => ({ step: a.step, rules: [...a.rules].sort(), assets: a.assets.size, findings: a.findings })),
      findings: f,
      depends_on: [],
      dependency_text: '',
    };
  });
  // Dependencies: hybrid key exchange needs TLS 1.3, so a key-exchange initiative depends on the same
  // system's protocol initiative; PKI work depends on CA and trust-store support (wave text).
  for (const i of list) {
    const deps = [];
    if (i.wave === 'wave2') {
      for (const j of list) if (j !== i && j.wave === 'wave1' && j.system === i.system && j.technology === 'Protocol version' && j.findings.some((r) => TLS13.test(r.rule_id))) deps.push(j.id);
    }
    i.depends_on = deps;
    const base = i.wave === 'unassigned' ? '' : waveById(i.wave).dependencies;
    i.dependency_text = [deps.length ? `Needs ${deps.length} other ${deps.length === 1 ? 'initiative' : 'initiatives'} first (protocol upgrade on ${i.system}).` : '', base && base !== 'None recorded by the task builder.' ? base : ''].filter(Boolean).join(' ') || 'None recorded.';
  }
  const prank = (x) => Number(x.priority.slice(1));
  return list.sort((a, b) => prank(a) - prank(b) || (SEV_RANK[a.worst] ?? 5) - (SEV_RANK[b.worst] ?? 5) || WAVE_IDS.indexOf(a.wave) - WAVE_IDS.indexOf(b.wave) || b.finding_count - a.finding_count || a.system.localeCompare(b.system));
}

export function initiativeSummary(list) {
  const n = (fn) => list.filter(fn).length;
  return {
    total: list.length,
    p1: n((i) => i.priority === 'P1'), p2: n((i) => i.priority === 'P2'), p3: n((i) => i.priority === 'P3'),
    not_started: n((i) => i.status === 'not_started'), in_progress: n((i) => i.status === 'in_progress'),
    done: n((i) => i.status === 'done'), verified: n((i) => i.status === 'verified'),
    unowned: n((i) => !i.owner),
    systems: new Set(list.map((i) => i.system)).size,
  };
}

export const INITIATIVE_FIELDS = [
  { key: 'title', label: 'Initiative', group: 'Initiative' },
  { key: 'objective', label: 'Treatment objective', group: 'Initiative' },
  { key: 'technology', label: 'Technology', group: 'Initiative' },
  { key: 'system', label: 'Affected system', group: 'Initiative' },
  { key: 'wave_name', label: 'Wave', group: 'Initiative' },
  { key: 'priority', label: 'Priority', group: 'Plan' },
  { key: 'priority_basis', label: 'Why this priority', group: 'Plan' },
  { key: 'owner_text', label: 'Owner', group: 'Plan' },
  { key: 'dependency_text', label: 'Dependencies', group: 'Plan' },
  { key: 'effort', label: 'Estimated effort (relative)', group: 'Plan' },
  { key: 'effort_basis', label: 'How effort is sized', group: 'Plan' },
  { key: 'status_label', label: 'Migration status', group: 'Progress' },
  { key: 'progress_text', label: 'Findings treated', group: 'Progress' },
  { key: 'asset_count', label: 'Affected assets', group: 'Scope' },
  { key: 'finding_count', label: 'Associated findings', group: 'Scope' },
  { key: 'rules_text', label: 'Rules', group: 'Scope' },
];
export function initiativeRecord(i) {
  const x = { ...i, owner_text: i.owner || 'Not assigned', progress_text: `${i.resolved} of ${i.finding_count} resolved, ${i.verified} verified by latest scan`, rules_text: i.rules.join(', ') };
  return Object.fromEntries(INITIATIVE_FIELDS.map((f) => [f.key, x[f.key]]));
}

// ---------------------------------------------------------------------------------------------
// Prompt 17: waves as a compact roadmap. Each wave: objective, scope, priority, dependencies,
// milestones and expected risk reduction, all counted from its findings and initiatives. Milestones
// are evidence gates (owners, treatment started, resolved, verified by a later scan), not dates: no
// date is stored for a wave. Risk reduction is the open findings the wave removes, not a score.

export function waveRoadmap(rows, initiatives) {
  const openAll = rows.filter((r) => r.state_key !== 'resolved').length;
  return waveSummaries(rows).map((w) => {
    const ins = initiatives.filter((i) => i.wave === w.id);
    const own = rows.filter((r) => r.wave === w.id);
    const open = own.filter((r) => r.state_key !== 'resolved');
    const sev = {};
    for (const r of open) sev[r.severity] = (sev[r.severity] || 0) + 1;
    const pri = { P1: 0, P2: 0, P3: 0 };
    for (const i of ins) pri[i.priority] += 1;
    const top = ['P1', 'P2', 'P3'].find((p) => pri[p]) || '';
    const systems = [...new Set(ins.map((i) => i.system))].sort();
    const ext = ins.flatMap((i) => i.depends_on.filter((d) => !ins.some((j) => j.id === d)));
    const upstream = [...new Set(ext)];
    const owned = ins.filter((i) => i.owner).length;
    const started = ins.filter((i) => i.status !== 'not_started').length;
    return {
      ...w,
      objective: OBJECTIVES[w.id] || OBJECTIVES.unassigned,
      initiatives: ins,
      systems,
      priority: top,
      priority_mix: pri,
      upstream,
      dependency_line: upstream.length
        ? `Needs ${upstream.length} ${upstream.length === 1 ? 'initiative' : 'initiatives'} from an earlier wave first.`
        : w.id === 'wave1' || w.id === 'unassigned' ? 'No earlier wave needed.' : 'No initiative from an earlier wave is needed first.',
      milestones: [
        { id: 'owners', label: 'Owner assigned', done: owned, total: ins.length, unit: 'initiatives' },
        { id: 'started', label: 'Treatment started', done: started, total: ins.length, unit: 'initiatives' },
        { id: 'resolved', label: 'Findings resolved', done: w.resolved, total: w.total, unit: 'findings' },
        { id: 'verified', label: 'Verified by a later scan', done: w.verified, total: w.total, unit: 'findings' },
      ],
      reduction: {
        open: open.length,
        critical: sev.Critical || 0,
        high: sev.High || 0,
        share: openAll ? Math.round((open.length / openAll) * 100) : 0,
      },
    };
  });
}
