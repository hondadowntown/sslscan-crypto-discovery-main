// Model history: immutable snapshots and the Firewalk / synthesis authoring rules.
import {now} from './model.js';
import {fail, get, need, truthy, list, str, same, subset, sameSet, clip, isObject, isString} from './util.js';

const GROUPS = ['workspaces', 'scopes', 'elements', 'relationships', 'questions', 'evidence', 'entries', 'subdomains', 'retired'];
const REVIEW_ITEMS = new Set(['Identity and classification', 'Relationships and scope', 'Evidence and confidence', 'Observations and decisions']);
const SETTLED = new Set(['Confirmed', 'Verified', 'Decision', 'Dismissed', 'Superseded']);
const OBSERVATION_STATUSES = new Set(['Open', 'Confirmed', 'Decision', 'Dismissed', 'Superseded']);

export async function setup(c) {
  await c.execute('INSERT IGNORE INTO sp_snapshots (revision, stamp, session, summary, changes, body) SELECT revision, ?, \'\', \'Opening model\', \'[]\', body FROM sp_model WHERE id=1', [now()]);
}

function index(m) {
  const rows = new Map();
  for (const k of GROUPS) for (const x of list(get(m, k, []))) rows.set(need(x, 'id'), x);
  rows.set('engagement', need(m, 'engagement'));
  rows.set('layouts', need(m, 'layouts'));
  return rows;
}

export function changes(a, b) {
  const left = index(a), right = index(b);
  return [...new Set([...left.keys(), ...right.keys()])].sort()
    .filter(id => !same(left.get(id) ?? null, right.get(id) ?? null))
    .map(id => ({id, before: left.get(id) ?? null, after: right.get(id) ?? null}));
}

const byId = rows => new Map(rows.map(x => [need(x, 'id'), x]));
const without = (obj, key) => Object.fromEntries(Object.entries(obj).filter(([k]) => k !== key));

function checkEvidenceRetention(old, m, ctx) {
  const kept = new Set(m.evidence.map(e => e.id));
  if (!old.evidence.every(e => kept.has(e.id))) fail('Keep historical evidence. Deprecate it instead of deleting it.');
  const deprecated = new Set(m.evidence.filter(e => e.lifecycle === 'Deprecated').map(e => e.id));
  if (truthy(ctx.reversal)) return;
  for (const [collection, field] of [['workspaces', 'evidenceIds'], ['elements', 'evidenceIds'], ['relationships', 'evidenceIds'], ['entries', 'links']]) {
    const previous = new Map(list(get(old, collection, [])).map(e => [need(e, 'id'), new Set(list(get(e, field, [])))]));
    for (const e of list(get(m, collection, []))) {
      const before = previous.get(need(e, 'id')) ?? new Set();
      if (list(get(e, field, [])).some(i => !before.has(i) && deprecated.has(i))) fail('Reactivate the deprecated evidence before creating a new link.');
    }
  }
  for (const collection of ['elements', 'relationships']) {
    const previous = new Map(old[collection].map(e => [e.id, get(e, 'scopeContext', {})]));
    for (const e of m[collection]) {
      for (const [area, local] of Object.entries(get(e, 'scopeContext', {}))) {
        const oldIds = new Set(previous.get(e.id)?.[area]?.evidenceIds ?? []);
        if (get(local, 'evidenceIds', []).some(i => !oldIds.has(i) && deprecated.has(i))) fail('Reactivate the deprecated evidence before using it in a new Focus Area.');
      }
    }
  }
}

export async function record(c, m, revision, summary, context = null) {
  const ctx = isObject(context) ? context : {};
  str(summary);
  const [[snapshot]] = await c.execute('SELECT body FROM sp_snapshots WHERE revision=?', [revision]);
  if (!snapshot) fail('Unknown snapshot revision');
  const old = JSON.parse(snapshot.body);
  checkEvidenceRetention(old, m, ctx);

  const rows = get(m, 'entries', []);
  if (!Array.isArray(rows) || rows.some(x => !isObject(x) || !truthy(x.id) || !truthy(x.name))) fail('Invalid journal entry');
  if (rows.some(x => !isString(x.id) || (Object.hasOwn(x, 'links') && !(Array.isArray(x.links) && x.links.every(isString))))) fail('Invalid journal entry');
  const entryById = byId(rows);
  if (entryById.size !== rows.length || list(get(old, 'entries', [])).some(x => !entryById.has(need(x, 'id')))) fail('Keep all journal records with unique identifiers.');
  for (const x of rows) {
    if (x.kind !== 'Baselines') continue;
    const [found] = await c.execute('SELECT 1 FROM sp_snapshots WHERE revision=?', [need(x, 'revision')]);
    if (!found.length) fail('Unknown snapshot revision');
  }
  for (const collection of [rows, m.evidence]) {
    const predecessors = new Map(collection.map(x => [need(x, 'id'), get(x, 'previous')]));
    for (let start of predecessors.keys()) {
      const seen = new Set();
      while (truthy(start)) {
        if (seen.has(start) || !predecessors.has(start)) fail('Choose an existing predecessor without creating a cycle.');
        seen.add(start);
        start = predecessors.get(start);
      }
    }
  }
  const active = rows.filter(x => need(x, 'kind') === 'Journal' && need(x, 'status') === 'Active');
  if (new Set(active.map(x => get(x, 'owner'))).size !== active.length) fail('Pause or finish your current Firewalk first.');

  let session = '';
  if (truthy(get(m, 'workspaces'))) {
    session = checkWorkspaceRules({old, m, rows, entryById, revision, summary, ctx});
    if (truthy(ctx.synthesis)) session = ctx.synthesis;
  } else if (truthy(get(old, 'workspaces'))) {
    fail('Workspace data cannot be removed.');
  } else {
    const candidates = active.length ? active : list(get(old, 'entries', []));
    session = candidates.find(x => need(x, 'kind') === 'Journal' && need(x, 'status') === 'Active')?.id ?? '';
  }
  await c.execute(
    'INSERT INTO sp_snapshots (revision, stamp, session, summary, changes, body) VALUES (?,?,?,?,?,?)',
    [revision + 1, now(), str(session), clip(summary, 180), JSON.stringify(changes(old, m)), JSON.stringify(m)],
  );
}

/** Workspace, Firewalk, synthesis and provenance rules. Returns the attributed session. */
function checkWorkspaceRules({old, m, rows, entryById, revision, summary, ctx}) {
  const ws = byId(m.workspaces);
  if (ws.size !== m.workspaces.length || [...ws.values()].some(w => !str(need(w, 'name')).trim())) fail('Each workspace needs a distinct ID and a name.');
  const areas = new Map(m.scopes.map(x => [x.id, get(x, 'workspace')]));
  const areaOf = id => areas.get(id) ?? null;
  const areaValues = new Set(areas.values());
  if (!subset(areaValues, ws)) fail('Unknown workspace.');
  for (const w of ws.values()) {
    if (!areaValues.has(w.id) || list(get(w, 'members', [])).some(i => !ws.has(i) || i === w.id || truthy(get(ws.get(i), 'members')))) fail('Check workspace membership and Focus Areas.');
  }

  const prev = byId(list(get(old, 'entries', [])));
  for (const x of rows) {
    if (x.kind !== 'Journal' || !truthy(x.area)) continue;
    const linkedAreas = new Set(list(need(x, 'links')).filter(i => areas.has(i)));
    if (!areas.has(x.area) || !sameSet(linkedAreas, new Set([x.area]))) fail('A Firewalk needs one originating Focus Area.');
    const was = prev.get(x.id);
    if (was && truthy(was.area) && (was.area !== x.area || need(was, 'owner') !== need(x, 'owner'))) fail('Firewalk origin and consultant are fixed.');
  }

  const sid = get(ctx, 'area');
  const actor = get(ctx, 'actor');
  const session = truthy(ctx.session) ? ctx.session : '';
  if (session) {
    const fw = prev.get(session) ?? {};
    if (get(fw, 'status') !== 'Active' || get(fw, 'area') !== sid || get(fw, 'owner') !== actor || get(fw, 'kind') !== 'Journal') fail('Resume your Firewalk in its originating Focus Area.');
  }
  const synthesis = truthy(ctx.synthesis) ? ctx.synthesis : '';
  const activeIn = workspace => rows.some(e => e.kind === 'Journal' && ['Active', 'Paused', 'Under review'].includes(e.status) && areaOf(get(e, 'area')) === workspace);
  const completedIn = workspace => new Set(rows.filter(e => e.kind === 'Journal' && e.status === 'Completed' && areaOf(get(e, 'area')) === workspace).map(e => e.id));
  const syn = prev.get(synthesis) ?? {};
  if (synthesis && (session || get(syn, 'kind') !== 'Synthesis' || get(syn, 'status') !== 'In review' || !ws.has(get(syn, 'workspaceId')) || activeIn(get(syn, 'workspaceId')))) {
    fail('Open a synthesis with no active or paused Firewalks in its workspace.');
  }

  for (const x of rows) {
    const was = prev.get(x.id);
    if (was && ((was.kind === 'Baselines' && truthy(was.workspaceId)) || (was.kind === 'Synthesis' && was.status === 'Complete')) && !same(x, was)) {
      fail('Published workspace snapshots and completed synthesis records are immutable.');
    }
    if (x.kind === 'Synthesis') checkSynthesis(x, was);
    if (!was && x.kind === 'Baselines' && truthy(x.workspaceId)) checkBaseline(x);
  }

  function checkSynthesis(x, was) {
    const w = get(x, 'workspaceId');
    if (!ws.has(w)) fail('Unknown synthesis workspace.');
    const contributing = () => sameSet(new Set(list(get(x, 'contributingWalks', []))), completedIn(w));
    if (!was) {
      if (get(x, 'status') !== 'In review' || activeIn(w) || !completedIn(w).size || !contributing() || get(x, 'owner') !== actor || get(x, 'baseRevision') !== revision) fail('Complete Firewalks and record the synthesis starting revision.');
      const runs = [...prev.values()].filter(e => e.kind === 'Synthesis' && get(e, 'workspaceId') === w);
      if (runs.some(e => e.status === 'In review')) fail('A workspace already has a synthesis in review.');
      if (get(x, 'sequence') !== 1 + Math.max(0, ...runs.map(e => get(e, 'sequence', 0)))) fail('Invalid synthesis version.');
    } else if (!same(x, was)) {
      const unchanged = ['sequence', 'workspaceId', 'owner', 'baseRevision'].every(k => get(x, k) === get(was, k));
      if (synthesis !== x.id || get(x, 'status') !== 'Complete' || !unchanged || get(x, 'endRev') !== revision || !contributing() || !str(get(x, 'notes', '')).trim() || !sameSet(new Set(list(get(x, 'reviewItems', []))), REVIEW_ITEMS)) fail('Complete the synthesis checklist and summary before publishing.');
      if (rows.filter(e => e.kind === 'Baselines' && get(e, 'synthesisId') === x.id).length !== 1) fail('Publish exactly one snapshot for a completed synthesis.');
    }
  }

  function checkBaseline(x) {
    const w = x.workspaceId;
    const run = entryById.get(get(x, 'synthesisId')) ?? {};
    if (!synthesis || get(run, 'id') !== synthesis || get(run, 'status') !== 'Complete' || get(run, 'workspaceId') !== w || get(run, 'sequence') !== get(x, 'sequence') || get(x, 'revision') !== revision || !sameSet(new Set(list(get(x, 'contributingWalks', []))), completedIn(w)) || !['Working', 'Accepted'].includes(get(x, 'status'))) {
      fail('Publish the workspace snapshot through synthesis.');
    }
    const local = new Set([
      w,
      ...[...areas.keys()].filter(s => areas.get(s) === w),
      ...rows.filter(e => e.kind === 'Journal' && areaOf(get(e, 'area')) === w).map(e => e.id),
      ...[...m.elements, ...m.relationships].filter(r => r.scopeIds.some(s => areaOf(s) === w)).map(r => r.id),
      ...list(get(m, 'retired', [])).filter(a => areaOf(get(a, 'area')) === w).map(a => a.record.id),
    ]);
    const opens = new Set(rows.filter(e => e.kind === 'Observations' && !SETTLED.has(e.status) && (get(e, 'originWorkspace') === w || list(get(e, 'links', [])).some(i => local.has(i)))).map(e => e.id));
    if (!sameSet(new Set(list(get(x, 'openObservationIds', []))), opens) || (x.status === 'Accepted' && !subset(opens, new Set(list(get(x, 'limitationIds', [])))))) {
      fail('Record all open observations and acknowledge limitations before acceptance.');
    }
  }

  if (synthesis && get(entryById.get(synthesis) ?? {}, 'status') === 'Complete') {
    const frozen = ['elements', 'relationships', 'subdomains', 'retired', 'questions', 'evidence', 'scopes', 'workspaces', 'layouts'];
    if (frozen.some(k => !same(get(old, k, []), get(m, k, []))) || rows.some(e => !['Synthesis', 'Baselines'].includes(e.kind) && !same(e, prev.get(e.id) ?? null))) {
      fail('Commit reconciliation before publishing the snapshot.');
    }
  }

  const oldArchive = byId(list(get(old, 'retired', [])));
  const newArchive = byId(list(get(m, 'retired', [])));
  if (!subset(oldArchive.keys(), newArchive)) fail('Keep historical SID retirement records.');
  const oldLive = byId([...old.elements, ...old.relationships]);
  const newLive = byId([...m.elements, ...m.relationships]);

  for (const delta of changes(old, m)) {
    const a = truthy(delta.before) ? delta.before : null;
    const b = truthy(delta.after) ? delta.after : null;
    const either = a ?? b;
    if (b && b.kind === 'Observations' && (Object.hasOwn(b, 'originArea') || Object.hasOwn(b, 'firewalkIds'))) checkObservation(a, b);
    if (either && Object.hasOwn(either, 'workspaceId') && Object.hasOwn(either, 'domain') && Object.hasOwn(either, 'name') && !Object.hasOwn(either, 'scopeIds')) {
      if (!session || either.workspaceId !== areaOf(sid)) fail('Create or rename sub-domains during a Firewalk in their workspace.');
      if (!b || (a && (a.workspaceId !== b.workspaceId || a.domain !== b.domain))) fail('Sub-domain identity and parent are fixed.');
    }
    if (either && Object.hasOwn(either, 'record') && Object.hasOwn(either, 'state')) checkRetirement(a, b);
    if (!isObject(either) || !Object.hasOwn(either, 'scopeIds')) continue;
    if (a && !b && (synthesis || summary.startsWith('Remove SID')) && !same(newArchive.get('RET-' + a.id)?.record ?? null, a)) fail('Retain the removed SID in historical inventory.');
    if (synthesis) {
      if ([a, b].some(obj => obj && get(obj, 'scopeIds', []).some(s => areaOf(s) !== syn.workspaceId))) fail('Synthesis cannot change another workspace’s shared records.');
      continue;
    }
    if (a && b && same(without(a, 'evidenceIds'), without(b, 'evidenceIds')) && truthy(ctx.observation)) continue;
    if (!truthy(ctx.reversal)) {
      const local = obj => Object.fromEntries(Object.entries(get(obj ?? {}, 'scopeContext', {})).filter(([k]) => k !== sid));
      if (!same(local(a), local(b))) fail('Edit Focus Area metadata only in its originating Firewalk.');
    }
    if (!session || ![a, b].some(obj => obj && get(obj, 'scopeIds', []).includes(sid))) {
      if (!truthy(ctx.reversal)) fail('Start a Firewalk in the relevant Focus Area.');
    }
  }

  // Existing legacy observations remain readable without inventing provenance.
  function checkObservation(a, b) {
    if (!OBSERVATION_STATUSES.has(get(b, 'status'))) fail('Choose a valid observation status.');
    if (b.status === 'Decision' && !str(get(b, 'notes', '')).trim()) fail('Record the decision rationale.');
    const links = new Set(list(get(b, 'links', [])));
    if (a) {
      for (const k of ['originArea', 'originWorkspace', 'originFirewalk', 'recordedBy', 'recordedAt']) {
        if (get(a, k) !== get(b, k)) fail('Keep the original observation provenance.');
      }
    }
    const origin = get(b, 'originArea');
    if (truthy(origin) && (!areas.has(origin) || areaOf(origin) !== get(b, 'originWorkspace') || !links.has(origin) || !links.has(b.originWorkspace))) fail('Keep the observation linked to its originating workspace and Focus Area.');
    const originWalk = get(b, 'originFirewalk');
    const walks = get(b, 'firewalkIds', []);
    if (!Array.isArray(walks) || walks.length !== new Set(walks).size || !subset(walks, links)) fail('Keep observation Firewalk links consistent.');
    if (truthy(originWalk) && (!walks.includes(originWalk) || get(entryById.get(originWalk) ?? {}, 'area') !== origin)) fail('The observation origin must match its Firewalk.');
    const oldWalks = new Set(get(a ?? {}, 'firewalkIds', []));
    if (!subset(oldWalks, new Set(walks))) fail('Keep the contributing Firewalk history.');
    const added = new Set(walks.filter(w => !oldWalks.has(w)));
    const expected = new Set(session && walks.includes(session) && !oldWalks.has(session) ? [session] : []);
    if (!sameSet(added, expected)) fail('Only the active Firewalk can be added to an observation.');
    if (walks.some(w => get(entryById.get(w) ?? {}, 'kind') !== 'Journal')) fail('Unknown contributing Firewalk.');
    if (!a && (get(b, 'recordedBy') !== actor || (truthy(originWalk) && originWalk !== session))) fail('Record the observation with its originating consultant and Firewalk.');
  }

  function checkRetirement(a, b) {
    if (!b || (!session && !synthesis)) fail('Retire or recover records during an authorised Firewalk or synthesis.');
    const original = get(b, 'record', {});
    const state = get(b, 'state');
    if (['Retired', 'Merged'].includes(state) && (!same(original, oldLive.get(original.id) ?? null) || newLive.has(original.id))) fail('Preserve the retired original SID and metadata.');
    if (state === 'Merged' && (!synthesis || get(b, 'walkId') !== synthesis || !newLive.has(get(b, 'aliasTo')) || get(original, 'scopeIds', []).some(s => areaOf(s) !== get(syn, 'workspaceId')))) fail('Merge through synthesis.');
    if (state === 'Retired' && (!session || get(b, 'walkId') !== session || get(b, 'area') !== sid)) fail('Record retirement provenance.');
    if (state === 'Recovered' && (!a || a.state !== 'Retired' || get(b, 'recoveredIn') !== session || !same(original, get(a, 'record')) || !newLive.has(original.id))) fail('Recover an inactive SID in the current Firewalk.');
  }

  return session;
}

export async function history(c) {
  const [rows] = await c.execute('SELECT revision, stamp, session, summary, changes FROM sp_snapshots ORDER BY revision DESC');
  return rows.map(r => ({...r, changes: JSON.parse(r.changes)}));
}
