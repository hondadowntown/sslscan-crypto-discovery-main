// Prompt 23: contextual handovers between DISCOVER, DIAGNOSE, DESIGN and DRIVE. Synthetic data only.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { riskRows, sortRisks } from '../src/utils/riskRegisterView.js';
import { backlogRows, buildInitiatives } from '../src/utils/roadmapView.js';
import { traceInitiatives } from '../src/utils/traceView.js';
import { HANDOVERS, decodeTargets, encodeTargets, hostCompatibility, initiativesForScenario, planReadiness, scenarioFromFinding, scopesForHosts, validationTargets } from '../src/utils/handover.js';

const risk = (id, asset_id, rule_id, extra = {}) => ({ id, asset_id, rule_id, component: `c-${id}`, state: 'Open', observed: 1, automated_severity: 'High', effective_severity: 'High', last_seen: '2026-12-20T08:00:00Z', payload: { title: rule_id }, ...extra });
const assets = [
  { id: 'zz-a1', host: '192.0.2.1', context: { application_name: 'ZZ Pay' } },
  { id: 'zz-a2', host: '192.0.2.2', context: { application_name: 'ZZ Pay' } },
  { id: 'zz-a3', host: '192.0.2.3', context: { application_name: 'ZZ Web' } },
];
const rows = backlogRows(sortRisks(riskRows([
  risk('zz-r1', 'zz-a1', 'QTM-SHOR-KEX'),
  risk('zz-r2', 'zz-a2', 'QTM-SHOR-KEX'),
  risk('zz-r3', 'zz-a3', 'QTM-SHOR-KEX'),
  risk('zz-r4', 'zz-a2', 'QTM-SHOR-KEX', { state: 'Resolved' }),
  risk('zz-r5', 'zz-a1', 'CLS-PROTO-DEPRECATED'),
])));

test('23: the four handovers, in workflow order', () => {
  assert.deepEqual(HANDOVERS.map((h) => `${h.from}>${h.to}`), ['DISCOVER>DIAGNOSE', 'DIAGNOSE>DIAGNOSE', 'DIAGNOSE>DESIGN', 'DESIGN>DRIVE']);
});

test('23: evidence → compatibility: one host, every applicable criterion, failures first with their findings', () => {
  const crit = (id, hosts) => ({ id, title: id, hosts });
  const h = (ip, outcome, findings = []) => ({ ip, outcome, reason: `${outcome} on ${ip}`, findings: findings.map((x) => ({ id: x })) });
  const out = hostCompatibility([
    crit('A-PASS', [h('192.0.2.1', 'pass'), h('192.0.2.2', 'fail', ['x'])]),
    crit('B-FAIL', [h('192.0.2.1', 'fail', ['zz-r1'])]),
    crit('C-NA', [h('192.0.2.1', 'na')]),
    crit('D-OTHER', [h('192.0.2.9', 'fail')]),
  ], '192.0.2.1');
  assert.deepEqual(out.map((x) => `${x.id}:${x.outcome}:${x.findings.join()}`), ['B-FAIL:fail:zz-r1', 'A-PASS:pass:']);
});

test('23: finding → risk scenario: the finding and its open siblings on the same application, with a draft', () => {
  const f = rows.find((r) => r.id === 'zz-r1');
  const h = scenarioFromFinding(f, rows, assets);
  assert.deepEqual(h.ids, ['zz-r1', 'zz-r2'], 'same rule, same application, not resolved; another application left out');
  assert.equal(h.draft.title, 'QTM-SHOR-KEX on ZZ Pay');
  assert.match(h.draft.description, /Developed from finding zz-r1 \(QTM-SHOR-KEX\) on zz-a1\. 1 more open finding with the same rule on ZZ Pay is preselected/);
  assert.deepEqual(scenarioFromFinding(rows.find((r) => r.id === 'zz-r3'), rows, assets).ids, ['zz-r3']);
});

test('23: approved treatment → migration planning: only assessed or treated scenarios, and their initiatives', () => {
  assert.equal(planReadiness({ state: 'Assessed', finding_count: 2 }).ok, true);
  assert.equal(planReadiness({ state: 'Treated', finding_ids: ['a'] }).ok, true);
  for (const [st, re] of [['Draft', /Assess it first/], ['Accepted', /accepted as it is/], ['Closed', /closed/]]) {
    const p = planReadiness({ state: st });
    assert.equal(p.ok, false, st);
    assert.match(p.text, re);
  }
  const ins = buildInitiatives(rows, assets);
  const sc = { id: 'RS-ZZ1', title: 'x', state: 'Assessed', finding_ids: ['zz-r1'], findings: [rows.find((r) => r.id === 'zz-r1')], reassess: false, reassess_reasons: [] };
  const trace = traceInitiatives(ins, [sc], new Map(), true);
  const got = initiativesForScenario(ins, trace, 'RS-ZZ1');
  assert.equal(got.length, 1);
  assert.ok(got[0].finding_ids.includes('zz-r1'));
  assert.equal(initiativesForScenario(ins, trace, 'RS-NONE').length, 0);
});

test('23: migration activity → validation: its hosts travel, scopes covering them are found, nothing starts', () => {
  const act = { id: 'wave2|Key exchange|ZZ Pay', title: 'Key exchange', system: 'ZZ Pay', asset_ids: ['zz-a2', 'zz-a1', 'zz-a9'] };
  const t = validationTargets(act, assets);
  assert.deepEqual(t.hosts, ['192.0.2.1', '192.0.2.2'], 'unknown asset dropped, sorted');
  assert.deepEqual(decodeTargets(encodeTargets(t)), { activity: act.id, label: 'Key exchange on ZZ Pay', hosts: ['192.0.2.1', '192.0.2.2'] });
  assert.equal(decodeTargets('{bad'), null);
  assert.equal(decodeTargets('null'), null);
  const views = [
    { scope: { id: 's1', application_name: 'ZZ Scope 1' }, hosts: [{ host: '192.0.2.1' }], zones: [] },
    { scope: { id: 's2', application_name: 'ZZ Scope 2' }, hosts: [], zones: [{ targets: [{ address: '192.0.2.1' }, { address: '192.0.2.7' }] }] },
  ];
  const m = scopesForHosts(views, t.hosts, (v) => v.scope.id === 's2');
  assert.deepEqual(m.scopes.map((x) => `${x.id}:${x.hosts.join()}:${x.startable}`), ['s1:192.0.2.1:false', 's2:192.0.2.1:true']);
  assert.deepEqual(m.uncovered, ['192.0.2.2']);
});

test('23: wiring: each page hands over ids and reads them once; no page starts anything', () => {
  const read = (p) => readFileSync(new URL(p, import.meta.url), 'utf8').replace(/\r\n/g, '\n');
  const an = read('../src/pages/AnalyticsPage.jsx');
  assert.match(an, /handOff\('compat-host', selected\.ip\); onNavigate\('compatibility'\)/);
  assert.match(read('../src/App.jsx'), /via=\{activeMenuKey === 'diag-gaps' \? 'gaps' : ''\}\n\s+onNavigate=\{navigate\}/);
  const cp = read('../src/pages/CompatibilityPage.jsx');
  assert.match(cp, /takeFocus\('compat-host'\)/);
  assert.match(cp, /<HostTable c=\{c\} only=\{hostFocus\} \/>/);
  assert.match(cp, /handOff\('finding', fid\); onNavigate\('register'\)/);
  const rr = read('../src/pages/RiskRegisterPage.jsx');
  assert.match(rr, /scenarioFromFinding\(selected, all, assetIdx\)/);
  assert.match(rr, /openDialog\(null, h\.ids, opener, null, null, h\.draft\)/);
  assert.match(rr, /draft=\{dialog\.draft\}/);
  assert.match(rr, /disabled=\{!pr\.ok\} onClick=\{\(\) => \{ handOff\('plan', scenOpen\.id\); onNavigate\('roadmap'\); \}\}/);
  const mr = read('../src/pages/MigrationRoadmapPage.jsx');
  assert.match(mr, /takeFocus\('plan'\)/);
  assert.match(mr, /rows=\{planFor && planned \? planned : initiatives\}/);
  assert.match(mr, /openIn\('treatment', 'activity', initOpen\.id\)/);
  const am = read('../src/pages/ActionsMilestonesPage.jsx');
  assert.match(am, /useState\(\(\) => takeFocus\('activity'\)\)/);
  assert.match(am, /handOff\('validate', encodeTargets\(validationTargets\(x, assets\)\)\)/);
  const ss = read('../src/pages/StartScansPage.jsx');
  assert.match(ss, /decodeTargets\(takeFocus\('validate'\) \|\| 'null'\)/);
  assert.doesNotMatch(ss.slice(ss.indexOf('const vMatch'), ss.indexOf('const vMatch') + 600), /onStartScopes|setReviewOpen\(true\)/, 'selection only, never a start');
  assert.match(read('../src/pages/ScanHistoryPage.jsx'), /takeFocus\('history-host'\)/);
});
