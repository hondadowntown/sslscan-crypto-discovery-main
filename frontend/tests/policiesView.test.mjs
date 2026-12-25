// PAGE-029 Cryptographic Policies. Synthetic data only. Run: npm test
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  AXES, COUNT_UNIT, FILTER_DEFAULTS, countLabel, countsOf, facets, filterRules, findingRows, isFiltered, loadView, ruleRows, saveView, sourceText, uncatalogued, zeroNote,
} from '../src/utils/policiesView.js';
import { AUTHORITATIVE_RULES, RULESET_VERSION } from '../../backend/src/services/cryptoRulesEngine.js';

const rules = [
  { rule_id: 'ZZ-A', rule_version: '1.0.0', axis: 'classical_security', severity: 'Critical', title: 'A', rationale: 'ra', evidence_required: ['cipher_suite'], authoritative_sources: [{ authority: 'ZZ', document: 'Doc 1', version: 'Jan 2020', section: '3' }] },
  { rule_id: 'ZZ-B', rule_version: '1.0.0', axis: 'quantum_vulnerability', severity: 'Low', title: 'B', evidence_required: ['kex'] },
  { rule_id: 'ZZ-C', rule_version: '0.9.0', axis: 'odd_axis', severity: 'high', title: 'C', evidence_required: ['cipher_suite', 'cert'] },
];
const r = (id, asset, rule, state, observed, sev, eff) => ({ id, asset_id: asset, rule_id: rule, component: id, state, observed, automated_severity: sev, effective_severity: eff || sev, last_seen: '2026-12-20T08:00:00.000Z', payload: { title: rule === 'ZZ-OLD' ? 'Old title' : '' } });
const risks = [
  r('1', 'h1', 'ZZ-A', 'Open', 1, 'Critical'), r('2', 'h2', 'ZZ-A', 'Open', 0, 'Critical'), r('3', 'h1', 'ZZ-A', 'In Progress', 1, 'Critical', 'High'),
  r('4', 'h3', 'ZZ-A', 'Resolved', 1, 'Critical'), r('5', 'h3', 'ZZ-C', 'Accepted', 1, 'High'), r('6', 'h4', 'ZZ-OLD', 'Open', 1, 'High'), r('7', 'h4', 'ZZ-OLD', 'Resolved', 0, 'High'),
];

test('counts: unresolved = Open + In Progress; Resolved and other states are never counted as open', () => {
  const c = countsOf(risks.filter((x) => x.rule_id === 'ZZ-A'));
  assert.deepEqual({ total: c.total, unresolved: c.unresolved, open: c.open, openSeen: c.openSeen, openUnseen: c.openUnseen, progress: c.progress, resolved: c.resolved, other: c.other, assets: c.assets },
    { total: 4, unresolved: 3, open: 2, openSeen: 1, openUnseen: 1, progress: 1, resolved: 1, other: 0, assets: 3 });
  assert.deepEqual(c.severities, { Critical: 3, High: 1 }, 'effective severity is what the row carries');
  const cc = countsOf(risks.filter((x) => x.rule_id === 'ZZ-C'));
  assert.equal(cc.unresolved, 0); assert.deepEqual(cc.otherStates, { Accepted: 1 });
  assert.match(COUNT_UNIT, /one asset, one rule and one affected component/);
  assert.equal(countLabel(c), '3 unresolved findings'); assert.equal(countLabel(cc), '0 unresolved findings'); assert.equal(countLabel(null), 'Findings not loaded');
});

test('rule rows: sorted by severity, version and unit kept; a failed register gives no counts, not zeros', () => {
  const rows = ruleRows(rules, risks);
  assert.deepEqual(rows.map((x) => `${x.id}:${x.severity}:${x.version}`), ['ZZ-A:Critical:1.0.0', 'ZZ-C:High:0.9.0', 'ZZ-B:Low:1.0.0']);
  assert.equal(rows[1].area, 'odd_axis', 'an unknown area is shown as sent');
  assert.equal(rows[2].counts.total, 0);
  assert.ok(ruleRows(rules, null, false).every((x) => x.counts === null && x.findings.length === 0));
  assert.equal(sourceText(rules[0].authoritative_sources[0]), 'ZZ Doc 1 (Jan 2020) §3');
});

test('findings under rule IDs not in the catalogue are listed, not dropped', () => {
  const o = uncatalogued(rules, risks);
  assert.deepEqual(o.map((x) => [x.id, x.title, x.counts.total, x.counts.unresolved, x.counts.resolved]), [['ZZ-OLD', 'Old title', 2, 1, 1]]);
  const all = ruleRows(rules, risks).reduce((n, x) => n + x.counts.total, 0) + o.reduce((n, x) => n + x.counts.total, 0);
  assert.equal(all, risks.length, 'every register row is counted exactly once');
});

test('zero states say what a zero means', () => {
  const rows = ruleRows(rules, risks);
  assert.match(zeroNote(rows[2].counts, risks.length), /No risk register row names this rule.*cannot tell which/);
  assert.match(zeroNote(ruleRows(rules, []).at(0).counts, 0), /register has no findings yet/);
  assert.equal(zeroNote(rows[0].counts, risks.length), '');
  assert.equal(zeroNote(null, 0), '');
});

test('filters: search, severity, area, evidence and findings', () => {
  const rows = ruleRows(rules, risks);
  const ids = (f) => filterRules(rows, { ...FILTER_DEFAULTS, ...f }).map((x) => x.id);
  assert.deepEqual(ids({}), ['ZZ-A', 'ZZ-C', 'ZZ-B']);
  assert.deepEqual(ids({ q: 'doc 1' }), ['ZZ-A'], 'references are searchable');
  assert.deepEqual(ids({ q: 'zz-b' }), ['ZZ-B']);
  assert.deepEqual(ids({ severity: 'High' }), ['ZZ-C']);
  assert.deepEqual(ids({ axis: 'quantum_vulnerability' }), ['ZZ-B']);
  assert.deepEqual(ids({ evidence: 'cipher_suite' }), ['ZZ-A', 'ZZ-C']);
  assert.deepEqual(ids({ findings: 'WITH' }), ['ZZ-A']);
  assert.deepEqual(ids({ findings: 'NONE' }), ['ZZ-C', 'ZZ-B']);
  assert.deepEqual(filterRules(ruleRows(rules, null, false), { ...FILTER_DEFAULTS, findings: 'WITH' }), []);
  assert.deepEqual(facets(rows), { severity: ['Critical', 'High', 'Low'], axis: ['classical_security', 'odd_axis', 'quantum_vulnerability'], evidence: ['cert', 'cipher_suite', 'kex'] });
  assert.equal(isFiltered(FILTER_DEFAULTS), false); assert.equal(isFiltered({ ...FILTER_DEFAULTS, q: 'x' }), true);
  assert.deepEqual(findingRows(rows[0]).map((x) => `${x.asset}:${x.severity}:${x.seen}`), ['h1:Critical:Seen in latest scan', 'h2:Critical:Not seen in latest scan', 'h3:Critical:Seen in latest scan', 'h1:High:Seen in latest scan']);
});

test('selection and filters survive leaving the page; bad stored values fall back', () => {
  const store = new Map(); const s = { getItem: (k) => store.get(k) ?? null, setItem: (k, v) => store.set(k, v) };
  saveView(s, { pick: 'ZZ-C', filters: { ...FILTER_DEFAULTS, severity: 'High' } });
  assert.deepEqual(loadView(s), { pick: 'ZZ-C', filters: { ...FILTER_DEFAULTS, severity: 'High' } });
  store.set('zeno_policies_view', '{bad'); assert.deepEqual(loadView(s), { pick: '', filters: FILTER_DEFAULTS });
  store.set('zeno_policies_view', JSON.stringify({ pick: 3, filters: { q: 7, axis: 'compliance' } })); assert.deepEqual(loadView(s), { pick: '', filters: { ...FILTER_DEFAULTS, axis: 'compliance' } });
  assert.deepEqual(loadView(null).filters, FILTER_DEFAULTS);
});

test('the real catalogue maps cleanly: every rule has ID, version, a known area and evidence', () => {
  const rows = ruleRows(AUTHORITATIVE_RULES, []);
  assert.equal(rows.length, AUTHORITATIVE_RULES.length);
  for (const x of rows) {
    assert.ok(x.id && x.version, `${x.id} has a version`);
    assert.ok(AXES[x.axis], `${x.id} area ${x.axis} has a label`);
    assert.ok(x.evidence.length, `${x.id} names its evidence`);
    assert.notEqual(x.severity, 'Unknown');
  }
  assert.ok(RULESET_VERSION);
});

test('wiring: read-only browser, no write request; section swapped; selection is announced', () => {
  const src = readFileSync(new URL('../src/components/PoliciesBrowser.jsx', import.meta.url), 'utf8');
  assert.doesNotMatch(src, /method:\s*'(PUT|POST|DELETE|PATCH)'/);
  assert.match(src, /useGet\('\/api\/enterprise\/rules'\)/); assert.match(src, /useGet\('\/api\/risk\/register'\)/);
  assert.match(src, /aria-current=\{rule && rule\.id === r\.id \? 'true' : undefined\}/);
  assert.match(src, /ruleRows\(catalogue \|\| \[\], risks\.data, risksOk\)/);
  assert.match(src, /role="status" aria-live="polite">Showing \{shown\.length\} of \{rows\.length\} rules/);
  const admin = readFileSync(new URL('../src/pages/AdminConsolePage.jsx', import.meta.url), 'utf8');
  assert.match(admin, /function PoliciesSection\(\{ ctx \}\) \{\n  return <PoliciesBrowser ctx=\{ctx\} \/>;/);
  assert.doesNotMatch(admin, /state !== 'Closed' && r\.state !== 'Accepted'\) m\[r\.rule_id\]/, 'the old count that included Resolved rows is gone');
});
