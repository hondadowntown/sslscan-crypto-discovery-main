// Prompt 24: one change-impact status across DISCOVER, DIAGNOSE, DESIGN and DRIVE. Synthetic data only.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { IMPACT, hostImpact, impactCounts, impactFromSources, impactOf, recordVersions } from '../src/utils/changeImpact.js';
import { changeHistory } from '../src/utils/traceView.js';

const risk = (id, asset_id, rule_id, extra = {}) => ({ id, asset_id, rule_id, component: `c-${id}`, state: 'Open', observed: 1, automated_severity: 'High', effective_severity: 'High', first_seen: '2026-12-01T08:00:00Z', last_seen: '2026-12-19T08:00:00Z', payload: { title: rule_id }, ...extra });
const risks = [
  risk('zz-f1', 'zz-a1', 'QTM-SHOR-KEX', { state: 'Resolved', treatment: { owner: 'zz-t', updated_at: '2026-12-20T10:00:00Z' } }), // validation failed
  risk('zz-g1', 'zz-a2', 'CERT-EXPIRED', { state: 'Accepted', last_seen: '2026-12-25T08:00:00Z', treatment: { updated_at: '2026-12-21T10:00:00Z' } }), // found again
  risk('zz-g2', 'zz-a2', 'CERT-WEAK', { state: 'Accepted', last_seen: '2026-12-20T08:00:00Z', treatment: { updated_at: '2026-12-21T10:00:00Z' } }), // unchanged
  risk('zz-n1', 'zz-a3', 'CLS-PROTO-DEPRECATED', { last_seen: '2026-12-26T08:00:00Z' }),
  risk('zz-n2', 'zz-a3', 'CLS-CIPHER-WEAK', { first_seen: '2026-12-24T08:00:00Z' }),
  // fixed after the latest scan of its host: awaiting validation
  risk('zz-p1', 'zz-a4', 'QTM-RSA-SIG', { state: 'Resolved', treatment: { owner: 'zz-t', updated_at: '2026-12-23T10:00:00Z' } }),
];
const assets = [
  { id: 'zz-a1', host: '192.0.2.1', latest_scan_id: 'zz-s1', last_observed: '2026-12-22T09:00:00Z', context: { application_name: 'ZZ Pay' } },
  { id: 'zz-a2', host: '192.0.2.2', context: {} },
  { id: 'zz-a3', host: '192.0.2.3', context: {} },
  { id: 'zz-a4', host: '192.0.2.4', latest_scan_id: 'zz-s4', last_observed: '2026-12-21T09:00:00Z', context: { application_name: 'ZZ Web' } },
];
const sc = (id, extra) => ({ id, title: id, rating: 'High', likelihood: 3, impact: 4, state: 'Assessed', created_at: '2026-12-10T09:00:00Z', updated_at: '2026-12-22T09:00:00Z', ...extra });
const scenarios = [sc('RS-ZZ1', { finding_ids: ['zz-f1'] }), sc('RS-ZZ2', { finding_ids: ['zz-n1'] }), sc('RS-ZZ3', { finding_ids: ['zz-g1'], state: 'Draft' })];
const build = () => impactFromSources({ risks, assets, scenarios, scenariosOk: true, catalogue: new Map(), now: new Date('2026-12-28T12:00:00Z') });

test('24: every review reason links to the change it came from', () => {
  const { queue } = build();
  const by = Object.fromEntries(queue.map((it) => [it.key, it]));
  assert.deepEqual(by['finding:zz-f1'].reasons[0].origin, { label: 'Scan zz-s1 of 192.0.2.1 (2026-12-22)', link: ['history', 'history-host', '192.0.2.1', 'disc-history'] });
  assert.deepEqual(by['scenario:RS-ZZ1'].reasons[0].origin.link, ['register', 'finding', 'zz-f1']);
  assert.deepEqual(by['criterion:QTM-SHOR-KEX'].reasons[0].origin.link, ['register', 'finding', 'zz-f1']);
  assert.deepEqual(by['asset:zz-a1'].reasons[0].origin.link[0], 'history');
  assert.match(by['finding:zz-g1'].reasons[0].origin.label, /^Latest scan of 192\.0\.2\.2 \(2026-12-25\)$/);
  const s2 = by['scenario:RS-ZZ2'].reasons;
  assert.ok(s2.some((r) => r.origin?.link[2] === 'zz-n2'), 'the new finding is the originating change');
  assert.ok(queue.every((it) => it.reasons.every((r) => r.origin && r.origin.label && Array.isArray(r.origin.link))), 'no reason without its origin');
});

test('24: one status per record: Review Required, Awaiting Validation or Current', () => {
  const { index, exec, totals } = build();
  assert.equal(impactOf(index, 'finding', 'zz-f1').status, 'review');
  assert.equal(impactOf(index, 'scenario', 'RS-ZZ2').status, 'review');
  const p1 = impactOf(index, 'finding', 'zz-p1');
  assert.equal(p1.status, 'awaiting_validation');
  assert.equal(p1.label, IMPACT.awaiting_validation.label);
  const act = exec.find((x) => x.finding_ids.includes('zz-p1'));
  assert.deepEqual(p1.reasons[0].origin.link, ['treatment', 'activity', act.id]);
  assert.equal(impactOf(index, 'activity', act.id).status, 'awaiting_validation');
  // A risk scenario accepted after the activity was planned: the activity needs review, linked to the scenario.
  const b = impactFromSources({ risks, assets, scenarios: [...scenarios, sc('RS-ZZ9', { finding_ids: ['zz-p1'], state: 'Accepted' })], catalogue: new Map(), now: new Date('2026-12-28T12:00:00Z') });
  const pa = impactOf(b.index, 'activity', b.exec.find((x) => x.finding_ids.includes('zz-p1')).id);
  assert.equal(pa.status, 'review', 'review outranks awaiting validation');
  const sr = pa.reasons.find((r) => r.trigger === 'scenario_changed');
  assert.match(sr.text, /RS-ZZ9 accepts the risk as it is/);
  assert.deepEqual(sr.origin, { label: 'Risk scenario RS-ZZ9', link: ['register', 'scenario', 'RS-ZZ9'] });
  assert.equal(impactOf(index, 'finding', 'zz-g2').status, 'current', 'accepted and not seen since');
  assert.equal(impactOf(index, 'finding', 'zz-g2').label, 'Current');
  const c = impactCounts(index, ['finding', 'activity'], totals);
  assert.equal(c.finding.total, 6);
  assert.equal(c.finding.review + c.finding.awaiting_validation + c.finding.current, 6);
  assert.equal(c.finding.awaiting_validation, 1);
  // A host takes the worst status of its assets.
  assert.equal(hostImpact(index, assets, '192.0.2.1').status, 'review');
  assert.equal(hostImpact(index, assets, '198.51.100.9').status, 'current');
});

test('24: record versions keep earlier decisions as Superseded, with the change that replaced them', () => {
  const entries = [
    { id: 1, created_at: '2026-12-20T10:00:00Z', actor: 'zz-a', action: 'risk_treatment_updated', subject: 'zz-f1', details: { from: { state: 'Open' }, to: { state: 'Resolved' } } },
    { id: 2, created_at: '2026-12-24T10:00:00Z', actor: 'zz-b', action: 'risk_treatment_updated', subject: 'zz-f1', details: { from: { state: 'Resolved' }, to: { state: 'Open' }, reason: 'Seen again.' } },
    { id: 3, created_at: '2026-12-25T10:00:00Z', actor: 'zz-b', action: 'risk_treatment_updated', subject: 'zz-f1', details: { from: { owner: '' }, to: { owner: 'zz-t' } } },
    { id: 4, created_at: '2026-12-01T10:00:00Z', actor: 'zz-a', action: 'risk_scenario_created', subject: 'RS-ZZ1', details: { state: 'Draft' } },
    { id: 5, created_at: '2026-12-02T10:00:00Z', actor: 'zz-a', action: 'risk_scenario_updated', subject: 'RS-ZZ1', details: { fields: ['state'] } },
  ];
  const v = recordVersions(changeHistory(entries));
  const by = Object.fromEntries(v.map((e) => [e.id, e]));
  assert.deepEqual(v.map((e) => e.id), [3, 2, 1, 5, 4], 'newest first, as the audit log is read');
  assert.deepEqual([by[1].version, by[2].version, by[3].version], [1, 2, 3]);
  assert.equal(by[1].status, 'superseded');
  assert.equal(by[1].status_label, 'Superseded');
  assert.deepEqual(by[1].superseded_by, { id: 2, at: '2026-12-24T10:00:00Z', actor: 'zz-b' });
  assert.equal(by[2].status, 'current', 'a later change of another field does not supersede it');
  assert.equal(by[2].reason, 'Seen again.', 'the reason is kept');
  assert.equal(by[3].status, 'current');
  assert.equal(by[4].status, 'superseded', 'entries without previous values: a newer entry of the record replaces them');
  assert.equal(by[4].superseded_by.id, 5);
  assert.equal(by[5].status, 'current');
});

test('24: the four modules show the same indicator; it is read only', () => {
  const pages = { AnalyticsPage: 'asset', CompatibilityPage: 'criterion', RiskRegisterPage: 'finding', MigrationRoadmapPage: 'activity', ActionsMilestonesPage: 'activity' };
  for (const [p, kind] of Object.entries(pages)) {
    const src = readFileSync(new URL(`../src/pages/${p}.jsx`, import.meta.url), 'utf8');
    assert.match(src, /from '\.\.\/components\/ChangeImpact\.jsx'/, `${p} uses the shared indicator`);
    assert.match(src, /<ImpactPanel /, `${p} shows the panel`);
    assert.match(src, new RegExp(`'${kind}'`), `${p} reads ${kind} records`);
  }
  const comp = readFileSync(new URL('../src/components/ChangeImpact.jsx', import.meta.url), 'utf8');
  const util = readFileSync(new URL('../src/utils/changeImpact.js', import.meta.url), 'utf8');
  for (const s of [comp, util]) assert.doesNotMatch(s, /method:\s*'(POST|PUT|PATCH|DELETE)'/);
  assert.deepEqual(Object.values(IMPACT).map((x) => x.label), ['Current', 'Review Required', 'Awaiting Validation', 'Superseded']);
});
