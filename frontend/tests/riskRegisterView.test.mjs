// PAGE-019 Quantum Risk Register. Synthetic data only. Run: npm test
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  riskRows, summary, filterRisks, facetCounts, actionsFor, treatmentBody, sortRisks, drawerRecord,
  channelOf, normSeverity, stateKey, RISK_FIELDS, SEVERITY_ORDER, FILTER_DEFAULTS,
} from '../src/utils/riskRegisterView.js';

const risk = (i, over = {}) => ({
  id: `r${i}`, asset_id: `zz-host-${i % 3}.example`, rule_id: 'CLS-PROTO-DEPRECATED', component: `zz-host-${i % 3}.example:443 TLS 1.0`,
  state: 'Open', observed: 1, automated_severity: 'High', effective_severity: 'High',
  first_seen: '2026-12-10T08:00:00.000Z', last_seen: `2026-12-2${i % 4}T08:00:00.000Z`,
  payload: { title: `Finding ${i}`, rule_version: '2.0.0', rationale: 'Why.', migration_direction: 'Do this.', sources: [{ authority: 'NIST', document: 'FIPS 203', version: '2024' }] },
  treatment: null, severity_override: null, ...over,
});
const sample = () => [
  risk(0, { rule_id: 'QTM-SHOR-KEX', automated_severity: 'Critical', effective_severity: 'Critical' }),
  risk(1, { state: 'In Progress', treatment: { owner: 'zz-owner', target_date: '2027-03-31', notes: 'Vendor patch.', actor: 'zz-analyst', updated_at: '2026-12-22T09:00:00.000Z' } }),
  risk(2, { state: 'Resolved', observed: 1 }),
  risk(3, { state: 'Resolved', observed: 0 }),
  risk(4, { observed: 0 }),
  risk(5, { state: 'Accepted' }),
  risk(6, { rule_id: 'CERT-EXPIRED', payload: { title: 'Expired', channel: 'Classical' }, automated_severity: 'Medium', effective_severity: 'Medium' }),
  risk(7, { rule_id: 'PQC-NO-HYBRID-KEX', payload: { title: 'No hybrid', channel: 'Quantum' } }),
  risk(8, { rule_id: 'ZZ-CUSTOM', payload: { title: 'Custom' }, automated_severity: 'informational', effective_severity: '' }),
  risk(9, { automated_severity: 'High', effective_severity: 'Low', severity_override: { justification: 'Internal only.', expires_at: '2027-01-31' } }),
];

test('channel: recorded value first, then the rule ID family, else not recorded (never guessed from words)', () => {
  assert.deepEqual(channelOf({ rule_id: 'QTM-SHOR-KEX', payload: {} }).value, 'Quantum');
  assert.equal(channelOf({ rule_id: 'QTM-SHOR-KEX', payload: {} }).source, 'rule');
  assert.equal(channelOf({ rule_id: 'CLS-CIPHER-BROKEN', payload: {} }).value, 'Classical');
  assert.equal(channelOf({ rule_id: 'CERT-X', payload: { channel: 'Quantum' } }).value, 'Quantum', 'recorded wins over family');
  assert.equal(channelOf({ rule_id: 'CERT-X', payload: { channel: 'Quantum' } }).source, 'recorded');
  assert.equal(channelOf({ rule_id: 'ZZ-CUSTOM', component: 'quantum words here', payload: { title: 'quantum' } }).value, 'Not recorded');
});

test('rows keep evidence, owner, observation and state as stored; unknown states are not Open', () => {
  const rows = riskRows(sample());
  const r0 = rows.find((r) => r.id === 'r0');
  assert.equal(r0.channel, 'Quantum'); assert.equal(r0.channel_derived, true);
  assert.equal(r0.rationale, 'Why.'); assert.equal(r0.migration_direction, 'Do this.'); assert.equal(r0.sources, 'NIST FIPS 203 (2024)');
  const r1 = rows.find((r) => r.id === 'r1');
  assert.equal(r1.owner, 'zz-owner'); assert.equal(r1.target_date, '2027-03-31'); assert.equal(r1.state_key, 'progress');
  assert.equal(rows.find((r) => r.id === 'r2').still_seen, true);
  assert.equal(rows.find((r) => r.id === 'r3').still_seen, false);
  assert.equal(rows.find((r) => r.id === 'r4').observed, 'Not seen in latest scan');
  const r5 = rows.find((r) => r.id === 'r5'); assert.equal(r5.state_key, 'other'); assert.equal(r5.state, 'Accepted');
  const r8 = rows.find((r) => r.id === 'r8'); assert.equal(r8.severity, 'Info'); assert.equal(r8.channel, 'Not recorded');
  assert.match(rows.find((r) => r.id === 'r9').override, /Internal only\. \(expires 2027-01-31\)/);
  assert.equal(normSeverity('weird'), 'Unknown'); assert.equal(stateKey(''), 'open'); assert.equal(stateKey('in progress'), 'progress');
});

test('summary: open-and-seen matches the backend definition; every row lands in exactly one state', () => {
  const s = summary(riskRows(sample()));
  assert.equal(s.total, 10);
  assert.equal(s.openSeen, 5, 'r0 r6 r7 r8 r9: state Open and observed');
  assert.equal(s.openUnseen, 1, 'r4');
  assert.equal(s.progress + s.resolved + s.other + s.openSeen + s.openUnseen, s.total);
  assert.equal(s.other, 1); assert.equal(s.resolvedStillSeen, 1);
  assert.equal(s.quantum, 2); assert.equal(s.quantumDerived, 1);
});

test('facet counts equal the rows that choosing the option shows, and add up to All', () => {
  const rows = riskRows(sample());
  for (const f of [FILTER_DEFAULTS, { ...FILTER_DEFAULTS, state: 'open' }, { ...FILTER_DEFAULTS, channel: 'Classical', seen: 'true' }, { ...FILTER_DEFAULTS, q: 'zz-host-1' }]) {
    const sev = facetCounts(rows, f, 'severity');
    let sum = 0;
    for (const s of SEVERITY_ORDER) {
      const n = filterRisks(rows, { ...f, severity: s }).length;
      assert.equal(sev[s] || 0, n, `severity ${s} under ${JSON.stringify(f)}`);
      sum += n;
    }
    assert.equal(sum, sev.ALL); assert.equal(sev.ALL, filterRisks(rows, { ...f, severity: 'ALL' }).length);
    const st = facetCounts(rows, f, 'state');
    for (const k of ['open', 'progress', 'resolved', 'other']) assert.equal(st[k] || 0, filterRisks(rows, { ...f, state: k }).length);
  }
});

test('transitions: the same set the page offered before; none for a state the page does not set', () => {
  assert.deepEqual(actionsFor('open'), ['start', 'resolve']);
  assert.deepEqual(actionsFor('progress'), ['resolve']);
  assert.deepEqual(actionsFor('resolved'), ['start', 'reopen']);
  assert.deepEqual(actionsFor('other'), []);
});

test('treatment body keeps owner, target date and notes unless the user changed them', () => {
  const prev = { owner: 'zz-owner', target_date: '2027-03-31', notes: 'Vendor patch.', actor: 'x', updated_at: 'y' };
  assert.deepEqual(treatmentBody('r1', 'Resolved', prev), { risk_id: 'r1', state: 'Resolved', owner: 'zz-owner', target_date: '2027-03-31', notes: 'Vendor patch.' });
  assert.deepEqual(treatmentBody('r1', 'Open', prev, { notes: 'Reopened: seen again.' }).notes, 'Reopened: seen again.');
  assert.deepEqual(treatmentBody('r1', 'Open', prev, { notes: '' }).notes, '', 'clearing the note is a change');
  assert.deepEqual(treatmentBody('r2', 'In Progress', null), { risk_id: 'r2', state: 'In Progress', owner: '', target_date: '', notes: '' });
});

test('sort is by severity and evidence, not state, so a row keeps its place after a change', () => {
  const before = sortRisks(riskRows(sample())).map((r) => r.id);
  const changed = sample().map((r) => (r.id === 'r0' ? { ...r, state: 'Resolved' } : r.id === 'r4' ? { ...r, state: 'In Progress' } : r));
  assert.deepEqual(sortRisks(riskRows(changed)).map((r) => r.id), before);
  assert.equal(before[0], 'r0', 'critical first');
});

test('drawer: only the defined fields, dates in UTC; raw record shown separately', () => {
  const row = riskRows(sample())[1];
  const d = drawerRecord(row);
  assert.deepEqual(Object.keys(d), RISK_FIELDS.map((f) => f.key));
  assert.equal(RISK_FIELDS.find((f) => f.key === 'updated_at').format(row.updated_at), '2026-12-22 09:00 UTC');
});

test('wiring: page, App and shared drawer', () => {
  const nl = (p) => readFileSync(new URL(p, import.meta.url), 'utf8').replace(/\r\n/g, '\n');
  const page = nl('../src/pages/RiskRegisterPage.jsx');
  const app = nl('../src/App.jsx');
  const drawer = nl('../src/components/RecordDrawer.jsx');
  const dlg = nl('../src/components/TreatmentDialog.jsx'); // the confirmation, shared with the Migration Roadmap
  assert.doesNotMatch(page, /eng-hero/, 'no hero banner');
  assert.doesNotMatch(page, /updateTreatment\(r\.id/, 'no state change straight from a row button');
  assert.doesNotMatch(page, /updateTreatment\(/, 'the page itself never changes state');
  assert.match(page, /<TreatmentDialog row=\{pending\.row\}/);
  assert.match(dlg, /updateTreatment\(row\.id, ACTIONS\[actionKey\]\.to, changes\)/, 'state change only from the confirmation');
  assert.match(dlg, /role="dialog" aria-modal="true" aria-labelledby="rrx-dlg-title"/);
  assert.match(dlg, /if \(busyRef\.current\) return;\n    busyRef\.current = true;/, 'one request per confirmation, even on a double click');
  assert.match(page, /role="tabpanel" id="rrx-panel"/);
  assert.match(page, /aria-controls="rrx-panel"/);
  assert.match(page, /searchable=\{false\}/, 'page filters; counts must match the table and the export');
  assert.match(page, /exportFilename="zeno-quantum-risk-register\.csv"/, 'same export file name');
  assert.match(page, /\{ key: 'id', label: 'ID' \}, \{ key: 'asset_id', label: 'Asset' \}, \{ key: 'rule_id', label: 'Rule' \}/, 'old CSV columns first');
  assert.match(app, /<RiskRegisterPage risks=\{risks\} assets=\{assets\} loading=\{risksLoad === 'loading'\} loadError=\{risksLoad === 'error'\} updateTreatment=\{updateTreatment\} onNavigate=\{navigate\} \/>/);
  assert.match(app, /body: JSON\.stringify\(treatmentBody\(riskId, state, prev, changes\)\)/, 'every caller keeps the stored treatment fields');
  assert.match(app, /if \(failed\.includes\('risk register'\)\) setRisksLoad/);
  assert.match(drawer, /JSON\.stringify\(raw === undefined \? row : raw, null, 2\)/, 'raw defaults to row for the other pages');
});
