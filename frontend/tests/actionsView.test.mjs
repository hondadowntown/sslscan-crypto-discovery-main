// PAGE-023 Actions & Milestones. Synthetic data only. Run: npm test
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { riskRows, sortRisks } from '../src/utils/riskRegisterView.js';
import { backlogRows, filterBacklog, verificationOf } from '../src/utils/roadmapView.js';
import { milestones, milestoneState, ACTION_EXPORT_COLUMNS, ACTIONS_UI_DEFAULT, MILESTONE_STATES } from '../src/utils/actionsView.js';
import { rowsToCsv } from '../src/utils/tableExport.js';

const risk = (i, over = {}) => ({
  id: `r${i}`, asset_id: `zz-host-${i % 3}.example`, rule_id: 'CLS-PROTO-DEPRECATED', component: `zz-host-${i % 3}.example:443`,
  state: 'Open', observed: 1, automated_severity: 'High', effective_severity: 'High',
  first_seen: '2026-12-10T08:00:00.000Z', last_seen: '2026-12-20T08:00:00.000Z',
  payload: { title: `Finding ${i}` }, treatment: null, severity_override: null, ...over,
});
const rows = () => backlogRows(sortRisks(riskRows([
  risk(0, { rule_id: 'CLS-CIPHER-BROKEN', state: 'Resolved', observed: 0 }),
  risk(1, { rule_id: 'CERT-EXPIRED', payload: { title: 'Expired', channel: 'Classical' }, state: 'Resolved', observed: 0 }),
  risk(2, { rule_id: 'QTM-SHOR-KEX', state: 'Resolved', observed: 1, treatment: { owner: 'zz-owner', target_date: '2027-01-31' } }),
  risk(3, { rule_id: 'QTM-CHANNEL-HOLISTIC', state: 'Resolved', observed: null }),
  risk(4, { rule_id: 'DNSSEC-NOT-PQC', payload: { title: 'DNSSEC', channel: 'Quantum' }, effective_severity: 'Critical' }),
  risk(5, { rule_id: 'QTM-SHOR-SIG', state: 'Accepted' }),
  risk(6, { rule_id: 'ZZ-CUSTOM', payload: { title: 'Custom' }, state: 'In Progress' }),
])));
const byId = (ms) => Object.fromEntries(ms.map((m) => [m.id, m]));

test('a milestone is a wave; its totals are exactly its actions and add up to the queue', () => {
  const r = rows(); const ms = milestones(r);
  assert.deepEqual(ms.map((m) => m.id), ['wave1', 'wave2', 'wave3', 'unassigned']);
  for (const m of ms) assert.equal(m.total, filterBacklog(r, { ...ACTIONS_UI_DEFAULT, wave: m.id }).length, m.id);
  assert.equal(ms.reduce((a, m) => a + m.total, 0), r.length);
  assert.equal(milestones(r.filter((x) => x.wave !== 'unassigned')).some((m) => m.id === 'unassigned'), false);
});

test('completed (resolved) and verified (not seen in latest scan) are separate; complete needs verified', () => {
  const m = byId(milestones(rows()));
  assert.equal(m.wave1.state, 'verified', 'both resolved and not seen');
  assert.equal(m.wave2.state, 'treated', 'resolved, but one still seen and one not recorded');
  assert.deepEqual([m.wave2.resolved, m.wave2.verified, m.wave2.stillSeen], [2, 0, 1]);
  assert.equal(m.wave3.state, 'not_started', 'Accepted is not a start');
  assert.equal(m.wave3.other, 1);
  assert.equal(m.wave3.critical, 1);
  assert.equal(m.unassigned.state, 'in_progress');
  assert.deepEqual(m.wave2.owners, ['zz-owner']);
  assert.equal(milestoneState({ total: 0 }), 'none');
  for (const k of Object.keys(MILESTONE_STATES)) assert.ok(MILESTONE_STATES[k].note.length > 10);
});

test('verification label never calls an unrecorded scan result verified', () => {
  const r = rows();
  assert.equal(verificationOf(r.find((x) => x.id === 'r3')).key, 'unknown');
  assert.equal(verificationOf(r.find((x) => x.id === 'r2')).key, 'still');
  assert.equal(verificationOf(r.find((x) => x.id === 'r0')).key, 'verified');
});

test('CSV keeps the old columns first and adds wave and verification', () => {
  const csv = rowsToCsv(ACTION_EXPORT_COLUMNS, rows()).split('\n');
  assert.ok(csv[0].startsWith('"Action ID","Asset","Rule","Component","Severity","State","Owner","Target Date"'));
  assert.ok(csv[0].includes('"Wave","Verification"'));
  assert.equal(csv.length, 8);
});

test('page wiring: confirmed transitions only, no scan, tabs, filters kept in App, no hero', () => {
  const src = readFileSync(new URL('../src/pages/ActionsMilestonesPage.jsx', import.meta.url), 'utf8').replace(/\r\n/g, '\n');
  for (const bad of ['eng-hero', 'NetOps', 'Day 15', 'Security Engineering', 'extractFlatHosts', 'stateBucket']) assert.ok(!src.includes(bad), bad);
  assert.ok(!/updateTreatment\(/.test(src), 'only the confirmation dialog changes state');
  assert.match(src, /<TreatmentDialog [^>]*note=\{START_NOTE\}/);
  assert.match(src, /onClick=\{\(\) => navigate\('start'\)\}>Open Run Scan to verify fixes/);
  assert.match(src, /Nothing is queued from this page/);
  assert.match(src, /role="tabpanel" id="amx-panel" aria-labelledby=\{stateTabId\(f\.state\)\}/);
  assert.match(src, /exportFilename="zeno-actions-milestones\.csv"/);
  const app = readFileSync(new URL('../src/App.jsx', import.meta.url), 'utf8').replace(/\r\n/g, '\n');
  assert.match(app, /const \[actionsUi, setActionsUi\] = useState\(ACTIONS_UI_DEFAULT\)/);
  assert.match(app, /<ActionsMilestonesPage\n\s+risks=\{risks\}\n\s+loading=\{risksLoad === 'loading'\}\n\s+loadError=\{risksLoad === 'error'\}\n\s+updateTreatment=\{updateTreatment\}\n\s+navigate=\{navigate\}\n\s+ui=\{actionsUi\}\n\s+setUi=\{setActionsUi\}/);
});
