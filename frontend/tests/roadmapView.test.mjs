// PAGE-021 Migration Roadmap. Synthetic data only. Run: npm test
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { riskRows } from '../src/utils/riskRegisterView.js';
import {
  WAVES, WAVE_IDS, waveOf, backlogRows, filterBacklog, waveCounts, backlogFacets, progressOf, waveSummaries,
  WAVE_EXPORT_COLUMNS, BACKLOG_FILTERS,
} from '../src/utils/roadmapView.js';
import { rowsToCsv } from '../src/utils/tableExport.js';

const risk = (i, over = {}) => ({
  id: `r${i}`, asset_id: `zz-host-${i % 3}.example`, rule_id: 'CLS-PROTO-DEPRECATED', component: `zz-host-${i % 3}.example:443`,
  state: 'Open', observed: 1, automated_severity: 'High', effective_severity: 'High',
  first_seen: '2026-12-10T08:00:00.000Z', last_seen: '2026-12-20T08:00:00.000Z',
  payload: { title: `Finding ${i}` }, treatment: null, severity_override: null, ...over,
});
const sample = () => backlogRows(riskRows([
  risk(0, { rule_id: 'QTM-SHOR-KEX', effective_severity: 'Critical' }),
  risk(1, { rule_id: 'QTM-CHANNEL-HOLISTIC', state: 'In Progress' }),
  risk(2, { rule_id: 'PQC-NO-HYBRID-KEX', payload: { title: 'No hybrid', channel: 'Quantum' }, state: 'Resolved', observed: 0 }),
  risk(3, { rule_id: 'DNSSEC-NOT-PQC', payload: { title: 'DNSSEC', channel: 'Quantum' } }),
  risk(4, { rule_id: 'QTM-SHOR-SIG', state: 'Resolved', observed: 1 }),
  risk(5, { rule_id: 'CERT-EXPIRED', payload: { title: 'Expired', channel: 'Classical' }, state: 'Resolved', observed: 0 }),
  risk(6, { rule_id: 'CLS-CIPHER-BROKEN', observed: 0 }),
  risk(7, { rule_id: 'TLS-WEAK-CIPHERS', payload: { title: 'Weak', channel: 'Classical' }, effective_severity: 'Medium' }),
  risk(8, { rule_id: 'ZZ-CUSTOM', payload: { title: 'Custom' } }),
  risk(9, { rule_id: 'CERT-X', payload: { title: 'Recorded quantum', channel: 'Quantum' } }),
]));

test('waves use the task builder names, in its order', () => {
  assert.deepEqual(WAVES.map((w) => w.name), [
    'Wave 1 (Immediate Classical Hygiene)',
    'Wave 2 (Hybrid PQC Key Exchange — HNDL)',
    'Wave 3 (PKI & PQC Signatures)',
  ]);
  for (const w of WAVES) { assert.ok(w.criteria.length > 20); assert.ok(w.dependencies.length > 5); }
});

test('wave rule: classical -> 1, quantum key exchange -> 2, other quantum -> 3, unknown -> not placed (no guess)', () => {
  const byId = Object.fromEntries(sample().map((r) => [r.id, r.wave]));
  assert.deepEqual(byId, {
    r0: 'wave2', r1: 'wave2', r2: 'wave2', r3: 'wave3', r4: 'wave3',
    r5: 'wave1', r6: 'wave1', r7: 'wave1', r8: 'unassigned', r9: 'wave3',
  });
  const rows = sample();
  assert.match(rows.find((r) => r.id === 'r0').wave_basis, /rule ID family QTM-/);
  assert.match(rows.find((r) => r.id === 'r2').wave_basis, /channel recorded by the rule/);
  assert.match(rows.find((r) => r.id === 'r8').wave_basis, /No channel recorded/);
  assert.equal(waveOf({ channel: 'Not recorded', rule_id: 'QTM-X' }).wave, 'unassigned', 'only the channel decides, not words in the rule');
});

test('wave totals are exactly the backlog rows of each wave, and add up to the backlog', () => {
  const rows = sample();
  const ws = waveSummaries(rows);
  assert.deepEqual(ws.map((w) => w.id), WAVE_IDS);
  for (const w of ws) assert.equal(w.total, filterBacklog(rows, { wave: w.id }).length, w.id);
  assert.equal(ws.reduce((a, w) => a + w.total, 0), rows.length);
  const c = waveCounts(rows);
  assert.equal(c.ALL, rows.length);
  for (const w of ws) assert.equal(c[w.id] || 0, w.total);
  // the not-placed bucket is shown only when something is in it
  assert.equal(waveSummaries(rows.filter((r) => r.wave !== 'unassigned')).some((w) => w.id === 'unassigned'), false);
});

test('progress has two bases: treated (state) and verified (resolved and not seen in latest scan)', () => {
  const p = progressOf(sample());
  assert.equal(p.total, 10);
  assert.equal(p.resolved, 3);
  assert.equal(p.verified, 2, 'r2 and r5');
  assert.equal(p.stillSeen, 1, 'r4');
  assert.equal(p.unseenNotTreated, 1, 'r6');
  assert.equal(p.treatedPct, 30);
  assert.equal(p.verifiedPct, 20);
  assert.equal(progressOf([]).treatedPct, null, 'no backlog: no percentage, not 0%');
  const w2 = waveSummaries(sample()).find((w) => w.id === 'wave2');
  assert.deepEqual([w2.total, w2.resolved, w2.verified, w2.progress], [3, 1, 1, 1]);
});

test('filters: tab counts follow the other filters; facet counts stay inside the chosen wave', () => {
  const rows = sample();
  const f = { ...BACKLOG_FILTERS, state: 'resolved' };
  const c = waveCounts(rows, f);
  assert.deepEqual([c.ALL, c.wave1, c.wave2, c.wave3], [3, 1, 1, 1]);
  const g = { ...BACKLOG_FILTERS, wave: 'wave2' };
  const s = backlogFacets(rows, g, 'state');
  assert.deepEqual([s.ALL, s.open, s.progress, s.resolved], [3, 1, 1, 1]);
  assert.equal(filterBacklog(rows, { ...g, state: 'open' }).length, s.open);
  assert.equal(filterBacklog(rows, { q: 'zz-host-1' }).length, 3, 'r1, r4, r7');
});

test('wave summary CSV keeps the old wave, host-count and host columns and adds the progress bases', () => {
  const ws = waveSummaries(sample());
  const csv = rowsToCsv(WAVE_EXPORT_COLUMNS, ws).split('\n');
  assert.equal(csv.length, ws.length + 1);
  const head = csv[0];
  for (const h of ['Wave', 'Impacted Hosts Count', 'Impacted Hosts', 'Resolved (Treated)', 'Verified by Latest Scan', 'Criteria']) assert.ok(head.includes(`"${h}"`), h);
  assert.ok(csv[1].startsWith('"Wave 1 (Immediate Classical Hygiene)"'));
  assert.ok(csv[1].includes('zz-host-0.example; zz-host-1.example; zz-host-2.example'));
});

test('page wiring: no hardcoded horizons or vendors, confirmed transitions, tabs, no state change on load', () => {
  const src = readFileSync(new URL('../src/pages/MigrationRoadmapPage.jsx', import.meta.url), 'utf8').replace(/\r\n/g, '\n');
  for (const bad of ['Netgear', '0–30d', '9–18m', 'assignRiskWave', 'extractFlatHosts', 'eng-hero']) assert.ok(!src.includes(bad), bad);
  assert.match(src, /<TreatmentDialog [^>]*note=\{START_NOTE\}/);
  assert.match(src, /does not deploy a fix/);
  // Every state change opens the confirmation dialog: a single action from its button, several from the row's menu.
  assert.match(src, /onClick=\{\(e\) => flow\.open\(r, acts\[0\], e\.currentTarget\)\}/);
  assert.match(src, /onSelect: \(trigger\) => flow\.open\(r, a, trigger\)/);
  assert.ok(!/updateTreatment\(/.test(src), 'the page never calls updateTreatment itself; only the confirmed dialog does');
  assert.ok(!/useEffect/.test(src), 'nothing runs on load or on filter change');
  assert.match(src, /role="tablist"/);
  assert.match(src, /role="tabpanel" id="mrx-panel" aria-labelledby=\{waveTabId\(f\.wave\)\}/);
  assert.match(src, /zeno-pqc-migration-roadmap\.csv/);
  const app = readFileSync(new URL('../src/App.jsx', import.meta.url), 'utf8').replace(/\r\n/g, '\n');
  assert.match(app, /<MigrationRoadmapPage\n\s+risks=\{risks\}\n\s+loading=\{risksLoad === 'loading'\}\n\s+loadError=\{risksLoad === 'error'\}\n\s+updateTreatment=\{updateTreatment\}\n\s+onNavigate=\{navigate\}/);
});

test('shared treatment dialog: both pages use it; one POST per confirm', () => {
  const dlg = readFileSync(new URL('../src/components/TreatmentDialog.jsx', import.meta.url), 'utf8');
  assert.match(dlg, /busyRef\.current = true;/);
  assert.match(dlg, /export function useTreatmentFlow/);
  const rr = readFileSync(new URL('../src/pages/RiskRegisterPage.jsx', import.meta.url), 'utf8');
  assert.match(rr, /import TreatmentDialog, \{ StatePill, useTreatmentFlow \} from '\.\.\/components\/TreatmentDialog\.jsx'/);
  assert.ok(!/function TransitionDialog/.test(rr));
});
