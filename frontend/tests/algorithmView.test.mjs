// PAGE-013 Algorithm Inventory: group and filter counts reconcile, zero groups explained from data,
// evidence drill-down maps entries to register records, page wiring. Synthetic data only.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {
  ALGORITHM_DEFAULT_COLUMNS, ALGORITHM_FIELDS, FALLBACK_GROUPS, algorithmStats, countByGroup, evidenceFor, filterAlgorithms, groupsOf, rowsInGroup, valueOptions, zeroGroupNote,
} from '../src/utils/algorithmView.js';

const entry = (name, group, extra = {}) => ({
  id: `alg-${name}-${group}`, name, family: name, function_group: group, purpose: group, parameter_set: name, key_length: 256,
  classical_status: 'Strong', quantum_status: 'Shor-Vulnerable', pqc_status: 'Not PQC', migration_priority: 'P2', migration_direction: 'ML-KEM hybrid',
  evidence_types: ['negotiated'], affected_applications_count: 1, affected_assets_count: 1, affected_services_count: 1, observation_count: 1, endpoints: ['192.0.2.10:443'],
  ...extra,
});
const all = [
  entry('ECDHE', 'Key Establishment', { observation_count: 2 }),
  entry('RSA', 'Public-Key Encryption', { purpose: 'Public-Key Encryption (Key Transport)' }),
  entry('RSA', 'Signatures', { parameter_set: 'RSA-2048' }),
  entry('SHA-256', 'Hashes', { purpose: 'Hashes / PRF', quantum_status: 'Grover/BHT-Adequate' }),
  entry('RC4', 'Symmetric Encryption', { classical_status: 'Broken', quantum_status: 'Grover-Insufficient' }),
];
const inv = { all, groups: Object.fromEntries(FALLBACK_GROUPS.map((g) => [g, all.filter((a) => a.function_group === g)])) };

test('summary: entries vs distinct names, multi-group algorithms, empty groups, sums', () => {
  const s = algorithmStats(inv);
  assert.equal(s.entries, 5);
  assert.equal(s.names, 4);
  assert.deepEqual(s.multiGroup, [{ name: 'RSA', groups: ['Public-Key Encryption', 'Signatures'] }]);
  assert.equal(s.groupSum, s.entries);
  assert.deepEqual(s.emptyGroups, ['MAC', 'Derivation', 'Wrapping', 'Other']);
  assert.equal(s.observations, 6);
  assert.deepEqual(groupsOf(inv), FALLBACK_GROUPS);
  assert.deepEqual(groupsOf({ all: [entry('X', 'Custom')] }), [...FALLBACK_GROUPS, 'Custom']);
  assert.deepEqual(algorithmStats({}), { entries: 0, names: 0, multiGroup: [], perGroup: Object.fromEntries(FALLBACK_GROUPS.map((g) => [g, 0])), groupSum: 0, emptyGroups: FALLBACK_GROUPS, observations: 0 });
});

test('filters apply before the group split, so tab counts equal the rows each tab shows', () => {
  const groups = groupsOf(inv);
  for (const f of [{}, { quantum: 'Shor-Vulnerable' }, { classical: 'Broken' }, { q: 'rsa' }, { q: '192.0.2.10' }, { q: 'nothing' }]) {
    const rows = filterAlgorithms(all, f);
    const c = countByGroup(rows, groups);
    for (const g of groups) assert.equal(c[g], rowsInGroup(rows, g, groups).length, `${JSON.stringify(f)} ${g}`);
    assert.equal(Object.values(c).reduce((n, v) => n + v, 0), rows.length);
    assert.equal(rowsInGroup(rows, 'ALL', groups).length, rows.length);
  }
  assert.equal(filterAlgorithms(all, { quantum: 'Shor-Vulnerable' }).length, 3);
  assert.deepEqual(countByGroup(filterAlgorithms(all, { q: 'rsa' }), groups)['Signatures'], 1);
  // An unknown group from the API goes to Other, as on the server.
  assert.equal(countByGroup([entry('Z', 'Nope')], groups).Other, 1);
  assert.deepEqual(valueOptions(all, 'classical_status'), [{ value: 'Broken', count: 1 }, { value: 'Strong', count: 4 }]);
});

test('zero groups are explained from the data, not a fixed text', () => {
  assert.deepEqual(zeroGroupNote('Derivation', all), [{ group: 'Hashes', names: ['SHA-256'] }]);
  assert.deepEqual(zeroGroupNote('Wrapping', all), [{ group: 'Public-Key Encryption', names: ['RSA'] }]);
  assert.deepEqual(zeroGroupNote('MAC', all), []);
});

test('evidence drill-down: the register records behind an entry, by component', () => {
  const register = {
    unique_components: [
      { component_id: 'c1', algorithm: 'RSA', purpose: 'Signatures', parameter_set: 'RSA-2048' },
      { component_id: 'c2', algorithm: 'RSA', purpose: 'Public-Key Encryption', parameter_set: 'RSA' },
    ],
    implementations: [
      { implementation_id: 'i1', component_id: 'c1', algorithm: 'rsa-sha2-256', endpoint: '192.0.2.10:22' },
      { implementation_id: 'i2', component_id: 'c2', algorithm: 'RSA', endpoint: '192.0.2.10:443' },
      { implementation_id: 'i3', component_id: 'c1', algorithm: 'RSA', endpoint: '192.0.2.11:443' },
    ],
  };
  assert.deepEqual(evidenceFor(all[2], register).map((r) => r.implementation_id), ['i1', 'i3']); // SSH display name still matched
  assert.deepEqual(evidenceFor(all[1], register).map((r) => r.implementation_id), ['i2']);
  assert.deepEqual(evidenceFor(all[0], register), []);
  assert.deepEqual(evidenceFor(all[0], null), []);
});

test('field list covers every field of the backend algorithm summary', () => {
  const src = fs.readFileSync(new URL('../../backend/src/services/evidenceProcessor.js', import.meta.url), 'utf8').replace(/\r\n/g, '\n');
  const body = src.match(/const algorithmSummaries = Array\.from\(algorithmAggMap\.values\(\)\)\.map\(\(a\) => \(\{\n([\s\S]*?)\n {2}\}\)\);/);
  assert.ok(body, 'algorithm summary definition found');
  const keys = [...body[1].matchAll(/^\s+([a-z_]+):/gm)].map((m) => m[1]);
  assert.equal(keys.length, 18);
  assert.deepEqual(ALGORITHM_FIELDS.map((f) => f.key).sort(), keys.sort());
  assert.deepEqual(ALGORITHM_DEFAULT_COLUMNS, ['name', 'purpose', 'classical_status', 'quantum_status', 'observation_count']);
  // The groups are an exact split of `all` on the server too (unknown groups to Other).
  assert.match(src, /const grp = algorithmsByGroup\[alg\.function_group\] \? alg\.function_group : 'Other';/);
});

test('wiring: page-level filters, labelled tabs with counts, zero state, drawer with evidence', () => {
  const v = fs.readFileSync(new URL('../src/pages/CryptographicInventoryViews.jsx', import.meta.url), 'utf8');
  const alg = v.slice(v.indexOf('SECTION 10: Algorithm Inventory'), v.indexOf('SECTION 11:'));
  assert.doesNotMatch(alg, /NINE_ALGORITHM_GROUPS|9 Cryptographic Function Groups|diw-hero-pill|ent-modal/);
  assert.match(alg, /role="tablist" aria-label="Function group"/);
  assert.match(alg, /role="tab"[\s\S]*?aria-selected=\{group === g\}[\s\S]*?aria-controls="alx-panel"/);
  assert.match(alg, /role="tabpanel" id="alx-panel" aria-labelledby=\{tabId\(group\)\}/);
  assert.match(alg, /searchable=\{false\}/); // one search, so counts and table agree
  assert.match(alg, /<strong>No \{group\} algorithm in the evidence<\/strong>/);
  assert.match(alg, /<RecordDrawer row=\{selected\} fields=\{ALGORITHM_FIELDS\}[\s\S]*?<AlgorithmEvidence alg=\{selected\} register=\{register\} \/>/);
  const app = fs.readFileSync(new URL('../src/App.jsx', import.meta.url), 'utf8');
  assert.match(app, /<AlgorithmInventoryView enterpriseData=\{enterpriseDashboard\} loading=\{!enterpriseDashboard && dashboardLoad === 'loading'\} loadError=\{!enterpriseDashboard && dashboardLoad === 'error'\} \/>/);
  const t = fs.readFileSync(new URL('../src/components/EnterpriseDataTable.jsx', import.meta.url), 'utf8');
  assert.match(t, /searchable = true,/);
  assert.match(t, /\{searchable && \(\n?\s*<label className="ent-field ent-field-search">/);
  const d = fs.readFileSync(new URL('../src/components/RecordDrawer.jsx', import.meta.url), 'utf8');
  assert.match(d, /aria-labelledby=\{`rgx-g-\$\{slug\(g\.group\)\}`\}/); // ids without spaces
  assert.match(d, /\{children\}\n?\s*(\{raw !== null && \(\n?\s*)?<details className="cbx-sect rgx-raw">/);
});
