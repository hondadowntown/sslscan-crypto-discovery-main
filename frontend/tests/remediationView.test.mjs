import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {
  CSV_COLUMNS, FILTER_DEFAULTS, KINDS, SCANNER_FIXES, catalogue, csvOf, filterEntries, limitsOf, scopeText, severityBasisText,
} from '../src/utils/remediationView.js';

// Synthetic, redacted data only.
const LONG = '- ZZ disable the old suites, then "restart" the service;\nthen check. =ZZ whole.';
const rules = [
  { rule_id: 'ZZ-A', rule_version: '9.1.0', axis: 'classical_security', severity: 'Critical', title: 'ZZ A', rationale: 'ZZ why A', evidence_required: ['offered_or_negotiated_cipher_suite'], authoritative_sources: [{ authority: 'ZZ', document: 'Doc A', version: '2020', section: '3' }], migration_direction: LONG },
  { rule_id: 'ZZ-B', rule_version: '9.1.0', axis: 'compliance', severity: 'High', title: 'ZZ B', evidence_required: [], authoritative_sources: [], migration_direction: '' },
];
const row = (id, asset, rule, state, sev, title = '') => ({ id, asset_id: asset, rule_id: rule, component: 'c', state, observed: 1, automated_severity: sev, effective_severity: sev, last_seen: '2026-12-20T08:00:00.000Z', payload: { title } });
const risks = [
  row('1', 'h1', 'ZZ-A', 'Open', 'Critical'),
  row('2', 'h2', 'ZZ-A', 'In Progress', 'Critical'),
  row('3', 'h3', 'ZZ-A', 'Resolved', 'Critical'),
  row('4', 'h2', 'ZZ-B', 'Accepted', 'High'),
  row('5', 'h1', 'TLS-DEPRECATED-PROTOCOL', 'Open', 'Medium'),
  row('6', 'h4', 'TLS-DEPRECATED-PROTOCOL', 'Open', 'High'),
  row('7', 'h4', 'TLS-1.3-MISSING', 'Resolved', 'Medium'),
  row('8', 'h5', 'ZZ-REC', 'Open', 'High', 'ZZ recorded title'),
];
const get = (list, id) => list.find((e) => e.id === id);

test('counts: unresolved is Open + In Progress only; Resolved and Accepted are not counted', () => {
  const c = catalogue(rules, risks, { version: '9.1.0' });
  assert.equal(get(c, 'ZZ-A').counts.unresolved, 2);
  assert.equal(get(c, 'ZZ-A').counts.resolved, 1);
  assert.equal(get(c, 'ZZ-A').unresolvedAssets, 2);
  assert.equal(get(c, 'ZZ-B').counts.unresolved, 0);
  assert.equal(get(c, 'ZZ-B').counts.other, 1);
  assert.equal(get(c, 'TLS-1.3-MISSING').counts.unresolved, 0, 'the old page counted this Resolved row as open');
  assert.equal(c.reduce((n, e) => n + e.counts.unresolved, 0), 5);
});

test('every entry names its type and where its fix text comes from', () => {
  const c = catalogue(rules, risks, { version: '9.1.0' });
  assert.equal(get(c, 'ZZ-A').kind, 'policy');
  assert.match(get(c, 'ZZ-A').fixSource, /ruleset 9\.1\.0/);
  assert.equal(get(c, 'TLS-DEPRECATED-PROTOCOL').kind, 'scanner');
  assert.match(get(c, 'TLS-DEPRECATED-PROTOCOL').fixSource, /Written in this app/);
  const rec = get(c, 'ZZ-REC');
  assert.equal(rec.kind, 'recorded');
  assert.equal(rec.title, 'ZZ recorded title');
  assert.equal(rec.fix, '');
  assert.match(rec.fixSource, /Not available/);
  assert.equal(c.length, rules.length + Object.keys(SCANNER_FIXES).length + 1);
  for (const e of c) assert.ok(KINDS[e.kind].label && e.fixSource && limitsOf(e).length >= 2);
  assert.ok(limitsOf(get(c, 'ZZ-B')).some((t) => /no fix text/.test(t)));
});

test('severity: rule severity, else the highest unresolved finding, else Not set, and the basis is stated', () => {
  const c = catalogue(rules, risks);
  assert.equal(get(c, 'ZZ-A').severity, 'Critical');
  assert.equal(severityBasisText(get(c, 'ZZ-A')), 'Set by the rule');
  assert.equal(get(c, 'TLS-DEPRECATED-PROTOCOL').severity, 'High');
  assert.equal(severityBasisText(get(c, 'TLS-DEPRECATED-PROTOCOL')), 'Highest among its unresolved findings');
  assert.equal(get(c, 'TLS-1.3-MISSING').severity, '', 'a Resolved row does not give a severity');
  assert.equal(severityBasisText(get(c, 'TLS-1.3-MISSING')), 'Not set');
});

test('register not readable: counts are null (Unknown), never zero, and Found view shows nothing', () => {
  const c = catalogue(rules, null);
  assert.ok(c.every((e) => e.counts === null));
  assert.ok(!c.some((e) => e.kind === 'recorded'));
  assert.equal(filterEntries(c, FILTER_DEFAULTS).length, 0);
  const csv = csvOf(c);
  assert.match(csv.split('\n')[1], /"Unknown"/);
});

test('rules not readable: scanner checks and recorded IDs are still listed', () => {
  const c = catalogue(null, risks);
  assert.ok(!c.some((e) => e.kind === 'policy'));
  assert.ok(get(c, 'ZZ-A') && get(c, 'ZZ-A').kind === 'recorded');
  assert.ok(get(c, 'TLS-DEPRECATED-PROTOCOL'));
});

test('filters and the scope text agree with the rows', () => {
  const c = catalogue(rules, risks);
  const found = filterEntries(c, FILTER_DEFAULTS);
  assert.deepEqual(found.map((e) => e.id).sort(), ['TLS-DEPRECATED-PROTOCOL', 'ZZ-A', 'ZZ-REC']);
  assert.deepEqual(filterEntries(c, { ...FILTER_DEFAULTS, type: 'scanner' }).map((e) => e.id), ['TLS-DEPRECATED-PROTOCOL']);
  assert.equal(filterEntries(c, { view: 'all', type: 'ALL', q: 'zz disable' }).length, 1, 'search covers the fix text');
  assert.equal(filterEntries(c, { view: 'all', type: 'ALL', q: 'doc a' }).length, 1, 'search covers references');
  assert.equal(scopeText({ view: 'found', type: 'scanner', q: ' x ' }, 1, 26), '1 of 26 entries shown: With unresolved findings, type Scanner check, search “x”.');
});

test('CSV: shown rows only, full fix text kept (only the shared formula guard is added)', () => {
  const c = catalogue(rules, risks, { version: '9.1.0' });
  const shown = filterEntries(c, FILTER_DEFAULTS);
  const csv = csvOf(shown);
  const header = csv.split('\n')[0];
  assert.equal(header, CSV_COLUMNS.map((x) => `"${x.label}"`).join(','));
  assert.ok(csv.includes(`"'${LONG.replace(/"/g, '""')}"`), 'text whole: quotes doubled, newline kept, leading - guarded');
  assert.ok(csv.includes('"Policy rule"') && csv.includes('"Scanner check"') && csv.includes('"Recorded only"'));
  assert.ok(!csv.includes('TLS-1.3-MISSING'), 'an entry hidden by the filter is not exported');
});

test('sources pinned: scanner IDs exist in the worker; page route and read-only component', () => {
  const worker = ['worker.py', 'db_check.py']
    .map((f) => fs.readFileSync(new URL(`../../worker/${f}`, import.meta.url), 'utf8')).join('\n');
  for (const id of Object.keys(SCANNER_FIXES)) assert.ok(worker.includes(`"${id}"`), `${id} is a worker rule ID`);
  const page = fs.readFileSync(new URL('../src/pages/AdminConsolePage.jsx', import.meta.url), 'utf8');
  assert.match(page, /admin_remediation: RemediationSection/);
  assert.match(page, /<RemediationCatalogue ctx=\{ctx\} \/>/);
  assert.ok(!page.includes('SCANNER_FIXES'), 'one copy of the fix text');
  const comp = fs.readFileSync(new URL('../src/components/RemediationCatalogue.jsx', import.meta.url), 'utf8');
  assert.ok(!/method:/.test(comp), 'the catalogue sends no write request');
  const api = fs.readFileSync(new URL('../../backend/src/routes/api.js', import.meta.url), 'utf8');
  assert.match(api, /router\.get\('\/risk\/register'/);
});
