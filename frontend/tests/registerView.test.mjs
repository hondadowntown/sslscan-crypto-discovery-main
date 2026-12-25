// PAGE-012 Cryptographic Asset Register: field definitions match the backend record, honest counts,
// row details keep every field, CSV keeps every column, and the table/page wiring.
// Synthetic data only (TEST-NET addresses, example.test names).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {
  IMPLEMENTATION_DEFAULT_COLUMNS, IMPLEMENTATION_FIELDS, detailGroups, fieldsFromColumns, formatValue, isEmptyValue, registerStats,
} from '../src/utils/registerView.js';
import { rowsToCsv } from '../src/utils/tableExport.js';

const impl = (n, extra = {}) => ({
  component_id: `comp-${n}`, implementation_id: `impl-${n}`, observation_id: `obs-${n}`, application: 'ZZ Mail', environment: 'Production',
  asset_id: '192.0.2.10', asset_name: 'mx1.example.test', service_id: 'svc-1', endpoint: '192.0.2.10:443', protocol_version: 'TLS 1.2',
  algorithm: 'ECDHE', family: 'ECDH', purpose: 'Key Establishment', key_length: 256, parameter_set: 'P-256', cipher_suite: '—', named_group: 'secp256r1',
  pk_or_sig_algorithm: '—', protection_state: 'In Transit', claim_type: 'offered_by_server', discovery_method: 'Active Network TLS Handshake',
  tool_version: 'sslscan 2.1', observed_at: '2026-12-20T08:00:00Z', confidence: 0.9, classical_security: 'Strong', quantum_classification: 'Shor-Vulnerable',
  pqc_status: 'Not PQC', compliance_status: 'Compliant', migration_priority: 'P2 Planned', migration_direction: 'ML-KEM hybrid', evidence: { cipher: 'x', status: 'accepted' },
  ...extra,
});

test('field list covers every field of the backend implementation record', () => {
  const src = fs.readFileSync(new URL('../../backend/src/services/evidenceProcessor.js', import.meta.url), 'utf8').replace(/\r\n/g, '\n');
  const body = src.match(/const record23 = \{\n([\s\S]*?)\n {6}\};/);
  assert.ok(body, 'record definition found in evidenceProcessor.js');
  const backendKeys = [...body[1].matchAll(/^\s+([a-z_0-9]+)[,:]/gm)].map((m) => m[1]);
  assert.equal(backendKeys.length, 31);
  assert.deepEqual([...IMPLEMENTATION_FIELDS.map((f) => f.key)].sort(), [...backendKeys].sort());
  assert.equal(new Set(IMPLEMENTATION_FIELDS.map((f) => f.key)).size, IMPLEMENTATION_FIELDS.length);
  for (const k of IMPLEMENTATION_DEFAULT_COLUMNS) assert.ok(backendKeys.includes(k), k);
  // The endpoint observation list is filled with the very same record (why it is not a second view).
  assert.match(src, /implementations\.push\(record23\);\n\s+endpointObservations\.push\(record23\);/);
});

test('counts: repeated IDs and observations equal to implementations are stated', () => {
  const rows = [impl(1), impl(2), impl(2), impl(3)];
  const s = registerStats({ implementations: rows, endpoint_observations: rows, unique_components: [{}, {}], algorithm_summaries: [{}], affected_assets: [{}] });
  assert.deepEqual(
    { rows: s.rows, distinct: s.distinct, repeated: s.repeated, same: s.sameAsImplementations, fields: s.fields, components: s.components },
    { rows: 4, distinct: 3, repeated: 1, same: true, fields: 31, components: 2 },
  );
  const own = registerStats({ implementations: rows, endpoint_observations: [impl(9), impl(8), impl(7), impl(6)] });
  assert.equal(own.sameAsImplementations, false); // a real history would get its own view back
  const empty = registerStats({});
  assert.deepEqual([empty.rows, empty.distinct, empty.repeated, empty.fields], [0, 0, 0, 0]);
});

test('details list every field, unknown fields included, empty ones marked', () => {
  const row = { ...impl(1), extra_field_from_api: 'kept' };
  const groups = detailGroups(row);
  const keys = groups.flatMap((g) => g.items.map((i) => i.key));
  assert.equal(keys.length, 32);
  assert.ok(keys.includes('extra_field_from_api'));
  assert.equal(groups.at(-1).group, 'Other');
  const cipher = groups.flatMap((g) => g.items).find((i) => i.key === 'cipher_suite');
  assert.equal(cipher.empty, true);
  assert.equal(formatValue('confidence', 0.9), '90%');
  assert.equal(formatValue('key_length', 256), '256-bit');
  assert.equal(formatValue('evidence', { cipher: 'x', status: 'accepted' }), 'cipher: x; status: accepted');
  assert.ok(isEmptyValue('—') && isEmptyValue(null) && isEmptyValue({}) && !isEmptyValue(0));
  // Other views: fields from their columns, every other API field still shown.
  const asset = { display_name: 'mx1', host: '192.0.2.10', ownership_verified: false, warnings: [] };
  const g2 = detailGroups(asset, fieldsFromColumns([{ key: 'display_name', label: 'Asset' }, { key: 'host', label: 'IP / FQDN' }]));
  assert.deepEqual(g2.flatMap((g) => g.items.map((i) => i.key)), ['display_name', 'host', 'ownership_verified', 'warnings']);
});

test('CSV: every column given, objects as JSON, formulas kept as text', () => {
  const cols = [{ key: 'asset_name', label: 'Asset' }, { key: 'evidence', label: 'Evidence detail' }, { key: 'application', label: 'Application' }];
  const csv = rowsToCsv(cols, [impl(1, { application: '=cmd|"/c calc"!A1' })]).split('\n');
  assert.equal(csv[0], '"Asset","Evidence detail","Application"');
  assert.match(csv[1], /^"mx1\.example\.test","\{""cipher"":""x"",""status"":""accepted""\}","'=cmd\|""\/c calc""!A1"$/);
});

test('wiring: shared table is keyboard-usable, keeps identity in view and exports all columns', () => {
  const t = fs.readFileSync(new URL('../src/components/EnterpriseDataTable.jsx', import.meta.url), 'utf8');
  assert.match(t, /<button type="button" className="ent-th-inner ent-sort-btn" onClick=\{\(\) => handleSort\(col\.key\)\}>/);
  assert.doesNotMatch(t, /role="menu"/);
  assert.match(t, /aria-controls=\{panelId\}/);
  assert.match(t, /role="group" aria-label="Choose columns"/);
  assert.match(t, /exportRowsCsv\(exportFilename, exportColumns \|\| columns, sortedRows\)/);
  assert.match(t, /className=\{col\.sticky \? 'ent-sticky' : undefined\}/);
  assert.match(t, /aria-label=\{rowLabel \? `Details for \$\{rowLabel\(row\)\}` : 'Details'\}/);
  assert.match(t, /key=\{`\$\{row\.id \|\| row\.implementation_id[^`]*#\$\{\(page - 1\) \* pageSize \+ idx\}`\}/);
});

test('wiring: register page has one summary, real tab semantics, no fixed attribute count', () => {
  const v = fs.readFileSync(new URL('../src/pages/CryptographicInventoryViews.jsx', import.meta.url), 'utf8');
  const reg = v.slice(v.indexOf('export function CryptoRegisterView'), v.indexOf('SECTION 10:'));
  assert.doesNotMatch(reg, /23 Attr|All 23 Attributes|5-View/);
  assert.doesNotMatch(reg, /<h2>Cryptographic Asset Register<\/h2>/); // the page h1 already says it
  assert.doesNotMatch(reg, /diw-hero-pill/); // counts shown once, not three times
  assert.match(reg, /role="tabpanel" id=\{`rgx-panel-\$\{subView\}`\} aria-labelledby=\{`rgx-tab-\$\{subView\}`\}/);
  assert.match(reg, /aria-controls=\{`rgx-panel-\$\{v\.id\}`\}/);
  assert.match(reg, /v\.id !== 'endpoint_observations' \|\| !stats\.sameAsImplementations/);
  assert.match(reg, /<RecordDrawer row=\{selected\.row\}/);
  assert.match(reg, /\{!loading && !loadError && <><span aria-hidden="true">\{counts\[v\.id\]\}<\/span>/); // no 0 counts while loading or failed
  for (const view of ['implementations', 'unique_components', 'algorithm_summaries', 'affected_assets']) {
    assert.match(reg, new RegExp(`onRowClick=\\{open\\(${view === 'implementations' ? 'subView' : `'${view}'`}\\)\\}`));
  }
  const app = fs.readFileSync(new URL('../src/App.jsx', import.meta.url), 'utf8');
  assert.match(app, /<CryptoRegisterView enterpriseData=\{enterpriseDashboard\} loading=\{!enterpriseDashboard && dashboardLoad === 'loading'\} loadError=\{!enterpriseDashboard && dashboardLoad === 'error'\} \/>/);
});

test('wiring: the Rows select offers the page size the table starts with', () => {
  const t = fs.readFileSync(new URL('../src/components/EnterpriseDataTable.jsx', import.meta.url), 'utf8');
  assert.match(t, /defaultPageSize = 15,/);
  assert.match(t, /pageSizeOptions=\{\[\.\.\.new Set\(\[defaultPageSize, 10, 25, 50, 100\]\)\]/);
});

test('wiring: row details trap Tab only among focusable, visible controls', () => {
  const d = fs.readFileSync(new URL('../src/components/RecordDrawer.jsx', import.meta.url), 'utf8');
  assert.match(d, /const closed = el\.closest\('details:not\(\[open\]\)'\);/);
  assert.match(d, /!closed \|\| el\.parentElement === closed && el\.tagName === 'SUMMARY'/);
  assert.match(d, /role="dialog" aria-modal="true" aria-labelledby="rgx-drawer-title"/);
  assert.match(d, /if \(node && node\.isConnected\) return;/); // StrictMode-safe focus return
});
