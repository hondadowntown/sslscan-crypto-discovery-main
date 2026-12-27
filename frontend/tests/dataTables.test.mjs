// Prompt 05: one table design. The Asset register, the Inventory hosts and certificates lists and the
// Analytics scan runs use the shared EnterpriseDataTable; its pagination knows the last page.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { buildInventory, certRecord, CERT_FIELDS } from '../src/utils/inventoryView.js';

const dir = (rel) => new URL(rel, import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1');
const src = (rel) => fs.readFileSync(new URL(rel, import.meta.url), 'utf8').replace(/\r\n/g, '\n');

async function render(entryCode) {
  const { buildSync } = await import('esbuild');
  const out = buildSync({
    stdin: { contents: entryCode, resolveDir: dir('../src/components/'), loader: 'jsx' },
    bundle: true, write: false, format: 'esm', platform: 'node', jsx: 'automatic', logLevel: 'silent',
    banner: { js: `import { createRequire as __cr } from 'node:module'; const require = __cr(${JSON.stringify(dir('../package.json'))});` },
  });
  return import(`data:text/javascript;base64,${Buffer.from(out.outputFiles[0].text).toString('base64')}`);
}

test('shared table: page numbers, last page, clamped page, custom row action, hidden columns', async () => {
  const mod = await render(`import React from 'react'; import { renderToStaticMarkup } from 'react-dom/server'; import T from './EnterpriseDataTable.jsx';
    const rows = Array.from({ length: 25 }, (_, i) => ({ id: 'zz-' + i, name: 'zz-host-' + i, port: i }));
    const columns = [{ key: 'name', label: 'Name' }, { key: 'port', label: 'Port' }, { key: 'extra', label: 'Extra', defaultHidden: true }];
    const r = (p) => renderToStaticMarkup(React.createElement(T, { tableId: 'zz', rows, columns, defaultPageSize: 10, ...p }));
    export const first = r({ onRowClick: () => {} });
    export const last = r({ page: 3, onPageChange: () => {} });
    export const past = r({ page: 9, onPageChange: () => {} });
    export const custom = r({ onRowClick: () => {}, rowAction: (row) => React.createElement('button', { type: 'button', className: 'zz-act' }, 'Inspect ' + row.id), rowClassName: (row) => row.id === 'zz-1' ? 'is-open' : '' });`);
  // Uncontrolled: page 1 of 3, numbered pages, Next enabled, Prev disabled.
  assert.match(mod.first, /Showing <strong>1–10<\/strong> of <strong>25<\/strong>/);
  for (const n of [1, 2, 3]) assert.match(mod.first, new RegExp(`class="pg-btn[^"]*"[^>]*>${n}</button>`));
  assert.match(mod.first, /<button type="button" class="pg-btn" disabled="">← Prev<\/button>/);
  assert.match(mod.first, /<button type="button" class="pg-btn">Next →<\/button>/);
  // Controlled last page: Next is disabled; a page past the end shows the last one.
  assert.match(mod.last, /Showing <strong>21–25<\/strong>/);
  assert.match(mod.last, /<button type="button" class="pg-btn" disabled="">Next →<\/button>/);
  assert.match(mod.past, /Showing <strong>21–25<\/strong>/);
  assert.match(mod.past, /zz-host-24/);
  // Essential columns only; the hidden one is still listed under Columns.
  assert.match(mod.first, /Columns: 2 of 3 shown/);
  assert.doesNotMatch(mod.first, /<span>Extra<\/span><span class="ent-sort-ind"/);
  // A custom row action replaces Details; the row class marks the open record.
  assert.match(mod.custom, /<td class="ent-sticky-end ent-row-actions"><button type="button" class="zz-act">Inspect zz-0<\/button><\/td>/);
  assert.doesNotMatch(mod.custom, />Details<\/button>/);
  assert.match(mod.custom, /<tr class="ent-row-clickable is-open">/);
  assert.match(mod.first, />Details<\/button>/, 'without rowAction the Details button stays');
});

test('Asset register: shared table, page filters and exports unchanged, secondary actions in a menu', () => {
  const p = src('../src/pages/AssetsPage.jsx');
  assert.match(p, /<EnterpriseDataTable\s+tableId="cbom-asset-register"[\s\S]*?rows=\{filtered\}[\s\S]*?searchable=\{false\}/);
  assert.match(p, /page=\{regPage\}\s+onPageChange=\{setRegPage\}/);
  assert.match(p, /const set = \(fn\) => \(v\) => \{ fn\(v\); setRegPage\(1\); \};/, 'a filter change goes back to page 1');
  // Five columns shown, the rest under Columns.
  const cols = p.slice(p.indexOf('const REGISTER_COLUMNS'), p.indexOf('];', p.indexOf('const REGISTER_COLUMNS')));
  assert.equal((cols.match(/\{ key: '/g) || []).length - (cols.match(/defaultHidden: true/g) || []).length, 5);
  assert.ok((cols.match(/defaultHidden: true/g) || []).length >= 6);
  // Exports: CBOM 1.7, 1.6 and the register CSV as before.
  assert.match(p, /buildCsv\(filtered\)/);
  assert.match(p, /\/api\/cbom\?version=1\.6&download=1/);
  // Row: Details opens the evidence drawer; scan evidence and the scan CBOM sit in a menu.
  assert.match(p, /onClick=\{\(e\) => openDetails\(r, e\)\}>Details<\/button>/);
  assert.match(p, /<ActionMenu label="More" ariaLabel=\{`More actions for \$\{r\.name\} \(\$\{r\.target\}\)`\}/);
  assert.match(p, /label: 'Open scan evidence', onSelect: \(\) => inspectScan\(r\.latestScanId\)/);
  assert.match(p, /<EvidenceDrawer row=\{openRow\}/);
  // Only the drawer's small hosts table is hand-made.
  assert.equal((p.match(/<table/g) || []).length, 1);
});

test('Inventory hosts and certificates: shared table, page kept in App, certificate drawer', () => {
  const p = src('../src/pages/CryptoInventoryPage.jsx');
  for (const [id, k] of [['inventory-hosts', 'hosts'], ['inventory-certificates', 'certs']]) {
    assert.match(p, new RegExp(`tableId="${id}"[\\s\\S]*?page=\\{ui\\.page\\.${k}\\}\\s+onPageChange=\\{setPage\\('${k}'\\)\\}\\s+pageSize=\\{ui\\.size\\.${k}\\}\\s+onPageSizeChange=\\{setSize\\('${k}'\\)\\}`));
  }
  assert.match(p, /buildHostsCsv\(f\.hosts\)/, 'hosts CSV unchanged');
  assert.match(p, /<RecordDrawer row=\{certRecord\(cert\)\} raw=\{null\} fields=\{CERT_FIELDS\}/);
  // Only the two small algorithm share tables stay hand-made.
  assert.equal((p.match(/<table/g) || []).length, 1);

  // The drawer lists every host, not only the three the table shows.
  const asset = (id) => ({ id, latest: { certificates: [{ subject: 'CN=zz-shared', issuer: 'CN=zz-ca', serial: '01', public_key_algorithm: 'RSA', public_key_bits: 1024, signature_algorithm: 'sha1WithRSAEncryption', not_valid_after: '2020-01-01T00:00:00Z' }] } });
  const inv = buildInventory(['a', 'b', 'c', 'd', 'e'].map((x) => asset(`zz-${x}.example`)));
  assert.equal(inv.certs.length, 1, 'one shared certificate');
  {
    const rec = certRecord(inv.certs[0]);
    assert.equal(rec.hosts.split(', ').length, 5, 'all five hosts, not three');
    assert.match(rec.flags, /Weak key/);
  }
  const plain = certRecord({ subject: 'CN=zz', hostList: ['h1', 'h2', 'h3', 'h4'], appList: [], scanList: ['s1'] });
  assert.equal(plain.hosts, 'h1, h2, h3, h4');
  assert.equal(plain.flags, 'None found');
  assert.ok(Object.keys(plain).every((k) => CERT_FIELDS.some((f) => f.key === k)), 'every value has a labelled field');
});

test('Analytics scan runs: shared table with search, filters, export; Scan History left as is', () => {
  const p = src('../src/pages/AnalyticsPage.jsx');
  assert.match(p, /tableId="coverage-scan-runs"[\s\S]*?filters=\{\[\{ key: 'status', label: 'Status' \}, \{ key: 'worker_id', label: 'Worker' \}\]\}[\s\S]*?exportFilename="zeno-scan-evidence-runs\.csv"/);
  assert.match(p, /className="esx-btn-ghost" onClick=\{\(\) => inspectScan\(s\.id\)\}>View evidence/);
  assert.equal((p.match(/<table/g) || []).length, 1, 'only the port evidence table in the drawer');
  // Grouped runs with expandable targets: not forced into the flat table.
  assert.match(src('../src/pages/ScanHistoryPage.jsx'), /<table className="hsx-table">/);
});
