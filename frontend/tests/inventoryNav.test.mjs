// Prompt 08: one way to move between the six Cryptographic Inventory views.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { buildSync } from 'esbuild';

const read = (p) => fs.readFileSync(new URL(p, import.meta.url), 'utf8').replace(/\r\n/g, '\n');
const TABS = ['inventory', 'crypto_register', 'algorithm_inventory', 'protocol_inventory', 'certificate_inventory', 'cryptographic_keys', 'dependencies'];

const load = async (entry, names) => {
  const dir = new URL('../src/', import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1');
  const out = buildSync({
    stdin: { contents: `export { ${names} } from '${entry}';`, resolveDir: dir, loader: 'js' },
    bundle: true, write: false, format: 'esm', platform: 'node', jsx: 'automatic', logLevel: 'silent',
    loader: { '.css': 'empty', '.js': 'jsx' }, define: { 'import.meta.env': '{}' },
    banner: { js: `import { createRequire as __cr } from 'node:module'; const require = __cr(${JSON.stringify(`${dir}x.js`)});` },
  });
  return import(`data:text/javascript;base64,${Buffer.from(out.outputFiles[0].text).toString('base64')}`);
};

test('08: the sidebar has one inventory item, current on all six views', async () => {
  const sb = read('../src/components/Sidebar.jsx');
  assert.doesNotMatch(sb, /key: 'ci-/, 'no inventory submenu');
  const { resolveActiveKey } = await load('./components/Sidebar.jsx', 'resolveActiveKey');
  for (const t of TABS) {
    assert.equal(resolveActiveKey(t, ''), 'disc-inv', `reload on ${t}`);
    assert.equal(resolveActiveKey(t, 'disc-inv'), 'disc-inv', `link to ${t}`);
  }
  // Other pages are not affected.
  assert.equal(resolveActiveKey('start', ''), 'disc-run');
  assert.equal(resolveActiveKey('analytics', 'diag-gaps'), 'diag-gaps');
});

test('08: the links at the top are the six views, in the order of the brief, on every view', async () => {
  const { INVENTORY_PAGES } = await load('./pages/CryptoInventoryPage.jsx', 'INVENTORY_PAGES');
  assert.deepEqual(INVENTORY_PAGES.map((p) => p.label), ['Hosts', 'Cryptographic Assets', 'Algorithms', 'Protocols', 'Certificates', 'Keys', 'Dependencies']);
  assert.deepEqual(INVENTORY_PAGES.map((p) => p.tab), TABS);
  assert.ok(INVENTORY_PAGES.every((p) => p.key === 'disc-inv'));
  const page = read('../src/pages/CryptoInventoryPage.jsx');
  const app = read('../src/App.jsx');
  assert.match(page, /<InventorySubnav current="inventory" navigate=\{navigate\} \/>/);
  assert.match(app, /\['crypto_register', 'algorithm_inventory', 'protocol_inventory', 'certificate_inventory', 'cryptographic_keys', 'dependencies'\]\.includes\(tab\) && \(\n\s+<InventorySubnav current=\{tab\} navigate=\{navigate\} \/>/);
  // Old route names keep working and now mark the one sidebar item.
  for (const t of TABS.slice(1)) assert.match(app, new RegExp(`${t}: \\['${t}', 'disc-inv'\\]`));
  assert.doesNotMatch(`${page}${app}${read('../src/utils/userGuideView.js')}`, /'ci-|"ci-/);
});

test('08: the host-scoped lenses on the Hosts view are named apart from the full views', async () => {
  const { VIEWS } = await import('../src/utils/inventoryView.js');
  assert.deepEqual(VIEWS.map((v) => v.label), ['Hosts & endpoints', 'Certificates in use', 'Algorithms in use']);
});
