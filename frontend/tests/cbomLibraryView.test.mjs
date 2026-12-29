import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, existsSync } from 'node:fs';
import { buildAssetRow, summarize, filterAssets, buildCsv, csvCell, CSV_HEADER, CATEGORIES, filterSummary } from '../src/utils/cbomLibraryView.js';

const cert = (serial) => ({ issuer: 'CN=ZZ CA', serial, public_key_algorithm: 'RSA', public_key_bits: 2048 });
const tls = (v, extra = {}) => ({ encryption_enabled: 'Yes', tls_version: v, ssl_version: 'Disabled', weak_algorithms_detected: 'None', ...extra });
const asset = (id, latest, ctx = {}) => ({ id, host: id, port: 0, latest_scan_id: latest?.scan_id || null, latest, context: { application_name: 'ZZ App', ...ctx } });
const lat = (scan, cs, extra = {}) => ({ scan_id: scan, crypto_summary: cs, discovered_open_ports: [443], certificates: [], hybrid_groups: [], ...extra });
const h1 = asset('198.51.100.10', lat('S1', tls('TLS 1.2, TLS 1.3'), { certificates: [cert('A1')] }));
const h2 = asset('198.51.100.11', lat('S1', tls('TLS 1.0', { weak_algorithms_detected: 'RC4' }), { certificates: [cert('A2')] }));
const h3 = asset('198.51.100.12', lat('S1', { encryption_enabled: 'No', tls_version: 'Disabled' }, { discovered_open_ports: [3306] }));
const range = asset('198.51.100.0/29', lat('S1', tls('TLS 1.2, TLS 1.0', { weak_algorithms_detected: 'RC4' }), {
  subnet: true, live_hosts_count: 4, discovered_open_ports: [443, 3306], certificates: [cert('A1'), cert('A2')],
  discovered_hosts: [
    { host: '198.51.100.10', crypto_summary: h1.latest.crypto_summary },
    { host: '198.51.100.11', crypto_summary: h2.latest.crypto_summary },
    { host: '198.51.100.12', crypto_summary: h3.latest.crypto_summary },
    { host: '198.51.100.13', crypto_summary: tls('TLS 1.2'), hybrid_groups: ['X25519MLKEM768'] },
  ],
}));
const pending = asset('203.0.113.30', null);
const unknown = asset('203.0.113.31', lat('S9', { encryption_enabled: 'Unknown' }, { discovered_open_ports: [] }));
const all = [range, h1, h2, h3, pending, unknown].map(buildAssetRow);
const by = Object.fromEntries(all.map((r) => [r.id, r]));

test('No TLS (a finding) is distinct from not assessed and not determined', () => {
  assert.equal(by['198.51.100.12'].tls, 'none');
  assert.equal(by['198.51.100.12'].assessment, 'No TLS');
  assert.equal(by['203.0.113.30'].tls, 'pending');
  assert.equal(by['203.0.113.30'].assessment, 'Not assessed');
  assert.equal(by['203.0.113.31'].tls, 'unknown');
  assert.equal(by['203.0.113.31'].assessment, 'Not determined', 'was shown as Conventional before');
  assert.equal(by['198.51.100.10'].assessment, 'Conventional');
});

test('a scanned range is its own kind, not a Database or Server', () => {
  assert.equal(by['198.51.100.0/29'].kind, 'range');
  assert.equal(by['198.51.100.0/29'].category, 'Range');
  assert.equal(by['198.51.100.0/29'].liveHosts, 4);
  assert.equal(by['198.51.100.10'].kind, 'host');
});

test('summary counts each host and each certificate once', () => {
  const s = summarize(all);
  assert.equal(s.rows, 6);
  assert.equal(s.ranges, 1);
  assert.equal(s.hosts, 6, '3 host rows + 1 range-only host + 2 other hosts; the range row is not a host');
  assert.equal(s.tls, 3);
  assert.equal(s.noTls, 1);
  assert.equal(s.notAssessed, 2);
  assert.equal(s.weak, 1, 'the weak host is not counted again through its range');
  assert.equal(s.hybrid, 1);
  assert.equal(s.certificates, 2, 'A1 and A2 appear on hosts and on the range: 2 distinct');
  assert.equal(s.inCbom, 5, 'matches GET /api/cbom: assets WHERE latest_json IS NOT NULL');
});

test('category counts equal the rows each tab shows, with other filters applied', () => {
  for (const f of [{}, { assess: 'No TLS' }, { risk: 'WEAK' }, { search: '198.51' }, { search: 's1' }, { source: 'On-premises' }]) {
    const base = filterAssets(all, f);
    for (const c of CATEGORIES) assert.equal(filterAssets(all, { ...f, category: c }).rows.length, base.categoryCounts[c], `${JSON.stringify(f)} ${c}`);
  }
  assert.deepEqual(filterAssets(all, { search: '198.51.100.13' }).rows.map((r) => r.id), ['198.51.100.0/29'], 'a host inside a range is found through the range');
  assert.deepEqual(filterSummary({ category: 'Range', risk: 'WEAK', search: ' x ' }), ['Scanned ranges', 'Weak crypto only', '“x”']);
});

test('CSV keeps its columns and neutralises spreadsheet formulas', () => {
  const csv = buildCsv(filterAssets(all, { risk: 'WEAK' }).rows).split('\n');
  assert.equal(csv[0], CSV_HEADER.join(','));
  assert.equal(csv.length, 3, 'only the filtered rows');
  assert.equal(csvCell('=HYPERLINK("x")'), `"'=HYPERLINK(""x"")"`);
  assert.equal(csvCell('-1'), `"'-1"`);
  assert.equal(csvCell('web "a"'), '"web ""a"""');
});

test('page wiring: export scope, accessible controls, drawer, load states', () => {
  const src = readFileSync(new URL('../src/pages/AssetsPage.jsx', import.meta.url), 'utf8');
  assert.match(src, /\/api\/cbom\?version=1\.7&download=1/);
  assert.match(src, /\/api\/cbom\?version=1\.6&download=1/);
  assert.match(src, /Filters are not applied/);
  assert.match(src, /aria-pressed=\{categoryFilter === c\}/);
  assert.doesNotMatch(src, /role="tablist"/, 'no tablist without tab panels');
  assert.match(src, /role="dialog" aria-modal="true"/);
  assert.match(src, /e\.key === 'Escape'/);
  assert.match(src, /assetsLoad/);
  const app = readFileSync(new URL('../src/App.jsx', import.meta.url), 'utf8');
  assert.match(app, /assetsLoad=\{assetsLoad\}/);
});

test('parity: the CBOM export still reads only assets with a result, unchanged', { skip: !existsSync(new URL('../../backend/src/routes/api.js', import.meta.url)) }, () => {
  const api = readFileSync(new URL('../../backend/src/routes/api.js', import.meta.url), 'utf8');
  assert.match(api, /FROM assets WHERE latest_json IS NOT NULL/);
  assert.match(api, /req\.query\.version === '1\.6' \? '1\.6' : '1\.7'/);
});

test('crypto risk: No TLS is its own group and is never counted as "no weak crypto"', () => {
  const ids = (risk) => filterAssets(all, { risk }).rows.map((r) => r.id);
  assert.deepEqual(ids('NOTLS'), ['198.51.100.12']);
  assert.deepEqual(ids('CLEAN'), ['198.51.100.10'], 'TLS observed and nothing weak');
  assert.ok(!ids('WEAK').includes('198.51.100.12'));
  assert.deepEqual(filterSummary({ risk: 'NOTLS' }), ['No TLS']);
  assert.deepEqual(filterSummary({ risk: 'CLEAN' }), ['TLS, no weak crypto']);
  assert.equal(ids('ALL').length, all.length);
  assert.match(readFileSync(new URL('../src/pages/AssetsPage.jsx', import.meta.url), 'utf8'), /<option value="NOTLS">No TLS \(scanned\)<\/option>/);
});
