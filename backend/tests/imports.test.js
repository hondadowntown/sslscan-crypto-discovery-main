// Import of other tools' result files: synthetic data only, no database and no network.
import test from 'node:test';
import assert from 'node:assert/strict';
import { ImportError, parseImport, parseXml } from '../src/services/importFormats.js';
import { previewImport, saveImport } from '../src/services/importStore.js';
import { deriveServiceInstancesForAsset, syncEnterpriseCatalogAfterScan } from '../src/services/evidenceProcessor.js';

const SSLSCAN = `<?xml version="1.0" encoding="UTF-8"?>
<document title="SSLScan Results" version="2.1.3">
 <ssltest host="zz-web.example" sniname="zz-web.example" port="443">
  <protocol type="tls" version="1.0" enabled="1" />
  <protocol type="tls" version="1.2" enabled="1" />
  <protocol type="tls" version="1.3" enabled="0" />
  <cipher status="preferred" sslversion="TLSv1.2" bits="256" cipher="ECDHE-RSA-AES256-GCM-SHA384" strength="strong" curve="25519" />
  <group sslversion="TLSv1.2" bits="128" name="x25519" />
  <certificates>
   <certificate type="short">
    <signature-algorithm>sha256WithRSAEncryption</signature-algorithm>
    <pk type="RSA" bits="2048" />
    <subject><![CDATA[zz-web.example]]></subject>
    <issuer><![CDATA[ZZ CA]]></issuer>
    <expired>false</expired>
    <not-valid-after>Jan  1 00:00:00 2030 GMT</not-valid-after>
   </certificate>
  </certificates>
 </ssltest>
</document>`;

const NMAP = `<?xml version="1.0"?><!DOCTYPE nmaprun><?xml-stylesheet href="x"?>
<nmaprun scanner="nmap" start="1750000000">
 <host starttime="1750000000"><status state="up"/><address addr="192.0.2.10" addrtype="ipv4"/>
  <ports>
   <port protocol="tcp" portid="22"><state state="open"/></port>
   <port protocol="tcp" portid="443"><state state="open"/>
    <script id="ssl-cert"><table key="subject"><elem key="commonName">zz.example</elem></table><table key="issuer"><elem key="commonName">ZZ CA</elem></table>
     <table key="pubkey"><elem key="type">rsa</elem><elem key="bits">1024</elem></table><elem key="sig_algo">sha1WithRSAEncryption</elem>
     <table key="validity"><elem key="notAfter">2030-01-01T00:00:00</elem></table></script>
    <script id="ssl-enum-ciphers"><table key="TLSv1.2"><table key="ciphers"><table><elem key="name">TLS_RSA_WITH_3DES_EDE_CBC_SHA</elem><elem key="strength">C</elem></table></table></table></script>
   </port>
   <port protocol="tcp" portid="81"><state state="closed"/></port>
  </ports>
 </host>
 <host><status state="down"/><address addr="192.0.2.11" addrtype="ipv4"/></host>
</nmaprun>`;

const TESTSSL = [
  ['TLS1_2', 'offered'], ['TLS1_3', 'offered with final'], ['SSLv3', 'not offered'],
  ['cipherorder_TLSv1_2', 'ECDHE-RSA-AES128-GCM-SHA256 ECDHE-RSA-AES256-GCM-SHA384'],
  ['cert_commonName <cert#1>', 'zz-t.example'], ['cert_caIssuers', 'ZZ CA'], ['cert_keySize', 'EC 256 bits'],
].map(([id, finding]) => ({ id, ip: 'zz-t.example/192.0.2.20', port: '8443', severity: 'INFO', finding }));

const CBOM = { bomFormat: 'CycloneDX', specVersion: '1.6', metadata: { component: { name: 'ZZ Payments App' } }, components: [{ type: 'cryptographic-asset', name: 'RSA-2048' }] };

test('sslscan XML becomes the scanner result shape; the short certificate entry is kept', () => {
  const p = parseImport(SSLSCAN, 'zz.xml');
  assert.equal(p.format, 'sslscan');
  const [r] = p.records;
  assert.deepEqual([r.host, r.port], ['zz-web.example', 443]);
  assert.equal(r.result.certificates.length, 1);
  assert.equal(r.result.certificates[0].public_key_bits, 2048);
  assert.equal(r.result.crypto_summary.tls_version, 'TLS 1.0, TLS 1.2');
  assert.match(r.result.crypto_summary.weak_algorithms_detected, /TLS 1\.0/);
  assert.deepEqual(r.result.tls_ports, [443]);
});

test('Nmap XML: TLS detail from the scripts, other open ports kept, down hosts and closed ports left out', () => {
  const p = parseImport(NMAP, 'n.xml');
  assert.equal(p.records.length, 1);
  const [r] = p.records;
  assert.deepEqual([r.host, r.port], ['192.0.2.10', 443]);
  assert.deepEqual(r.result.discovered_open_ports, [22, 443]);
  assert.equal(r.result.ciphers[0].strength, 'medium');
  assert.equal(r.result.certificates[0].public_key_bits, 1024);
  assert.equal(r.observedAt, new Date(1750000000 * 1000).toISOString());
  const services = deriveServiceInstancesForAsset({ id: '192.0.2.10:443', host: '192.0.2.10', port: 443, latest_json: JSON.stringify(r.result) });
  assert.deepEqual(services.map((s) => s.port), [22, 443]);
});

test('testssl JSON, pretty JSON and CSV give the same entry', () => {
  const csv = ['"id","fqdn/ip","port","severity","finding"', ...TESTSSL.map((r) => [r.id, r.ip, r.port, r.severity, r.finding].map((v) => `"${v}"`).join(','))].join('\n');
  const pretty = JSON.stringify({ scanResult: [{ targetHost: 'zz-t.example', ip: '192.0.2.20', port: '8443', protocols: TESTSSL.map(({ id, finding }) => ({ id, finding })) }] });
  for (const [text, name] of [[JSON.stringify(TESTSSL), 't.json'], [pretty, 'p.json'], [csv, 't.csv']]) {
    const p = parseImport(text, name);
    assert.equal(p.format, 'testssl', name);
    const r = p.records[0];
    assert.deepEqual([r.host, r.port, r.result.ciphers.length, r.result.certificates[0].public_key_algorithm], ['zz-t.example', 8443, 2, 'EC'], name);
    assert.deepEqual(r.result.protocols.filter((x) => x.enabled).map((x) => x.version), ['1.2', '1.3'], name);
  }
});

test('CycloneDX CBOM becomes one entry carrying the document', () => {
  const p = parseImport(JSON.stringify(CBOM), 'app.cdx.json');
  assert.deepEqual([p.records[0].host, p.records[0].port, p.records[0].components], ['zz-payments-app', 0, 1]);
});

test('bad files are refused with a reason; private keys are never read', () => {
  for (const [text, re] of [['', /empty/], ['<a/>', /not an sslscan or Nmap/], ['{"a":1}', /not a testssl/], ['hello', /not recognised/], ['-----BEGIN RSA PRIVATE KEY-----\nzz', /private key/], ['{', /not valid JSON/]]) {
    assert.throws(() => parseImport(text, 'f'), (e) => e instanceof ImportError && re.test(e.message), text);
  }
  const doc = parseXml('<!DOCTYPE d [<!ENTITY x "boom">]><a v="&x;&amp;">&#65;</a>');
  const a = doc.children.find((c) => c.name === 'a');
  assert.deepEqual([a.attrs.v, a.text], ['&x;&', 'A'], 'custom entities are not expanded');
});

// A stand-in for the database: remembers every statement, holds only the assets table.
function fakeDb(assets = []) {
  const rows = new Map(assets.map((a) => [a.id, a]));
  const sql = [];
  return {
    sql, rows,
    async execute(q, params = []) {
      sql.push({ q, params });
      if (/^SELECT id, latest_scan_id/.test(q)) return [params.map((id) => rows.get(id)).filter(Boolean)];
      if (/^SELECT \* FROM assets WHERE id/.test(q)) return [rows.has(params[0]) ? [rows.get(params[0])] : []];
      if (/^INSERT INTO assets \(id, host/.test(q)) {
        const [id, host, port, first, last, scan, json] = params;
        rows.set(id, { id, host, port, first_observed: first, last_observed: last, latest_scan_id: scan, latest_json: json });
        return [{}];
      }
      return [/^SELECT/.test(q) ? [] : {}];
    },
  };
}
const opts = { actor: 'zz-admin', sync: syncEnterpriseCatalogAfterScan, toDate: (d) => d };

test('preview writes nothing', async () => {
  const db = fakeDb();
  const out = await previewImport(db, parseImport(SSLSCAN, 'zz.xml'));
  assert.equal(out.rows[0].exists, false);
  assert.ok(db.sql.every((s) => /^SELECT/.test(s.q)));
});

test('import saves a marked scan, the asset and its services', async () => {
  const db = fakeDb();
  const out = await saveImport(db, parseImport(SSLSCAN, 'zz.xml'), opts);
  assert.deepEqual(out, { imported: 1, skipped_existing: 0, skipped_older: 0 });
  const scan = db.sql.find((s) => /^INSERT INTO scans/.test(s.q));
  assert.equal(scan.params[3], 'import:sslscan');
  assert.match(scan.params[6], /Not scanned by Zeno/);
  assert.ok(db.sql.some((s) => /INSERT INTO service_instances/.test(s.q)));
  assert.ok(db.sql.some((s) => /INSERT INTO certificates_catalog/.test(s.q)));
});

test('an existing result is kept unless replacing is asked for, and a newer one is never replaced', async () => {
  const had = (date) => fakeDb([{ id: '192.0.2.10:443', host: '192.0.2.10', port: 443, latest_scan_id: 'zz-real', last_observed: date, latest_json: '{}' }]);
  let db = had('2020-01-01T00:00:00Z');
  assert.equal((await saveImport(db, parseImport(NMAP, 'n.xml'), opts)).skipped_existing, 1);
  assert.equal(db.rows.get('192.0.2.10:443').latest_scan_id, 'zz-real');
  assert.equal((await saveImport(db, parseImport(NMAP, 'n.xml'), { ...opts, replaceExisting: true })).imported, 1);
  db = had('2026-01-01T00:00:00Z');
  assert.equal((await saveImport(db, parseImport(NMAP, 'n.xml'), { ...opts, replaceExisting: true })).skipped_older, 1);
  assert.equal(db.rows.get('192.0.2.10:443').latest_scan_id, 'zz-real');
});
