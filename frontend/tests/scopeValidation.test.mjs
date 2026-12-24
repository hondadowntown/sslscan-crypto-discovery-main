// Regression tests for Engagement & Scope (PAGE-004). Synthetic values only (192.0.2.x, 198.51.100.x). Run: npm test
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { checkExclusions, checkPorts, checkTarget, reviewScope } from '../src/utils/scopeValidation.js';
import { buildImport, parseCsv } from '../src/utils/scopeImport.js';

const host = (ip_address, extra = {}) => ({ ip_address, asset_name: '', asset_type: 'Auto-detect', service_ports: '', ...extra });
const zone = (extra = {}) => ({ hosting_platform: 'On-premises', location: '', discovery_method: 'individual', subnet_cidr: '', subnet_exclude: '', assets: [host('')], ...extra });
const form = (name = 'ZZ Fixture') => ({ application_name: name, environment: 'UAT', deployment_model: 'On-premises' });

test('targets: what the server accepts, plus the 0-255 check', () => {
  for (const t of ['192.0.2.10', 'app.example.test', 'https://app.example.test:8443/', '[2001:db8::1]:443', '192.0.2.10:443', '192.0.2.0/24', '192.0.2.8/29']) {
    assert.equal(checkTarget(t).ok, true, t);
  }
  assert.equal(checkTarget('192.0.2.0/24').kind, 'subnet');
  assert.equal(checkTarget('192.0.2.0/24').size, 256);
  assert.equal(checkTarget('https://app.example.test:8443').port, 8443);
  for (const [t, why] of [['', /Enter/], ['bad host', /spaces/], ['198.51.100.0/16', /too large/], ['192.0.2.0/33', /prefix/],
    ['300.1.1.1', /0–255/], ['ftp://x.example', /http/], ['-x.example', /host name/], ['192.0.2.1:70000', /port/]]) {
    const r = checkTarget(t);
    assert.equal(r.ok, false, t);
    assert.match(r.error, why, t);
  }
});

test('ports and "do not scan" entries list exactly what is wrong', () => {
  assert.deepEqual(checkPorts('443, 8443 443').ports, [443, 8443]);
  assert.deepEqual(checkPorts('443, 99999, abc, 0').invalid, ['99999', 'abc', '0']);
  assert.equal(checkPorts('').error, '');
  assert.deepEqual(checkExclusions('192.0.2.1, 192.0.2.8/29').list, ['192.0.2.1', '192.0.2.8/29']);
  assert.deepEqual(checkExclusions('10.0.0.0/8 192.0.2.300 x').invalid, ['10.0.0.0/8', '192.0.2.300', 'x']);
});

test('review lists exactly the targets the save handler sends', () => {
  const r = reviewScope(form(), [zone({
    discovery_method: 'both', subnet_cidr: '192.0.2.0/24\n198.51.100.0/28', subnet_exclude: '192.0.2.1',
    assets: [host('192.0.2.10', { service_ports: '443, 8443' }), host('app.example.test')],
  })]);
  assert.equal(r.ready, true);
  assert.equal(r.count, 4);
  assert.deepEqual(r.targets.map((t) => [t.target, t.kind]), [['192.0.2.10', 'ipv4'], ['app.example.test', 'host'], ['192.0.2.0/24', 'subnet'], ['198.51.100.0/28', 'subnet']]);
  assert.deepEqual(r.targets[0].ports, [443, 8443]);
  assert.equal(r.targets[2].exclusions, 1);
  assert.deepEqual(r.overlaps, [{ target: '192.0.2.10', subnet: '192.0.2.0/24', zone: 1, subnetZone: 1 }]);
});

test('required fields are marked required; wrong values are not', () => {
  const r = reviewScope(form(''), [zone(), zone({ discovery_method: 'subnet' })]);
  assert.equal(r.ready, false);
  assert.equal(r.count, 0);
  assert.deepEqual(r.problems.map((p) => [p.fieldId, p.required]), [['esx-app-name', true], ['esx-z0-h0-target', true], ['esx-z1-cidr', true]]);
  const bad = reviewScope(form(), [zone({ assets: [host('bad host', { service_ports: '99999' })] })]);
  assert.deepEqual(bad.problems.map((p) => [p.fieldId, p.required]), [['esx-z0-h0-target', false], ['esx-z0-h0-ports', false]]);
  assert.equal(bad.targets[0].kind, 'invalid');
});

test('duplicates are reported with their zones; a subnet typed as a host is refused', () => {
  const r = reviewScope(form(), [zone({ assets: [host('192.0.2.10'), host('192.0.2.10')] }), zone({ assets: [host('192.0.2.10'), host('192.0.2.0/24')] })]);
  assert.deepEqual(r.duplicates, [{ target: '192.0.2.10', count: 3, zones: [1, 2] }]);
  assert.match(r.problems.find((p) => p.fieldId === 'esx-z1-h1-target').message, /is a subnet/);
  // Same host on two ports is two different targets, not a duplicate.
  assert.equal(reviewScope(form(), [zone({ assets: [host('192.0.2.10:443'), host('192.0.2.10:8443')] })]).duplicates.length, 0);
});

test('import uses the same rules and keeps duplicates out of the problem list', () => {
  const csv = 'application_name,target,ports\nZZ Imp,192.0.2.21,443\nZZ Imp,192.0.2.21,443\nZZ Imp,198.51.100.0/16,\nZZ Imp,192.0.2.22,"443, 99999"\nZZ Imp,bad host,\nZZ Imp,192.0.2.0/24,\n';
  const out = buildImport(parseCsv(csv));
  assert.deepEqual(out.scopes[0].targets.map((t) => [t.target, t.isSubnet, t.ports]), [['192.0.2.21', false, [443]], ['192.0.2.22', false, [443]], ['192.0.2.0/24', true, []]]);
  assert.deepEqual(out.duplicates, [{ row: 3, target: '192.0.2.21', application_name: 'ZZ Imp', first: 2 }]);
  assert.equal(out.errors.length, 3);
  assert.match(out.errors.join(' '), /Row 4: 198\.51\.100\.0\/16 is too large/);
  assert.match(out.errors.join(' '), /Row 5: Not a port \(1–65535\): 99999/);
  assert.match(out.errors.join(' '), /Row 6: Remove the spaces/);
});

// Same answers as the server, so the form never sends what the server would refuse (or crash on).
const backend = new URL('../../backend/src/services/scanQueue.js', import.meta.url);
test('parity with the server rules', { skip: !fs.existsSync(backend) && 'backend not in this checkout' }, async () => {
  const { parseTarget, isValidIpv4Cidr, cleanExclusions } = await import(backend.href);
  const server = (t) => {
    try {
      if (t.includes('/') && !t.includes('://')) return isValidIpv4Cidr(t);
      parseTarget(t, 0);
      return true;
    } catch { return false; }
  };
  for (const t of ['192.0.2.10', 'app.example.test', 'https://app.example.test:8443', '[2001:db8::1]:443', '192.0.2.0/24', '192.0.2.8/29',
    'bad host', '198.51.100.0/16', '192.0.2.0/33', 'ftp://x.example', '-x.example', '192.0.2.1:70000', 'x/y']) {
    assert.equal(checkTarget(t).ok, server(t), t);
  }
  // The one deliberate difference: the server takes 300.1.1.1 as a host name; the form refuses it.
  assert.equal(server('300.1.1.1'), true);
  assert.equal(checkTarget('300.1.1.1').ok, false);
  for (const e of ['192.0.2.1', '192.0.2.8/29', '10.0.0.0/16', '10.0.0.0/8', '192.0.2.300', 'x']) {
    let ok = true;
    try { cleanExclusions(e); } catch { ok = false; }
    assert.equal(checkExclusions(e).invalid.length === 0, ok, e);
  }
});

test('Engagement & Scope page: checks before save, review card, help folded', () => {
  const src = fs.readFileSync(new URL('../src/pages/NewScanPage.jsx', import.meta.url), 'utf8');
  assert.match(src, /<form onSubmit=\{onSubmit\}/);
  assert.match(src, /if \(!ready\) \{\s*e\.preventDefault\(\);/);
  assert.match(src, /aria-disabled=\{ready \? undefined : true\} aria-describedby="esx-save-reason"/);
  assert.doesNotMatch(src, /disabled=\{!ready\}/, 'a blocked save stays focusable and explains why');
  assert.match(src, /<details className="esx-details">\s*<summary>What the scan checks<\/summary>/);
  for (const id of ['esx-app-name', 'esx-z${scopeIdx}-cidr', 'esx-z${scopeIdx}-excl', 'esx-z${scopeIdx}-h${assetIdx}-target', 'esx-z${scopeIdx}-h${assetIdx}-ports']) {
    assert.ok(src.includes(`fieldProps(\`${id}\`)`) || src.includes(`fieldProps('${id}')`), id);
  }
});
