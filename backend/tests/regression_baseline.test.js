// Baseline regression tests (23-Dec-2026 checkpoint). No database or network: they pin input
// validation, login handling and the frontend <-> backend route contract, so a later change
// cannot silently break them. Synthetic values only (TEST-NET 192.0.2.0/24, zz-* names).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  LOGIN_PARAM_KEYS,
  MAX_LOGIN_TARGETS,
  cleanLoginName,
  ipInCidr,
  loginParamsFrom,
} from '../src/services/loginScans.js';
import {
  buildRescanPayload,
  cleanProbePorts,
  cleanRunGroup,
  cleanTypeParams,
  isValidIpv4Cidr,
  parseTarget,
} from '../src/services/scanQueue.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..', '..');

const ENC = { v: 1, key_id: 'a1b2c3d4e5f60718', ek: 'QUJD', iv: 'QUJD', ct: 'QUJDRA==', mac: 'QUJD' };

// ------------------------------------------------------------------ targets
test('parseTarget: host, host:port, URL, IPv6 and subnet', () => {
  assert.deepEqual(parseTarget('192.0.2.10'), { host: '192.0.2.10', port: 0 });
  assert.deepEqual(parseTarget('192.0.2.10:8443'), { host: '192.0.2.10', port: 8443 });
  assert.deepEqual(parseTarget('https://zz-baseline.test:9443/path'), { host: 'zz-baseline.test', port: 9443 });
  assert.deepEqual(parseTarget('[2001:db8::1]:443'), { host: '2001:db8::1', port: 443 });
  assert.deepEqual(parseTarget('192.0.2.0/24'), { host: '192.0.2.0/24', port: 0 });
  assert.deepEqual(parseTarget('zz-baseline.test.'), { host: 'zz-baseline.test', port: 0 });
});

test('parseTarget: rejects bad input', () => {
  assert.throws(() => parseTarget(''), /hostname or IP/);
  assert.throws(() => parseTarget('ftp://192.0.2.10'), /Only http/);
  assert.throws(() => parseTarget('192.0.2.10', 70000), /valid port/);
  assert.throws(() => parseTarget('bad host!'), /valid hostname/);
  assert.throws(() => parseTarget('[2001:db8::1'), /brackets/);
});

test('subnets: /24 is the largest accepted size', () => {
  assert.equal(isValidIpv4Cidr('192.0.2.0/24'), true);
  assert.equal(isValidIpv4Cidr('192.0.2.128/30'), true);
  assert.throws(() => isValidIpv4Cidr('192.0.0.0/16'), /maximum supported CIDR size is \/24/);
  assert.equal(isValidIpv4Cidr('300.0.2.0/24'), false);
  assert.equal(isValidIpv4Cidr('not-a-cidr'), false);
});

test('probe ports: numbers 1-65535, no duplicates, at most 40', () => {
  assert.deepEqual(cleanProbePorts('443, 8443;443 0 70000 abc'), [443, 8443]);
  assert.equal(cleanProbePorts(Array.from({ length: 60 }, (_, i) => i + 1)).length, 40);
});

// ------------------------------------------------------------------ login handling
test('type params keep only the encrypted login, never a clear-text secret', () => {
  const out = cleanTypeParams({ ssh_login_enc: ENC, ssh_login_user: 'zz-ro', password: 'zz-secret', ssh_password: 'zz-secret', private_key: 'zz' });
  assert.deepEqual(Object.keys(out).sort(), ['ssh_login_enc', 'ssh_login_user']);
  assert.equal(JSON.stringify(out).includes('zz-secret'), false);
  // A malformed blob is dropped together with its user name.
  assert.deepEqual(cleanTypeParams({ ssh_login_enc: { ...ENC, key_id: 'nothex' }, ssh_login_user: 'zz-ro' }), {});
});

test('type params: device OS from the allow-list only', () => {
  assert.equal(cleanTypeParams({ device_os: 'FortiGate (FortiOS)' }).device_os, 'FortiGate (FortiOS)');
  assert.equal(cleanTypeParams({ device_os: 'rm -rf /' }).device_os, undefined);
});

test('loginParamsFrom: Windows adds host_os, device keeps device_os, Linux keeps neither', () => {
  assert.deepEqual(loginParamsFrom({ login: { ssh_credential: 'zz-linux-ro' }, system: 'linux', deviceOs: 'Cisco ASA' }), { ssh_credential: 'zz-linux-ro' });
  assert.equal(loginParamsFrom({ login: { ssh_credential: 'zz-win' }, system: 'windows' }).host_os, 'windows');
  assert.equal(loginParamsFrom({ login: { ssh_credential: 'zz-fw' }, system: 'device', deviceOs: 'Cisco ASA' }).device_os, 'Cisco ASA');
  const p = loginParamsFrom({ login: { ssh_credential: 'zz', jwks_url: 'https://192.0.2.1/jwks' }, system: 'linux' });
  assert.ok(Object.keys(p).every((k) => LOGIN_PARAM_KEYS.includes(k)));
});

test('saved login names', () => {
  assert.equal(cleanLoginName(' linux-readonly '), 'linux-readonly');
  for (const bad of ['x', 'has space', 'a'.repeat(65), 'semi;colon', '']) {
    assert.throws(() => cleanLoginName(bad), (e) => e.status === 400);
  }
});

test('ipInCidr decides which hosts belong to a scanned subnet', () => {
  assert.equal(ipInCidr('192.0.2.7', '192.0.2.0/29'), true);
  assert.equal(ipInCidr('192.0.2.8', '192.0.2.0/29'), false);
  assert.equal(ipInCidr('198.51.100.5', '192.0.2.0/24'), false);
  assert.equal(ipInCidr('192.0.2.7', '192.0.2.7/32'), true);
  assert.equal(ipInCidr('not-an-ip', '192.0.2.0/24'), false);
  assert.equal(MAX_LOGIN_TARGETS, 200);
});

// ------------------------------------------------------------------ rescans and run groups
test('rescan payload keeps the original target and points back to it', () => {
  const orig = { id: 'zztest-orig', host: '192.0.2.10', port: 443 };
  const req = { host: '192.0.2.10', port: 443, asset_metadata: { application_name: 'ZZApp', asset_type: 'Server' }, assigned_scanner_id: 'zz-scanner', type_params: { dns_zone: 'zz.test' } };
  const p = buildRescanPayload(orig, req, { port: 8443 });
  assert.equal(p.rescan_of, 'zztest-orig');
  assert.equal(p.application_name, 'ZZApp');
  assert.equal(p.assigned_scanner_id, 'zz-scanner');
  assert.equal(p.port, 8443);
  assert.equal(p.authorized, true);
});

test('run groups are trimmed and need an id', () => {
  assert.equal(cleanRunGroup(null), null);
  assert.equal(cleanRunGroup({ kind: 'scope' }), null);
  const g = cleanRunGroup({ id: 'RG-zz', label: 'x'.repeat(500) });
  assert.equal(g.kind, 'scope');
  assert.equal(g.label.length, 160);
});

// ------------------------------------------------------------------ frontend <-> backend contract
function backendRoutes() {
  const dir = path.join(ROOT, 'backend', 'src', 'routes');
  const routes = [];
  for (const f of fs.readdirSync(dir).filter((x) => x.endsWith('.js'))) {
    const code = fs.readFileSync(path.join(dir, f), 'utf8');
    for (const m of code.matchAll(/router\.(?:get|post|put|patch|delete)\(\s*(\[[^\]]*\]|'[^']+'|"[^"]+")/g)) {
      for (const p of m[1].matchAll(/['"]([^'"]+)['"]/g)) routes.push(p[1]);
    }
  }
  return routes.map((r) => new RegExp(`^${r.replace(/:[A-Za-z_]+/g, '[^/]+')}$`));
}

function frontendApiPaths() {
  const out = new Set();
  const walk = (d) => {
    for (const e of fs.readdirSync(d, { withFileTypes: true })) {
      const full = path.join(d, e.name);
      if (e.isDirectory()) walk(full);
      else if (/\.(jsx?|tsx?)$/.test(e.name)) {
        const code = fs.readFileSync(full, 'utf8');
        for (const m of code.matchAll(/[`'"]\/api(\/[^`'"\s?]*)/g)) {
          // ${id} in a path segment becomes X; anything after a ${...} that is not a whole segment
          // (a query string built in a template) is cut off.
          const p = m[1].replace(/\$\{[^}]*\}(?=\/|$)/g, 'X').split('${')[0].replace(/\/$/, '');
          if (p) out.add(p);
        }
      }
    }
  };
  walk(path.join(ROOT, 'frontend', 'src'));
  return [...out].filter((p) => p.length > 1);
}

test('every /api path the frontend calls has a backend route', () => {
  const routes = backendRoutes();
  const paths = frontendApiPaths();
  assert.ok(paths.length >= 30, `expected the frontend API calls, found ${paths.length}`);
  const missing = paths.filter((p) => !routes.some((re) => re.test(p)));
  assert.deepEqual(missing, [], `frontend calls without a backend route: ${missing.join(', ')}`);
});

// ------------------------------------------------------------------ changes approved on 23-Dec-2026
test('Scan History has no "Scan again" or "Schedule" button, and Inspect opens a page', () => {
  const page = fs.readFileSync(path.join(ROOT, 'frontend', 'src', 'pages', 'ScanHistoryPage.jsx'), 'utf8');
  assert.equal(/>\s*\{?[^<]*'Scan again'/.test(page) || page.includes("'Scan again'"), false);
  assert.equal(/>Schedule</.test(page), false);
  const app = fs.readFileSync(path.join(ROOT, 'frontend', 'src', 'App.jsx'), 'utf8');
  assert.match(app, /goTo\(`\/history\/scan\//);
});
