// Regression tests for the Assessment Coverage dashboard (PAGE-003). Synthetic data only. Run: npm test
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { portPopulation, uniqueEndpoints } from '../src/utils/portPopulation.js';
import { coverageMath, reasonGroups, rescanError, rescanPayload, share } from '../src/utils/coverageView.js';

const svc = (endpoint, crypto_status, extra = {}) => {
  const [address, p] = endpoint.split(':');
  return { endpoint, address, port: Number(p), crypto_status, application_name: 'App A', ...extra };
};

const FIXTURE = [
  svc('192.0.2.10:443', 'confirmed_tls'),
  svc('192.0.2.10:22', 'confirmed_ssh'),
  svc('192.0.2.10:80', 'confirmed_plaintext'),
  svc('192.0.2.11:80', 'identified_service'),
  svc('192.0.2.11:445', 'unsupported_protocol'),
  svc('192.0.2.12:445', 'unsupported_protocol'),
  svc('192.0.2.12:8443', 'failed_handshake'),
];

test('coverage and distribution each use their own denominator', () => {
  const c = coverageMath(portPopulation(FIXTURE));
  assert.equal(c.all, 7, 'distribution: every open port');
  assert.equal(c.verified + c.plain + c.unchecked, c.all, 'distribution segments add up to all ports');
  assert.equal(c.eligible, 5, 'coverage: verified + could not check');
  assert.equal(c.verified + c.unchecked, c.eligible, 'coverage segments add up to the eligible ports');
  assert.equal(c.pct, 40);
});

test('no eligible ports gives no percentage, not 0%', () => {
  const c = coverageMath(portPopulation([svc('192.0.2.20:80', 'confirmed_plaintext')]));
  assert.equal(c.eligible, 0);
  assert.equal(c.pct, null);
  assert.equal(coverageMath(portPopulation([])).all, 0);
  assert.equal(share(3, 0), '0%');
  assert.equal(share(1, 4), '25%');
});

test('reasons are grouped with counts that add up to the list', () => {
  const pop = portPopulation(FIXTURE);
  const reasonOf = (s) => (s.crypto_status === 'unsupported_protocol' ? 'SMB does not use direct TLS' : 'TLS handshake failed');
  const g = reasonGroups(pop.unchecked, reasonOf);
  assert.deepEqual(g, [
    { reason: 'SMB does not use direct TLS', count: 2 },
    { reason: 'TLS handshake failed', count: 1 },
  ]);
  assert.equal(g.reduce((n, x) => n + x.count, 0), pop.unchecked.length);
});

test('re-scan of a shared port sends one real application, never the joined label', () => {
  const [merged] = uniqueEndpoints([
    svc('192.0.2.30:8080', 'confirmed_plaintext', { application_name: 'ERP App', environment: 'Staging' }),
    svc('192.0.2.30:8080', 'confirmed_plaintext', { application_name: 'Car-Server' }),
  ]);
  assert.equal(merged.application_name, 'ERP App, Car-Server', 'display text unchanged');
  assert.deepEqual(merged.applications, ['ERP App', 'Car-Server']);
  assert.deepEqual(rescanPayload(merged), { host: '192.0.2.30', port: 8080, application: 'ERP App', environment: 'Staging' });
});

test('re-scan payload skips "Unassigned" and leaves environment out when unknown', () => {
  const [m] = uniqueEndpoints([
    svc('192.0.2.31:443', 'failed_handshake', { application_name: 'Unassigned' }),
    svc('192.0.2.31:443', 'failed_handshake', { application_name: 'App B' }),
  ]);
  assert.deepEqual(rescanPayload(m), { host: '192.0.2.31', port: 443, application: 'App B' });
});

test('a refused re-scan says the role cannot scan', () => {
  assert.match(rescanError(new Error('Forbidden: role "auditor" lacks required server-side permission "write:scans".')), /role cannot start scans/);
  assert.equal(rescanError(new Error('Target host is required for reassessment.')), 'Target host is required for reassessment.');
});

test('Coverage page: one heading, two graphics, confirmation before a scan', () => {
  const src = fs.readFileSync(new URL('../src/pages/EnterpriseOverviewDashboards.jsx', import.meta.url), 'utf8');
  const cov = src.slice(src.indexOf('export function AssessmentCoverageDashboardView'));
  const header = cov.slice(cov.indexOf('<PageHeader'), cov.indexOf('subtitle={', cov.indexOf('<PageHeader')));
  assert.doesNotMatch(header, /\btitle=/);
  assert.equal((cov.match(/<SegmentBar/g) || []).length, 2);
  assert.match(cov, /total=\{cov\.eligible\}/);
  assert.match(cov, /total=\{cov\.all\}/);
  // The only call that starts a scan is behind the "Queue scan" confirmation.
  assert.equal((cov.match(/onClick=\{\(\) => rescan\(s\)\}/g) || []).length, 1);
  assert.match(cov, /Queue scan<\/button>/);
  assert.doesNotMatch(cov, /application: s\.application_name/);
});

test('RDP without TLS shows the scanner reason, not a generic handshake failure', async () => {
  const { buildSync } = await import('esbuild');
  const out = buildSync({
    entryPoints: [new URL('../src/pages/dashboardShared.jsx', import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1')],
    bundle: true, write: false, format: 'esm', platform: 'node', jsx: 'automatic', logLevel: 'silent',
  });
  const mod = await import(`data:text/javascript;base64,${Buffer.from(out.outputFiles[0].text).toString('base64')}`);
  const svc = (limitations) => ({ crypto_status: 'failed_handshake', limitations });
  assert.equal(
    mod.uncheckedReason(svc('RDP: the server does not allow TLS: only Standard RDP Security (RC4-based legacy encryption)')),
    'RDP: The server does not allow TLS: only Standard RDP Security (RC4-based legacy encryption)',
  );
  assert.equal(mod.uncheckedReason(svc('Could not open a connection to host')), 'Connection failed during the scan, scan again');
  assert.equal(mod.uncheckedReason(svc('handshake failure')), 'TLS handshake failed');
});
