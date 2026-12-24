// Regression tests for the port population shared by the Executive and Assessment Coverage
// dashboards (PAGE-001). Synthetic data only (TEST-NET 192.0.2.0/24). Run: npm test
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {
  portBucket,
  portPopulation,
  requestCoverageList,
  takeCoverageList,
  uniqueEndpoints,
} from '../src/utils/portPopulation.js';

const svc = (endpoint, crypto_status, extra = {}) => {
  const [address, p] = endpoint.split(':');
  return { endpoint, address, port: p === '*' ? 0 : Number(p), crypto_status, application_name: 'App A', ...extra };
};

const FIXTURE = [
  svc('192.0.2.10:443', 'confirmed_tls'),
  svc('192.0.2.10:22', 'confirmed_ssh'),
  svc('192.0.2.10:80', 'confirmed_plaintext'),
  svc('192.0.2.11:25', 'identified_service'),
  svc('192.0.2.11:3389', 'unsupported_protocol'),
  svc('192.0.2.11:8443', 'failed_handshake'),
  svc('192.0.2.12:9999', 'open_port_only'),
  // Host not scanned yet: a host placeholder, not an open port.
  svc('192.0.2.13:*', 'not_assessed'),
  // Same endpoint recorded again by another application: counted once.
  svc('192.0.2.10:443', 'confirmed_tls', { application_name: 'App B' }),
];

test('placeholder records (port 0) are hosts, not open ports', () => {
  const pop = portPopulation(FIXTURE);
  assert.equal(pop.ports.length, 7);
  assert.deepEqual(pop.placeholders.map((s) => s.endpoint), ['192.0.2.13:*']);
  assert.ok(!pop.unchecked.some((s) => s.port === 0), 'a host that was never scanned is not an unchecked port');
});

test('buckets split the ports with nothing lost or counted twice', () => {
  const pop = portPopulation(FIXTURE);
  assert.equal(pop.checked.length + pop.plain.length + pop.unchecked.length, pop.ports.length);
  assert.deepEqual(pop.checked.map((s) => s.endpoint).sort(), ['192.0.2.10:22', '192.0.2.10:443']);
  assert.deepEqual(pop.plain.map((s) => s.endpoint).sort(), ['192.0.2.10:80', '192.0.2.11:25']);
  assert.deepEqual(pop.unchecked.map((s) => s.endpoint).sort(), ['192.0.2.11:3389', '192.0.2.11:8443', '192.0.2.12:9999']);
  assert.equal(pop.tls.length, 1);
  assert.equal(pop.ssh.length, 1);
});

test('an unknown status counts as "could not check"', () => {
  assert.equal(portBucket(svc('192.0.2.20:1', 'something_new')), 'unchecked');
});

test('duplicate endpoint: counted once, TLS record kept, both applications named', () => {
  const eps = uniqueEndpoints([
    svc('192.0.2.30:443', 'failed_handshake', { application_name: 'App A' }),
    svc('192.0.2.30:443', 'confirmed_tls', { application_name: 'App B' }),
  ]);
  assert.equal(eps.length, 1);
  assert.equal(eps[0].crypto_status, 'confirmed_tls');
  assert.equal(eps[0].application_name, 'App A, App B');
});

test('empty, missing and unknown inputs give an empty population', () => {
  for (const input of [undefined, null, []]) {
    const pop = portPopulation(input);
    assert.equal(pop.ports.length, 0);
    assert.equal(pop.placeholders.length, 0);
  }
});

test('coverage list request is read once; other values are ignored', () => {
  requestCoverageList('plain');
  assert.equal(takeCoverageList(), 'plain');
  assert.equal(takeCoverageList(), null);
  requestCoverageList('everything');
  assert.equal(takeCoverageList(), null);
});

// Wiring: both dashboards must take their numbers from the same function, and the Executive
// Dashboard must not add a second <h1> (the app's top bar already has one).
const read = (p) => fs.readFileSync(new URL(p, import.meta.url), 'utf8');

test('Executive and Coverage dashboards use the shared port population', () => {
  const exec = read('../src/pages/ExecutiveDashboardNewView.jsx');
  const cov = read('../src/pages/EnterpriseOverviewDashboards.jsx');
  assert.match(exec, /portPopulation\(enterpriseData\?\.services\)/);
  assert.match(cov, /portPopulation\(services\)/);
  // Page totals must not be recomputed locally (the per-host table may still list a host's own ports).
  assert.doesNotMatch(cov, /STATUS_BUCKET\(s\) === 'unchecked' && s\.port/, 'coverage must not keep its own unchecked filter');
  assert.doesNotMatch(cov, /endpoints\.filter\(\(s\) => s\.port !== 0\)/, 'coverage must not keep its own open-port filter');
});

test('Executive Dashboard renders no page title of its own', () => {
  const exec = read('../src/pages/ExecutiveDashboardNewView.jsx');
  const start = exec.indexOf('<PageHeader');
  const props = exec.slice(start, exec.indexOf('subtitle={', start));
  assert.ok(start >= 0, 'PageHeader is used');
  assert.doesNotMatch(props, /\btitle=/, 'no title prop before subtitle');
  assert.doesNotMatch(exec.slice(start, exec.indexOf('</PageHeader>')), /\s title=/);
  assert.doesNotMatch(exec, /<h1/);
});
