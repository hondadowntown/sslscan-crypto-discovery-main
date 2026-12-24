// Regression tests for the Quantum Readiness dashboard (PAGE-002). Synthetic data only. Run: npm test
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {
  appCounts,
  appState,
  belongsToApp,
  hndlCoverage,
  isPqcCertificate,
  kexStatus,
  loadView,
  saveView,
  scoredDimensionCount,
  sortDimensions,
} from '../src/utils/readinessView.js';

test('key-exchange status comes only from what the scanner reported', () => {
  assert.equal(kexStatus({ pqc_status: 'hybrid_advertised_or_negotiated' }), 'pqc');
  assert.equal(kexStatus({ pqc_status: 'pure_pqc' }), 'pqc');
  assert.equal(kexStatus({ pqc_status: 'classical_only_observed' }), 'classical');
  assert.equal(kexStatus({ pqc_status: 'unknown' }), 'unknown');
  assert.equal(kexStatus({}), 'unknown');
});

test('unknown data lifetime is "not scored", never zero hosts at risk', () => {
  const none = hndlCoverage([{ confidentiality_years: null }, { confidentiality_years: null }], 0);
  assert.equal(none.state, 'unknown');
  assert.equal(none.withLifetime, 0);

  const partial = hndlCoverage([{ confidentiality_years: 10, hndl_exposed: true }, { confidentiality_years: null }], 1);
  assert.deepEqual(partial, { state: 'partial', total: 2, withLifetime: 1, exposed: 1 });

  const all = hndlCoverage([{ confidentiality_years: 3 }, { confidentiality_years: 0 }], 0);
  assert.equal(all.state, 'scored', 'a lifetime of 0 years is set, not missing');
  assert.equal(hndlCoverage([], 0).state, 'none');
  assert.equal(hndlCoverage(undefined, undefined).state, 'none');
});

test('a service shared by two applications counts for both', () => {
  const svc = { application_name: 'ERP App, Car-Server' };
  assert.ok(belongsToApp(svc, 'ERP App'));
  assert.ok(belongsToApp(svc, 'Car-Server'));
  assert.ok(!belongsToApp(svc, 'ERP'));
});

test('application counts and state use the same rows the table shows', () => {
  const rows = [
    { svc: { application_name: 'A' }, status: 'pqc' },
    { svc: { application_name: 'A, B' }, status: 'classical' },
    { svc: { application_name: 'B' }, status: 'unknown' },
  ];
  assert.deepEqual(appCounts(rows, 'A'), { encrypted: 2, pqc: 1, unknown: 0 });
  assert.deepEqual(appCounts(rows, 'B'), { encrypted: 2, pqc: 0, unknown: 1 });
  assert.equal(appState({ encrypted: 2, pqc: 2, unknown: 0 })[1], 'PQC key exchange on all');
  assert.equal(appState({ encrypted: 2, pqc: 1, unknown: 0 })[1], 'PQC key exchange on 1 of 2');
  assert.equal(appState({ encrypted: 2, pqc: 0, unknown: 0 })[1], 'Classical only');
  assert.equal(appState({ encrypted: 1, pqc: 0, unknown: 1 })[1], 'Not reported');
  assert.equal(appState({ encrypted: 0, pqc: 0, unknown: 0 })[1], 'No encrypted services');
});

test('areas are listed lowest score first, unscored last', () => {
  const dims = [
    { id: 'a', score: 80 },
    { id: 'b', score: null, suppressed: true },
    { id: 'c', score: 4 },
    { id: 'd', score: 0 },
  ];
  assert.deepEqual(sortDimensions(dims).map((d) => d.id), ['d', 'c', 'a', 'b']);
  assert.equal(scoredDimensionCount(dims), 3);
  assert.deepEqual(sortDimensions(undefined), []);
});

test('post-quantum certificate keys are recognised', () => {
  assert.ok(isPqcCertificate({ pk_algorithm: 'ML-DSA-65' }));
  assert.ok(isPqcCertificate({ pk_algorithm: 'RSA', signature_algorithm: 'SLH-DSA-SHA2-128s' }));
  assert.ok(!isPqcCertificate({ pk_algorithm: 'RSA', signature_algorithm: 'sha256WithRSAEncryption' }));
});

test('filter and application choice persist; bad stored values fall back', () => {
  const store = new Map();
  const storage = { getItem: (k) => store.get(k) ?? null, setItem: (k, v) => store.set(k, v) };
  assert.deepEqual(loadView(storage), { filter: 'all', app: null });
  saveView(storage, { filter: 'pqc', app: 'ERP App' });
  assert.deepEqual(loadView(storage), { filter: 'pqc', app: 'ERP App' });
  store.set('zeno_qr_view', '{"filter":"drop table"}');
  assert.deepEqual(loadView(storage), { filter: 'all', app: null });
  store.set('zeno_qr_view', 'not json');
  assert.deepEqual(loadView(storage), { filter: 'all', app: null });
  assert.deepEqual(loadView(null), { filter: 'all', app: null });
});

test('Quantum Readiness page: one heading, shared population, no zero fallback for HNDL', () => {
  const src = fs.readFileSync(new URL('../src/pages/EnterpriseOverviewDashboards.jsx', import.meta.url), 'utf8');
  const qr = src.slice(src.indexOf('export function QuantumReadinessDashboardView'), src.indexOf('/* Assessment Coverage'));
  assert.match(qr, /portPopulation\(enterpriseData\?\.services\)/);
  assert.doesNotMatch(qr, /hndl_exposed_assets\?\.value \?\? 0/);
  const header = qr.slice(qr.indexOf('<PageHeader'), qr.indexOf('subtitle={', qr.indexOf('<PageHeader')));
  assert.doesNotMatch(header, /\btitle=/);
});
