// Prompt 14: PQC Readiness as a concise summary with implementation status. Synthetic data only (TEST-NET).
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { buildSync } from 'esbuild';
import { IMPLEMENTATION_STATUSES, implementationStatus, readinessSummary, serviceStatus, appStateInfo } from '../src/utils/pqcReadinessView.js';

const svc = (n, port, crypto_status, pqc_status = 'unknown', proto = 'https') => ({ id: `zz-svc-${n}`, endpoint: `192.0.2.${n}:${port}`, crypto_status, pqc_status, detected_protocol: proto });
const item = (n, port, extra) => ({ endpoint: `192.0.2.${n}:${port}`, verification_status: 'verified_handshake_extension', ...extra });
const hybridGroup = (n, fallback = 'Classical ECDHE/X25519 fallback also enabled') => item(n, 443, { claim_type: 'advertised_group', family_bucket: 'Hybrids', fallback_behavior: fallback });
const pureGroup = (n, fallback) => item(n, 443, { claim_type: 'advertised_group', family_bucket: 'ML-KEM', hybrid_combination: 'None (Pure PQC)', fallback_behavior: fallback });
const pqcCert = (n) => item(n, 443, { claim_type: 'present_in_certificate', family_bucket: 'ML-DSA', verification_status: 'verified_certificate' });

const data = {
  methodology: { config: { minimum_evidence_gates: { min_assessed_assets: 1, min_discovery_coverage_pct: 50, require_pqc_probe_for_readiness_score: true } } },
  kpis: { assessed_assets: { value: 7 }, effective_crypto_coverage_pct: { value: 62 }, p1_migration_items: { value: 3 } },
  assets: Array.from({ length: 9 }, (_, i) => ({ id: `zz-a${i}` })),
  readiness: { overall_suppressed: true, suppression_reasons: ['ZZ reason.'], dimensions: [], application_comparison: [], evidence_completeness_pct: 55, pqc_probe_completion_pct: 40 },
  pqc_discovery: {
    funnel: { requested: 5, attempted: 4, completed: 2, unsupported: 1, unknown: 1 },
    items: [
      hybridGroup(1),
      pureGroup(2, 'PQC/Hybrid only'), pqcCert(2),
      pureGroup(3, 'PQC/Hybrid only'), pqcCert(3),
      item(4, 22, { claim_type: 'advertised_kex', family_bucket: 'Hybrids', verification_status: 'verified_kexinit', fallback_behavior: 'Classical key exchange also offered' }),
      item(5, 443, { claim_type: 'advertised_group', family_bucket: 'Hybrids', verification_status: 'unknown' }), // unverified: does not count
      item(6, 443, { claim_type: 'unknown_not_enumerated', family_bucket: 'Unknown', verification_status: 'unknown' }),
      pqcCert(9),
    ],
  },
  crypto_register: { implementations: [
    { endpoint: '192.0.2.3:443', quantum_classification: 'Shor-Vulnerable' },
    { endpoint: '192.0.2.1:443', quantum_classification: 'Classically Broken' },
    { endpoint: '192.0.2.5:443', quantum_classification: 'Shor-Vulnerable' },
  ] },
  services: [
    svc(1, 443, 'confirmed_tls', 'hybrid_advertised_or_negotiated'),
    svc(2, 443, 'confirmed_tls', 'pure_pqc'),
    svc(3, 443, 'confirmed_tls', 'pure_pqc'),
    svc(4, 22, 'confirmed_ssh', 'hybrid_advertised_or_negotiated', 'ssh'),
    svc(5, 443, 'confirmed_tls', 'classical_only_observed'),
    svc(6, 443, 'confirmed_tls', 'unknown'),
    svc(7, 8443, 'failed_handshake'),
    svc(8, 80, 'confirmed_plaintext'),
    svc(9, 443, 'confirmed_tls', 'classical_only_observed'),
  ],
};

test('14: five distinct statuses, one per crypto-capable service, adding up to the total', () => {
  assert.deepEqual(IMPLEMENTATION_STATUSES.map((s) => s.id), ['verified_safe', 'hybrid', 'capability', 'conventional', 'unknown']);
  const st = implementationStatus(data);
  assert.equal(st.total, 8, 'plaintext service left out');
  assert.deepEqual(Object.fromEntries(st.counts.map((c) => [c.id, c.count])), { verified_safe: 1, hybrid: 2, capability: 2, conventional: 1, unknown: 2 });
  assert.equal(st.counts.reduce((n, c) => n + c.count, 0), st.total);
  const by = Object.fromEntries(st.rows.map((r) => [r.endpoint, r]));
  assert.equal(by['192.0.2.2:443'].status, 'verified_safe');
  assert.match(by['192.0.2.1:443'].reason, /classical fallback enabled, classical certificate key/);
  assert.match(by['192.0.2.6:443'].reason, /not listed/);
  assert.equal(by['192.0.2.7:8443'].status, 'unknown');
});

test('14: algorithm support alone is never counted as quantum-safe', () => {
  // Same PQC-only key exchange and PQC certificate as the verified service, but a Shor-vulnerable implementation remains.
  assert.equal(serviceStatus(data.services[2], [pureGroup(3, 'PQC/Hybrid only'), pqcCert(3)], [{ quantum_classification: 'Shor-Vulnerable' }]).status, 'capability');
  // PQC key exchange without a PQC certificate key is not verified either.
  assert.notEqual(serviceStatus(data.services[1], [pureGroup(2, 'PQC/Hybrid only')], []).status, 'verified_safe');
  // A PQC certificate key alone is capability; an unverified hybrid claim counts for nothing.
  assert.equal(serviceStatus(data.services[8], [pqcCert(9)], []).status, 'capability');
  assert.equal(serviceStatus(data.services[4], [data.pqc_discovery.items[6]], []).status, 'conventional');
  for (const id of ['hybrid', 'capability']) assert.match(IMPLEMENTATION_STATUSES.find((s) => s.id === id).meaning, /not (counted as quantum-safe|show quantum safety)/i);
  assert.doesNotMatch(appStateInfo('Verified Hybrid/PQC').meaning, /every observed implementation is safe/);
  assert.match(appStateInfo('Verified Hybrid/PQC').meaning, /Not proof of quantum safety/);
});

test('14: summary answers posture, coverage, deficiencies and evidence confidence from the data', () => {
  const s = readinessSummary(data);
  assert.deepEqual(s.posture, { eligible: false, score: null, safe: 1, hybrid: 2, capability: 2, conventional: 1, unknown: 2, services: 8 });
  assert.deepEqual(s.coverage, { assessed: 7, assets: 9, crypto: 62 });
  assert.deepEqual(s.deficiencies, { broken: 1, shor: 2, grover: 0, p1: 3 });
  assert.equal(s.confidence.level, 'Partial');
  assert.equal(s.confidence.met, 3);
  assert.equal(s.confidence.gates, 4);
  const empty = readinessSummary({});
  assert.equal(empty.posture.services, 0);
  assert.equal(empty.confidence.level, 'Insufficient', 'no gate can be shown as met');
  assert.equal(empty.confidence.unchecked, 3);
});

test('14: page shows the concise summary and moves the score calculation into a drill-down', async () => {
  const dir = new URL('../src/pages/', import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1');
  const out = buildSync({
    stdin: {
      contents: `import React from 'react'; import { renderToStaticMarkup } from 'react-dom/server'; import Page from './QuantumReadinessPage.jsx';
        export const render = (p) => renderToStaticMarkup(React.createElement(Page, p));`,
      resolveDir: dir, loader: 'jsx',
    },
    bundle: true, write: false, format: 'esm', platform: 'node', jsx: 'automatic', logLevel: 'silent',
    loader: { '.css': 'empty' }, define: { 'import.meta.env': '{}' },
    banner: { js: `import { createRequire as __cr } from 'node:module'; const require = __cr(${JSON.stringify(`${dir}x.js`)});` },
  });
  const { render } = await import(`data:text/javascript;base64,${Buffer.from(out.outputFiles[0].text).toString('base64')}`);
  const html = render({ enterpriseData: data });
  for (const h of ['Compatibility posture', 'Assessment coverage', 'Significant deficiencies', 'Evidence confidence']) assert.match(html, new RegExp(`<h3 class="pqx-h3">${h}</h3>`));
  assert.match(html, /Verified quantum-safe on 1 of 8 crypto-capable services; hybrid on 2\./);
  assert.match(html, /7<small> of 9 assets assessed<\/small>/);
  assert.match(html, /3<small> implementations to replace<\/small>/);
  assert.match(html, /1 classically broken, 2 quantum-vulnerable \(Shor\); 3 P1 immediate\./);
  assert.match(html, /3 of 4 score gates met; evidence completeness 55%; PQC checks 40% complete\./);
  assert.match(html, /Support for a post-quantum algorithm is not quantum safety/);
  const drill = html.match(/<details class="pqx-drill"><summary>How the score is calculated<\/summary>[\s\S]*?<\/details>/)?.[0] || '';
  assert.match(drill, /Score eligibility/);
  assert.match(drill, /Server reasons: ZZ reason\./);
  assert.match(drill, /PQC capability checks/);
  assert.match(html, /<summary>Status of each service \(8\)<\/summary>/);
  assert.doesNotMatch(html, /192\.0\.2\.8:80/, 'plaintext service not listed');
  const page = readFileSync(new URL('../src/pages/QuantumReadinessPage.jsx', import.meta.url), 'utf8');
  assert.match(page, /go\('compatibility'\)/, 'criteria results link to the compatibility assessment');
  assert.doesNotMatch(page, /apiFetch|method: '/, 'the page reads only the data it is given');
});
