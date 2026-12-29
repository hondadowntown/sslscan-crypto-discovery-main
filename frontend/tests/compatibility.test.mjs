// Prompt 13: compatibility assessment against versioned criteria. Synthetic data only (TEST-NET).
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { buildSync } from 'esbuild';
import { OUTCOMES, assess, assessmentSummary, criteriaFrom, evidenceDomain, outcomeFor, outsideCatalogue, overallOutcome } from '../src/utils/compatibilityView.js';
import { buildHosts } from '../src/utils/hostCoverageView.js';
import { riskRows } from '../src/utils/riskRegisterView.js';

const catalogue = {
  ruleset_version: '9.9.9',
  rules: [
    { rule_id: 'CLS-PROTO-DEPRECATED', rule_version: '9.9.9', axis: 'classical_security', category: 'classical_weakness', title: 'Deprecated protocol', evidence_required: ['protocol_handshake_or_enumeration'], authoritative_sources: [{ authority: 'IETF', document: 'RFC 8996', version: 'March 2021' }] },
    { rule_id: 'QTM-SHOR-KEX', rule_version: '9.9.9', axis: 'quantum_vulnerability', category: 'quantum_vulnerability', title: 'Classical key exchange', evidence_required: ['key_exchange_observation'], authoritative_sources: [{ authority: 'NIST', document: 'IR 8547' }] },
    { rule_id: 'CLS-HASH-WEAK-SIG', rule_version: '9.9.9', axis: 'classical_security', category: 'classical_weakness', title: 'Weak signature', evidence_required: ['certificate_signature_algorithm'], authoritative_sources: [] },
  ],
};
const asset = (id, host, extra = {}) => ({ id, host, application: 'ZZ App', last_assessed: '2026-12-27T08:00:00Z', latest_scan_id: `zz-scan-${id}`, ...extra });
const svc = (asset_id, host, port, crypto_status, extra = {}) => ({ asset_id, address: host, port, endpoint: `${host}:${port}`, crypto_status, ...extra });
const data = {
  assets: [
    asset('a', '192.0.2.1'), asset('b', '192.0.2.2'), asset('c', '192.0.2.3'), asset('d', '192.0.2.4'),
    asset('e', '192.0.2.5', { last_assessed: null, latest_scan_id: null }), asset('f', '192.0.2.6'), asset('g', '192.0.2.7'),
  ],
  services: [
    svc('a', '192.0.2.1', 443, 'confirmed_tls', { tls_ssh_versions: ['TLS 1.0', 'TLS 1.2'] }),
    svc('b', '192.0.2.2', 443, 'confirmed_tls', { tls_ssh_versions: ['TLS 1.3'] }),
    svc('c', '192.0.2.3', 443, 'confirmed_tls', { tls_ssh_versions: ['TLS 1.3'] }), svc('c', '192.0.2.3', 8443, 'failed_handshake'),
    svc('d', '192.0.2.4', 22, 'confirmed_ssh', { tls_ssh_versions: ['SSH 2.0'] }),
    svc('f', '192.0.2.6', 80, 'confirmed_plaintext'),
    // g: scanned, no open port
  ],
};
const risk = (id, asset_id, rule_id, observed = 1) => ({ id, asset_id, rule_id, component: `c-${id}`, state: 'Open', observed, automated_severity: 'High', effective_severity: 'High', payload: { title: rule_id, rule_version: '9.9.9' } });
const risks = [risk('zz-1', 'a', 'CLS-PROTO-DEPRECATED'), risk('zz-2', 'a', 'QTM-SHOR-KEX'), risk('zz-3', 'd', 'QTM-SHOR-KEX'), risk('zz-4', 'b', 'CLS-PROTO-DEPRECATED', 0), risk('zz-5', 'b', 'CERT-EXPIRED')];
const ctx = { assetHost: new Map(data.assets.map((x) => [x.id, x.host])), certHosts: new Set(['192.0.2.1', '192.0.2.2']) };

test('13: criteria come from the versioned catalogue, with their sources and evidence domain', () => {
  const c = criteriaFrom(catalogue);
  assert.deepEqual(c.map((x) => `${x.id}@${x.version}:${x.cls}:${x.domain}`), ['CLS-PROTO-DEPRECATED@9.9.9:classical:tls', 'QTM-SHOR-KEX@9.9.9:pqc:kex', 'CLS-HASH-WEAK-SIG@9.9.9:classical:cert']);
  assert.deepEqual(c[0].sources, ['IETF RFC 8996 (March 2021)']);
  assert.equal(evidenceDomain({ evidence_required: ['certificate_public_key_or_dh_group'] }), 'cert');
  assert.deepEqual(criteriaFrom(null), []);
});

test('13: each host gets one of five outcomes, with its reason and evidence', () => {
  const rows = assess(criteriaFrom(catalogue), buildHosts(data), riskRows(risks), ctx);
  const at = (rule, ip) => rows.find((r) => r.id === rule).hosts.find((h) => h.ip === ip);
  assert.equal(at('CLS-PROTO-DEPRECATED', '192.0.2.1').outcome, 'fail');
  assert.deepEqual(at('CLS-PROTO-DEPRECATED', '192.0.2.1').findings.map((f) => f.id), ['zz-1'], 'the finding is the evidence');
  assert.equal(at('CLS-PROTO-DEPRECATED', '192.0.2.2').outcome, 'pass', 'an earlier finding not seen again does not fail');
  assert.match(at('CLS-PROTO-DEPRECATED', '192.0.2.2').reason, /1 earlier finding was not seen again/);
  assert.equal(at('CLS-PROTO-DEPRECATED', '192.0.2.3').outcome, 'partial', 'one port read, one not');
  assert.equal(at('CLS-PROTO-DEPRECATED', '192.0.2.4').outcome, 'na', 'TLS criterion on an SSH-only host');
  assert.equal(at('QTM-SHOR-KEX', '192.0.2.4').outcome, 'fail', 'key exchange applies to SSH too');
  assert.equal(at('CLS-PROTO-DEPRECATED', '192.0.2.5').outcome, 'unknown', 'never scanned');
  assert.equal(at('CLS-PROTO-DEPRECATED', '192.0.2.6').outcome, 'na', 'plaintext only');
  assert.equal(at('CLS-PROTO-DEPRECATED', '192.0.2.7').outcome, 'na', 'no open port');
  assert.equal(at('CLS-HASH-WEAK-SIG', '192.0.2.3').outcome, 'unknown', 'no certificate recorded');
  assert.equal(at('CLS-HASH-WEAK-SIG', '192.0.2.2').outcome, 'pass');
  for (const r of rows) for (const h of r.hosts) assert.ok(OUTCOMES[h.outcome] && h.reason, `${r.id} ${h.ip}`);
  const proto = rows.find((r) => r.id === 'CLS-PROTO-DEPRECATED');
  assert.deepEqual(proto.counts, { fail: 1, partial: 1, pass: 1, unknown: 1, na: 3 });
  assert.equal(proto.outcome, 'fail');
  assert.deepEqual(proto.failing_ids, ['zz-1'], 'candidate findings for a risk scenario');
  assert.equal(rows[0].outcome, 'fail', 'failed criteria first');
});

test('13: overall outcome, summary, and findings outside the catalogue', () => {
  assert.equal(overallOutcome({ fail: 0, partial: 0, pass: 2, unknown: 1, na: 0 }), 'partial');
  assert.equal(overallOutcome({ fail: 0, partial: 0, pass: 2, unknown: 0, na: 4 }), 'pass');
  assert.equal(overallOutcome({ fail: 0, partial: 0, pass: 0, unknown: 2, na: 1 }), 'unknown');
  assert.equal(overallOutcome({ fail: 0, partial: 0, pass: 0, unknown: 0, na: 3 }), 'na');
  const rows = assess(criteriaFrom(catalogue), buildHosts(data), riskRows(risks), ctx);
  const s = assessmentSummary(rows);
  assert.deepEqual([s.criteria, s.fail, s.classical, s.pqc, s.candidates], [3, 2, 2, 1, 2]);
  const out = outsideCatalogue(criteriaFrom(catalogue), riskRows(risks));
  assert.deepEqual(out.map((g) => `${g.rule_id}:${g.count}:${g.versions.join()}`), ['CERT-EXPIRED:1:9.9.9'], 'kept and listed, not assessed');
  assert.ok(outcomeFor({ domain: 'tls' }, { state: 'not_assessed' }).reason);
});

test('13: page renders the criteria and offers a scenario only for failed ones; reads only', async () => {
  const dir = new URL('../src/pages/', import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1');
  const out = buildSync({
    stdin: {
      contents: `import React from 'react'; import { renderToStaticMarkup } from 'react-dom/server'; import Page from './CompatibilityPage.jsx';
        export const render = (p) => renderToStaticMarkup(React.createElement(Page, p));`,
      resolveDir: dir, loader: 'jsx',
    },
    bundle: true, write: false, format: 'esm', platform: 'node', jsx: 'automatic', logLevel: 'silent',
    loader: { '.css': 'empty' }, define: { 'import.meta.env': '{}' },
    banner: { js: `import { createRequire as __cr } from 'node:module'; const require = __cr(${JSON.stringify(`${dir}x.js`)});` },
  });
  const { render } = await import(`data:text/javascript;base64,${Buffer.from(out.outputFiles[0].text).toString('base64')}`);
  const html = render({ enterpriseData: data, risks });
  assert.match(html, /Compatibility assessment/);
  assert.match(html, /Loading the criteria and evidence/, 'nothing assessed before the catalogue arrives');
  const page = readFileSync(new URL('../src/pages/CompatibilityPage.jsx', import.meta.url), 'utf8');
  assert.match(page, /apiFetch\('\/api\/enterprise\/rules'\)/);
  assert.doesNotMatch(page, /method: '(POST|PATCH|PUT|DELETE)'/, 'the page itself writes nothing');
  assert.match(page, /\{c\.outcome === 'fail' && \(/, 'Develop risk scenario only on a failed criterion');
  assert.match(page, /preselected=\{dialog\.criterion \? dialog\.criterion\.failing_ids : dialog\.ids\}/, 'a criterion, or (prompt 23) the failing findings of a handed-over host');
  const app = readFileSync(new URL('../src/App.jsx', import.meta.url), 'utf8');
  assert.match(app, /\{ id: 'compatibility', label: 'Compatibility Assessment' \}/);
  const sb = readFileSync(new URL('../src/components/Sidebar.jsx', import.meta.url), 'utf8');
  assert.match(sb, /key: 'diag-compat', tab: 'compatibility', label: 'Compatibility Assessment'/);
});

test('13: a related open finding from another rule set blocks a Pass (shown as Unknown, with the finding)', () => {
  const cat2 = { ruleset_version: '9.9.9', rules: [{ rule_id: 'CERT-LIFECYCLE-INVALID', rule_version: '9.9.9', axis: 'compliance', category: 'certificate_hygiene', title: 'Certificate lifecycle', evidence_required: ['certificate_validity_dates'] }] };
  const rows = assess(criteriaFrom(cat2), buildHosts(data), riskRows(risks), ctx);
  const b = rows[0].hosts.find((h) => h.ip === '192.0.2.2');
  assert.equal(b.outcome, 'unknown');
  assert.match(b.reason, /CERT-EXPIRED/);
  assert.deepEqual(b.related.map((f) => f.id), ['zz-5']);
  assert.equal(rows[0].hosts.find((h) => h.ip === '192.0.2.1').outcome, 'pass', 'no related finding there');
  // A quantum rule is not blocked by a classical finding of the same criterion name.
  const cat3 = { rules: [{ rule_id: 'QTM-SHOR-SIG', axis: 'quantum_vulnerability', category: 'quantum_vulnerability', evidence_required: ['certificate_or_handshake_signature'] }] };
  const r3 = assess(criteriaFrom(cat3), buildHosts(data), riskRows([risk('zz-9', 'b', 'CERT-WEAK-SIGNATURE')]), ctx);
  assert.equal(r3[0].hosts.find((h) => h.ip === '192.0.2.2').outcome, 'pass');
});
