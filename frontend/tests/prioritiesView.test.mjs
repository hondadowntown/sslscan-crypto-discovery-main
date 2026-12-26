// Regression tests for Business Priorities (PAGE-005). Synthetic values only. Run: npm test
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { CONFIDENTIALITY_PERIOD_OPTIONS } from '../src/utils/uiHelpers.js';
import {
  LIFETIME_YEARS, hndlEffect, horizonYears, initialContext, lastAuthRecord, prioritiesPayload, scopeAuthState, scopeCounts,
} from '../src/utils/prioritiesView.js';

const item = (ip, extra = {}) => ({ ip_address: ip, hosting_type: 'On-premises', location: 'ZZ DC', ...extra });

test('every lifetime choice has a year count; Unknown has none', () => {
  assert.deepEqual(Object.keys(LIFETIME_YEARS).sort(), [...CONFIDENTIALITY_PERIOD_OPTIONS].sort());
  assert.equal(LIFETIME_YEARS.Unknown, null);
});

test('HNDL effect: unknown is not scored, longer than the horizon is flagged, shorter is not', () => {
  assert.equal(hndlEffect('Unknown', 10).tone, 'unknown');
  assert.match(hndlEffect('Unknown', 10).text, /Not scored/);
  assert.equal(hndlEffect('More than 20 years', 10).tone, 'exposed');
  assert.match(hndlEffect('10–20 years', 10).text, /15 years, longer than the 10-year/);
  assert.equal(hndlEffect('5–10 years', 10).tone, 'within'); // 10 is not > 10
  assert.equal(hndlEffect('10–20 years', 20).tone, 'within');
  assert.match(hndlEffect('1–5 years', null).text, /Methodology/); // horizon not loaded: no number invented
  assert.equal(hndlEffect('something else', 10).tone, 'unknown');
});

test('horizon comes from the methodology config only', () => {
  assert.equal(horizonYears({ config: { quantum_horizon_years_default: 12 } }), 12);
  assert.equal(horizonYears(undefined), null);
  assert.equal(horizonYears({ config: { quantum_horizon_years_default: 'x' } }), null);
});

test('scope authorization state follows the saved status', () => {
  assert.equal(scopeAuthState({ status: 'Saved' }).key, 'pending');
  assert.equal(scopeAuthState({ status: 'Ready' }).key, 'confirmed');
  assert.equal(scopeAuthState({ status: 'Started' }).key, 'scanned');
  assert.equal(scopeAuthState({ status: 'Ready', last_started_at: '2026-12-21T08:00:00Z' }).key, 'scanned');
  assert.equal(scopeAuthState({}).key, 'pending');
});

test('the audit record shown belongs to the selected scope, newest first', () => {
  const rows = [
    { id: 3, created_at: '2026-12-22T10:00:00Z', action: 'scope_priorities_saved', subject: 'zz2', actor: 'b' },
    { id: 2, created_at: '2026-12-21T10:00:00Z', action: 'scope_priorities_saved', subject: 'zz1', actor: 'a' },
    { id: 1, created_at: '2026-12-23T10:00:00Z', action: 'scope_saved', subject: 'zz1', actor: 'c' },
    { id: 4, created_at: '2026-12-24T10:00:00Z', action: 'scope_priorities_saved', subject: 'zz1', actor: 'd' },
  ];
  assert.equal(lastAuthRecord(rows, 'zz1').id, 4);
  assert.equal(lastAuthRecord(rows, 'zz2').id, 3);
  assert.equal(lastAuthRecord(rows, 'zz9'), null);
  assert.equal(lastAuthRecord(null, 'zz1'), null);
});

test('defaults: values the scope has, otherwise Unknown, sent unchanged', () => {
  assert.deepEqual(initialContext(null), { criticality: 'Unknown', dataClassification: 'Unknown', confidentialityPeriod: 'Unknown' });
  const ctx = initialContext({ items: [item('192.0.2.1', { application_criticality: 'High', confidentiality_period: '10–20 years' })] });
  assert.deepEqual(ctx, { criticality: 'High', dataClassification: 'Unknown', confidentialityPeriod: '10–20 years' });
  assert.deepEqual(prioritiesPayload(initialContext(null), true), {
    application_criticality: 'Unknown', data_classification: 'Unknown', confidentiality_period: 'Unknown', authorized: true,
  });
});

test('scope summary counts', () => {
  assert.deepEqual(scopeCounts([item('192.0.2.1'), item('192.0.2.0/24'), item('192.0.2.2', { hosting_type: 'Microsoft Azure' })]), { targets: 3, zones: 2, subnets: 1, hosts: 2 });
  assert.deepEqual(scopeCounts([]), { targets: 0, zones: 0, subnets: 0, hosts: 0 });
});

const backend = new URL('../../backend/src/services/evidenceProcessor.js', import.meta.url);
test('lifetime years match the server', { skip: !fs.existsSync(backend) && 'backend not in this checkout' }, async () => {
  const { parseConfidentialityYears } = await import(backend.href);
  for (const opt of CONFIDENTIALITY_PERIOD_OPTIONS) assert.equal(LIFETIME_YEARS[opt], parseConfidentialityYears(opt), opt);
});

test('Business Priorities page: no save without authorization, errors announced, audit read-only', () => {
  const src = fs.readFileSync(new URL('../src/pages/BusinessPrioritiesPage.jsx', import.meta.url), 'utf8');
  assert.match(src, /if \(!authorized\) \{\s*setBlockedTry\(true\);/);
  assert.match(src, /onSavePriorities\(selectedScope\.id, prioritiesPayload\(ctx, authorized\)\)/);
  assert.match(src, /apiFetch\('\/api\/audit\?limit=1000'\)/);
  assert.doesNotMatch(src, /method: '(POST|PUT|DELETE)'/, 'the page itself sends nothing but the save through App');
  assert.ok((src.match(/role="alert"/g) || []).length >= 3);
  const app = fs.readFileSync(new URL('../src/App.jsx', import.meta.url), 'utf8');
  assert.match(app, /return \{ ok: false, error: err\.message \};/);
  assert.match(app, /methodology=\{enterpriseDashboard\?\.methodology\}/);
});

test('Business Priorities: no HNDL effect box while the lifetime is Unknown; Review still says not scored', () => {
  const src = fs.readFileSync(new URL('../src/pages/BusinessPrioritiesPage.jsx', import.meta.url), 'utf8');
  assert.match(src, /\{effect\.tone !== 'unknown' && \(\s*<p id="bp-hndl-effect"/);
  assert.match(src, /aria-describedby=\{effect\.tone === 'unknown' \? undefined : 'bp-hndl-effect'\}/);
  assert.match(src, /\{ctx\.confidentialityPeriod\}\{effect\.tone === 'unknown' \? ' \(HNDL not scored\)' : ''\}/);
});

test('Business Priorities: checkbox in step 2, audit record and ready list in step 3 Review', () => {
  const src = fs.readFileSync(new URL('../src/pages/BusinessPrioritiesPage.jsx', import.meta.url), 'utf8');
  const risk = src.slice(src.indexOf('id="bp-risk-title"'), src.indexOf('id="bp-review-title"'));
  const review = src.slice(src.indexOf('id="bp-review-title"'));
  assert.match(risk, /<input id="bp-authorize" type="checkbox"/);
  assert.match(risk, /Not saved: \{saveError\}/);
  assert.ok(!/bp-record|esx-ready/.test(risk), 'record and list are not in step 2');
  assert.match(review, /<div className="bp-review-status" role="group" aria-label="Authorization status">\s*<p className="bp-record" aria-live="polite">/);
  assert.match(review, /<ul className="esx-ready">[\s\S]*Scan authorization confirmed/);
});
