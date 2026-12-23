// Subnet exclusions ("Do not scan"): validation in the queue service. Synthetic TEST-NET values only.
import test from 'node:test';
import assert from 'node:assert/strict';
import { cleanExclusions, MAX_EXCLUSIONS } from '../src/services/scanQueue.js';

test('cleanExclusions accepts addresses and /16-/32 ranges, from a list or text', () => {
  assert.deepEqual(cleanExclusions(['192.0.2.5', '198.51.100.0/24']), ['192.0.2.5', '198.51.100.0/24']);
  assert.deepEqual(cleanExclusions('192.0.2.5, 192.0.2.9;\n192.0.2.64/26'), ['192.0.2.5', '192.0.2.9', '192.0.2.64/26']);
});

test('cleanExclusions drops blanks and duplicates', () => {
  assert.deepEqual(cleanExclusions(['192.0.2.5', ' 192.0.2.5 ', '', null]), ['192.0.2.5']);
  assert.deepEqual(cleanExclusions(undefined), []);
  assert.deepEqual(cleanExclusions(''), []);
});

test('cleanExclusions rejects names, bad addresses and too-wide ranges with 400', () => {
  for (const bad of ['example.com', '192.0.2.256', '10.0.0.0/8', '192.0.2.0/33', '2001:db8::1']) {
    assert.throws(() => cleanExclusions([bad]), (e) => e.status === 400 && e.message.includes(bad), bad);
  }
});

test('cleanExclusions caps the list size', () => {
  const many = Array.from({ length: MAX_EXCLUSIONS + 1 }, (_, i) => `10.${Math.floor(i / 256)}.${i % 256}.1`);
  assert.throws(() => cleanExclusions(many), (e) => e.status === 400);
  assert.equal(cleanExclusions(many.slice(0, MAX_EXCLUSIONS)).length, MAX_EXCLUSIONS);
});
