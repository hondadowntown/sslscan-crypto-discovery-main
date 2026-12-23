// Host type set by a person: validation, and the type list matching the frontend's. Synthetic values only.
import test from 'node:test';
import assert from 'node:assert/strict';
import { ASSET_TYPES, MAX_TYPE_HOSTS, cleanAssetType, cleanTypeHosts } from '../src/services/assetType.js';
import { ASSET_TYPE_PROFILES } from '../../frontend/src/utils/uiHelpers.js';

test('backend type list is the frontend list', () => {
  assert.deepEqual(ASSET_TYPES, Object.keys(ASSET_TYPE_PROFILES));
});

test('cleanAssetType keeps known types, clears on empty, rejects others with 400', () => {
  assert.equal(cleanAssetType('Router / Switch'), 'Router / Switch');
  assert.equal(cleanAssetType(' Firewall '), 'Firewall');
  assert.equal(cleanAssetType(''), null);
  assert.equal(cleanAssetType(null), null);
  for (const bad of ['router', 'Subnet', 'Unknown', '<b>x</b>']) {
    assert.throws(() => cleanAssetType(bad), (e) => e.status === 400, bad);
  }
});

test('cleanTypeHosts takes one host or a list, dedupes, rejects ranges and junk', () => {
  assert.deepEqual(cleanTypeHosts('192.0.2.5'), ['192.0.2.5']);
  assert.deepEqual(cleanTypeHosts(['192.0.2.5', '192.0.2.5', ' zz-host.example ']), ['192.0.2.5', 'zz-host.example']);
  for (const bad of [[], '', '192.0.2.0/24', 'a b', "x'; DROP"]) {
    assert.throws(() => cleanTypeHosts(bad), (e) => e.status === 400, String(bad));
  }
  const many = Array.from({ length: MAX_TYPE_HOSTS + 1 }, (_, i) => `10.0.${Math.floor(i / 250)}.${i % 250}`);
  assert.throws(() => cleanTypeHosts(many), (e) => e.status === 400);
});
