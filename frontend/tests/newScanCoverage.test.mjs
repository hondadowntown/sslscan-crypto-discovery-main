import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';

const src = fs.readFileSync(new URL('../src/pages/NewScanPage.jsx', import.meta.url), 'utf8');

test('New Scan: every "Not available yet" item says how it can be added and what it needs', () => {
  const block = src.slice(src.indexOf('const ACCESS_CHECKS = ['), src.indexOf('];', src.indexOf('const ACCESS_CHECKS = [')));
  const items = block.match(/\{ name: '[^']+'/g) || [];
  assert.equal(items.length, 5);
  assert.equal((block.match(/ how: '/g) || []).length, 5, 'each item has a how');
  assert.equal((block.match(/ needs: '/g) || []).length, 5, 'each item has a needs');
  // Built now (network only): listed with the checks every target gets, no longer as "not available".
  assert.doesNotMatch(block, /name: 'RDP|name: 'Certificate chain/);
  const net = src.slice(src.indexOf('const NETWORK_CHECKS = ['), src.indexOf('];', src.indexOf('const NETWORK_CHECKS = [')));
  assert.match(net, /name: 'Certificate chain and revocation'/);
  assert.match(net, /name: 'RDP \(port 3389\)'/);
  assert.ok(!/ desc: '/.test(block), 'no item left with only a description');
  assert.match(src, /<span className="esx-sub-label">Not available yet: how each can be added<\/span>/);
  assert.match(src, /<small><b>How:<\/b> \{c\.how\}<\/small><small><b>Needs:<\/b> \{c\.needs\}<\/small>/);
});
