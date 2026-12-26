// Scan result workspace of a subnet scan keeps each port's own evidence (VIEW-043-02).
// Synthetic documentation addresses (203.0.113.0/24) and synthetic evidence only.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { buildScanResultsWorkspace } from '../src/services/governanceOperationsEngine.js';

const raw = JSON.parse(fs.readFileSync(new URL('../../worker/tests/fixtures/regression/scan-b1b80b4200b6-raw.json', import.meta.url), 'utf8'));
const tlsDh = JSON.parse(raw.result_json).discovered_hosts.find((d) => (d.tls_ports || []).includes(443));
const evidence = {
  tls_ports: [443],
  protocols: tlsDh.protocols, ciphers: tlsDh.ciphers, groups: tlsDh.groups || [], hybrid_groups: [], certificates: tlsDh.certificates, findings: [],
  ssh_banners: { 22: 'SSH-2.0-OpenSSH_9.6 zz-test' },
  http_banners: { 80: { status_line: 'HTTP/1.1 200 OK', server: 'zz-httpd' } },
  port_probes: { 8443: { status: 'failed_handshake', error: 'Connection reset (test).' } },
};
const ports = [21, 22, 80, 443, 445, 8443, 9999];
const base = { status: 'Completed', request_json: '{}', created_at: '2026-12-20T09:00:00.000Z', completed_at: '2026-12-20T09:14:00.000Z' };
const states = (ws) => Object.fromEntries(ws.tabs.find((t) => t.id === 'services').items.map((s) => [s.port, s.crypto_status]));

const single = buildScanResultsWorkspace({ ...base, id: 'zz-1', host: '203.0.113.200', port: 443,
  result_json: JSON.stringify({ scan_id: 'zz-1', target: { host: '203.0.113.200', port: 443 }, discovered_open_ports: ports, ...evidence, warnings: [] }) });
const subnet = buildScanResultsWorkspace({ ...base, id: 'zz-2', host: '203.0.113.0/24', port: 0,
  result_json: JSON.stringify({ scan_id: 'zz-2', subnet: '203.0.113.0/24', discovered_hosts: [{ host: '203.0.113.200', actual_name: 'zz', asset_type: 'Server', open_ports: ports, ...evidence }], warnings: [] }) });

test('a subnet scan gives each port the same state as a single-host scan of the same evidence', () => {
  assert.deepEqual(states(subnet), states(single));
  assert.deepEqual(states(subnet), {
    21: 'identified_service', 22: 'confirmed_ssh', 80: 'confirmed_plaintext', 443: 'confirmed_tls',
    445: 'unsupported_protocol', 8443: 'failed_handshake', 9999: 'open_port_only',
  });
});

test('a subnet host without per-port fields (older worker) still builds as before', () => {
  const old = buildScanResultsWorkspace({ ...base, id: 'zz-3', host: '203.0.113.0/24', port: 0,
    result_json: JSON.stringify({ scan_id: 'zz-3', subnet: '203.0.113.0/24', discovered_hosts: [{ host: '203.0.113.201', open_ports: [22, 80], tls_ports: [] }], warnings: [] }) });
  assert.deepEqual(states(old), { 22: 'open_port_only', 80: 'identified_service' });
});
