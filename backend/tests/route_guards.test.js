// Static checks on route guards (no database): read routes that expose hosts and findings need a
// session, the installer (embeds WORKER_TOKEN) is admin-only, and no scope route can throw on a
// bad target. The live behaviour is covered by tests-integration/route_guards.integration.test.mjs.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';

const src = fs.readFileSync(new URL('../src/routes/api.js', import.meta.url), 'utf8');
const authAt = src.indexOf('router.use(requireAdminAuth);');

function routeLine(method, path) {
  const re = new RegExp(`router\\.${method}\\('${path.replace(/[/:]/g, (c) => `\\${c}`)}',([^\\n]*)`);
  const m = src.match(re);
  assert.ok(m, `${method.toUpperCase()} ${path} not found`);
  return { args: m[1], at: m.index };
}

test('scanner list and scan results need a session', () => {
  for (const p of ['/workers', '/scans', '/scans/:id']) {
    const r = routeLine('get', p);
    assert.ok(r.at > authAt || /requireAdminAuth/.test(r.args), `GET ${p} is public`);
  }
});

test('only health and sign-in stay public', () => {
  const pub = [...src.slice(0, authAt).matchAll(/router\.(get|post|put|delete)\('([^']+)',([^\n]*)/g)]
    .filter((m) => !/requireAdminAuth/.test(m[3]))
    .map((m) => `${m[1].toUpperCase()} ${m[2]}`);
  assert.deepEqual(pub.sort(), ['GET /health', 'POST /auth/auto-session', 'POST /auth/login']);
});

test('installer download is admin-only', () => {
  assert.match(routeLine('get', '/workers/download-installer').args, /requireAdminAuth, requirePermission\('admin'\)/);
});

test('scope targets are validated without throwing; start needs Ready or authorized', () => {
  assert.doesNotMatch(src, /\n\s+parseTarget\(item\.host \|\| item\.hostname \|\| item\.ip_address, item\.port \?\? 0\);\n\s+\}\n\s+\}/);
  assert.equal((src.match(/const targetError = firstInvalidTarget\(expandedItems, sourceRows\);\n\s+if \(targetError\) return res\.status\(400\)\.json\(targetError\);/g) || []).length, 2);
  assert.match(src, /const authorizedAtStart = req\.body\?\.authorized === true;/);
  assert.match(src, /if \(!ready && !authorizedAtStart\) \{/);
});
