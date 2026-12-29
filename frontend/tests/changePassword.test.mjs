// Prompt 25: change own password, client-side checks and wiring. Synthetic values only.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { buildSync } from 'esbuild';

const read = (p) => readFileSync(new URL(p, import.meta.url), 'utf8');

test('25: the form asks for the current password, a policy-compliant new one, and a matching repeat', async () => {
  const out = buildSync({ entryPoints: [new URL('../src/components/ChangePassword.jsx', import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1')], bundle: true, write: false, format: 'esm', platform: 'node', jsx: 'automatic', loader: { '.css': 'empty' }, define: { 'import.meta.env': '{}' }, external: ['react', 'react/jsx-runtime'] });
  const { createRequire } = await import('node:module');
  const req = createRequire(import.meta.url);
  globalThis.__req = req;
  const code = out.outputFiles[0].text.replace(/from "react\/jsx-runtime"/g, `from "${req.resolve('react/jsx-runtime').replace(/\\/g, '/')}"`).replace(/from "react"/g, `from "${req.resolve('react').replace(/\\/g, '/')}"`);
  const { changeErrors } = await import(`data:text/javascript;base64,${Buffer.from(code.replace(/from "([A-Za-z]:\/[^"]+)"/g, 'from "file:///$1"')).toString('base64')}`);
  assert.deepEqual(changeErrors({ current: 'old', next: 'Zz-New-Pass-2026!', confirm: 'Zz-New-Pass-2026!' }, 'zz-ana'), {});
  assert.match(changeErrors({ current: '', next: 'Zz-New-Pass-2026!', confirm: 'Zz-New-Pass-2026!' }).current, /current password/);
  assert.match(changeErrors({ current: 'old', next: 'short', confirm: 'short' }).next, /needs: at least 12 characters/);
  assert.match(changeErrors({ current: 'Zz-New-Pass-2026!', next: 'Zz-New-Pass-2026!', confirm: 'Zz-New-Pass-2026!' }).next, /differs from the current one/);
  assert.match(changeErrors({ current: 'old', next: 'Zz-New-Pass-2026!', confirm: 'Zz-New-Pass-2027!' }).confirm, /do not match/);
});

test('25: wiring: the account drawer has it; it posts only to change-password; passwords never logged or rendered', () => {
  const src = read('../src/components/ChangePassword.jsx');
  assert.match(src, /apiFetch\('\/api\/auth\/change-password', \{ method: 'POST', body: JSON\.stringify\(\{ current_password: f\.current, new_password: f\.next \}\) \}\)/);
  assert.match(src, /autoComplete=\{auto\}/);
  assert.match(src, /'current-password'/); assert.match(src, /'new-password'/);
  assert.doesNotMatch(src, /console\.|>\{f\.(current|next|confirm)\}/);
  assert.match(src, /setF\(EMPTY\)/, 'cleared after success');
  assert.match(read('../src/App.jsx'), /<ChangePassword username=\{loginForm\.username\} setMessage=\{setMessage\} \/>/);
});
