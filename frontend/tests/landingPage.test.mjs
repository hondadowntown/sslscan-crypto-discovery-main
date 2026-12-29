// Landing page (27): shown signed out at the site root; "Log in" hands over to the app. The page makes no API calls.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { buildSync } from 'esbuild';
import { isLandingPath } from '../src/utils/appChoice.js';
import { isAppLink, legacyPath } from '../src/utils/route.js';

const read = (p) => readFileSync(new URL(p, import.meta.url), 'utf8');

async function load() {
  const out = buildSync({ entryPoints: [new URL('../src/pages/LandingPage.jsx', import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1')], bundle: true, write: false, format: 'esm', platform: 'node', jsx: 'automatic', loader: { '.css': 'empty' }, external: ['react', 'react/jsx-runtime', 'react-dom/server'] });
  const { createRequire } = await import('node:module');
  const req = createRequire(import.meta.url);
  const fix = (s) => s.replace(/from "react\/jsx-runtime"/g, `from "file:///${req.resolve('react/jsx-runtime').replace(/\\/g, '/')}"`).replace(/from "react"/g, `from "file:///${req.resolve('react').replace(/\\/g, '/')}"`);
  const mod = await import(`data:text/javascript;base64,${Buffer.from(fix(out.outputFiles[0].text)).toString('base64')}`);
  const React = req('react');
  const { renderToStaticMarkup } = req('react-dom/server');
  const html = new String(renderToStaticMarkup(React.createElement(mod.default)));
  html.signIn = (child) => renderToStaticMarkup(React.createElement(mod.SignInPage, null, child));
  html.React = React;
  return html;
}

test('27: only the bare site root is the landing page; /login and deep links go to sign-in', () => {
  for (const p of ['', '/', '/home', '/index.html']) assert.equal(isLandingPath(p), true, p);
  for (const p of ['/login', '/overview', '/history/scan/7', '/start']) assert.equal(isLandingPath(p), false, p);
});

test('27: clean URLs: old "#/" links become paths; only links to app pages are handled in place', () => {
  assert.equal(legacyPath('#/history/scan/7'), '/history/scan/7');
  assert.equal(legacyPath('#lp-capabilities'), '');
  assert.equal(legacyPath(''), '');
  for (const h of ['/', '/login', '/assets', '/user_guide/ssh-logins']) assert.equal(isAppLink(h, { button: 0 }), true, h);
  for (const h of ['/app/', '/zeno/api/x', '/api/health', '/zeno-logo.png', '//other.example/x', 'https://other.example/', '#lp-main']) assert.equal(isAppLink(h, { button: 0 }), false, h);
  assert.equal(isAppLink('/start', { button: 0, ctrlKey: true }), false, 'new tab is left to the browser');
  assert.equal(isAppLink('/start', { button: 0, defaultPrevented: true }), false);
  assert.equal(isAppLink('/start', { button: 0 }, { target: '_blank' }), false);
  assert.match(read('../src/main.jsx'), /installRouter\(\);[^\n]*\n\s*createRoot/);
  assert.match(read('../public/.htaccess'), /RewriteRule \^ index\.html \[L\]/);
  assert.match(read('../vite.config.js'), /assetsDir: 'static'/);
});

test('27: the landing page renders its sections and the 5D stages; Explore ZENO is the way in', async () => {
  const html = String(await load());
  assert.match(html, /<div id="zeno-landing"/);
  // "Explore ZENO" goes straight to the app: no dialog and no Log in button in between.
  assert.equal((html.match(/>Explore ZENO /g) || []).length, 3);
  assert.doesNotMatch(html, /<dialog|Log in|Sign in/i);
  assert.equal((read('../src/pages/LandingPage.jsx').match(/onClick=\{explore\}/g) || []).length, 3);
  for (const id of ['lp-platform', 'lp-methodology', 'lp-capabilities', 'lp-executive-dashboard']) assert.match(html, new RegExp(`id="${id}"`));
  assert.equal((html.match(/role="tab"/g) || []).length, 5);
  assert.equal((html.match(/class="lp-life-node /g) || []).length, 6);
  assert.match(html, /aria-selected="true"[^>]*>.*?DEFINE/);
  assert.match(html, /Start with the<br\/>whole picture\./);
  // Self-contained: only same-origin images, no unprefixed classes, no download of a missing brief.
  assert.doesNotMatch(html, /src="https?:/);
  assert.doesNotMatch(html, /class="(?!lp-)[^"]+"/);
  assert.doesNotMatch(html, /class="[^"]*\s(?!lp-)\w[^"]*"/);
  assert.doesNotMatch(html, /download/);
  assert.match(html, /src="\/zeno-logo\.png"/);
  assert.match(html, /src="\/zeno-icon\.png"/);
});

test('27: wiring — App shows the landing page signed out at the root and the sign-in form inside the landing-style page', () => {
  const app = read('../src/App.jsx');
  assert.match(app, /if \(!isAuthenticated && onLanding\) \{\s*return <LandingPage onLogin=\{handleLandingLogin\} \/>;/);
  assert.match(app, /async function handleLandingLogin\(\) \{[\s\S]*?\/api\/auth\/auto-session[\s\S]*?setAppChoice\(null\);[\s\S]*?goTo\('\/overview'\);[\s\S]*?catch \{[\s\S]*?goTo\('\/login'\);/, 'Log in opens the chooser; the password form is the fallback');
  assert.match(app, /autoLogin !== 'pending' \|\| onLanding\) return undefined;/, 'no sign-in just by visiting the landing page');
  assert.match(app, /<SignInPage>[\s\S]*?<form className="form lp-login-form" onSubmit=\{handleLogin\}>/);
  assert.match(app, /setOnLanding\(isLandingPath\(routePath\(\)\)\)/);
  assert.match(app, /async function handleLogout\(\) \{[\s\S]*?goTo\('\/', \{ replace: true \}\);\s*setOnLanding\(true\);/, 'sign-out returns to the landing page');
  const page = read('../src/pages/LandingPage.jsx');
  assert.doesNotMatch(page, /apiFetch|fetch\(|XMLHttpRequest/, 'no API calls');
  const css = read('../src/landing.css');
  const rules = css.replace(/\/\*[\s\S]*?\*\//g, '').match(/[^{}]+\{/g).map((r) => r.trim().slice(0, -1).trim())
    .filter((r) => !r.startsWith('@') && !/^(from|to|[\d.]+%)/.test(r));
  const splitTop = (r) => { const out = []; let depth = 0, cur = ''; for (const ch of r) { if (ch === '(') depth++; if (ch === ')') depth--; if (ch === ',' && !depth) { out.push(cur); cur = ''; } else cur += ch; } return [...out, cur]; };
  const loose = rules.flatMap(splitTop).map((x) => x.trim()).filter((x) => !x.startsWith('#zeno-landing'));
  assert.deepEqual(loose, [], 'every landing rule is scoped to #zeno-landing');
});

test('27: the sign-in page uses the landing look: header, light field and the form it is given', async () => {
  const page = await load();
  const out = page.signIn(page.React.createElement('form', { className: 'zz-form' }, 'ZZ'));
  assert.match(out, /<div id="zeno-landing" class="lp-signin">/);
  assert.match(out, /<header class="lp-header"><a class="lp-brand" href="\/"/);
  assert.match(out, /href="\/">← BACK TO HOME</);
  assert.match(out, /<canvas id="lp-quantum"/);
  assert.match(out, /<div class="lp-signin-wrap"><form class="zz-form">ZZ<\/form><\/div>/);
  assert.match(out, /aria-label="Pause animations"/);
});
