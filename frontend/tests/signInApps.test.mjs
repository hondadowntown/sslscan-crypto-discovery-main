// Prompt 25: sign-in, the choice between the two applications, and the password policy. Synthetic values only.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { PASSWORD_POLICY, passwordChecks, passwordError, passwordStrength } from '../src/utils/passwordPolicy.js';
import { APPS, APP_CHOICE_KEY, SECOND_APP_URL, displayUrl } from '../src/utils/appChoice.js';

const read = (p) => readFileSync(new URL(p, import.meta.url), 'utf8');

test('25: the frontend policy matches the server policy', () => {
  const server = read('../../backend/src/services/passwordPolicy.js');
  assert.equal(PASSWORD_POLICY.min, 12);
  assert.match(server, /PASSWORD_POLICY = \{ min: 12, max: 256 \}/);
  assert.equal(passwordError('Strong-Pass-2026!', 'zz-ana'), '');
  assert.equal(passwordError(''), 'Enter a password.');
  assert.match(passwordError('short'), /needs: at least 12 characters, an uppercase letter, a number, a symbol/);
  assert.match(passwordError('My-zz-ana-2026!', 'zz-ana'), /does not contain the username/);
  assert.match(passwordError('Has Space 2026!'), /no spaces/);
  assert.deepEqual(passwordChecks('Strong-Pass-2026!').map((c) => c.ok), [true, true, true, true, true, true]);
});

test('25: strength is Strong or Good only when every rule is met', () => {
  assert.deepEqual(passwordStrength(''), { score: 0, label: 'Not entered', tone: 'none' });
  assert.equal(passwordStrength('abc').label, 'Weak');
  assert.equal(passwordStrength('Abcdefghijk1').label, 'Fair', 'one rule missing (symbol)');
  assert.equal(passwordStrength('Strong-Pass1!').label, 'Good');
  assert.equal(passwordStrength('Strong-Pass-2026!').label, 'Strong');
  assert.equal(passwordStrength('aaaaaaaaaaaaaaaaaaaaaaaa').label, 'Weak', 'length alone is not strength');
});

test('25: two applications; the second is only linked at /app/', () => {
  assert.deepEqual(APPS.map((a) => a.id), ['main', 'second']);
  assert.equal(APPS[1].name, 'Zeno SpectroPay');
  assert.equal(APPS[0].url, '/');
  assert.equal(SECOND_APP_URL, '/app/');
  assert.equal(displayUrl('/app/', 'https://zenopqc.com'), 'zenopqc.com/app/');
  assert.equal(displayUrl('/', 'https://zenopqc.com'), 'zenopqc.com/');
  assert.equal(APP_CHOICE_KEY, 'zeno_app_choice');
});

test('25: wiring: sign-in first, then the chooser; a new sign-in or sign-out asks again; the password is never shown', () => {
  const app = read('../src/App.jsx');
  assert.match(app, /if \(!isAuthenticated\) \{\s*return \(\s*<SignInPage>\s*<div className="login-card lp-login-card">/); // 27: landing-style sign-in page
  assert.match(app, /if \(appChoice !== 'main'\) \{\s*return <AppChooser /);
  assert.ok(app.indexOf("if (!isAuthenticated) {") < app.indexOf("if (appChoice !== 'main')"), 'the chooser comes after sign-in');
  assert.match(app, /clearChoice\(\);\s*setAppChoice\(null\); \/\/ a new sign-in asks which application to open/);
  assert.match(app, /window\.location\.assign\(app\.url\)/);
  assert.match(app, /autoComplete="current-password"/);
  assert.match(app, /useState\(\{ username: '', password: '' \}\)/, 'no prefilled username');
  assert.match(app, /<ChangePassword username=\{loginForm\.username\}/, 'the account drawer offers change password');
  assert.match(app, /className="login-show"[^>]*aria-label=\{showPassword \? 'Hide password' : 'Show password'\}/, 'the eye button is labelled');
  assert.doesNotMatch(app, /\{showPassword \? 'Hide' : 'Show'\}/, 'the eye icon replaces the Show text');
  const chooser = read('../src/components/AppChooser.jsx');
  assert.doesNotMatch(chooser, /apiFetch|fetch\(/, 'the chooser sends nothing');
  const meter = read('../src/components/PasswordStrength.jsx');
  assert.doesNotMatch(meter, /\{password\}/, 'the password itself is never rendered');
  const users = read('../src/components/UsersSettings.jsx');
  assert.match(users, /<PasswordStrength password=\{form\.password\} username=\{form\.username\}/);
});
