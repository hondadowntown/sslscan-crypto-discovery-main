// Prompt 25: password policy for new passwords. Synthetic values only.
import test from 'node:test';
import assert from 'node:assert/strict';
import { PASSWORD_POLICY, passwordError, passwordProblems } from '../src/services/passwordPolicy.js';

test('25: a strong password passes; each missing rule is named', () => {
  assert.equal(PASSWORD_POLICY.min, 12);
  assert.deepEqual(passwordProblems('Strong-Pass-2026!', 'zz-ana'), []);
  assert.equal(passwordError('Strong-Pass-2026!'), '');
  assert.deepEqual(passwordProblems('short'), ['at least 12 characters', 'an uppercase letter', 'a number', 'a symbol']);
  assert.deepEqual(passwordProblems('ALLUPPER2026!X'), ['a lowercase letter']);
  assert.deepEqual(passwordProblems('Has Space 2026!'), ['no spaces']);
  assert.deepEqual(passwordProblems(`Aa1!${'x'.repeat(253)}`), ['at most 256 characters']);
  assert.deepEqual(passwordProblems(12345678), ['at least 12 characters', 'a lowercase letter', 'an uppercase letter', 'a number', 'a symbol']);
});

test('25: the password may not contain the username', () => {
  assert.deepEqual(passwordProblems('My-zz-ana-2026!', 'ZZ-ANA'), ['not the username']);
  assert.deepEqual(passwordProblems('Strong-Pass-2026!', 'ab'), [], 'very short usernames are not checked');
  assert.match(passwordError('short'), /^The password needs at least 12 characters, an uppercase letter, a number, a symbol\.$/);
});
