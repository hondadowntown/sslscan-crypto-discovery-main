// Password policy for new passwords (a new account). Existing passwords are not checked or changed:
// they keep working until an administrator replaces them. The same rules are shown in the frontend
// (frontend/src/utils/passwordPolicy.js); the server decides.
export const PASSWORD_POLICY = { min: 12, max: 256 };

const RULES = [
  [(p) => p.length >= PASSWORD_POLICY.min, `at least ${PASSWORD_POLICY.min} characters`],
  [(p) => p.length <= PASSWORD_POLICY.max, `at most ${PASSWORD_POLICY.max} characters`],
  [(p) => /[a-z]/.test(p), 'a lowercase letter'],
  [(p) => /[A-Z]/.test(p), 'an uppercase letter'],
  [(p) => /[0-9]/.test(p), 'a number'],
  [(p) => /[^A-Za-z0-9]/.test(p), 'a symbol'],
  [(p) => !/\s/.test(p), 'no spaces'],
];

/** What a new password still lacks; an empty list means it meets the policy. */
export function passwordProblems(password, username = '') {
  const p = typeof password === 'string' ? password : '';
  const out = RULES.filter(([ok]) => !ok(p)).map(([, text]) => text);
  const u = String(username || '').trim().toLowerCase();
  if (u.length >= 3 && p.toLowerCase().includes(u)) out.push('not the username');
  return out;
}

/** One sentence for an API error, or '' when the password is acceptable. */
export function passwordError(password, username = '') {
  const missing = passwordProblems(password, username);
  return missing.length ? `The password needs ${missing.join(', ')}.` : '';
}
