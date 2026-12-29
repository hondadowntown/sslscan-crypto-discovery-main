// Prompt 25: the password policy for a new password, the same rules as the server
// (backend/src/services/passwordPolicy.js). The server decides; this only guides the person typing.
export const PASSWORD_POLICY = { min: 12, max: 256 };

export const PASSWORD_RULES = [
  { id: 'length', label: `At least ${PASSWORD_POLICY.min} characters`, ok: (p) => p.length >= PASSWORD_POLICY.min },
  { id: 'lower', label: 'A lowercase letter', ok: (p) => /[a-z]/.test(p) },
  { id: 'upper', label: 'An uppercase letter', ok: (p) => /[A-Z]/.test(p) },
  { id: 'number', label: 'A number', ok: (p) => /[0-9]/.test(p) },
  { id: 'symbol', label: 'A symbol', ok: (p) => /[^A-Za-z0-9]/.test(p) },
  { id: 'space', label: 'No spaces', ok: (p) => !/\s/.test(p) },
];

/** Each rule with whether the password meets it (plus "not the username" when a username is given). */
export function passwordChecks(password, username = '') {
  const p = typeof password === 'string' ? password : '';
  const list = PASSWORD_RULES.map((r) => ({ id: r.id, label: r.label, ok: r.ok(p) }));
  const u = String(username || '').trim().toLowerCase();
  if (u.length >= 3) list.push({ id: 'username', label: 'Does not contain the username', ok: !p.toLowerCase().includes(u) });
  return list;
}

/** The first thing the password still needs, or '' when it meets the policy. */
export function passwordError(password, username = '') {
  const p = typeof password === 'string' ? password : '';
  if (!p) return 'Enter a password.';
  if (p.length > PASSWORD_POLICY.max) return `Use at most ${PASSWORD_POLICY.max} characters.`;
  const missing = passwordChecks(p, username).filter((c) => !c.ok).map((c) => c.label.toLowerCase());
  return missing.length ? `The password needs: ${missing.join(', ')}.` : '';
}

/** A strength indication for the meter: 0 (empty) to 4 (strong). Strong only when every rule is met. */
export function passwordStrength(password, username = '') {
  const p = typeof password === 'string' ? password : '';
  if (!p) return { score: 0, label: 'Not entered', tone: 'none' };
  const checks = passwordChecks(p, username);
  const met = checks.filter((c) => c.ok).length;
  if (met === checks.length) return p.length >= 16 ? { score: 4, label: 'Strong', tone: 'pass' } : { score: 3, label: 'Good', tone: 'pass' };
  return met >= checks.length - 2 ? { score: 2, label: 'Fair', tone: 'part' } : { score: 1, label: 'Weak', tone: 'fail' };
}
