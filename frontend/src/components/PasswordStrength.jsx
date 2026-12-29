import React from 'react';
import { passwordChecks, passwordStrength } from '../utils/passwordPolicy.js';

// Prompt 25: strength meter and the rules a new password must meet. The password itself is never
// rendered; only whether each rule is met.
export default function PasswordStrength({ password, username = '', id }) {
  const s = passwordStrength(password, username);
  const checks = passwordChecks(password, username);
  return (
    <div className="pwx" id={id}>
      <div className="pwx-meter" role="meter" aria-label="Password strength" aria-valuemin={0} aria-valuemax={4} aria-valuenow={s.score} aria-valuetext={s.label}>
        {[1, 2, 3, 4].map((i) => <span key={i} className={`pwx-bar${i <= s.score ? ` pwx-on pwx-${s.tone}` : ''}`} />)}
        <span className={`pwx-label pwx-t-${s.tone}`}>{s.label}</span>
      </div>
      <ul className="pwx-rules">
        {checks.map((c) => <li key={c.id} className={c.ok ? 'pwx-ok' : ''}><span aria-hidden="true">{c.ok ? '✓' : '○'}</span> {c.label}<span className="arx-sr">{c.ok ? ': met' : ': not met yet'}</span></li>)}
      </ul>
    </div>
  );
}
