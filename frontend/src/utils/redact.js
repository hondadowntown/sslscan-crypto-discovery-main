// Display-time masking of secrets in recorded text, using the server's approved rules from
// backend/src/services/securityGuard.js (sanitizeUntrustedPayload): the same three patterns and the
// same secret field names. Some records (for example scan-failure messages) reach the audit log
// without that sanitiser, so pages mask them again. Stored records are never changed.

const PRIVATE_KEY_RE = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----|-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/gi;
const AWS_KEY_RE = /\b(AKIA|ASIA)[0-9A-Z]{16}\b/g;
const SECRET_ASSIGN_RE = /((?:password|passwd|secret_key|private_key|api_secret|preshared_key|client_secret|pfx_password)\s*[:=]\s*['"]?)([^'"\s,}]+)/gi;
const FORBIDDEN_SECRET_FIELD_NAMES = new Set([
  'private_key',
  'private_key_pem',
  'ssh_private_key',
  'infra_password',
  'db_password',
  'cloud_secret_key',
  'aws_secret_access_key',
  'client_secret',
  'pfx_password',
]);

export const HIDDEN = '[hidden]';

function maskString(s, tally) {
  let text = s;
  const sub = (re, rep) => { text = text.replace(re, (...m) => { tally.n += 1; return typeof rep === 'function' ? rep(...m) : rep; }); };
  sub(PRIVATE_KEY_RE, '[private key hidden]');
  sub(AWS_KEY_RE, '[cloud key hidden]');
  sub(SECRET_ASSIGN_RE, (_m, keep) => `${keep}${HIDDEN}`);
  return text;
}

function maskValue(v, tally) {
  if (typeof v === 'string') return maskString(v, tally);
  if (Array.isArray(v)) return v.map((x) => maskValue(x, tally));
  if (v && typeof v === 'object') {
    const out = {};
    for (const [k, x] of Object.entries(v)) {
      if (FORBIDDEN_SECRET_FIELD_NAMES.has(k.toLowerCase())) { tally.n += 1; out[k] = HIDDEN; } else out[k] = maskValue(x, tally);
    }
    return out;
  }
  return v;
}

// Returns { text, count, json }: text is safe to show or export; json is the masked object when
// the recorded value is a JSON object or array (shown pretty-printed), otherwise null.
export function redact(value) {
  const tally = { n: 0 };
  let parsed = value;
  if (typeof value === 'string') {
    const t = value.trim();
    if ((t.startsWith('{') && t.endsWith('}')) || (t.startsWith('[') && t.endsWith(']'))) {
      try { parsed = JSON.parse(t); } catch { parsed = value; }
    }
  }
  if (parsed && typeof parsed === 'object') {
    const json = maskValue(parsed, tally);
    return { text: JSON.stringify(json), count: tally.n, json };
  }
  const text = value == null ? '' : maskString(String(value), tally);
  return { text, count: tally.n, json: null };
}
