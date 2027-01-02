/**
 * Enterprise Security Guard, Multi-Tenant Isolation, Server-Side RBAC,
 * Untrusted Scanner/Upload Sanitizer, Zero Secret Storage, AES-256-GCM At-Rest Helper,
 * Authorized Scanner Dispatch Gate & Signed Backup Verification (Sections 25 & 28).
 */

import crypto from 'node:crypto';
import { evaluateApiCompatibility } from './scannerContractValidator.js';
import { cloudAccountsOf, isCloudScanRequest } from './cloudScan.js';
import { codeFoldersOf, isCodeScanRequest } from './codeScan.js';

// ---------------------------------------------------------------------------
// 1. Server-Side RBAC Permission Matrix (Section 28)
// ---------------------------------------------------------------------------
export const ROLE_PERMISSIONS = {
  admin: ['*'],
  architect: [
    'read:all',
    'write:assessments',
    'write:scans',
    'write:assets_verify',
    'write:cbom_ingest',
    'write:hndl',
    'write:agility_vendor',
    'write:compliance_validate',
    'write:migration_tasks',
    'write:warnings',
    'export:reports',
  ],
  analyst: [
    'read:all',
    'write:assessments',
    'write:scans',
    'write:assets_verify',
    'write:cbom_ingest',
    'write:warnings',
    'write:migration_tasks',
    'export:reports',
  ],
  auditor: ['read:all', 'read:audit', 'export:reports'],
  executive: ['read:all', 'export:reports'],
};

// The roles a user record may hold. Anything else is refused by POST /enterprise/users.
export const VALID_ROLES = Object.keys(ROLE_PERMISSIONS);

export function hasPermission(role, permission) {
  const normRole = String(role || '').toLowerCase();
  const perms = ROLE_PERMISSIONS[normRole] || [];
  if (perms.includes('*')) return true;
  return perms.includes(permission);
}

export function requirePermission(permission) {
  return (req, res, next) => {
    const role = req.user?.role || 'auditor';
    if (!hasPermission(role, permission)) {
      return res.status(403).json({
        error: `Forbidden: role "${role}" lacks required server-side permission "${permission}".`,
      });
    }
    return next();
  };
}

// ---------------------------------------------------------------------------
// 2. Untrusted Scanner Payload & Upload Sanitizer — Zero Secret Storage (Section 28)
// ---------------------------------------------------------------------------
const PRIVATE_KEY_RE = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----|-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/gi;
const AWS_KEY_RE = /\b(AKIA|ASIA)[0-9A-Z]{16}\b/g;
const SECRET_ASSIGN_RE = /((?:password|passwd|secret_key|private_key|api_secret|preshared_key|client_secret|pfx_password)\s*[:=]\s*['"]?)([^'"\s,}]+)/gi;
const SCRIPT_TAG_RE = /<\s*script[^>]*>[\s\S]*?<\s*\/\s*script\s*>|javascript:/gi;
const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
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

/**
 * Recursively sanitize untrusted scanner telemetry or user-submitted JSON:
 *   - Drops prototype-pollution keys (`__proto__`, `constructor`, `prototype`)
 *   - Strips/redacts PEM/SSH private keys, AWS keys, passwords/secrets, and `<script>` / `javascript:` payloads
 *   - Flags `secretsRedactedCount` so SaaS can audit/reject secret-bearing submissions
 */
export function sanitizeUntrustedPayload(input, stats = { secretsRedactedCount: 0, xssStrippedCount: 0, secretFieldsBlocked: [] }) {
  if (input === null || input === undefined) return { sanitized: input, stats };

  if (typeof input === 'string') {
    let out = input;
    if (PRIVATE_KEY_RE.test(out)) {
      PRIVATE_KEY_RE.lastIndex = 0;
      out = out.replace(PRIVATE_KEY_RE, '[REDACTED_PRIVATE_KEY_BLOCKED_BY_SAAS]');
      stats.secretsRedactedCount += 1;
    }
    if (AWS_KEY_RE.test(out)) {
      AWS_KEY_RE.lastIndex = 0;
      out = out.replace(AWS_KEY_RE, '[REDACTED_CLOUD_KEY]');
      stats.secretsRedactedCount += 1;
    }
    if (SECRET_ASSIGN_RE.test(out)) {
      SECRET_ASSIGN_RE.lastIndex = 0;
      out = out.replace(SECRET_ASSIGN_RE, '$1[REDACTED_SECRET]');
      stats.secretsRedactedCount += 1;
    }
    if (SCRIPT_TAG_RE.test(out)) {
      SCRIPT_TAG_RE.lastIndex = 0;
      out = out.replace(SCRIPT_TAG_RE, '[STRIPPED_ACTIVE_CONTENT]');
      stats.xssStrippedCount += 1;
    }
    return { sanitized: out, stats };
  }

  if (Array.isArray(input)) {
    const arr = input.map((item) => sanitizeUntrustedPayload(item, stats).sanitized);
    return { sanitized: arr, stats };
  }

  if (typeof input === 'object') {
    const clean = {};
    for (const [k, v] of Object.entries(input)) {
      if (FORBIDDEN_KEYS.has(k)) continue;
      if (FORBIDDEN_SECRET_FIELD_NAMES.has(k.toLowerCase())) {
        stats.secretsRedactedCount += 1;
        stats.secretFieldsBlocked.push(k);
        continue; // NEVER store customer infrastructure credentials or cryptographic secrets!
      }
      clean[k] = sanitizeUntrustedPayload(v, stats).sanitized;
    }
    return { sanitized: clean, stats };
  }

  return { sanitized: input, stats };
}

const ALLOWED_UPLOAD_EXT = new Set(['.json', '.txt', '.csv', '.md', '.pdf', '.xml']);
const BLOCKED_UPLOAD_MIME_RE = /(html|javascript|ecmascript|x-sh|x-msdownload|x-executable|x-dosexec|php)/i;

export function validateSafeUpload({ filename = 'evidence.txt', mimeType = 'text/plain', content = '' }) {
  const name = String(filename || 'evidence.txt').trim();
  const extIdx = name.lastIndexOf('.');
  const ext = extIdx >= 0 ? name.slice(extIdx).toLowerCase() : '.txt';
  if (!ALLOWED_UPLOAD_EXT.has(ext)) {
    return { safe: false, error: `Disallowed upload file extension "${ext}". Only passive evidence formats (.json, .txt, .csv, .md, .pdf, .xml) are permitted.` };
  }
  if (BLOCKED_UPLOAD_MIME_RE.test(String(mimeType || ''))) {
    return { safe: false, error: `Disallowed executable/active MIME type "${mimeType}".` };
  }
  const strContent = String(content || '');
  if (Buffer.byteLength(strContent, 'utf8') > 2 * 1024 * 1024) {
    return { safe: false, error: 'Upload exceeds 2 MB passive evidence limit.' };
  }
  const { sanitized, stats } = sanitizeUntrustedPayload(strContent);
  if (stats.secretsRedactedCount > 0) {
    return { safe: false, error: 'Upload rejected: private key or customer credential secret detected. SaaS never stores cryptographic secrets or infrastructure credentials.' };
  }
  return {
    safe: true,
    sanitizedContent: sanitized,
    sha256: crypto.createHash('sha256').update(sanitized).digest('hex'),
  };
}

// ---------------------------------------------------------------------------
// 3. Authorized & Compatible Scanner Dispatch Gate (Section 25)
// ---------------------------------------------------------------------------
export function canDispatchJobToScanner(job, scanner) {
  if (!scanner) return { allowed: false, reason: 'Scanner record not found.' };
  if (scanner.registration_state !== 'approved') {
    return { allowed: false, reason: `Scanner "${scanner.id}" is "${scanner.registration_state}" (must be approved).` };
  }
  if (!scanner.is_active) {
    return { allowed: false, reason: `Scanner "${scanner.id}" is deactivated.` };
  }

  // Tenant isolation check
  const jobOrg = job.org_id || 'org-default';
  const scnOrg = scanner.org_id || 'org-default';
  if (jobOrg !== scnOrg) {
    return { allowed: false, reason: `Tenant mismatch: job belongs to "${jobOrg}" but scanner belongs to "${scnOrg}".` };
  }

  // Capacity check
  const maxJobs = Number(scanner.max_concurrent_jobs || 2);
  const activeJobs = Number(scanner.active_jobs_count || 0);
  if (activeJobs >= maxJobs) {
    return { allowed: false, reason: `Scanner "${scanner.id}" at capacity (${activeJobs}/${maxJobs} active jobs).` };
  }

  // API Compatibility check
  const compat = evaluateApiCompatibility(scanner.api_schema_version || '2.0');
  if (!compat.compatible) {
    return { allowed: false, reason: compat.reason };
  }

  // Explicit scanner assignment check
  const req = typeof job.request_json === 'string' ? JSON.parse(job.request_json) : (job.request || job.request_json || {});
  const assigned = req.assigned_scanner_id;
  if (assigned && assigned !== 'auto' && assigned !== scanner.id) {
    return { allowed: false, reason: `Job explicitly assigned to scanner "${assigned}".` };
  }

  // A code scan is not a network target: a scanner that cannot do it would treat the name as a host.
  if (isCodeScanRequest(req) && !codeFoldersOf(scanner)) {
    return { allowed: false, reason: `Scanner "${scanner.id}" cannot scan source code.` };
  }

  // A cloud scan runs only where its login is saved.
  if (isCloudScanRequest(req) && !cloudAccountsOf(scanner)?.includes(req.cloud_account)) {
    return { allowed: false, reason: `Scanner "${scanner.id}" does not have the AWS login for this scan.` };
  }

  // Authorized Scope check (if scanner restricts allowed scopes)
  const authScopes = typeof scanner.authorized_scopes_json === 'string'
    ? JSON.parse(scanner.authorized_scopes_json)
    : (scanner.authorized_scopes || scanner.authorized_scopes_json || null);

  if (Array.isArray(authScopes) && authScopes.length > 0 && !authScopes.includes('*')) {
    const targetHost = String(job.host || '');
    const allowedMatch = authScopes.some((prefix) => targetHost === prefix || targetHost.startsWith(prefix.replace(/\/\d+$/, '').replace(/\.0$/, '.')));
    if (!allowedMatch) {
      return { allowed: false, reason: `Target "${targetHost}" is outside scanner authorized scopes.` };
    }
  } else if (authScopes && typeof authScopes === 'object' && !Array.isArray(authScopes)) {
    const meta = req.asset_metadata || {};
    if (Array.isArray(authScopes.applications) && authScopes.applications.length > 0 && !authScopes.applications.includes('*')) {
      if (meta.application_name && !authScopes.applications.includes(meta.application_name)) {
        return { allowed: false, reason: `Application "${meta.application_name}" is outside scanner authorized scopes.` };
      }
    }
    if (Array.isArray(authScopes.environments) && authScopes.environments.length > 0 && !authScopes.environments.includes('*')) {
      if (meta.environment && !authScopes.environments.includes(meta.environment)) {
        return { allowed: false, reason: `Environment "${meta.environment}" is outside scanner authorized scopes.` };
      }
    }
    if (Array.isArray(authScopes.cidrs) && authScopes.cidrs.length > 0 && !authScopes.cidrs.includes('*')) {
      const targetHost = String(job.host || '');
      const allowedMatch = authScopes.cidrs.some((prefix) => targetHost === prefix || targetHost.startsWith(prefix.replace(/\/\d+$/, '').replace(/\.0$/, '.')));
      if (!allowedMatch) {
        return { allowed: false, reason: `Target "${targetHost}" is outside scanner authorized CIDR scopes.` };
      }
    }
  }

  // Required Engine / Tool compatibility check
  const availEngines = typeof scanner.available_engines_json === 'string'
    ? JSON.parse(scanner.available_engines_json)
    : (scanner.available_engines || scanner.available_engines_json || null);
  if (Array.isArray(availEngines) && availEngines.length > 0) {
    if (String(req.scan_mode || '').toLowerCase() === 'cbom-lens' && !availEngines.includes('cbom_lens') && !availEngines.includes('cbom-lens')) {
      return { allowed: false, reason: 'Scanner lacks required cbom-lens engine.' };
    }
  }

  return { allowed: true, reason: 'Authorized and compatible.' };
}

// ---------------------------------------------------------------------------
// 4. AES-256-GCM At-Rest Encryption & Signed Backup Integrity (Section 28)
// ---------------------------------------------------------------------------
function getEncryptionKey() {
  const secret = process.env.DATA_ENCRYPTION_KEY || process.env.ADMIN_TOKEN || 'zeno-default-dev-key-change-in-prod';
  return crypto.createHash('sha256').update(secret).digest();
}

export function encryptAtRest(plaintext) {
  const key = getEncryptionKey();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const enc = Buffer.concat([cipher.update(String(plaintext), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `enc:v1:${iv.toString('hex')}:${tag.toString('hex')}:${enc.toString('hex')}`;
}

export function decryptAtRest(ciphertext) {
  if (!String(ciphertext || '').startsWith('enc:v1:')) return ciphertext;
  const [, , ivHex, tagHex, dataHex] = String(ciphertext).split(':');
  const decipher = crypto.createDecipheriv('aes-256-gcm', getEncryptionKey(), Buffer.from(ivHex, 'hex'));
  decipher.setAuthTag(Buffer.from(tagHex, 'hex'));
  const dec = Buffer.concat([decipher.update(Buffer.from(dataHex, 'hex')), decipher.final()]);
  return dec.toString('utf8');
}

export function signBackupManifest(manifestString) {
  const key = getEncryptionKey();
  return crypto.createHmac('sha256', key).update(String(manifestString)).digest('hex');
}

export function verifyBackupSignature(manifestString, signatureHex) {
  const expected = signBackupManifest(manifestString);
  const a = Buffer.from(expected, 'hex');
  const b = Buffer.from(String(signatureHex || ''), 'hex');
  if (a.length !== b.length || a.length === 0) return false;
  return crypto.timingSafeEqual(a, b);
}
