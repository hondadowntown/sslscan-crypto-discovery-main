import React from 'react';
import { formatEvidenceUtc } from '../utils/uiHelpers.js';

// Protocols sslscan tests on every TLS endpoint, oldest first.
export const TLS_PROTOCOLS = [
  { label: 'SSL 2.0', deprecated: true },
  { label: 'SSL 3.0', deprecated: true },
  { label: 'TLS 1.0', deprecated: true },
  { label: 'TLS 1.1', deprecated: true },
  { label: 'TLS 1.2', deprecated: false },
  { label: 'TLS 1.3', deprecated: false, preferred: true },
];
const DEPRECATED = TLS_PROTOCOLS.filter((p) => p.deprecated).map((p) => p.label);

const WEAK_CIPHER_RE = /3DES|RC4|(^|[^3])DES-|NULL|EXPORT|MD5/i;
const GROUP_RE = /^(x25519|x448|secp|sect|brainpool|ffdhe|.*mlkem|.*kyber)/i;
const PQC_GROUP_RE = /mlkem|kyber/i;

export const RESULT_ORDER = { fail: 0, warn: 1, pass: 2 };

export const isOnline = (w) =>
  typeof w.connected === 'boolean' ? w.connected : String(w.status || '').toLowerCase() === 'online';

export const hasPqc = (s) => s.pqc_status === 'hybrid_advertised_or_negotiated' || s.pqc_status === 'pure_pqc';

export const isTls = (s) => s.crypto_status === 'confirmed_tls';
export const isSsh = (s) => s.crypto_status === 'confirmed_ssh';

/** Key-exchange groups offered by a TLS service (e.g. x25519, secp256r1, X25519MLKEM768). */
export function keyExchangeGroups(svc) {
  return (svc.algorithms || [])
    .filter((a) => GROUP_RE.test(a))
    .map((a) => a.replace(/\s*\(.*\)$/, ''));
}
export const isPqcGroup = (g) => PQC_GROUP_RE.test(g);

export function weakCiphers(svc) {
  return (svc.algorithms || []).filter((a) => WEAK_CIPHER_RE.test(a));
}

/** Pass / warn / fail for one TLS service, with a plain reason. */
export function checkTls(svc) {
  const enabled = new Set(svc.tls_ssh_versions || []);
  const weak = DEPRECATED.filter((v) => enabled.has(v));
  const ciphers = weakCiphers(svc);
  const problems = [];
  if (weak.length) problems.push(`Disable ${weak.join(', ')}`);
  if (ciphers.length) problems.push(`Remove ${ciphers.join(', ')}`);

  let result = 'pass';
  let reason = 'Only TLS 1.2 / 1.3 with strong ciphers';
  if (problems.length) {
    result = 'fail';
    reason = problems.join('; ');
  } else if (!enabled.has('TLS 1.3')) {
    result = 'warn';
    reason = 'Enable TLS 1.3';
  }
  return { enabled, weak, ciphers, result, reason };
}

export function checkSsh(svc) {
  const version = (svc.tls_ssh_versions || [])[0] || 'SSH';
  const legacy = /SSH 1\./.test(version) && !/1\.99/.test(version);
  return { version, result: legacy ? 'fail' : 'pass', reason: legacy ? 'SSH protocol 1 is insecure' : 'SSH 2.0' };
}

/** Plain-language reason a port could not be checked. */
export function uncheckedReason(svc) {
  switch (svc.crypto_status) {
    case 'confirmed_plaintext':
      return 'Plain HTTP, no encryption';
    case 'identified_service':
      return `${String(svc.detected_protocol || 'Service').toUpperCase()}, no TLS detected`;
    case 'unsupported_protocol':
      return `${String(svc.detected_protocol || 'This service').toUpperCase()} does not use direct TLS`;
    case 'failed_handshake':
      return 'TLS handshake failed';
    case 'open_port_only':
      return 'Port open, service not identified';
    case 'not_assessed':
      return 'Not scanned yet';
    default:
      return svc.crypto_status || 'Unknown';
  }
}

export function lastScanLabel(enterpriseData, scans) {
  const meth = enterpriseData?.methodology || {};
  const latest = (scans || []).find(
    (s) => s.completed_at || String(s.status || '').toLowerCase().includes('completed')
  );
  return formatEvidenceUtc(meth.last_evidence_at || latest?.completed_at) || 'No scan yet';
}

export function shortDate(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '—';
  return d.toISOString().slice(0, 16).replace('T', ' ');
}

export const pct = (n, d) => (d > 0 ? Math.round((n / d) * 100) : 0);

/* ------------------------------------------------------------------ */
/* Small presentational pieces                                         */
/* ------------------------------------------------------------------ */

const RESULT_PILL = {
  pass: ['zd-pill-success', 'Pass'],
  warn: ['zd-pill-warning', 'Warning'],
  fail: ['zd-pill-error', 'Fail'],
};

export function ResultPill({ result, children }) {
  const [cls, text] = RESULT_PILL[result] || ['zd-pill-neutral', result];
  return <span className={`zd-pill ${cls}`}>{children || text}</span>;
}

export function Tag({ tone = 'neutral', children, title }) {
  return <span className={`zd-proto zd-proto-${tone}`} title={title}>{children}</span>;
}

export function ProtocolCell({ on, deprecated, preferred }) {
  let tone = 'neutral';
  if (on && deprecated) tone = 'bad';
  else if (on) tone = 'good';
  else if (preferred) tone = 'warn';
  return <Tag tone={tone}>{on ? 'On' : 'Off'}</Tag>;
}

export function StatTile({ label, value, unit, foot, tone, onClick }) {
  const Comp = onClick ? 'button' : 'div';
  return (
    <Comp type={onClick ? 'button' : undefined} className={`zd-card zd-stat ${onClick ? 'zd-stat-click' : ''}`} onClick={onClick}>
      <p className="zd-stat-label">{label}</p>
      <p className={`zd-stat-val ${tone ? `zd-tone-${tone}` : ''}`}>
        {value}
        {unit && <span className="zd-stat-unit">{unit}</span>}
      </p>
      {foot && <p className="zd-stat-foot">{foot}</p>}
    </Comp>
  );
}

export function PageHeader({ title, subtitle, children }) {
  return (
    <section className="zd-top-row">
      <div className="zd-title-wrap">
        <h1 className="zd-h1">{title}</h1>
        {subtitle && <p className="zd-subtitle">{subtitle}</p>}
      </div>
      {children && <div className="zd-actions">{children}</div>}
    </section>
  );
}

export function Panel({ title, hint, right, children, footer }) {
  return (
    <section className="zd-table-panel">
      <div className="zd-table-head">
        <div>
          <h2 className="zd-h2">{title}</h2>
          {hint && <p className="zd-panel-hint">{hint}</p>}
        </div>
        {right}
      </div>
      {children}
      {footer && <div className="zd-table-foot">{footer}</div>}
    </section>
  );
}

export function Meter({ value, tone }) {
  const v = Math.max(0, Math.min(100, Number(value) || 0));
  return (
    <div className="zd-meter" aria-hidden="true">
      <div className={`zd-meter-fill zd-meter-${tone || 'primary'}`} style={{ width: `${v}%` }} />
    </div>
  );
}

export function Segmented({ options, value, onChange }) {
  return (
    <div className="zd-seg" role="tablist">
      {options.map(([key, label]) => (
        <button
          key={key}
          type="button"
          role="tab"
          aria-selected={value === key}
          className={`zd-seg-btn ${value === key ? 'is-active' : ''}`}
          onClick={() => onChange(key)}
        >
          {label}
        </button>
      ))}
    </div>
  );
}

export function Loading() {
  return (
    <div className="z-dash">
      <div className="zd-card-lg" style={{ textAlign: 'center', padding: 36 }}>
        <p className="zd-subtitle">Loading scan results…</p>
      </div>
    </div>
  );
}
