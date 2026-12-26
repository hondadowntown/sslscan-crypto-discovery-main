import { redact } from './redact.js';

// PAGE-036 Notifications: pop-up preferences (this browser) kept apart from the scan events
// the server records in its audit log. Pure logic only, so it can be tested without React.

// The pop-ups App.jsx shows, and exactly what starts each one (see the effects on `scans` and `workers`).
export const NOTIFY_ROWS = [
  { key: 'scan_completed', label: 'Scan finished', about: 'When a scan ends as Completed, Completed with Warnings or Partially Completed.' },
  { key: 'scan_failed', label: 'Scan failed or cancelled', about: 'When a scan ends as Failed or Cancelled, without results.' },
  { key: 'scanner_offline', label: 'Scanner disconnected', about: 'When a scanner has not signed in for 5 minutes.' },
  { key: 'scanner_online', label: 'Scanner connected', about: 'When a scanner signs in again.' },
];

export const PREF_SCOPE = [
  'Saved in this browser only. Other browsers, devices and users keep their own choices.',
  'Pop-ups appear only while the app is open here. Email, Slack and Teams delivery are not available in this version.',
  'These choices do not change what the server records: the scan events on this page are logged either way.',
];

export function prefsStatus(stored) {
  return stored ? 'Your saved choices for this browser are in use.' : 'The default choices are in use: nothing has been saved in this browser yet.';
}

export function changedPrefs(saved, draft) {
  return NOTIFY_ROWS.filter((r) => Boolean(saved?.[r.key]) !== Boolean(draft?.[r.key])).map((r) => r.key);
}

export function unsavedText(changed) {
  if (!changed.length) return 'No unsaved changes.';
  return `${changed.length} unsaved change${changed.length === 1 ? '' : 's'}: nothing applies until you save.`;
}

// Audit actions shown as scan events. The server writes scan_completed and scan_failed today;
// job_failed and scan_cancelled are kept so older or future rows still show.
export const EVENT_ACTIONS = ['scan_completed', 'scan_failed', 'job_failed', 'scan_cancelled'];
export const AUDIT_LIMIT = 200;
export const EVENT_LIMIT = 40;
export const NOT_RECORDED = 'Cancelled scans and scanner connections are not written to the audit log, so they are not listed here, although they can still show a pop-up.';

// Masking uses the shared server rules (utils/redact.js): scan-failure messages reach the audit log
// without the server sanitiser, so they are masked again before display.
export { redact };

const SEVERITY = {
  failed: { tone: 'fail', label: 'Failed' },
  cancelled: { tone: 'warn', label: 'Cancelled' },
  warnings: { tone: 'warn', label: 'Completed with warnings' },
  partial: { tone: 'warn', label: 'Partially completed' },
  completed: { tone: 'ok', label: 'Completed' },
};

export function severityOf(action, scan) {
  if (action === 'scan_failed' || action === 'job_failed') return { ...SEVERITY.failed, basis: 'From the event type.' };
  if (action === 'scan_cancelled') return { ...SEVERITY.cancelled, basis: 'From the event type.' };
  if (scan?.status === 'Completed with Warnings') return { ...SEVERITY.warnings, basis: "From the scan's current status." };
  if (scan?.status === 'Partially Completed') return { ...SEVERITY.partial, basis: "From the scan's current status." };
  if (scan?.status === 'Completed') return { ...SEVERITY.completed, basis: "From the scan's current status." };
  return { ...SEVERITY.completed, basis: 'From the event type. The scan is not in the loaded scan list, so warnings are not known.' };
}

const GENERIC = /^(scan failed|scan .* completed via python worker\.)$/i;

export function summaryOf(event, scan) {
  const target = scan?.host ? ` on ${scan.host}${Number(scan.port) > 0 ? `:${scan.port}` : ''}` : '';
  const verb = { scan_completed: 'finished', scan_failed: 'failed', job_failed: 'failed', scan_cancelled: 'was cancelled' }[event.action] || event.action;
  const title = `Scan ${event.subject || '(no id)'}${target} ${verb}`;
  const { text } = redact(event.details);
  const first = text.trim().split(/\r?\n/)[0];
  const reason = verb !== 'finished' && first && !GENERIC.test(first) ? (first.length > 90 ? `${first.slice(0, 89).trimEnd()}…` : first) : '';
  return { title, reason };
}

export function eventRows(audit, scans) {
  const all = Array.isArray(audit) ? audit : [];
  const byId = new Map((Array.isArray(scans) ? scans : []).map((s) => [String(s.id), s]));
  const matched = all.filter((a) => EVENT_ACTIONS.includes(a.action));
  const rows = matched.slice(0, EVENT_LIMIT).map((a) => {
    const scan = byId.get(String(a.subject)) || null;
    const { text, count } = redact(a.details);
    return { id: a.id, at: a.created_at, actor: a.actor, subject: a.subject, severity: severityOf(a.action, scan), ...summaryOf(a, scan), details: text, hidden: count };
  });
  return { rows, matched: matched.length, read: all.length, mayBeOlder: all.length >= AUDIT_LIMIT };
}

export function coverageText({ rows, matched, read, mayBeOlder }) {
  if (!read) return 'The audit log returned no entries, so no scan events have been recorded yet.';
  const base = `Showing ${rows.length} of ${matched} scan event${matched === 1 ? '' : 's'} found in the latest ${read} audit log entr${read === 1 ? 'y' : 'ies'}.`;
  return mayBeOlder ? `${base} Older events may exist: see Audit Logs.` : base;
}
