// PAGE-037 Audit Logs: read-only view of GET /api/audit. Pure logic only (no React).
import { redact } from './redact.js';
import { formatEvidenceUtc } from './uiHelpers.js';

// The server returns the newest entries first, at most 1000, with no date filter or paging.
export const AUDIT_LIMIT = 1000;

export const GROUPS = [
  { key: 'scan', label: 'Scans', re: /^(scan_|job_|request_)/ },
  { key: 'scope', label: 'Scopes', re: /^scope_/ },
  { key: 'scanner', label: 'Scanners', re: /^(worker_|scanner_)/ },
  { key: 'admin', label: 'Settings & users', re: /^(user_|organization_|methodology_|baseline_|residency_|backup_)/ },
];
export const OTHER = { key: 'other', label: 'Other' };

export const groupOf = (action) => (GROUPS.find((g) => g.re.test(String(action || ''))) || OTHER).key;

export function actionLabel(action) {
  const s = String(action || '').replace(/_/g, ' ').trim();
  return s ? s[0].toUpperCase() + s.slice(1) : 'Not recorded';
}

// audit_logs has no outcome column: an outcome is shown only where the event name states one.
export function outcomeOf(action) {
  const a = String(action || '');
  if (/_failed$/.test(a)) return { tone: 'fail', label: 'Failed' };
  if (/_skipped$/.test(a)) return { tone: 'warn', label: 'Skipped' };
  if (a === 'scan_completed') return { tone: 'ok', label: 'Completed' };
  return { tone: 'none', label: 'Not stated' };
}
export const OUTCOME_NOTE = 'The log has no outcome field. An outcome is shown only where the event name states it (failed, skipped, scan completed); other entries record that the action took place.';

export const SUMMARY_MAX = 120;

export function prepare(audit) {
  return (Array.isArray(audit) ? audit : []).map((a) => {
    const masked = redact(a.details);
    const subject = redact(a.subject).text;
    const first = masked.text.trim().split(/\r?\n/)[0] || '';
    const summary = first.length > SUMMARY_MAX ? `${first.slice(0, SUMMARY_MAX - 1).trimEnd()}…` : first;
    const label = actionLabel(a.action);
    return {
      id: a.id, at: a.created_at, utc: formatEvidenceUtc(a.created_at), actor: a.actor || '', action: a.action || '', label,
      group: groupOf(a.action), outcome: outcomeOf(a.action), subject, details: masked.text, json: masked.json,
      summary, truncated: summary !== masked.text.trim(), hidden: masked.count + redact(a.subject).count,
      // Search covers only what the page shows, so a hidden secret cannot be found by typing it.
      search: `${label} ${a.action} ${a.actor} ${subject} ${masked.text}`.toLowerCase(),
    };
  });
}

export const NO_FILTER = { group: '', actor: '', q: '' };
export const isFiltered = (f) => Boolean(f.group || f.actor || f.q.trim());

const matchesRest = (r, f) => (!f.actor || r.actor === f.actor) && (!f.q.trim() || r.search.includes(f.q.trim().toLowerCase()));

export function filterRows(rows, f) {
  return rows.filter((r) => (!f.group || r.group === f.group) && matchesRest(r, f));
}

// Event-type counts honour the actor and search filters, so the type counts add up to "All".
export function groupCounts(rows, f) {
  const rest = rows.filter((r) => matchesRest(r, f));
  const counts = { all: rest.length };
  for (const g of [...GROUPS, OTHER]) counts[g.key] = rest.filter((r) => r.group === g.key).length;
  return counts;
}

export function actorsOf(rows) {
  return [...new Set(rows.map((r) => r.actor))].sort((a, b) => a.localeCompare(b));
}

export function filterText(f) {
  const g = [...GROUPS, OTHER].find((x) => x.key === f.group);
  return [g ? `event type ${g.label}` : 'all event types', f.actor ? `actor ${f.actor}` : 'all actors', f.q.trim() ? `search "${f.q.trim()}"` : 'no search'].join(', ');
}

export function coverageText(loaded, loadedAt) {
  const when = loadedAt ? ` at ${formatEvidenceUtc(loadedAt)}` : '';
  const base = `${loaded} entr${loaded === 1 ? 'y' : 'ies'} loaded${when}, newest first.`;
  return loaded >= AUDIT_LIMIT
    ? `${base} The server returns at most ${AUDIT_LIMIT} entries and has no paging or date filter, so older entries exist but cannot be shown here.`
    : `${base} This is the whole log the server returned.`;
}

export const CSV_COLUMNS = [
  { key: 'utc', label: 'Time (UTC)', exportValue: (r) => r.at || '' },
  { key: 'actor', label: 'Actor' },
  { key: 'action', label: 'Action' },
  { key: 'outcome', label: 'Outcome', exportValue: (r) => r.outcome.label },
  { key: 'subject', label: 'Subject' },
  { key: 'details', label: 'Details (secrets hidden)' },
];

export function csvName(now = new Date()) {
  const p = (n) => String(n).padStart(2, '0');
  return `audit-log_${now.getUTCFullYear()}${p(now.getUTCMonth() + 1)}${p(now.getUTCDate())}-${p(now.getUTCHours())}${p(now.getUTCMinutes())}Z.csv`;
}

export function csvNote(count, loaded, loadedAt, f) {
  return `The CSV holds the ${count} entr${count === 1 ? 'y' : 'ies'} shown (${filterText(f)}) out of ${loaded} loaded${loadedAt ? ` at ${formatEvidenceUtc(loadedAt)}` : ''}. Secrets stay hidden as on this page, and a cell that starts with = + - or @ gets a leading ' so a spreadsheet shows it as text.`;
}
