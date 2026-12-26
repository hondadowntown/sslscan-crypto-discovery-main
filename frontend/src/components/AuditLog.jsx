import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { apiFetch } from '../api.js';
import { exportRowsCsv } from '../utils/tableExport.js';
import { formatEvidenceUtc } from '../utils/uiHelpers.js';
import {
  AUDIT_LIMIT, GROUPS, OTHER, OUTCOME_NOTE, NO_FILTER, isFiltered, prepare, filterRows, groupCounts, actorsOf,
  coverageText, CSV_COLUMNS, csvName, csvNote,
} from '../utils/auditView.js';

const fmtLocal = (v) => {
  const d = new Date(v);
  if (!v || Number.isNaN(d.getTime())) return 'Not recorded';
  return d.toLocaleString('en-GB', { day: '2-digit', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit' });
};
const zone = (() => { try { return Intl.DateTimeFormat().resolvedOptions().timeZone || 'local time'; } catch { return 'local time'; } })();

// PAGE-037: read-only audit log. Nothing here edits or deletes a record.
export default function AuditLog() {
  const [st, setSt] = useState({ data: null, loadedAt: null, state: 'loading', error: '' });
  const [f, setF] = useState(NO_FILTER);

  const load = useCallback(async () => {
    setSt((s) => ({ ...s, state: 'loading', error: '' }));
    try {
      const data = await apiFetch(`/api/audit?limit=${AUDIT_LIMIT}`);
      setSt({ data: Array.isArray(data) ? data : [], loadedAt: new Date().toISOString(), state: 'ok', error: '' });
    } catch (err) {
      // A failed refresh keeps the entries already shown, and says how old they are.
      setSt((s) => ({ ...s, state: 'error', error: err.message || 'Request failed' }));
    }
  }, []);
  useEffect(() => { load(); }, [load]);

  const all = useMemo(() => prepare(st.data), [st.data]);
  const has = st.data !== null;
  const rows = useMemo(() => filterRows(all, f), [all, f]);
  const counts = useMemo(() => groupCounts(all, f), [all, f]);
  const actors = useMemo(() => actorsOf(all), [all]);
  const set = (k, v) => setF((x) => ({ ...x, [k]: v }));
  const filtered = isFiltered(f);
  const busy = st.state === 'loading';
  const groups = [...GROUPS, ...(all.some((r) => r.group === 'other') || f.group === 'other' ? [OTHER] : [])];
  const n = (k) => (has ? counts[k] : busy ? '…' : '?');

  return (
    <div className="esx-define ogx-page aux-page rrx-page vpx-page">
      <p className="ogx-cue" role="note">
        Read-only record of actions in this app. Entries cannot be edited or deleted here. Secret values are hidden on this page and in the CSV; the stored entries are not changed.
      </p>

      <section className="esx-card" aria-labelledby="aux-filter-title">
        <div className="esx-head"><h2 id="aux-filter-title">Filter the log</h2></div>
        <div className="esx-body aux-body">
          <div className="aux-types" role="group" aria-labelledby="aux-type-label">
            <span id="aux-type-label" className="aux-label">Event type</span>
            <button type="button" className={`hsx-filter ${!f.group ? 'is-on' : ''}`} aria-pressed={!f.group} onClick={() => set('group', '')}>All <b>{n('all')}</b></button>
            {groups.map((g) => (
              <button key={g.key} type="button" className={`hsx-filter ${f.group === g.key ? 'is-on' : ''}`} aria-pressed={f.group === g.key} onClick={() => set('group', f.group === g.key ? '' : g.key)}>{g.label} <b>{n(g.key)}</b></button>
            ))}
          </div>
          <div className="aux-fields">
            <label className="aux-field">
              <span className="aux-label">Actor</span>
              <select className="adx-select" value={f.actor} onChange={(e) => set('actor', e.target.value)} disabled={!has}>
                <option value="">All actors{has ? ` (${actors.length})` : ''}</option>
                {actors.map((x) => <option key={x} value={x}>{x || 'Not recorded'}</option>)}
              </select>
            </label>
            <label className="aux-field aux-grow">
              <span className="aux-label">Search</span>
              <input type="search" className="adx-search" value={f.q} onChange={(e) => set('q', e.target.value)} aria-describedby="aux-search-hint" disabled={!has} />
              <small id="aux-search-hint" className="cbx-hint">Event, actor, subject and message. Hidden secrets cannot be searched.</small>
            </label>
            {filtered && <button type="button" className="esx-btn-ghost aux-clear" onClick={() => setF(NO_FILTER)}>Clear filters</button>}
          </div>
          <p className="aux-result" role="status" aria-live="polite">
            {has ? `Showing ${rows.length} of ${all.length} loaded entries${filtered ? ' that match the filters' : ''}.` : busy ? 'Loading the audit log…' : 'Unknown: the audit log could not be loaded.'}
          </p>
        </div>
      </section>

      <section className="esx-card esx-grow" aria-labelledby="aux-log-title">
        <div className="esx-head aux-head">
          <h2 id="aux-log-title">Entries</h2>
          <div className="aux-tools">
            <button type="button" className="esx-btn-ghost" onClick={load} disabled={busy} aria-describedby="aux-coverage">{busy && has ? 'Refreshing…' : 'Refresh'}</button>
            <button type="button" className="esx-btn-ghost" disabled={!has || !rows.length} aria-describedby="aux-csv-note"
              onClick={() => exportRowsCsv(csvName(), CSV_COLUMNS, rows)}>Export {has ? rows.length : ''} entr{has && rows.length === 1 ? 'y' : 'ies'} (CSV)</button>
          </div>
        </div>
        <div className="esx-body aux-body">
          {st.state === 'error' && (
            <div className="rrx-error plx-banner" role="alert">
              {has ? `Refresh failed (${st.error}). The entries below are the ones loaded at ${formatEvidenceUtc(st.loadedAt)}.`
                : `The audit log could not be loaded (${st.error}), so it is not known which entries exist.`}{' '}
              <button type="button" className="rrx-link" onClick={load}>Try again</button>
            </div>
          )}
          {has && <p id="aux-coverage" className="cbx-hint">{coverageText(all.length, st.loadedAt)}</p>}
          {has && <p id="aux-csv-note" className="cbx-hint">{csvNote(rows.length, all.length, st.loadedAt, f)}</p>}
          {has && <p className="cbx-hint">{OUTCOME_NOTE} Times are shown in your time zone ({zone}) with UTC below.</p>}
          {!has && busy && <p className="cbx-hint">Loading the entries…</p>}
          {has && !all.length && <p className="aux-empty">The audit log returned no entries.</p>}
          {has && all.length > 0 && !rows.length && (
            <p className="aux-empty">No entries match these filters. <button type="button" className="rrx-link" onClick={() => setF(NO_FILTER)}>Clear filters</button></p>
          )}
          {rows.length > 0 && (
            <div className="arx-table adx-table aux-table" role="region" aria-labelledby="aux-cap" tabIndex={0}>
              <table>
                <caption id="aux-cap">Audit log entries, newest first</caption>
                <thead><tr><th scope="col">Time ({zone})</th><th scope="col">Actor</th><th scope="col">Event</th><th scope="col">Outcome</th><th scope="col">Subject</th><th scope="col">Message</th></tr></thead>
                <tbody>
                  {rows.map((r) => (
                    <tr key={r.id}>
                      <td className="aux-time"><time dateTime={r.at || undefined}>{fmtLocal(r.at)}</time>{r.utc && <small>{r.utc}</small>}</td>
                      <td className="aux-actor">{r.actor || 'Not recorded'}</td>
                      <td className="aux-event">{r.label}</td>
                      <td><span className={`aux-out aux-out-${r.outcome.tone}`}>{r.outcome.label}</span></td>
                      <td className="aux-subject">{r.subject ? <code>{r.subject}</code> : <span className="aux-none">None</span>}</td>
                      <td className="aux-msg">
                        {r.summary ? <span className="aux-summary">{r.summary}</span> : <span className="aux-none">No message</span>}
                        {(r.truncated || r.json || r.hidden > 0) && (
                          <details className="aux-details">
                            <summary>{r.truncated ? 'Full message' : 'Details'}<span className="arx-sr"> of entry {r.id}, {r.label}</span></summary>
                            {r.hidden > 0 && <p className="aux-hidden">{r.hidden} secret value{r.hidden === 1 ? '' : 's'} hidden.</p>}
                            <pre className="aux-pre">{r.json ? JSON.stringify(r.json, null, 2) : r.details}</pre>
                            <p className="aux-id">Entry {r.id}</p>
                          </details>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </section>
    </div>
  );
}
