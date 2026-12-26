import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { apiFetch } from '../api.js';
import { getNotifyPrefs, setNotifyPrefs, hasStoredPrefs } from '../utils/notifyPrefs.js';
import { formatEvidenceUtc } from '../utils/uiHelpers.js';
import {
  NOTIFY_ROWS, PREF_SCOPE, prefsStatus, changedPrefs, unsavedText,
  AUDIT_LIMIT, NOT_RECORDED, eventRows, coverageText,
} from '../utils/notificationsView.js';

const fmtLocal = (v) => {
  const d = new Date(v);
  if (!v || Number.isNaN(d.getTime())) return '—';
  return d.toLocaleString('en-GB', { day: '2-digit', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit' });
};

// PAGE-036: pop-up preferences (this browser, explicit Save) kept apart from recorded scan events.
export default function NotificationSettings({ ctx }) {
  const [saved, setSaved] = useState(getNotifyPrefs);
  const [draft, setDraft] = useState(getNotifyPrefs);
  const [stored, setStored] = useState(hasStoredPrefs);
  const [status, setStatus] = useState('');
  const [audit, setAudit] = useState({ data: null, state: 'loading', error: '' });

  const load = useCallback(async () => {
    setAudit((a) => ({ ...a, state: 'loading', error: '' }));
    try {
      setAudit({ data: await apiFetch(`/api/audit?limit=${AUDIT_LIMIT}`), state: 'ok', error: '' });
    } catch (err) {
      setAudit({ data: null, state: 'error', error: err.message || 'Request failed' });
    }
  }, []);
  useEffect(() => { load(); }, [load]);

  const changed = changedPrefs(saved, draft);
  const dirty = changed.length > 0;
  useEffect(() => {
    if (!dirty) return undefined;
    const warn = (e) => { e.preventDefault(); e.returnValue = ''; };
    window.addEventListener('beforeunload', warn);
    return () => window.removeEventListener('beforeunload', warn);
  }, [dirty]);

  const flip = (k) => { setStatus(''); setDraft((d) => ({ ...d, [k]: !d[k] })); };
  const save = () => {
    setNotifyPrefs(draft);
    const now = getNotifyPrefs();
    setSaved(now); setDraft(now); setStored(hasStoredPrefs());
    setStatus(`Saved in this browser at ${fmtLocal(new Date().toISOString())}.`);
    ctx.setMessage?.({ type: 'ok', text: 'Notification settings saved in this browser.' });
  };
  const discard = () => { setDraft(saved); setStatus('Changes discarded.'); };

  const ev = useMemo(() => (audit.state === 'ok' ? eventRows(audit.data, ctx.scans) : null), [audit, ctx.scans]);

  return (
    <div className="esx-define ogx-page ntx-page rrx-page vpx-page">
      <p className="ogx-cue" role="note">
        Two different things are shown here. <strong>Pop-up settings</strong>: which messages this browser shows, saved only when you press Save.{' '}
        <strong>Recorded scan events</strong>: what the server wrote to its audit log; these settings do not change them.
      </p>
      <div className="adx-grid-2 ntx-grid">
        <section className="esx-card" aria-labelledby="ntx-pref-title">
          <div className="esx-head"><h2 id="ntx-pref-title">Pop-up settings (this browser)</h2></div>
          <div className="esx-body ntx-body">
            <ul className="adx-plain ntx-scope">{PREF_SCOPE.map((t) => <li key={t}>{t}</li>)}</ul>
            <p className="cbx-hint">{prefsStatus(stored)}</p>
            <ul className="adx-toggles ntx-toggles">
              {NOTIFY_ROWS.map((r) => {
                const on = Boolean(draft[r.key]);
                const isChanged = changed.includes(r.key);
                return (
                  <li key={r.key} className={isChanged ? 'ntx-changed' : ''}>
                    <div>
                      <strong id={`ntx-l-${r.key}`}>{r.label}</strong>
                      <span id={`ntx-d-${r.key}`}>{r.about}</span>
                    </div>
                    <div className="ntx-ctl">
                      <span className="ntx-state" aria-hidden="true">{on ? 'On' : 'Off'}{isChanged ? ' (unsaved)' : ''}</span>
                      <button type="button" role="switch" aria-checked={on} aria-labelledby={`ntx-l-${r.key}`} aria-describedby={`ntx-d-${r.key}`}
                        className={`adx-switch ${on ? 'is-on' : ''}`} onClick={() => flip(r.key)}><i /></button>
                    </div>
                  </li>
                );
              })}
            </ul>
            <div className="ntx-actions">
              <button type="button" className="esx-btn-primary" disabled={!dirty} onClick={save}>Save</button>
              <button type="button" className="esx-btn-ghost" disabled={!dirty} onClick={discard}>Discard changes</button>
              <span className="cbx-hint" role="status" aria-live="polite">{dirty ? unsavedText(changed) : (status || unsavedText(changed))}</span>
            </div>
          </div>
        </section>

        <section className="esx-card" aria-labelledby="ntx-ev-title">
          <div className="esx-head">
            <h2 id="ntx-ev-title">Recorded scan events (audit log)</h2>
            <span className="esx-pill">{ev ? ev.rows.length : audit.state === 'error' ? 'Unknown' : '…'}</span>
          </div>
          <div className="esx-body ntx-body">
            {audit.state === 'loading' && <p className="cbx-hint" role="status">Loading the scan events…</p>}
            {audit.state === 'error' && (
              <div className="rrx-error plx-banner" role="alert">
                The scan events could not be loaded ({audit.error}), so it is not known whether any exist.{' '}
                <button type="button" className="rrx-link" onClick={load}>Try again</button>
              </div>
            )}
            {ev && <p className="cbx-hint" role="status">{coverageText(ev)}</p>}
            <p className="cbx-hint">{NOT_RECORDED}</p>
            {ev && ev.mayBeOlder && ctx.navigate && <p><button type="button" className="rrx-link" onClick={() => ctx.navigate('audit_logs')}>Open Audit Logs</button></p>}
            {ev && !ev.rows.length && ev.read > 0 && <p className="ntx-empty">No scan events in the latest {ev.read} audit log entries.</p>}
            {ev && ev.rows.length > 0 && (
              <div className="arx-table adx-table ntx-table" role="region" aria-labelledby="ntx-ev-cap" tabIndex={0}>
                <table>
                  <caption id="ntx-ev-cap">Scan events, newest first</caption>
                  <thead><tr><th scope="col">Time</th><th scope="col">Result</th><th scope="col">Event</th></tr></thead>
                  <tbody>
                    {ev.rows.map((r) => (
                      <tr key={r.id}>
                        <td className="ntx-time"><time dateTime={r.at}>{fmtLocal(r.at)}</time>{formatEvidenceUtc(r.at) && <small>{formatEvidenceUtc(r.at)}</small>}</td>
                        <td><span className={`ntx-sev ntx-sev-${r.severity.tone}`}>{r.severity.label}</span></td>
                        <td className="ntx-event">
                          <strong>{r.title}</strong>
                          {r.reason && <span className="ntx-reason">{r.reason}</span>}
                          <details className="ntx-details">
                            <summary>Details<span className="arx-sr"> of {r.title}</span></summary>
                            <dl className="plx-kv ntx-kv">
                              <div><dt>Recorded by</dt><dd>{r.actor || 'Not recorded'}</dd></div>
                              <div><dt>Scan</dt><dd><code>{r.subject || 'Not recorded'}</code></dd></div>
                              <div><dt>Result basis</dt><dd>{r.severity.basis}</dd></div>
                              {r.hidden > 0 && <div><dt>Hidden</dt><dd>{r.hidden} secret value{r.hidden === 1 ? '' : 's'} hidden on this page.</dd></div>}
                            </dl>
                            <p className="ntx-msg-title">Message as recorded{r.hidden > 0 ? ' (secrets hidden)' : ''}</p>
                            <pre className="ntx-msg">{r.details || 'No message recorded.'}</pre>
                          </details>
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
    </div>
  );
}
