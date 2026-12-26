import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { apiFetch } from '../api.js';
import {
  THEMES, THEME_NOTE, themeLabel, healthView, setupView, signedInText, checkedText, migrationRows, MIGRATION_NOTE,
} from '../utils/systemView.js';

function useLoad(path) {
  const [st, setSt] = useState({ state: 'loading', data: null, status: null, message: '', at: null });
  const load = useCallback(async () => {
    setSt((s) => ({ ...s, state: 'loading' }));
    try {
      const data = await apiFetch(path);
      setSt({ state: 'ok', data, status: 200, message: '', at: new Date().toISOString() });
    } catch (err) {
      setSt({ state: 'error', data: null, status: err.status || null, message: err.message || '', at: new Date().toISOString() });
    }
  }, [path]);
  useEffect(() => { load(); }, [load]);
  return { ...st, reload: load };
}

function Fact({ label, v }) {
  return (
    <div>
      <dt>{label}</dt>
      <dd className={`syx-v syx-v-${v.tone}`}>{v.tone === 'code' ? <code>{v.text}</code> : v.text}</dd>
    </div>
  );
}

// PAGE-038: theme (this browser), server check with time, and recorded database updates.
export default function SystemSettings({ ctx }) {
  const health = useLoad('/api/health');
  const setup = useLoad('/api/workers/setup-info');
  const gov = useLoad('/api/enterprise/governance-security');
  const [announce, setAnnounce] = useState('');
  const theme = ctx.theme === 'dark' ? 'dark' : 'light';
  const h = healthView(health);
  const s = setupView(setup);
  const checking = health.state === 'loading' || setup.state === 'loading';
  const checkedAt = checking ? null : [health.at, setup.at].filter(Boolean).sort().pop();
  const rows = useMemo(() => migrationRows(gov.data?.schema_migrations), [gov.data]);
  const pick = (id) => { if (id === theme) return; ctx.setTheme?.(id); setAnnounce(`${themeLabel(id)} theme is on.`); };
  const check = () => { health.reload(); setup.reload(); };
  const serverDown = health.state === 'error' && !health.status;

  return (
    <div className="esx-define ogx-page syx-page rrx-page vpx-page">
      <div className="adx-grid-2 syx-grid">
        <div className="esx-col">
          <section className="esx-card" aria-labelledby="syx-app-title">
            <div className="esx-head"><h2 id="syx-app-title">Appearance</h2></div>
            <div className="esx-body syx-body">
              <fieldset className="syx-theme">
                <legend className="syx-legend">Theme</legend>
                <div className="syx-seg">
                  {THEMES.map((t) => (
                    <label key={t.id} className={`syx-opt ${theme === t.id ? 'is-on' : ''}`}>
                      <input type="radio" name="syx-theme" value={t.id} checked={theme === t.id} onChange={() => pick(t.id)} />
                      <span aria-hidden="true" className="syx-mark">{theme === t.id ? '✓' : ''}</span>{t.label}
                    </label>
                  ))}
                </div>
              </fieldset>
              <p className="cbx-hint">Current theme: <strong>{themeLabel(theme)}</strong>. {THEME_NOTE}</p>
              <p className="arx-sr" role="status" aria-live="polite">{announce}</p>
            </div>
          </section>

          <section className="esx-card esx-grow" aria-labelledby="syx-srv-title">
            <div className="esx-head syx-head">
              <h2 id="syx-srv-title">Server status</h2>
              <button type="button" className="esx-btn-ghost" onClick={check} disabled={checking} aria-describedby="syx-checked">{checking ? 'Checking…' : 'Check again'}</button>
            </div>
            <div className="esx-body syx-body">
              <p id="syx-checked" className="cbx-hint" role="status" aria-live="polite">{checkedText(checking ? 'loading' : 'ok', checkedAt)}</p>
              {health.state === 'error' && (
                <p className="rrx-error" role="alert">
                  {serverDown ? 'The server could not be reached, so its status is unknown.' : health.status === 503 ? 'The server is answering, but its database check failed.' : 'The server check failed.'}
                </p>
              )}
              <dl className="plx-kv syx-kv">
                <Fact label="API" v={h.api} />
                <Fact label="Database" v={h.db} />
                <Fact label="Scanners" v={h.scanners} />
                <Fact label="Server time at the check" v={h.time} />
                <Fact label="Server address for scanners" v={s.address} />
                <Fact label="Scanner token" v={s.token} />
                <Fact label="Scanner package" v={s.bundle} />
                <Fact label="Signed in as" v={{ tone: ctx.username ? 'plain' : 'unknown', text: signedInText(ctx.username, ctx.sessionRole) }} />
              </dl>
            </div>
          </section>
        </div>

        <section className="esx-card" aria-labelledby="syx-mig-title">
          <div className="esx-head">
            <h2 id="syx-mig-title">Database updates recorded</h2>
            <span className="esx-pill">{gov.state === 'ok' ? rows.length : gov.state === 'loading' ? '…' : 'Unknown'}</span>
          </div>
          <div className="esx-body syx-body">
            {gov.state === 'loading' && <p className="cbx-hint" role="status">Loading the update history…</p>}
            {gov.state === 'error' && (
              <p className="rrx-error" role="alert">
                The update history could not be loaded ({gov.message || 'request failed'}), so it is not known which updates are recorded.{' '}
                <button type="button" className="rrx-link" onClick={gov.reload}>Try again</button>
              </p>
            )}
            {gov.state === 'ok' && <p className="cbx-hint">{MIGRATION_NOTE}</p>}
            {gov.state === 'ok' && !rows.length && <p className="syx-empty">No database updates are recorded.</p>}
            {rows.length > 0 && (
              <div className="arx-table adx-table syx-table" role="region" aria-labelledby="syx-mig-cap" tabIndex={0}>
                <table>
                  <caption id="syx-mig-cap">Database updates, newest version first</caption>
                  <thead><tr><th scope="col">Version</th><th scope="col">What changed</th><th scope="col">Recorded (UTC)</th></tr></thead>
                  <tbody>
                    {rows.map((m) => (
                      <tr key={m.version}>
                        <td><code>{m.version}</code></td>
                        <td>{m.description}</td>
                        <td className="syx-nowrap">{m.at ? <time dateTime={m.at}>{m.utc}</time> : 'Not recorded'}</td>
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
