import React, { useCallback, useEffect, useState } from 'react';
import { apiFetch } from '../api.js';
import { NOT_BUILT, pathways } from '../utils/integrationsView.js';

// PAGE-034 Integrations: read-only. Lists only the pathways the code has, grouped by how they can
// be used today, with their real setup status and links to the screens that run them.

function useSetup() {
  const [s, setS] = useState({ data: null, load: 'loading' });
  const run = useCallback(async () => {
    setS((x) => ({ ...x, load: 'loading' }));
    try { setS({ data: await apiFetch('/api/workers/setup-info'), load: 'ok' }); }
    catch { setS({ data: null, load: 'error' }); }
  }, []);
  useEffect(() => { run(); }, [run]);
  return { ...s, reload: run };
}

const STATE_TEXT = { yes: 'Ready', no: 'Missing', unknown: 'Unknown' };

function Pathway({ p, ctx }) {
  const hid = `ixx-${p.id}`;
  return (
    <li className="ixx-item" aria-labelledby={hid}>
      <div className="ixx-top">
        <h3 id={hid}>{p.name}</h3>
        <span className="esx-chip">{p.dir}</span>
      </div>
      <p className={`ixx-status ixx-status-${p.status.tone}`} role="status">
        <span className="arx-sr">Status: </span>{p.status.mono ? <code>{p.status.text}</code> : p.status.text}
        {p.status.note && <small className="adx-sub">{p.status.note}</small>}
      </p>
      <p>{p.how}</p>
      {p.checks.length > 0 && (
        <dl className="ixx-checks">
          {p.checks.map((c) => (
            <div key={c.label}><dt>{c.label}</dt><dd><span className={`ixx-dot ixx-dot-${c.state}`}>{STATE_TEXT[c.state] || c.state}</span> {c.text === 'Yes' ? '' : c.text}</dd></div>
          ))}
        </dl>
      )}
      {(p.api || p.links.length > 0) && (
        <div className="adx-integ-foot ixx-foot">
          {p.api && <code>{p.api}</code>}
          {ctx.navigate && p.links.map((l) => (
            <button key={l.tab} type="button" className="rrx-link" onClick={() => ctx.navigate(l.tab, l.menu)}>Open {l.label}</button>
          ))}
        </div>
      )}
    </li>
  );
}

export default function IntegrationsOverview({ ctx = {} }) {
  const setup = useSetup();
  const origin = typeof window === 'undefined' ? '' : window.location.origin;
  const g = pathways({
    workers: ctx.workers, workersLoad: ctx.workersLoad || 'ok',
    scans: ctx.scans, scansLoad: ctx.scansLoad || 'ok', hasOlderScans: Boolean(ctx.hasOlderScans),
    setup: setup.data, setupLoad: setup.load, origin,
  });

  return (
    <div className="esx-define ogx-page ixx-page rrx-page vpx-page">
      <p className="ogx-cue" role="note">
        These are the only ways data moves in or out of Zeno in this version. Each one names the server route it uses and the screen that runs it. This page only shows them; it sends nothing and changes no setting.
      </p>
      {setup.load === 'error' && (
        <div className="rrx-error plx-banner" role="alert">
          The scanner setup details could not be loaded, so they show as Unknown.
          <button type="button" className="esx-btn-ghost" onClick={setup.reload}>Try again</button>
        </div>
      )}

      <section className="esx-card" aria-labelledby="ixx-avail">
        <div className="esx-head"><h2 id="ixx-avail">Available now</h2><span className="cbx-hint">{g.available.length} pathways with a screen</span></div>
        <ul className="ixx-list">{g.available.map((p) => <Pathway key={p.id} p={p} ctx={ctx} />)}</ul>
      </section>

      <section className="esx-card" aria-labelledby="ixx-api">
        <div className="esx-head"><h2 id="ixx-api">API only, no screen</h2></div>
        <ul className="ixx-list">{g.apiOnly.map((p) => <Pathway key={p.id} p={p} ctx={ctx} />)}</ul>
      </section>

      <section className="esx-card" aria-labelledby="ixx-none">
        <div className="esx-head"><h2 id="ixx-none">Not built</h2></div>
        <div className="esx-body">
          <p>This version has no connector for these tools. Nothing is sent to them, and none can be set up here:</p>
          <ul className="adx-plain">{NOT_BUILT.map((t) => <li key={t}>{t}</li>)}</ul>
          <p className="cbx-hint">To move data into them, use the downloads or the REST API listed above.</p>
        </div>
      </section>
    </div>
  );
}
