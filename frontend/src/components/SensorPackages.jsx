import React, { useCallback, useEffect, useState } from 'react';
import { apiFetch } from '../api.js';
import {
  COMPAT_NOTE, NO_CHECKSUM, NO_VERSION, TOOL_TEXT, packageOf, platformsOf, scannerRows, scannerSummary, toolCell, toolNames, toolUse,
} from '../utils/sensorsView.js';

// PAGE-035 Sensor Packages: read-only. Top: the package this server offers (setup-info).
// Bottom: what each installed scanner last reported. Downloads stay on Collection Setup.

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

const WORD = { yes: 'Ready', no: 'Missing', unknown: 'Unknown' };
const Fact = ({ f }) => <span className={`snx-fact snx-fact-${f.state}`}><b>{WORD[f.state]}</b> {f.text}</span>;

export default function SensorPackages({ ctx = {} }) {
  const setup = useSetup();
  const pkg = packageOf(setup.data, setup.load);
  const platforms = platformsOf(pkg);
  const workersLoad = ctx.workersLoad || 'ok';
  const workers = workersLoad === 'ok' ? (ctx.workers || []) : [];
  const rows = scannerRows(workers);
  const tools = toolNames(workers);

  return (
    <div className="esx-define ogx-page snx-page rrx-page vpx-page">
      <p className="ogx-cue" role="note">
        Two different things are shown here. <b>Package catalogue</b>: what this server offers to install, from the server. <b>Installed scanners</b>: what each scanner last reported about itself. Nothing on this page downloads or changes anything.
      </p>
      {setup.load === 'error' && (
        <div className="rrx-error plx-banner" role="alert">The package details could not be loaded, so they show as Unknown.
          <button type="button" className="esx-btn-ghost" onClick={setup.reload}>Try again</button></div>
      )}

      <section className="esx-card" aria-labelledby="snx-cat">
        <div className="esx-head"><h2 id="snx-cat">Package catalogue (from this server)</h2></div>
        <div className="esx-body snx-body">
          <dl className="adx-kv plx-kv snx-kv">
            <div><dt>Scanner bundle</dt><dd><Fact f={pkg.bundle} />{pkg.files ? ` · ${pkg.files} files` : ''}{pkg.source ? ` · ${pkg.source}` : ''}</dd></div>
            <div><dt>Scanner token</dt><dd><Fact f={pkg.token} /></dd></div>
            <div><dt>Package version</dt><dd>{NO_VERSION}</dd></div>
            <div><dt>Checksum</dt><dd>{NO_CHECKSUM}</dd></div>
            <div><dt>Checks for work every</dt><dd>{pkg.poll ? `${pkg.poll} seconds` : (pkg.known ? 'Not reported' : 'Unknown')}</dd></div>
            <div><dt>Who can download</dt><dd>The admin role only: the setup file contains the scanner token.</dd></div>
            {pkg.searched.length > 0 && <div className="plx-kv-wide"><dt>Looked for the package in</dt><dd>{pkg.searched.map((p) => <code key={p} className="snx-path">{p}</code>)}</dd></div>}
          </dl>

          <h3>Supported platforms</h3>
          <ul className="snx-platforms">
            {platforms.map((p) => (
              <li key={p.id} aria-labelledby={`snx-pf-${p.id}`}>
                <h4 id={`snx-pf-${p.id}`}>{p.name}</h4>
                <p><b>{p.file}</b>: checks Docker, downloads the scanner bundle, writes its settings, builds the image and starts it.</p>
                <p>Default folder <code>{p.dir}</code>{pkg.dirs.reported ? '' : ' (this app\'s default; the server did not report one)'}</p>
                <p className="snx-pre-title">Needs on the scanner machine:</p>
                <ul className="adx-plain">{p.prereqs.map((r) => <li key={r.title}><b>{r.title}.</b> {r.text}</li>)}</ul>
              </li>
            ))}
          </ul>
          {ctx.navigate && (
            <p><button type="button" className="esx-btn-primary" onClick={() => ctx.navigate('setup', 'disc-setup')}>Download on Collection Setup</button>{' '}
              <span className="cbx-hint">Downloads, install commands and the connection check are there.</span></p>
          )}
        </div>
      </section>

      <section className="esx-card" aria-labelledby="snx-obs">
        <div className="esx-head"><h2 id="snx-obs">Installed scanners (as each one reported)</h2></div>
        <div className="esx-body snx-body">
          <p className={workersLoad === 'error' ? 'rrx-error' : 'cbx-hint'} role={workersLoad === 'error' ? 'alert' : 'status'}>{scannerSummary(ctx.workers, workersLoad)}</p>
          {rows.length > 0 && (
            <>
              <p className="cbx-hint">{COMPAT_NOTE}</p>
              <div className="arx-table adx-table snx-table" role="region" aria-labelledby="snx-sc-cap" tabIndex={0}>
                <table>
                  <caption id="snx-sc-cap">Scanners</caption>
                  <thead><tr><th scope="col">Scanner</th><th scope="col">Connection</th><th scope="col">Scan engine</th><th scope="col">Schema version</th><th scope="col">Compatibility</th></tr></thead>
                  <tbody>
                    {rows.map((r) => (
                      <tr key={r.id}>
                        <th scope="row"><code>{r.id}</code>{r.host && <small className="adx-sub">{r.host}</small>}</th>
                        <td><span className={`snx-conn ${r.online ? 'is-on' : ''}`}>{r.connection}</span><small className="adx-sub">{r.age}</small></td>
                        <td><Fact f={r.engine} />{r.engineVersion && <small className="adx-sub">{r.engineVersion}</small>}</td>
                        <td>{r.schema || <span className="cbx-hint">Not reported</span>}</td>
                        <td><span className="cbx-hint">Unknown (not returned by the server)</span></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              <h3>Tools each scanner reported</h3>
              {tools.length === 0 ? <p className="cbx-hint">No scanner has reported its tools yet.</p> : (
                <div className="arx-table adx-table snx-table" role="region" aria-labelledby="snx-tl-cap" tabIndex={0}>
                  <table>
                    <caption id="snx-tl-cap">Tools and versions by scanner</caption>
                    <thead><tr><th scope="col">Tool</th><th scope="col">In scans</th>{rows.map((r) => <th scope="col" key={r.id}>{r.id}</th>)}</tr></thead>
                    <tbody>
                      {tools.map((t) => (
                        <tr key={t}>
                          <th scope="row"><strong>{t}</strong><small className="adx-sub">{TOOL_TEXT[t] || 'Not described on this page'}</small></th>
                          <td>{toolUse(workers, t)}</td>
                          {workers.map((w, i) => { const c = toolCell(w, t); return <td key={rows[i].id} className={`snx-cell snx-cell-${c.state}`}>{c.text}</td>; })}
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
              <p className="cbx-hint">Versions come from each scanner's own report. An offline scanner's row is its last report and may be out of date.</p>
            </>
          )}
        </div>
      </section>
    </div>
  );
}
