import React, { useEffect, useMemo, useState } from 'react';
import { sevBadge } from '../utils/uiHelpers.js';

const ACTIVE = ['Request Created', 'Request Sent', 'Queued', 'Running', 'Assessing'];
const DONE = ['Completed', 'Completed with Warnings'];

function statusGroup(s) {
  if (ACTIVE.includes(s.status)) return 'ACTIVE';
  if (DONE.includes(s.status)) return 'COMPLETED';
  if (s.status === 'Failed') return 'FAILED';
  return 'OTHER';
}

function fmtDuration(sec) {
  if (sec == null) return '—';
  const s = Math.round(Number(sec));
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  return m < 60 ? `${m}m ${s % 60}s` : `${Math.floor(m / 60)}h ${m % 60}m`;
}

// Small 3D cube that turns while a scan is working.
function ScanCube() {
  return (
    <span className="hsx-cube-wrap" aria-hidden="true">
      <span className="hsx-cube">
        <i className="f1" /><i className="f2" /><i className="f3" /><i className="f4" /><i className="f5" /><i className="f6" />
      </span>
    </span>
  );
}

const STEP_TEXT = {
  'Request Created': 'Waiting for a scanner',
  'Request Sent': 'Sent to the scanner',
  Queued: 'Waiting in the queue',
  Running: 'Scanning now',
  Assessing: 'Assessing results',
};

function elapsedSince(s, now) {
  const from = Date.parse(s.started_at || s.created_at || '');
  return Number.isNaN(from) ? null : Math.max(0, (now - from) / 1000);
}

function fmtWhen(v) {
  if (!v) return '—';
  const d = new Date(v);
  return Number.isNaN(d.getTime()) ? '—' : d.toLocaleString(undefined, { day: '2-digit', month: 'short', hour: '2-digit', minute: '2-digit' });
}

const num = (re, text) => { const m = String(text || '').match(re); return m ? Number(m[1]) : null; };

// Group scans into runs. New scans carry run_group from the server; older scans are grouped
// when they belong to the same application and were created within the same few seconds.
function buildRuns(scans) {
  const byKey = new Map();
  const sorted = [...scans].sort((a, b) => String(a.created_at).localeCompare(String(b.created_at)));
  let legacy = null;
  for (const s of sorted) {
    const app = s.asset_metadata?.application_name || 'Without application';
    let key = s.run_group?.id;
    if (!key) {
      const t = Date.parse(s.created_at || '') || 0;
      if (legacy && legacy.app === app && t - legacy.t <= 5000) key = legacy.key;
      else key = `legacy-${s.id}`;
      legacy = { app, t, key };
    }
    if (!byKey.has(key)) byKey.set(key, { key, app, scans: [], of_run: s.run_group?.of_run || s.rescan_of || null });
    byKey.get(key).scans.push(s);
  }
  const runs = [...byKey.values()];
  // Run numbers per application, oldest first.
  const perApp = new Map();
  const runOfScan = new Map();
  for (const r of runs) {
    const n = (perApp.get(r.app) || 0) + 1;
    perApp.set(r.app, n);
    r.number = n;
    r.label = `Run #${n}`;
    for (const s of r.scans) runOfScan.set(s.id, r);
  }
  const runByKey = new Map(runs.map((r) => [r.key, r]));
  for (const r of runs) {
    const first = r.scans[0];
    r.created_at = first.created_at;
    const prev = r.of_run ? (runByKey.get(r.of_run) || runOfScan.get(r.of_run)) : null;
    r.repeats = prev && prev !== r ? prev.label : null;
    r.workers = [...new Set(r.scans.map((s) => s.worker_id).filter(Boolean))];
    const groups = r.scans.map(statusGroup);
    r.done = groups.filter((g) => g !== 'ACTIVE').length;
    r.failed = groups.filter((g) => g === 'FAILED').length;
    if (groups.includes('ACTIVE')) r.group = 'ACTIVE';
    else if (r.failed === r.scans.length) r.group = 'FAILED';
    else r.group = 'COMPLETED';
    const statuses = [...new Set(r.scans.map((s) => s.status))];
    r.status = statuses.length === 1 ? statuses[0] : (r.failed ? `${r.scans.length - r.failed} of ${r.scans.length} completed` : 'Completed with Warnings');
    const starts = r.scans.map((s) => Date.parse(s.started_at || s.created_at || '')).filter((v) => !Number.isNaN(v));
    const ends = r.scans.map((s) => Date.parse(s.completed_at || '')).filter((v) => !Number.isNaN(v));
    r.startMs = starts.length ? Math.min(...starts) : null;
    r.duration = r.startMs && ends.length === r.scans.length ? (Math.max(...ends) - r.startMs) / 1000
      : Math.max(0, ...r.scans.map((s) => Number(s.duration_seconds) || 0)) || null;
    const risks = r.scans.map((s) => num(/(\d+) risk finding/i, s.message));
    const obs = r.scans.map((s) => num(/(\d+) observation/i, s.message));
    r.risks = risks.some((v) => v != null) ? risks.reduce((a, v) => a + (v || 0), 0) : null;
    r.observations = obs.reduce((a, v) => a + (v || 0), 0);
  }
  return runs.sort((a, b) => String(b.created_at).localeCompare(String(a.created_at)));
}

export default function ScanHistoryPage({
  scans,
  historySearch,
  setHistorySearch,
  historyStatusFilter,
  setHistoryStatusFilter,
  rescanningId,
  inspectScan,
  handleRescan,
  handleRescanRun,
}) {
  const [appFilter, setAppFilter] = useState('');
  const [open, setOpen] = useState(() => new Set());
  const anyActive = scans.some((s) => statusGroup(s) === 'ACTIVE');
  const [now, setNow] = useState(Date.now());
  useEffect(() => {
    if (!anyActive) return undefined;
    const t = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(t);
  }, [anyActive]);

  // One run = the targets started together (one scope start, or one "Scan again").
  const runs = useMemo(() => buildRuns(scans), [scans]);

  const counts = useMemo(() => {
    const c = { ALL: runs.length, ACTIVE: 0, COMPLETED: 0, FAILED: 0 };
    for (const r of runs) if (c[r.group] !== undefined) c[r.group] += 1;
    return c;
  }, [runs]);

  const apps = useMemo(() => {
    const m = new Map();
    for (const r of runs) m.set(r.app, (m.get(r.app) || 0) + 1);
    return [...m.entries()].sort((a, b) => a[0].localeCompare(b[0]));
  }, [runs]);

  const q = historySearch.trim().toLowerCase();
  const rows = runs
    .filter((r) => historyStatusFilter === 'ALL' || r.group === historyStatusFilter)
    .filter((r) => !appFilter || r.app === appFilter)
    .filter((r) => !q || r.app.toLowerCase().includes(q) || r.label.toLowerCase().includes(q) || r.scans.some((s) => {
      const m = s.asset_metadata || {};
      return [s.id, s.host, String(s.port), s.status, s.worker_id, m.asset_name, m.asset_type]
        .filter(Boolean).some((v) => String(v).toLowerCase().includes(q));
    }));

  const toggle = (key) => setOpen((prev) => {
    const next = new Set(prev);
    if (next.has(key)) next.delete(key); else next.add(key);
    return next;
  });

  const scanCells = (s) => {
    const active = statusGroup(s) === 'ACTIVE';
    const warnCount = s.warnings_count || (Array.isArray(s.warnings) ? s.warnings.length : 0);
    return {
      active,
      status: active ? (
        <div className="hsx-live">
          <ScanCube />
          <span><strong>{s.status}</strong><small>{STEP_TEXT[s.status] || 'Working'}</small></span>
        </div>
      ) : <span className={sevBadge(s.status)}>{s.status}</span>,
      duration: active ? (
        <span className="hsx-elapsed" title="Time since the scan started">
          {fmtDuration(elapsedSince(s, now))}
          <span className="hsx-bar"><i /></span>
        </span>
      ) : fmtDuration(s.duration_seconds),
      result: (
        <>
          {String(s.message || '—').replace(/\(s\)/g, 's').replace(/^Scan completed \((.*)\)\.?$/i, '$1')}
          {warnCount > 0 && !/warning/i.test(String(s.message || '')) && <small className="hsx-warn">{warnCount} warning{warnCount === 1 ? '' : 's'}</small>}
        </>
      ),
      actions: (
        <>
          <button type="button" className="rsx-add" disabled={active} onClick={() => inspectScan(s.id)}
            title={active ? 'Available when the scan finishes' : 'Open the scan results'}>Inspect</button>
          {!active && (
            <button type="button" className="arx-link" disabled={rescanningId === s.id} onClick={() => handleRescan(s.id)}
              title="Scan this target again as a new run; this one is kept">
              {rescanningId === s.id ? 'Queuing…' : 'Scan again'}
            </button>
          )}
        </>
      ),
    };
  };

  const runMeta = (r) => (
    <small>
      {fmtWhen(r.created_at)}
      {r.workers.length ? ` · ${r.workers.join(', ')}` : ''}
      {r.repeats ? <span className="hsx-repeat" title="This run scanned the same targets again"> · again of {r.repeats}</span> : null}
    </small>
  );

  return (
    <div className="esx">
      <div className="esx-bar">
        <div className="hsx-filters">
          {[
            ['ALL', 'All'],
            ['COMPLETED', 'Completed'],
            ['ACTIVE', 'In progress'],
            ['FAILED', 'Failed'],
          ].map(([k, label]) => (
            <button key={k} type="button" className={`hsx-filter ${historyStatusFilter === k ? 'is-on' : ''} hsx-${k.toLowerCase()}`} onClick={() => setHistoryStatusFilter(k)}>
              {label}<span>{counts[k]}</span>
            </button>
          ))}
        </div>
        <div className="esx-bar-right">
          <input
            type="search"
            className="arx-search hsx-search"
            placeholder="Search scan ID, host, application…"
            value={historySearch}
            onChange={(e) => setHistorySearch(e.target.value)}
          />
        </div>
      </div>

      <div className="hsx-grid">
        <section className="esx-card">
          <div className="esx-head"><h3>Applications</h3></div>
          <ul className="hsx-apps">
            <li>
              <button type="button" className={!appFilter ? 'is-on' : ''} onClick={() => setAppFilter('')}>
                All applications<span>{runs.length}</span>
              </button>
            </li>
            {apps.map(([a, n]) => (
              <li key={a}>
                <button type="button" className={appFilter === a ? 'is-on' : ''} onClick={() => setAppFilter(a)}>
                  {a}<span>{n}</span>
                </button>
              </li>
            ))}
          </ul>
        </section>

        <section className="esx-card">
          <div className="esx-head">
            <h3>Scan runs</h3>
            <span className="esx-num">{rows.length}</span>
            <span className="hsx-hint esx-head-action">Every run is kept as evidence. Scan again adds a new run.</span>
          </div>
          <div className="arx-table">
            <table className="hsx-table">
              <thead>
                <tr>
                  <th>Run</th>
                  <th>Application · targets</th>
                  <th>Status</th>
                  <th>Duration</th>
                  <th>Result</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {rows.length === 0 ? (
                  <tr><td colSpan={6} className="arx-empty">No scans match.</td></tr>
                ) : rows.map((r) => {
                  if (r.scans.length === 1) {
                    const s = r.scans[0];
                    const m = s.asset_metadata || {};
                    const target = s.port > 0 ? `${s.host}:${s.port}` : s.host;
                    const cells = scanCells(s);
                    return (
                      <tr key={r.key} className={`hsx-row${cells.active ? ' is-active' : ''}`} onClick={() => { if (!cells.active) inspectScan(s.id); }}>
                        <td>
                          <strong className="hsx-run">{r.label}</strong>
                          <code className="hsx-id">{s.id}</code>
                          {runMeta(r)}
                        </td>
                        <td>
                          <strong>{r.app}</strong>
                          <small><code>{target}</code>{m.asset_name && !String(m.asset_name).includes(s.host) ? ` · ${m.asset_name}` : ''}{m.asset_type ? ` · ${m.asset_type}` : ''}</small>
                        </td>
                        <td>{cells.status}</td>
                        <td>{cells.duration}</td>
                        <td className="hsx-msg">{cells.result}</td>
                        <td className="hsx-actions" onClick={(e) => e.stopPropagation()}>{cells.actions}</td>
                      </tr>
                    );
                  }
                  const isOpen = open.has(r.key);
                  const active = r.group === 'ACTIVE';
                  return (
                    <React.Fragment key={r.key}>
                      <tr className={`hsx-row hsx-run-row${active ? ' is-active' : ''}${isOpen ? ' is-open' : ''}`} onClick={() => toggle(r.key)}>
                        <td>
                          <strong className="hsx-run"><span className="hsx-caret">{isOpen ? '▾' : '▸'}</span>{r.label}</strong>
                          {runMeta(r)}
                        </td>
                        <td>
                          <strong>{r.app}</strong>
                          <small>{r.scans.length} targets · <code>{r.scans.slice(0, 2).map((s) => s.host).join(', ')}</code>{r.scans.length > 2 ? ` +${r.scans.length - 2}` : ''}</small>
                        </td>
                        <td>
                          {active ? (
                            <div className="hsx-live">
                              <ScanCube />
                              <span><strong>In progress</strong><small>{r.done} of {r.scans.length} targets done</small></span>
                            </div>
                          ) : <span className={sevBadge(r.status)}>{r.status}</span>}
                        </td>
                        <td>
                          {active ? (
                            <span className="hsx-elapsed" title="Time since the run started">
                              {fmtDuration(r.startMs ? (now - r.startMs) / 1000 : null)}
                              <span className="hsx-bar"><i /></span>
                            </span>
                          ) : fmtDuration(r.duration)}
                        </td>
                        <td className="hsx-msg">
                          {r.risks != null ? `${r.risks} risk findings, ${r.observations} observations` : '—'}
                          {r.failed > 0 && <small className="hsx-warn">{r.failed} target{r.failed === 1 ? '' : 's'} could not be scanned</small>}
                        </td>
                        <td className="hsx-actions" onClick={(e) => e.stopPropagation()}>
                          <button type="button" className="rsx-add" onClick={() => toggle(r.key)}>{isOpen ? 'Hide' : 'Targets'}</button>
                          {!active && handleRescanRun && (
                            <button type="button" className="arx-link" disabled={rescanningId === r.key}
                              onClick={() => handleRescanRun(r.key, r.scans.map((s) => s.id), r.app)}
                              title="Scan all targets of this run again as a new run; this one is kept">
                              {rescanningId === r.key ? 'Queuing…' : 'Scan again'}
                            </button>
                          )}
                        </td>
                      </tr>
                      {isOpen && r.scans.map((s) => {
                        const m = s.asset_metadata || {};
                        const target = s.port > 0 ? `${s.host}:${s.port}` : s.host;
                        const cells = scanCells(s);
                        return (
                          <tr key={s.id} className={`hsx-row hsx-child${cells.active ? ' is-active' : ''}`} onClick={() => { if (!cells.active) inspectScan(s.id); }}>
                            <td>
                              <code className="hsx-id">{s.id}</code>
                              <small>{fmtWhen(s.created_at)}{s.worker_id ? ` · ${s.worker_id}` : ''}</small>
                            </td>
                            <td>
                              <strong>{m.asset_name && m.asset_name !== s.host ? m.asset_name : target}</strong>
                              <small><code>{target}</code>{m.asset_type ? ` · ${m.asset_type}` : ''}</small>
                            </td>
                            <td>{cells.status}</td>
                            <td>{cells.duration}</td>
                            <td className="hsx-msg">{cells.result}</td>
                            <td className="hsx-actions" onClick={(e) => e.stopPropagation()}>{cells.actions}</td>
                          </tr>
                        );
                      })}
                    </React.Fragment>
                  );
                })}
              </tbody>
            </table>
          </div>
        </section>
      </div>
    </div>
  );
}
