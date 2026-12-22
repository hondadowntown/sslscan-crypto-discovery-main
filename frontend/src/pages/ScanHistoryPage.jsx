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

export default function ScanHistoryPage({
  scans,
  historySearch,
  setHistorySearch,
  historyStatusFilter,
  setHistoryStatusFilter,
  rescanningId,
  inspectScan,
  handleRescan,
}) {
  const counts = useMemo(() => {
    const c = { ALL: scans.length, ACTIVE: 0, COMPLETED: 0, FAILED: 0 };
    for (const s of scans) { const g = statusGroup(s); if (c[g] !== undefined) c[g] += 1; }
    return c;
  }, [scans]);

  const apps = useMemo(() => {
    const m = new Map();
    for (const s of scans) {
      const a = s.asset_metadata?.application_name || 'Without application';
      m.set(a, (m.get(a) || 0) + 1);
    }
    return [...m.entries()].sort((a, b) => a[0].localeCompare(b[0]));
  }, [scans]);
  const [appFilter, setAppFilter] = useState('');
  const anyActive = scans.some((s) => statusGroup(s) === 'ACTIVE');
  const [now, setNow] = useState(Date.now());
  useEffect(() => {
    if (!anyActive) return undefined;
    const t = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(t);
  }, [anyActive]);
  const q = historySearch.trim().toLowerCase();

  const rows = scans
    .filter((s) => historyStatusFilter === 'ALL' || statusGroup(s) === historyStatusFilter)
    .filter((s) => !appFilter || (s.asset_metadata?.application_name || 'Without application') === appFilter)
    .filter((s) => {
      if (!q) return true;
      const m = s.asset_metadata || {};
      return [s.id, s.host, String(s.port), s.status, s.worker_id, m.asset_name, m.application_name, m.asset_type]
        .filter(Boolean).some((v) => String(v).toLowerCase().includes(q));
    })
    .sort((a, b) => String(b.created_at).localeCompare(String(a.created_at)));

  const setStatus = (v) => setHistoryStatusFilter(v);
  const setApp = (a) => setAppFilter(a);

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
            <button key={k} type="button" className={`hsx-filter ${historyStatusFilter === k ? 'is-on' : ''} hsx-${k.toLowerCase()}`} onClick={() => setStatus(k)}>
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
              <button type="button" className={!appFilter ? 'is-on' : ''} onClick={() => setApp('')}>
                All applications<span>{scans.length}</span>
              </button>
            </li>
            {apps.map(([a, n]) => (
              <li key={a}>
                <button type="button" className={appFilter === a ? 'is-on' : ''} onClick={() => setApp(a)}>
                  {a}<span>{n}</span>
                </button>
              </li>
            ))}
          </ul>
        </section>

        <section className="esx-card">
          <div className="esx-head">
            <h3>Scans</h3>
            <span className="esx-num">{rows.length}</span>
            <span className="hsx-hint esx-head-action">Scans are kept as evidence and cannot be deleted.</span>
          </div>
          <div className="arx-table">
            <table className="hsx-table">
              <thead>
                <tr>
                  <th>Scan</th>
                  <th>Application · target</th>
                  <th>Status</th>
                  <th>Duration</th>
                  <th>Result</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {rows.length === 0 ? (
                  <tr><td colSpan={6} className="arx-empty">No scans match.</td></tr>
                ) : rows.map((s) => {
                  const m = s.asset_metadata || {};
                  const target = s.port > 0 ? `${s.host}:${s.port}` : s.host;
                  const active = statusGroup(s) === 'ACTIVE';
                  const warnCount = s.warnings_count || (Array.isArray(s.warnings) ? s.warnings.length : 0);
                  return (
                    <tr key={s.id} className={`hsx-row${active ? ' is-active' : ''}`} onClick={() => { if (!active) inspectScan(s.id); }}>
                      <td>
                        <code className="hsx-id">{s.id}</code>
                        <small>{fmtWhen(s.created_at)}{s.worker_id ? ` · ${s.worker_id}` : ''}</small>
                      </td>
                      <td>
                        <strong>{m.application_name || m.asset_name || target}</strong>
                        <small><code>{target}</code>{m.asset_type ? ` · ${m.asset_type}` : ''}</small>
                      </td>
                      <td>
                        {active ? (
                          <div className="hsx-live">
                            <ScanCube />
                            <span>
                              <strong>{s.status}</strong>
                              <small>{STEP_TEXT[s.status] || 'Working'}</small>
                            </span>
                          </div>
                        ) : (
                          <span className={sevBadge(s.status)}>{s.status}</span>
                        )}
                      </td>
                      <td>
                        {active ? (
                          <span className="hsx-elapsed" title="Time since the scan started">
                            {fmtDuration(elapsedSince(s, now))}
                            <span className="hsx-bar"><i /></span>
                          </span>
                        ) : fmtDuration(s.duration_seconds)}
                      </td>
                      <td className="hsx-msg">
                        {String(s.message || '—').replace(/\(s\)/g, 's').replace(/^Scan completed \((.*)\)\.?$/i, '$1')}
                        {warnCount > 0 && !/warning/i.test(String(s.message || '')) && <small className="hsx-warn">{warnCount} warning{warnCount === 1 ? '' : 's'}</small>}
                      </td>
                      <td className="hsx-actions" onClick={(e) => e.stopPropagation()}>
                        <button
                          type="button"
                          className="rsx-add"
                          disabled={active}
                          onClick={() => inspectScan(s.id)}
                          title={active ? 'Available when the scan finishes' : 'Open the scan results'}
                        >
                          Inspect
                        </button>
                        {!active && (
                          <button
                            type="button"
                            className="arx-link"
                            disabled={rescanningId === s.id}
                            onClick={() => handleRescan(s.id)}
                            title="Queue the same scan again; this one is kept"
                          >
                            {rescanningId === s.id ? 'Queuing…' : 'Scan again'}
                          </button>
                        )}
                      </td>
                    </tr>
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
