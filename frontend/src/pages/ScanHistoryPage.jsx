import React, { useEffect, useLayoutEffect, useMemo, useState } from 'react';
import { fmtDuration, sevBadge } from '../utils/uiHelpers.js';
import { isStopping, scanStatusGroup as statusGroup, scanStatusLabel } from '../utils/scanStatus.js';
import { apiFetch } from '../api.js';
import { takeFocus } from '../utils/focusHandoff.js';
import {
  FILTER_ORDER, RESULT, buildRuns, changeChips, changeLabel, filterRuns, fmtRange, fmtWhen, hasWarnings, paginate, runKind,
  sortByScope, warningCount, withScopeHeads,
} from '../utils/historyView.js';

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
  'Pause Requested': 'Pausing',
  Paused: 'Paused',
  'Resume Requested': 'Resuming',
  'Cancel Requested': 'Stopping, waiting for the scanner',
};

function elapsedSince(s, now) {
  const from = Date.parse(s.started_at || s.created_at || '');
  return Number.isNaN(from) ? null : Math.max(0, (now - from) / 1000);
}

// Changes since the previous completed scan of the same target and scope (read from the server).
function ChangesPanel({ entry, scanId }) {
  if (!entry || entry.state === 'loading') return <p className="hsx-chg-note" role="status">Comparing with the previous scan…</p>;
  if (entry.state === 'error') return <p className="hsx-chg-note hsx-warn" role="alert">The changes could not be loaded: {entry.error}</p>;
  const c = entry.data;
  if (c.state !== 'compared') return <p className="hsx-chg-note" role="status">{c.note}</p>;
  const shown = c.items.slice(0, 20);
  return (
    <div className="hsx-chg" role="region" aria-label={`Changes in ${scanId} since the previous scan`}>
      <p className="hsx-chg-note">
        Compared with <code>{c.previous.id}</code> of {fmtWhen(c.previous.created_at)}: {c.total} host{c.total === 1 ? '' : 's'} in either scan.
        {c.compatibility?.status && c.compatibility.status !== 'compatible' && <> The scans differ in settings, so some results are not comparable.</>}
      </p>
      <ul className="hsx-chg-chips">
        {changeChips(c.counts).map((x) => <li key={x.state} className={x.cls}><strong>{x.count}</strong> {x.label}</li>)}
      </ul>
      {shown.length > 0 && (
        <ul className="hsx-chg-list">
          {shown.map((i) => <li key={`${i.host}-${i.state}`}><code>{i.host}</code> <span className="hsx-chg-state">{changeLabel(i.state)}</span> <small>{i.detail}</small></li>)}
          {c.items.length > shown.length && <li><small>+{c.items.length - shown.length} more{c.items_truncated ? ' (list capped by the server)' : ''}</small></li>}
        </ul>
      )}
      {(c.counts.not_rediscovered || 0) > 0 && (
        <p className="hsx-chg-note"><strong>Not observed this time</strong> means the host did not answer in this scan. It does not show that the host was removed or the issue fixed.</p>
      )}
    </div>
  );
}

const FREQ_TEXT = { daily: 'daily', weekly: 'weekly', monthly: 'monthly' };
const PAGE_SIZES = [10, 25, 50];
const plural = (n, w) => `${n} ${w}${n === 1 ? '' : 's'}`;

export default function ScanHistoryPage({
  scans,
  scansLoad = 'ok',
  historySearch,
  setHistorySearch,
  historyStatusFilter,
  setHistoryStatusFilter,
  historyPage = 1,
  setHistoryPage = () => {},
  historyPageSize = 10,
  setHistoryPageSize = () => {},
  historyUi,
  setHistoryUi,
  inspectScan,
  handleStopScans,
  stoppingKey,
  schedules = [],
  handleStopSchedule,
  hasOlderScans,
  loadingOlder,
  loadOlderScans,
}) {
  // Context that survives a trip to Inspect and back (kept in App), with a local fallback.
  const [localUi, setLocalUi] = useState({ app: '', open: [], lastScanId: '', scrollY: 0 });
  const ui = historyUi || localUi;
  const setUi = setHistoryUi || setLocalUi;
  const appFilter = ui.app;
  const open = useMemo(() => new Set(ui.open), [ui.open]);
  const byScope = Boolean(ui.byScope);
  const [changes, setChanges] = useState({}); // scan id -> { state, data, error }
  const [chgOpen, setChgOpen] = useState([]);
  const toggleChanges = (id) => {
    const opening = !chgOpen.includes(id);
    setChgOpen((o) => (opening ? [...o, id] : o.filter((x) => x !== id)));
    if (!opening || (changes[id] && changes[id].state !== 'error')) return;
    setChanges((m) => ({ ...m, [id]: { state: 'loading' } }));
    apiFetch(`/api/scans/${encodeURIComponent(id)}/changes`)
      .then((data) => setChanges((m) => ({ ...m, [id]: { state: 'ok', data } })))
      .catch((err) => setChanges((m) => ({ ...m, [id]: { state: 'error', error: err.message || 'request failed' } })));
  };
  const changesRow = (s) => (chgOpen.includes(s.id) ? (
    <tr key={`chg-${s.id}`} className="hsx-chg-row"><td colSpan={6}><ChangesPanel entry={changes[s.id]} scanId={s.id} /></td></tr>
  ) : null);

  const scheduleByRun = useMemo(() => {
    const m = new Map();
    for (const sc of schedules) if (sc.is_active && sc.source_run_key) m.set(sc.source_run_key, sc);
    return m;
  }, [schedules]);
  const anyActive = scans.some((s) => statusGroup(s) === 'ACTIVE');
  const [now, setNow] = useState(Date.now());
  useEffect(() => {
    if (!anyActive) return undefined;
    const t = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(t);
  }, [anyActive]);

  // One run = the targets started together (one scope start, one rescan or one scheduled run).
  const runs = useMemo(() => buildRuns(scans), [scans]);
  const status = RESULT[historyStatusFilter] || historyStatusFilter === 'ALL' ? historyStatusFilter : 'ALL';
  const { rows, statusCounts, apps, allApps } = useMemo(
    () => filterRuns(runs, { status, app: appFilter, search: historySearch }),
    [runs, status, appFilter, historySearch],
  );
  const ordered = useMemo(() => (byScope ? sortByScope(rows) : rows), [rows, byScope]);
  const pg = paginate(ordered, historyPage, historyPageSize);
  const pageItems = byScope ? withScopeHeads(pg.items, ordered) : pg.items;
  useEffect(() => { if (pg.page !== historyPage) setHistoryPage(pg.page); }, [pg.page, historyPage, setHistoryPage]);

  // Back from Inspect: restore the scroll position and focus the Inspect button that was used.
  useLayoutEffect(() => {
    if (!ui.lastScanId) return;
    const el = document.querySelector(`[data-inspect="${CSS.escape(ui.lastScanId)}"]`);
    if (el) el.focus({ preventScroll: true });
    window.scrollTo(0, ui.scrollY || 0);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const setStatus = (k) => { setHistoryStatusFilter(k); setHistoryPage(1); };
  const setApp = (a) => { setUi((u) => ({ ...u, app: a })); setHistoryPage(1); };
  const setSearch = (v) => { setHistorySearch(v); setHistoryPage(1); };
  // Prompt 23: a host handed over for a validation re-scan (from Run Scan, for a DRIVE activity).
  useEffect(() => { const h = takeFocus('history-host'); if (h) setSearch(h); }, []); // eslint-disable-line react-hooks/exhaustive-deps
  const clearFilters = () => { setHistoryStatusFilter('ALL'); setHistorySearch(''); setUi((u) => ({ ...u, app: '' })); setHistoryPage(1); };
  const filtered = status !== 'ALL' || appFilter || historySearch.trim();
  const toggle = (key) => setUi((u) => ({ ...u, open: u.open.includes(key) ? u.open.filter((k) => k !== key) : [...u.open, key] }));
  const inspect = (id) => {
    setUi((u) => ({ ...u, lastScanId: id, scrollY: window.scrollY }));
    inspectScan(id);
  };

  const scanCells = (s) => {
    const active = statusGroup(s) === 'ACTIVE';
    const warnCount = warningCount(s);
    return {
      active,
      status: active ? (
        <div className="hsx-live">
          <ScanCube />
          <span><strong>{scanStatusLabel(s.status)}</strong><small>{STEP_TEXT[s.status] || 'Working'}</small></span>
        </div>
      ) : (
        <>
          <span className={sevBadge(s.status)}>{scanStatusLabel(s.status)}</span>
          {hasWarnings(s) && warnCount > 0 && <small className="hsx-warn">{plural(warnCount, 'warning')}</small>}
        </>
      ),
      duration: active ? (
        <span className="hsx-elapsed" title="Time since the scan started">
          {fmtDuration(elapsedSince(s, now))}
          <span className="hsx-bar" aria-hidden="true"><i /></span>
        </span>
      ) : (
        <>
          <strong>{fmtRange(s.started_at || s.created_at, s.completed_at)}</strong>
          <small>{fmtDuration(s.duration_seconds)}</small>
        </>
      ),
      result: String(s.message || '—').replace(/\(s\)/g, 's').replace(/^Scan completed \((.*)\)\.?$/i, '$1'),
      actions: (
        <>
          <button type="button" className="rsx-add" data-inspect={s.id} aria-disabled={active}
            aria-label={active ? `Inspect ${s.id} (available when the scan finishes)` : `Inspect ${s.id}`}
            onClick={() => { if (!active) inspect(s.id); }}>Inspect</button>
          {statusGroup(s) === 'COMPLETED' && (
            <button type="button" className="arx-link hsx-chg-btn" aria-expanded={chgOpen.includes(s.id)}
              aria-label={`Changes in ${s.id} since the previous scan`} onClick={() => toggleChanges(s.id)}>Changes</button>
          )}
          {active && handleStopScans && (
            <button type="button" className="arx-link hsx-stop" disabled={isStopping(s) || stoppingKey === s.id}
              onClick={() => handleStopScans(s.id, [s.id], s.id)}
              aria-label={`Stop ${s.id}`}
              title={isStopping(s) ? 'Stop sent; waiting for the scanner to confirm' : 'Stop this scan. Results found so far are not saved.'}>
              {isStopping(s) || stoppingKey === s.id ? 'Stopping…' : 'Stop'}
            </button>
          )}
        </>
      ),
    };
  };

  const runMeta = (r) => {
    const sched = scheduleByRun.get(r.key);
    const fromSchedule = r.scans[0]?.run_group?.kind === 'schedule';
    return (
      <small>
        {runKind(r)}{r.scopeId ? <> · scope <code>{r.scopeId}</code></> : ''}
        {r.workers.length ? ` · ${r.workers.join(', ')}` : ''}
        {r.repeats ? <span className="hsx-repeat" title="This run scanned the same targets again"> · {fromSchedule ? 'scheduled, ' : ''}again of the run of {fmtWhen(r.repeats)}</span> : null}
        {sched ? (
          <span className="hsx-sched" title={sched.last_error || 'Repeats automatically'}>
            {' · '}Repeats {FREQ_TEXT[sched.frequency] || sched.frequency}, next {fmtWhen(sched.next_run_at)}{sched.last_error ? ' (last run skipped)' : ''}
          </span>
        ) : null}
      </small>
    );
  };

  // A run that already repeats on a schedule can still be stopped here.
  const scheduleAction = (r) => {
    if (r.group === 'ACTIVE' || !handleStopSchedule) return null;
    const sched = scheduleByRun.get(r.key);
    return sched ? (
      <button type="button" className="arx-link hsx-stop" onClick={() => handleStopSchedule(sched, `${r.app} (${fmtWhen(r.created_at)})`)}
        title="Stop repeating this run. Runs already made are kept.">Stop schedule</button>
    ) : null;
  };

  const runTimes = (r) => (
    <strong>{fmtRange(r.startMs || r.created_at, r.endMs)}</strong>
  );

  const emptyText = scansLoad === 'loading' && scans.length === 0 ? 'Loading scans…'
    : scansLoad === 'error' && scans.length === 0 ? 'Scans could not be loaded. Reload the page to try again.'
      : runs.length === 0 ? 'No scans yet. Start one from Run Scan.'
        : 'No runs match these filters.';

  const filterText = [
    status !== 'ALL' ? RESULT[status].label : '',
    appFilter,
    historySearch.trim() ? `“${historySearch.trim()}”` : '',
  ].filter(Boolean).join(' · ');

  return (
    <div className="esx esx-define arx-page hsx-page">
      <div className="esx-bar hsx-filterbar">
        <div className="hsx-filters" role="group" aria-label="Filter runs by result">
          {FILTER_ORDER.map((k) => (
            <button key={k} type="button" aria-pressed={status === k}
              className={`hsx-filter ${status === k ? 'is-on' : ''} hsx-${k.toLowerCase()}`}
              title={k === 'COMPLETED' ? 'Every target finished, with no warnings' : k === 'WARNINGS' ? 'Every target finished; at least one has warnings' : k === 'PARTIAL' ? 'Some targets finished, others failed or were stopped' : undefined}
              onClick={() => setStatus(k)}>
              {k === 'ALL' ? 'All' : RESULT[k].filter}<span>{statusCounts[k]}</span>
            </button>
          ))}
        </div>
        <div className="esx-bar-right hsx-bar-right">
          <button type="button" aria-pressed={byScope} className={`hsx-filter hsx-group-btn ${byScope ? 'is-on' : ''}`}
            onClick={() => { setUi((u) => ({ ...u, byScope: !u.byScope })); setHistoryPage(1); }}>Group by scope</button>
          <label className="hsx-field">
            <span>Application</span>
            <select value={appFilter} onChange={(e) => setApp(e.target.value)}>
              <option value="">All applications ({allApps})</option>
              {apps.map(([a, n]) => <option key={a} value={a}>{a} ({n})</option>)}
            </select>
          </label>
          <label className="hsx-field">
            <span>Search</span>
            <input type="search" className="arx-search hsx-search" placeholder="Scan ID, host, scope, run…"
              value={historySearch} onChange={(e) => setSearch(e.target.value)} />
          </label>
        </div>
      </div>

      <section className="esx-card hsx-card" aria-labelledby="hsx-title">
        <div className="esx-head hsx-head">
          <h3 id="hsx-title">Scan runs</h3>
          <span className="esx-num">{rows.length}</span>
          <span className="hsx-hint" role="status">
            {rows.length ? `Showing ${pg.from}–${pg.to} of ${plural(rows.length, 'run')}` : 'No runs shown'}
            {filterText ? ` · ${filterText}` : ''}
          </span>
          {filtered && <button type="button" className="arx-link esx-head-action" onClick={clearFilters}>Clear filters</button>}
        </div>
        <div className="arx-table hsx-scroll" tabIndex={0} role="region" aria-labelledby="hsx-title">
          <table className="hsx-table">
            <thead>
              <tr>
                <th scope="col">Date</th>
                <th scope="col">Scope · targets</th>
                <th scope="col">Result</th>
                <th scope="col">Findings</th>
                <th scope="col">Run</th>
                <th scope="col"><span className="arx-sr">Actions</span></th>
              </tr>
            </thead>
            <tbody>
              {pg.items.length === 0 ? (
                <tr>
                  <td colSpan={6} className="arx-empty" role={scansLoad === 'error' && !scans.length ? 'alert' : undefined}>
                    {emptyText}
                    {filtered && runs.length > 0 && <> <button type="button" className="arx-link" onClick={clearFilters}>Clear filters</button></>}
                  </td>
                </tr>
              ) : pageItems.map((r) => {
                if (r.head) {
                  return (
                    <tr key={`head-${r.app}`} className="hsx-group-row">
                      <th scope="colgroup" colSpan={6}>{r.app} <span>{plural(r.runs, 'run')}</span></th>
                    </tr>
                  );
                }
                if (r.scans.length === 1) {
                  const s = r.scans[0];
                  const m = s.asset_metadata || {};
                  const target = s.port > 0 ? `${s.host}:${s.port}` : s.host;
                  const cells = scanCells(s);
                  return (
                    <React.Fragment key={r.key}>
                      <tr className={`hsx-row${cells.active ? ' is-active' : ''}`} onClick={() => { if (!cells.active) inspect(s.id); }}>
                        <td className="hsx-time">{cells.duration}</td>
                        <td>
                          <strong>{r.app}</strong>
                          <small><code>{target}</code>{m.asset_name && !String(m.asset_name).includes(s.host) ? ` · ${m.asset_name}` : ''}{m.asset_type ? ` · ${m.asset_type}` : ''}</small>
                        </td>
                        <td>{cells.status}</td>
                        <td className="hsx-msg">{cells.result}</td>
                        <td>
                          <code className="hsx-id">{s.id}</code>
                          {runMeta(r)}
                        </td>
                        <td className="hsx-actions" onClick={(e) => e.stopPropagation()}>{cells.actions}{scheduleAction(r)}</td>
                      </tr>
                      {changesRow(s)}
                    </React.Fragment>
                  );
                }
                const isOpen = open.has(r.key);
                const active = r.group === 'ACTIVE';
                const childId = `hsx-run-${r.key}`;
                return (
                  <React.Fragment key={r.key}>
                    <tr className={`hsx-row hsx-run-row${active ? ' is-active' : ''}${isOpen ? ' is-open' : ''}`} onClick={() => toggle(r.key)}>
                      <td className="hsx-time">
                        {active ? (
                          <span className="hsx-elapsed" title="Time since the run started">
                            {fmtDuration(r.startMs ? (now - r.startMs) / 1000 : null)}
                            <span className="hsx-bar" aria-hidden="true"><i /></span>
                          </span>
                        ) : <>{runTimes(r)}<small>{fmtDuration(r.duration)}</small></>}
                      </td>
                      <td>
                        <strong>{r.app}</strong>
                        <small>{r.scans.length} targets · <code>{r.scans.slice(0, 2).map((s) => s.host).join(', ')}</code>{r.scans.length > 2 ? ` +${r.scans.length - 2}` : ''}</small>
                      </td>
                      <td>
                        {active ? (
                          <div className="hsx-live">
                            <ScanCube />
                            <span><strong>{r.stopping && !r.activeIds.length ? 'Stopping' : 'In progress'}</strong><small>{r.done} of {r.scans.length} targets done</small></span>
                          </div>
                        ) : (
                          <>
                            <span className={sevBadge(r.group === 'PARTIAL' ? 'Completed with Warnings' : r.status)}>{r.status}</span>
                            {r.withWarnings > 0 && <small className="hsx-warn">{plural(r.warnings, 'warning')} on {plural(r.withWarnings, 'target')}</small>}
                          </>
                        )}
                      </td>
                      <td className="hsx-msg">
                        {r.risks != null ? `${r.risks} risk findings, ${r.observations} observations` : '—'}
                        {r.failed > 0 && <small className="hsx-warn">{r.failed} target{r.failed === 1 ? '' : 's'} could not be scanned</small>}
                        {r.stopped > 0 && <small className="hsx-warn">{r.stopped} target{r.stopped === 1 ? '' : 's'} stopped</small>}
                      </td>
                      <td>
                        <strong className="hsx-run"><span className="hsx-caret" aria-hidden="true">{isOpen ? '▾' : '▸'}</span>Run of {r.scans.length} scans</strong>
                        {runMeta(r)}
                      </td>
                      <td className="hsx-actions" onClick={(e) => e.stopPropagation()}>
                        <button type="button" className="rsx-add" aria-expanded={isOpen} aria-controls={childId}
                          aria-label={`${isOpen ? 'Hide' : 'Show'} the ${r.scans.length} targets of the ${r.app} run`} onClick={() => toggle(r.key)}>
                          {isOpen ? 'Hide' : 'Targets'}
                        </button>
                        {active && handleStopScans && (
                          <button type="button" className="arx-link hsx-stop" disabled={!r.activeIds.length || stoppingKey === r.key}
                            onClick={() => handleStopScans(r.key, r.activeIds, `${r.app} (${fmtWhen(r.created_at)})`)}
                            title={r.activeIds.length ? `Stop the ${r.activeIds.length} unfinished target(s) of this run` : 'Stop sent; waiting for the scanner to confirm'}>
                            {!r.activeIds.length || stoppingKey === r.key ? 'Stopping…' : 'Stop'}
                          </button>
                        )}
                        {scheduleAction(r)}
                      </td>
                    </tr>
                    {isOpen && r.scans.map((s, i) => {
                      const m = s.asset_metadata || {};
                      const target = s.port > 0 ? `${s.host}:${s.port}` : s.host;
                      const cells = scanCells(s);
                      return (
                        <React.Fragment key={s.id}>
                          <tr id={i === 0 ? childId : undefined} className={`hsx-row hsx-child${cells.active ? ' is-active' : ''}`} onClick={() => { if (!cells.active) inspect(s.id); }}>
                            <td className="hsx-time">{cells.duration}</td>
                            <td>
                              <strong>{m.asset_name && m.asset_name !== s.host ? m.asset_name : target}</strong>
                              <small><code>{target}</code>{m.asset_type ? ` · ${m.asset_type}` : ''}</small>
                            </td>
                            <td>{cells.status}</td>
                            <td className="hsx-msg">{cells.result}</td>
                            <td>
                              <code className="hsx-id">{s.id}</code>
                              <small>{s.worker_id || ''}</small>
                            </td>
                            <td className="hsx-actions" onClick={(e) => e.stopPropagation()}>{cells.actions}</td>
                          </tr>
                          {changesRow(s)}
                        </React.Fragment>
                      );
                    })}
                  </React.Fragment>
                );
              })}
            </tbody>
          </table>
        </div>
        <nav className="hsx-more" aria-label="Pages">
          <span className="esx-muted">{plural(scans.length, 'scan')} loaded{hasOlderScans ? '; older scans are not counted until loaded' : ''}</span>
          <div className="hsx-pager">
            <label className="hsx-field hsx-field-inline">
              <span>Rows</span>
              <select value={historyPageSize} onChange={(e) => { setHistoryPageSize(Number(e.target.value)); setHistoryPage(1); }}>
                {PAGE_SIZES.map((n) => <option key={n} value={n}>{n}</option>)}
              </select>
            </label>
            <button type="button" className="esx-btn-ghost" aria-label="Previous page" disabled={pg.page <= 1} onClick={() => setHistoryPage(pg.page - 1)}>‹ Prev</button>
            <span aria-live="polite">Page {pg.page} of {pg.pages}</span>
            <button type="button" className="esx-btn-ghost" aria-label="Next page" disabled={pg.page >= pg.pages} onClick={() => setHistoryPage(pg.page + 1)}>Next ›</button>
            {hasOlderScans && loadOlderScans && (
              <button type="button" className="esx-btn-ghost" disabled={loadingOlder} onClick={loadOlderScans}>
                {loadingOlder ? 'Loading…' : 'Load older scans'}
              </button>
            )}
          </div>
        </nav>
      </section>
    </div>
  );
}
