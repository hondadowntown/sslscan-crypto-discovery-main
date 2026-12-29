import React, { useCallback, useEffect, useId, useMemo, useRef, useState } from 'react';
import { apiFetch } from '../api.js';
import { fmtDuration, sevBadge } from '../utils/uiHelpers.js';
import { exportRowsCsv } from '../utils/tableExport.js';
import {
  COLS, TYPE_CHECK_STATUS, buildView, VIEWS, GROUPS, viewsOf, groupOf, firstViewOf, viewBadge, viewFromHash, viewHref, tabMove,
  headerFacts, assessmentState, notRunParts, summaryCards, COUNT_SOURCE, KEYS_EMPTY, csvColumns, hostsContext, serviceStates, servicesEntity, algorithmsEntity, certificatesEntity,
} from '../utils/scanDetailView.js';
import TablePagination, { usePagination } from './TablePagination.jsx';

// ---------------------------------------------------------------------------
// Scan detail (page at /history/scan/<id>[/<view>], or a drawer). PAGE-043: view logic lives in
// utils/scanDetailView.js. Scan detail drawer. The workspace API returns 20 raw evidence domains; many
// repeat each other (one row per cipher suite, copies of the asset list).
// Here they are reduced to the tabs a reader needs, one row per real thing.
// ---------------------------------------------------------------------------

function Pill({ v }) {
  if (v === null || v === undefined || v === '') return <span className="isx-dash">—</span>;
  return <span className={sevBadge(String(v))}>{String(v)}</span>;
}

const PAGE_SIZES = [25, 50, 100];

function DataTable({ rows, cols, empty, filename, search, caption }) {
  const q = search.trim().toLowerCase();
  const shown = useMemo(
    () => (q ? rows.filter((r) => cols.some((c) => String(c.text ? c.text(r) : r[c.key] ?? '').toLowerCase().includes(q))) : rows),
    [rows, cols, q],
  );
  const paged = usePagination(shown, PAGE_SIZES[0]);
  // A column with `expand` shows its value as a button; clicking it lists the
  // row's items (for example the services an algorithm was seen on) below it.
  const expandCol = cols.find((c) => c.expand);
  const uid = useId();
  const [open, setOpen] = useState(() => new Set());
  const toggle = (r) => setOpen((prev) => {
    const next = new Set(prev);
    if (next.has(r)) next.delete(r); else next.add(r);
    return next;
  });
  if (!rows.length) return <div className="isx-empty">{empty}</div>;
  if (!shown.length) return <div className="isx-empty" role="status">No row of {caption} matches the search.</div>;
  return (
    <>
      <div className="isx-table-tools">
        <span>{shown.length === rows.length ? `${rows.length} row${rows.length === 1 ? '' : 's'}` : `${shown.length} of ${rows.length}`}</span>
        <button type="button" className="arx-link" onClick={() => exportRowsCsv(filename, csvColumns(cols), shown)} aria-label={`Download ${shown.length === rows.length ? 'all' : 'the matching'} ${shown.length} row${shown.length === 1 ? '' : 's'} of ${caption} as CSV`}>↓ CSV</button>
      </div>
      <div className="isx-table" role="region" aria-label={caption} tabIndex={0}>
        <table>
          <caption className="arx-sr">{caption}{shown.length !== rows.length ? `, ${shown.length} of ${rows.length} rows match the search` : ''}</caption>
          <thead><tr>{cols.map((c) => <th key={c.key} scope="col" style={c.minW ? { minWidth: c.minW } : undefined}>{c.label}</th>)}</tr></thead>
          <tbody>
            {paged.pageItems.map((r, i) => {
              const rowNo = (paged.page - 1) * paged.pageSize + i;
              const list = expandCol ? expandCol.expand(r) || [] : [];
              const isOpen = list.length > 0 && open.has(r);
              return (
              <React.Fragment key={i}>
              <tr className={isOpen ? 'isx-row-open' : undefined}>
                {cols.map((c) => {
                  const v = c.text ? c.text(r) : r[c.key];
                  if (c.expand && list.length) {
                    // VIEW-043-03: the visible text names the unit ("23 services"), the accessible name
                    // contains it (WCAG 2.5.3), and aria-controls points at the list while it is open.
                    const n = Number.isFinite(Number(v)) && v !== null && v !== '' ? Number(v) : list.length;
                    const unit = c.unit ? (n === 1 ? c.unit[0] : c.unit[1]) : c.label.toLowerCase();
                    const what = String(cols[0].text ? cols[0].text(r) : r[cols[0].key] ?? '');
                    return (
                      <td key={c.key}>
                        <button type="button" className="isx-expand-btn" aria-expanded={isOpen} aria-controls={isOpen ? `${uid}-${rowNo}` : undefined}
                          onClick={() => toggle(r)} aria-label={`${isOpen ? 'Hide' : 'Show'} the ${n} ${unit} of ${what}`}>
                          {n} {unit} <span aria-hidden="true">{isOpen ? '▾' : '▸'}</span>
                        </button>
                      </td>
                    );
                  }
                  if (c.tag) {
                    const note = c.text ? String(c.text(r)) : '';
                    const extra = note.startsWith(`${r[c.key].label}: `) ? note.slice(r[c.key].label.length + 2) : '';
                    return <td key={c.key}><span className={`isx-tag ${r[c.key].cls}`}>{r[c.key].label}</span>{extra && <span className="isx-tag-note">{extra}</span>}</td>;
                  }
                  if (c.pill) return <td key={c.key}><Pill v={v} /></td>;
                  if (v === null || v === undefined || v === '') return <td key={c.key} className="isx-dash">—</td>;
                  // VIEW-043-04: `wrap` lets long values (names, serials, DNs) break instead of being cut.
                  const wc = c.wrap ? 'isx-wrap' : undefined;
                  const dl = c.details ? c.details(r) || [] : [];
                  if (dl.length > 1) {
                    return (
                      <td key={c.key} className={wc}>
                        <details className="isx-cell-details">
                          <summary>{dl[0]} <span className="isx-more">+ {dl.length - 1} more</span></summary>
                          <div className="isx-expand-list" tabIndex={0} role="group" aria-label={`${c.label}, ${dl.length}`}>{dl.map((x) => <code key={x}>{x}</code>)}</div>
                        </details>
                      </td>
                    );
                  }
                  if (c.mono) return <td key={c.key} className={wc}><code>{String(v)}</code></td>;
                  if (c.strong) return <td key={c.key} className={wc}><strong>{String(v)}</strong></td>;
                  return <td key={c.key} className={wc}>{String(v)}</td>;
                })}
              </tr>
              {isOpen && (
                <tr className="isx-expand-row" id={`${uid}-${rowNo}`}>
                  <td colSpan={cols.length}>
                    <span className="isx-expand-label">{expandCol.label} ({list.length})</span>
                    <div className="isx-expand-list">
                      {list.map((x) => <code key={x}>{x}</code>)}
                    </div>
                  </td>
                </tr>
              )}
              </React.Fragment>
              );
            })}
          </tbody>
        </table>
      </div>
      {/* Shown while there are more rows than the smallest page, so a larger page size can be undone. */}
      {shown.length > PAGE_SIZES[0] && (
        <TablePagination
          page={paged.page}
          totalPages={paged.totalPages}
          total={paged.total}
          pageSize={paged.pageSize}
          onPageChange={paged.setPage}
          onPageSizeChange={paged.setPageSize}
          pageSizeOptions={PAGE_SIZES}
        />
      )}
    </>
  );
}

function HostChecks({ checks }) {
  if (!checks.length) return null;
  return (
    <ul className="isx-checks">
      {checks.map((it, i) => {
        const st = TYPE_CHECK_STATUS[it.status] || TYPE_CHECK_STATUS.unknown;
        return (
          <li key={i}>
            <span className={`insp-tc-badge ${st.cls}`}>{st.label}</span>
            <div>
              <strong>{it.title}</strong>
              <small>{it.summary}</small>
              {it.source && <code>{it.source}</code>}
              {Array.isArray(it.details) && it.details.length > 0 && (
                <details className="insp-tc-details">
                  <summary>Show {it.details.length} line{it.details.length === 1 ? '' : 's'}</summary>
                  <ul>{it.details.map((d, j) => <li key={j}><code>{d}</code></li>)}</ul>
                </details>
              )}
            </div>
          </li>
        );
      })}
    </ul>
  );
}

function Summary({ v, scan, ws, onView }) {
  const job = v.job;
  const cards = summaryCards(v);
  const facts = [
    ['Scan time', fmtDuration(scan.duration_seconds)],
    ['Host login', v.loginItem ? `${v.loginItem.status === 'ok' ? 'Used' : 'Failed'} · ${v.loginItem.title.replace(/^.*·\s*/, '')}` : 'Not used (network checks only)'],
    ['Scanner summary (Scan History)', scan.message || 'None recorded'],
  ];
  const notRun = notRunParts(ws);
  const top = [...v.actions].sort((a, b) => String(a.priority).localeCompare(String(b.priority))).slice(0, 4);
  return (
    <div className="isx-summary">
      <div className="isx-cards">
        {cards.map((c) => (
          <button type="button" key={c.label} className={`isx-card ${c.bad ? 'is-bad' : ''} ${c.good ? 'is-good' : ''}`} onClick={() => onView(c.view)}
            aria-label={`${c.label}: ${c.value} ${c.sub}. Open ${VIEWS.find((x) => x.id === c.view).label}`}>
            <span>{c.label}</span>
            <strong>{c.value}</strong>
            <small>{c.sub}</small>
          </button>
        ))}
      </div>
      <p className="isx-note isx-source">{COUNT_SOURCE}</p>
      <div className="isx-two">
        <section aria-labelledby="isx-sum-scan">
          <h3 className="isx-h3" id="isx-sum-scan">This scan</h3>
          <dl className="isx-facts">
            {facts.map(([k, val]) => (<React.Fragment key={k}><dt>{k}</dt><dd>{val || '—'}</dd></React.Fragment>))}
          </dl>
          {notRun.length > 0 && (
            <>
              <h4 className="isx-h4">Not part of this scan</h4>
              <ul className="isx-notrun">
                {notRun.map((p) => <li key={p.id}><strong>{p.label}</strong> <span className="isx-tag isx-muted">{p.state}</span> <small>{p.reason}</small></li>)}
              </ul>
            </>
          )}
        </section>
        <section aria-labelledby="isx-sum-top">
          <h3 className="isx-h3" id="isx-sum-top">First things to change {v.actions.length > 0 && <button type="button" className="arx-link" onClick={() => onView('actions')}>All {v.actions.length} →</button>}</h3>
          {top.length === 0 ? (
            <p className="isx-note">No changes suggested from this scan.</p>
          ) : (
            <ul className="isx-top">
              {top.map((a, i) => (
                <li key={i}>
                  <Pill v={a.priority} />
                  <div>
                    <strong>{a.current}</strong> on <code>{a.endpoint}</code>
                    <small>{a.target}</small>
                  </div>
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>
      {job.id && job.id !== scan.id && <p className="isx-note">The results describe job {job.id}.</p>}
    </div>
  );
}

function Tabs({ label, idPrefix, items, current, onPick }) {
  const refs = useRef({});
  const onKey = (e, i) => {
    const n = tabMove(e.key, i, items.length);
    if (n === null) return;
    e.preventDefault();
    onPick(items[n].id);
    refs.current[items[n].id]?.focus();
  };
  return (
    <div className={`isx-tablist isx-tablist-${idPrefix}`} role="tablist" aria-label={label}>
      {items.map((t, i) => (
        <button key={t.id} ref={(el) => { refs.current[t.id] = el; }} type="button" role="tab" id={`isx-${idPrefix}-${t.id}`}
          aria-selected={current === t.id} aria-controls={`isx-panel-${idPrefix}`} tabIndex={current === t.id ? 0 : -1}
          aria-label={t.name || undefined} className={current === t.id ? 'is-on' : ''}
          onClick={() => onPick(t.id)} onKeyDown={(e) => onKey(e, i)}>
          <span className="isx-tab-label">{t.label}</span>{t.badge ? <span className="isx-badge" aria-hidden="true">{t.badge}</span> : null}
        </button>
      ))}
    </div>
  );
}

// asPage: shown as a page of its own (Scan History → Inspect) instead of a drawer over the page.
export default function ScanInspectDrawer({ selectedScan, onClose, apiDownload, setMessage, asPage = false }) {
  const [workspace, setWorkspace] = useState(null);
  const [load, setLoad] = useState({ state: 'loading', error: '' });
  const [view, setViewState] = useState(() => (asPage && typeof window !== 'undefined' ? viewFromHash(window.location.pathname) : 'summary'));
  const [search, setSearch] = useState('');

  const fetchWorkspace = useCallback(() => {
    if (!selectedScan?.id) return;
    setLoad({ state: 'loading', error: '' });
    apiFetch(`/api/scans/${encodeURIComponent(selectedScan.id)}/workspace`)
      .then((ws) => { setWorkspace(ws); setLoad({ state: 'ok', error: '' }); })
      .catch((err) => { setWorkspace(null); setLoad({ state: 'error', error: err?.message || 'Request failed' }); });
  }, [selectedScan?.id]);
  useEffect(() => {
    setSearch('');
    if (!asPage) setViewState('summary');
    fetchWorkspace();
  }, [fetchWorkspace, asPage]);

  // On the page, the view is part of the address (/history/scan/<id>/<view>) without adding
  // browser history entries, so Back still returns to Scan History.
  const setView = useCallback((id) => {
    setViewState(id);
    setSearch('');
    if (asPage && selectedScan?.id) {
      const href = viewHref(selectedScan.id, id);
      if (window.location.pathname !== href) window.history.replaceState(null, '', `${href}${window.location.search}`);
    }
  }, [asPage, selectedScan?.id]);
  useEffect(() => {
    if (!asPage) return undefined;
    const onHash = () => setViewState(viewFromHash(window.location.pathname));
    window.addEventListener('popstate', onHash);
    return () => window.removeEventListener('popstate', onHash);
  }, [asPage]);

  // As a dialog: focus moves into it, Tab stays inside, and closing returns focus to the control that
  // opened it (Inspect / Evidence on the page below), so the user is back where they were.
  const dialogRef = useRef(null);
  const openerRef = useRef(undefined);
  if (openerRef.current === undefined) openerRef.current = typeof document !== 'undefined' ? document.activeElement : null;
  useEffect(() => {
    if (asPage) return undefined;
    const opener = openerRef.current;
    const node = dialogRef.current;
    dialogRef.current?.querySelector('.isx-close')?.focus();
    const onTab = (e) => {
      const box = dialogRef.current;
      if (e.key !== 'Tab' || !box) return;
      const f = [...box.querySelectorAll('button:not([disabled]), [href], input, select, [tabindex="0"]')].filter((el) => el.offsetParent !== null);
      if (!f.length) return;
      const first = f[0]; const last = f[f.length - 1];
      if (e.shiftKey && (document.activeElement === first || !box.contains(document.activeElement))) { e.preventDefault(); last.focus(); }
      else if (!e.shiftKey && (document.activeElement === last || !box.contains(document.activeElement))) { e.preventDefault(); first.focus(); }
    };
    window.addEventListener('keydown', onTab);
    return () => {
      window.removeEventListener('keydown', onTab);
      // Only once the dialog has really left the page (React may re-run effects while it stays open).
      setTimeout(() => {
        if (node && node.isConnected) return;
        if (opener && opener.isConnected && typeof opener.focus === 'function') opener.focus();
      }, 0);
    };
  }, [asPage]);

  useEffect(() => {
    if (asPage) return undefined; // on a page, Escape must not leave the page
    const onKey = (e) => { if (e.key === 'Escape') onClose(); };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [onClose, asPage]);

  const result = selectedScan?.result || null;
  const v = useMemo(() => buildView(workspace, result), [workspace, result]);

  if (!selectedScan) return null;
  const scan = selectedScan;
  const meta = scan.request?.asset_metadata || {};
  const target = scan.port > 0 ? `${scan.host}:${scan.port}` : scan.host;
  const st = load.state;
  const banner = assessmentState(scan, workspace, v, st);
  const group = groupOf(view);
  const groupTabs = GROUPS.map((g) => ({ id: g.id, label: g.label }));
  const subTabs = viewsOf(group).map((x) => { const b = viewBadge(x.id, v, st); return { id: x.id, label: x.label, badge: b.text, name: b.name }; });
  const viewLabel = VIEWS.find((x) => x.id === view)?.label || 'Summary';
  const download = (ver) => apiDownload(`/api/scans/${scan.id}/cbom?version=${ver}&download=1`, `cbom-${scan.id}-${ver}.json`)
    .catch((err) => setMessage({ type: 'error', text: err.message }));
  const file = (name) => `scan-${scan.id}-${name}.csv`;
  const table = (rows, cols, name, caption, empty) => <DataTable rows={rows} cols={cols} search={search} filename={file(name)} caption={caption} empty={empty} />;
  const warnCols = [{ key: 'kind', label: 'Warning', strong: true }, { key: 'target', label: 'Target', mono: true }, { key: 'message', label: 'Detail' }];
  const limitCols = [{ key: 'target', label: 'Target', mono: true }, { key: 'enc', label: 'Service', tag: true, text: (r) => r.enc.label }, { key: 'message', label: 'Limit' }];

  let body;
  if (st === 'loading') body = <div className="isx-empty" role="status">Loading the scan results…</div>;
  else if (st === 'error') {
    body = (
      <div className="isx-empty" role="alert">
        The results of this scan could not be loaded ({load.error}). No count on this page is shown until they load.
        {' '}<button type="button" className="esx-btn-ghost" onClick={fetchWorkspace}>Try again</button>
      </div>
    );
  } else if (view === 'summary') body = <Summary v={v} scan={scan} ws={workspace} onView={setView} />;
  else if (view === 'hosts') {
    const hc = hostsContext(scan, workspace?.job, v.hosts);
    body = (
      <>
        <div className="isx-hosts-context">
          <p className="isx-note isx-source">{hc.entity}</p>
          <dl className="isx-head-facts isx-hosts-facts">
            {hc.facts.map(([k, val]) => <div key={k}><dt>{k}</dt><dd>{val}</dd></div>)}
          </dl>
          <p className="isx-note isx-source">{hc.note}</p>
        </div>
        {table(v.hosts, COLS.hosts, 'hosts', 'Hosts that answered this scan, one row per address', 'No host answered this scan, so there is no host to list.')}
      </>
    );
  }
  else if (view === 'services') {
    const states = serviceStates(v.services);
    body = (
      <>
        {v.services.length > 0 && (
          <div className="isx-svc-context">
            <p className="isx-note isx-source">{servicesEntity(v.services)}</p>
            <h3 className="isx-h4" id="isx-svc-legend">What Encryption means in this scan</h3>
            <dl className="isx-svc-states" aria-labelledby="isx-svc-legend">
              {states.map((x) => (
                <div key={x.status}>
                  <dt><span className={`isx-tag ${x.cls}`}>{x.label}</span> <span className="isx-svc-count">{x.count} service{x.count === 1 ? '' : 's'}</span></dt>
                  <dd>{x.meaning}</dd>
                </div>
              ))}
            </dl>
          </div>
        )}
        {table(v.services, COLS.services, 'services', 'Services found on the hosts, one row per address, port and transport', 'No open services were found.')}
      </>
    );
  }
  else if (view === 'algorithms') {
    const ae = algorithmsEntity(v.algorithms);
    body = (
      <>
        {v.algorithms.length > 0 && (
          <div className="isx-svc-context">
            <p className="isx-note isx-source">{ae.line}</p>
            <p className="isx-note isx-source">{ae.note}</p>
          </div>
        )}
        {table(v.algorithms, COLS.algorithms, 'algorithms', 'Algorithms observed, one row per algorithm, use and parameter set', 'No algorithms were observed (no TLS or SSH service answered).')}
      </>
    );
  }
  else if (view === 'certificates') {
    const ce = certificatesEntity(v.certificates, scan);
    body = (
      <>
        {v.certificates.length > 0 && (
          <div className="isx-svc-context">
            <p className="isx-note isx-source">{ce.line}</p>
            <p className="isx-note isx-source">{ce.counted}</p>
            <p className="isx-note isx-source">{ce.basisLabel && <strong>Date basis: {ce.basisLabel}. </strong>}{ce.dates}</p>
          </div>
        )}
        {table(v.certificates, COLS.certificates, 'certificates', 'Certificates presented by the services, one row per certificate', 'No certificates were presented.')}
      </>
    );
  }
  else if (view === 'risks') {
    body = (
      <>
        <h3 className="isx-h">Quantum-vulnerable algorithms in use</h3>
        <p className="isx-note">One row per endpoint, algorithm and purpose (protocol versions merged), so the row count is uses, not distinct algorithms.</p>
        {table(v.risks, COLS.risks, 'quantum-risk', 'Quantum-vulnerable algorithm uses, one row per endpoint, algorithm and purpose', 'No quantum-vulnerable algorithm was observed.')}
        <h3 className="isx-h">Post-quantum key exchange accepted</h3>
        {table(v.pqc, COLS.pqc, 'pqc', 'Endpoints that accepted a post-quantum key exchange', 'No endpoint accepted a post-quantum (ML-KEM) key exchange.')}
      </>
    );
  } else if (view === 'keys') body = table(v.keys, COLS.keys, 'keys', 'Certificate public keys verified by fingerprint', KEYS_EMPTY);
  else if (view === 'checks') {
    body = v.checks.length ? <HostChecks checks={v.checks} /> : (
      <div className="isx-empty">
        This scan ran no extra checks for the host type. A read-only login adds config, key and certificate checks on the host:
        add one on <a href="/start">Run Scan</a> and scan again.
      </div>
    );
  } else if (view === 'actions') body = table(v.actions, COLS.actions, 'actions', 'Suggested changes from this scan', 'No changes suggested from this scan.');
  else if (view === 'notes') {
    body = (
      <>
        <h3 className="isx-h">Warnings from the scanner</h3>
        {table(v.warnings, warnCols, 'warnings', 'Warnings from the scanner', /warning/i.test(scan.status || '') ? 'The scan is marked with warnings, but the scanner sent no warning details.' : 'No warnings.')}
        <h3 className="isx-h">What could not be checked</h3>
        {table(v.limits, limitCols, 'limits', 'Targets and services that could not be fully checked', 'Nothing left unchecked.')}
      </>
    );
  } else if (view === 'cbom') {
    body = (
      <>
        <div className="isx-cbom-bar">
          {v.cbom.meta && (
            <span className={v.cbom.meta.schema_valid ? 'isx-tag isx-ok' : 'isx-tag isx-bad'}>
              {v.cbom.meta.schema_valid ? 'Valid CycloneDX' : 'Schema errors'}
            </span>
          )}
          <span>Cryptographic bill of materials for this scan. Download it under Export.</span>
        </div>
        {table(v.cbom.items, COLS.cbom, 'cbom', 'CBOM components of this scan', 'The CBOM has no components.')}
      </>
    );
  } else if (view === 'export') {
    const sets = [
      ['hosts', 'Hosts', v.hosts, COLS.hosts], ['services', 'Services', v.services, COLS.services], ['algorithms', 'Algorithms', v.algorithms, COLS.algorithms],
      ['certificates', 'Certificates', v.certificates, COLS.certificates], ['quantum-risk', 'Quantum risk', v.risks, COLS.risks], ['actions', 'Actions', v.actions, COLS.actions],
      ['warnings', 'Warnings', v.warnings, warnCols], ['limits', 'Limits', v.limits, limitCols],
    ];
    body = (
      <div className="isx-export">
        <h3 className="isx-h">CBOM of this scan</h3>
        <p className="isx-note">CycloneDX JSON from the server for scan {scan.id}{v.cbom.meta ? ` (${v.cbom.meta.schema_valid ? 'valid' : 'has schema errors'})` : ''}.</p>
        <div className="isx-cbom-bar">
          <button type="button" className="esx-btn-ghost" onClick={() => download('1.7')}>↓ CycloneDX 1.7</button>
          <button type="button" className="esx-btn-ghost" onClick={() => download('1.6')}>↓ CycloneDX 1.6</button>
        </div>
        <h3 className="isx-h">Tables as CSV</h3>
        <p className="isx-note">Every row of the table, as shown on this page. Cells a spreadsheet would run as a formula are kept as text.</p>
        <ul className="isx-export-list">
          {sets.map(([k, label, rows, cols]) => (
            <li key={k}>
              <button type="button" className="arx-link" disabled={!rows.length} onClick={() => exportRowsCsv(file(k), csvColumns(cols), rows)}>↓ {label} CSV</button>
              <small>{rows.length ? `${rows.length} row${rows.length === 1 ? '' : 's'}` : 'no rows'}</small>
            </li>
          ))}
        </ul>
      </div>
    );
  }

  const facts = headerFacts(scan, v.job);
  const searchable = st === 'ok' && !['summary', 'checks', 'export'].includes(view);
  const content = (
    <>
        <header className="isx-head">
          <div className="isx-head-main">
            <div className="isx-head-tags">
              <span className={sevBadge(scan.status || 'Completed')}>{scan.status || 'Completed'}</span>
              {result?.subnet && <span className="isx-chip">Subnet · {result.subnet}</span>}
            </div>
            <h2>{meta.application_name || meta.asset_name || target}</h2>
            <dl className="isx-head-facts">
              {facts.map(([k, val]) => <div key={k}><dt>{k}</dt><dd>{k === 'Scan ID' || k === 'Target' ? <code>{val}</code> : val}</dd></div>)}
            </dl>
          </div>
          {asPage ? (
            <button type="button" className="esx-btn-ghost isx-back" onClick={onClose}>← Scan History</button>
          ) : (
            <button type="button" className="isx-close" onClick={onClose} aria-label="Close">✕</button>
          )}
        </header>

        <div className={`isx-banner is-${banner.tone}`} role={banner.tone === 'error' ? 'alert' : 'status'}>
          <strong>{banner.title}</strong>
          {banner.points.length > 0 && <ul>{banner.points.map((p) => <li key={p}>{p}</li>)}</ul>}
          {st === 'ok' && view !== 'notes' && (v.warnings.length + v.limits.length) > 0 && (
            <button type="button" className="arx-link" onClick={() => setView('notes')}>See warnings and limits →</button>
          )}
        </div>

        <nav className="isx-tabs" aria-label="Scan result sections">
          <Tabs label="Result groups" idPrefix="g" items={groupTabs} current={group} onPick={(g) => setView(g === group ? view : firstViewOf(g))} />
          <div role="tabpanel" id="isx-panel-g" aria-labelledby={`isx-g-${group}`} className="isx-subtabs">
            {subTabs.length > 1 && <Tabs label={`${GROUPS.find((g) => g.id === group).label} views`} idPrefix="v" items={subTabs} current={view} onPick={setView} />}
            {searchable && (
              <>
                <label htmlFor="isx-search" className="arx-sr">Search {viewLabel}</label>
                <input id="isx-search" type="search" className="isx-search" placeholder={`Search ${viewLabel.toLowerCase()}…`} value={search} onChange={(e) => setSearch(e.target.value)} />
              </>
            )}
          </div>
        </nav>

        <div className="isx-body" key={view} role={subTabs.length > 1 ? 'tabpanel' : undefined} id="isx-panel-v"
          aria-labelledby={subTabs.length > 1 ? `isx-v-${view}` : `isx-g-${group}`} tabIndex={-1}>{body}</div>
    </>
  );

  if (asPage) {
    return <section className="isx-page" aria-label={`Scan ${scan.id}`}>{content}</section>;
  }
  return (
    <div className="drawer-backdrop" onClick={onClose}>
      <div ref={dialogRef} className="drawer isx-drawer" onClick={(e) => e.stopPropagation()} role="dialog" aria-modal="true" aria-label={`Scan ${scan.id}`}>
        {content}
      </div>
    </div>
  );
}
