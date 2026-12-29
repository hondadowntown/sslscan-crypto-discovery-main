import React, { useEffect, useMemo, useRef, useState } from 'react';
import TablePagination from './TablePagination.jsx';
import { exportRowsCsv, rowsToCsv } from '../utils/tableExport.js';

export { rowsToCsv };

/**
 * Strict 5-Color Semantic Badge Helper (Section 3):
 *   - Red (`sem-red`): Confirmed critical/high exposure or broken primitive
 *   - Amber (`sem-amber`): Warnings, expiring, partial hybrid, review required
 *   - Green (`sem-green`): ONLY verified positive evidence (verified PQC/hybrid, verified valid cert)
 *   - Blue (`sem-blue`): Informational / classical baseline / observed protocol
 *   - Gray (`sem-gray`): Unknown, unsupported, unverified, or not assessed
 */
export function SemanticBadge({ status, children, title }) {
  const raw = String(status || children || '').toLowerCase();
  let cls = 'sem-gray';

  if (
    raw.includes('broken') ||
    raw.includes('critical') ||
    raw.includes('shor-vulnerable') ||
    raw.includes('expired') ||
    raw.includes('failed_handshake') ||
    raw.includes('non-compliant') ||
    raw.includes('p1 immediate') ||
    raw === 'high' ||
    raw.includes('high (shor') ||
    raw.includes('quantum vulnerable') ||
    raw === 'error'
  ) {
    cls = 'sem-red';
  } else if (
    raw.includes('expiring') ||
    raw.includes('suspicious') ||
    raw.includes('weak') ||
    raw.includes('grover-reduced') ||
    raw.includes('grover-insufficient') ||
    raw.includes('partial hybrid') ||
    raw.includes('candidate_subnet') ||
    raw.includes('warning') ||
    raw.includes('p2 ') ||
    raw.includes('self_signed') ||
    raw.includes('not_yet_valid') ||
    raw === 'medium'
  ) {
    cls = 'sem-amber';
  } else if (
    raw.includes('verified pqc') ||
    raw.includes('post-quantum resistant') ||
    raw.includes('pure pqc') ||
    raw.includes('hybrid implemented') ||
    raw.includes('hybrid classical+pqc') ||
    raw.includes('verified_owner') ||
    raw.includes('verified (manual)') ||
    raw.includes('verified_handshake') ||
    raw === 'valid' ||
    raw === 'schema_valid' ||
    raw === 'confirmed_tls' ||
    raw === 'confirmed_ssh' ||
    raw === 'success'
  ) {
    cls = 'sem-green';
  } else if (
    raw.includes('grover-adequate') ||
    raw.includes('grover/bht-adequate') ||
    raw.includes('classical baseline') ||
    raw.includes('compliant') ||
    raw.includes('strong') ||
    raw.includes('shared') ||
    raw.includes('p3 ') ||
    raw.includes('p4 ') ||
    raw.includes('retain') ||
    raw.includes('identified_service') ||
    raw.includes('info')
  ) {
    cls = 'sem-blue';
  }

  return (
    <span className={`sem-badge ${cls}`} title={title || String(children || status || '')}>
      {children ?? status ?? 'Unknown'}
    </span>
  );
}

/**
 * Reusable Enterprise Data Table (Section 3):
 * Searchable, multi-filterable, sortable, column visibility selector, paginated, accessible ARIA, CSV export.
 */
export default function EnterpriseDataTable({
  tableId = 'ent-table',
  title,
  subtitle,
  rows = [],
  columns = [],
  filters = [],
  loading = false,
  error = '',
  emptyTitle = 'No records match current criteria',
  emptyDescription = 'Run an assessment or clear active search/filter criteria.',
  defaultPageSize = 15,
  onRowClick = null,
  exportFilename = null,
  headerActions = null,
  initialSearch = '',
  rowLabel = null, // (row) => text naming the row, for the Details button's accessible name
  exportColumns = null, // defaults to every column, shown or hidden
  searchable = true, // false when the page filters the rows itself (its counts must match the table)
  // Optional, all backward compatible:
  page: pageProp, // controlled page, when the page keeps it (e.g. across a tab switch)
  onPageChange = null,
  pageSize: pageSizeProp,
  onPageSizeChange = null,
  rowAction = null, // (row) => node: replaces the Details button in the last column
  rowClassName = null, // (row) => class for the row, e.g. the one whose drawer is open
  actionsLabel = 'Actions',
}) {
  const colButtonRef = useRef(null);
  const colPanelRef = useRef(null);
  const panelId = `${tableId}-columns`;
  const storageKey = `zeno_cols_${tableId}`;
  const [search, setSearch] = useState(initialSearch);
  const [filterValues, setFilterValues] = useState({});
  const [sortKey, setSortKey] = useState('');
  const [sortDir, setSortDir] = useState('asc');
  const [pageState, setPageState] = useState(1);
  const [pageSizeState, setPageSizeState] = useState(defaultPageSize);
  const pageSize = pageSizeProp ?? pageSizeState;
  const setPage = (p) => { if (pageProp === undefined) setPageState(p); onPageChange?.(p); };
  const setPageSize = (sz) => { if (pageSizeProp === undefined) setPageSizeState(sz); onPageSizeChange?.(sz); };
  const [colMenuOpen, setColMenuOpen] = useState(false);

  const [hiddenCols, setHiddenCols] = useState(() => {
    try {
      const saved = JSON.parse(localStorage.getItem(storageKey) || 'null');
      if (Array.isArray(saved)) return new Set(saved);
    } catch {
      // ignore
    }
    return new Set(columns.filter((c) => c.defaultHidden).map((c) => c.key));
  });

  const toggleColumn = (key) => {
    setHiddenCols((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else if (columns.length - next.size > 2) next.add(key);
      try {
        localStorage.setItem(storageKey, JSON.stringify(Array.from(next)));
      } catch {
        // ignore
      }
      return next;
    });
  };

  const resetColumns = (showAll) => {
    const next = new Set(showAll ? [] : columns.filter((c) => c.defaultHidden).map((c) => c.key));
    setHiddenCols(next);
    try { localStorage.setItem(storageKey, JSON.stringify(Array.from(next))); } catch { /* ignore */ }
  };

  useEffect(() => {
    if (!colMenuOpen) return undefined;
    colPanelRef.current?.querySelector('input, button')?.focus();
    const onKey = (e) => {
      if (e.key === 'Escape') { e.preventDefault(); setColMenuOpen(false); colButtonRef.current?.focus(); }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [colMenuOpen]);

  const visibleColumns = useMemo(
    () => columns.filter((c) => !hiddenCols.has(c.key)),
    [columns, hiddenCols]
  );

  const filteredRows = useMemo(() => {
    const q = search.trim().toLowerCase();
    return rows.filter((row) => {
      for (const f of filters) {
        const selected = filterValues[f.key];
        if (selected && selected !== 'ALL') {
          const val = f.accessor ? f.accessor(row) : row[f.key];
          if (Array.isArray(val)) {
            if (!val.map(String).includes(selected)) return false;
          } else if (String(val ?? '') !== selected) {
            return false;
          }
        }
      }
      if (!q) return true;
      return columns.some((c) => {
        const v = c.searchValue ? c.searchValue(row) : row[c.key];
        if (v === null || v === undefined) return false;
        const text = Array.isArray(v) ? v.join(' ') : typeof v === 'object' ? JSON.stringify(v) : String(v);
        return text.toLowerCase().includes(q);
      });
    });
  }, [rows, search, filterValues, filters, columns]);

  const sortedRows = useMemo(() => {
    if (!sortKey) return filteredRows;
    const col = columns.find((c) => c.key === sortKey);
    const dir = sortDir === 'asc' ? 1 : -1;
    return [...filteredRows].sort((a, b) => {
      const va = col?.sortValue ? col.sortValue(a) : a[sortKey];
      const vb = col?.sortValue ? col.sortValue(b) : b[sortKey];
      if (va == null && vb == null) return 0;
      if (va == null) return 1;
      if (vb == null) return -1;
      if (typeof va === 'number' && typeof vb === 'number') return (va - vb) * dir;
      return String(va).localeCompare(String(vb), undefined, { numeric: true, sensitivity: 'base' }) * dir;
    });
  }, [filteredRows, sortKey, sortDir, columns]);

  // Never past the last page: rows can shrink when the page filters them, or the API returns fewer.
  const totalPages = Math.max(1, Math.ceil(sortedRows.length / pageSize));
  const page = Math.min(pageProp ?? pageState, totalPages);

  const pagedRows = useMemo(() => {
    const start = (page - 1) * pageSize;
    return sortedRows.slice(start, start + pageSize);
  }, [sortedRows, page, pageSize]);

  const handleSort = (key) => {
    if (sortKey === key) {
      setSortDir((d) => (d === 'asc' ? 'desc' : 'asc'));
    } else {
      setSortKey(key);
      setSortDir('asc');
    }
    setPage(1);
  };

  return (
    <section className="ent-table-card" aria-label={title || tableId}>
      {(title || subtitle || headerActions) && (
        <div className="ent-table-header">
          <div>
            {title && <h2 className="ent-table-title">{title}</h2>}
            {subtitle && <p className="ent-table-subtitle">{subtitle}</p>}
          </div>
          {headerActions && <div className="ent-table-actions">{headerActions}</div>}
        </div>
      )}

      <div className="ent-table-toolbar">
        <div className="ent-table-filters">
          {searchable && (
          <label className="ent-field ent-field-search">
            <span>Search</span>
            <input
              type="search"
              className="ent-search-input"
              placeholder="Records, endpoints, algorithms, IDs…"
              value={search}
              onChange={(e) => {
                setSearch(e.target.value);
                setPage(1);
              }}
            />
          </label>
          )}

          {filters.map((f) => {
            const opts = f.options || Array.from(
              new Set(
                rows
                  .flatMap((r) => {
                    const v = f.accessor ? f.accessor(r) : r[f.key];
                    return Array.isArray(v) ? v : [v];
                  })
                  .filter((v) => v !== null && v !== undefined && String(v).trim() !== '')
                  .map(String)
              )
            ).sort();

            return (
              <label key={f.key} className="ent-field">
              <span>{f.label}</span>
              <select
                className="ent-filter-select"
                value={filterValues[f.key] || 'ALL'}
                onChange={(e) => {
                  setFilterValues((prev) => ({ ...prev, [f.key]: e.target.value }));
                  setPage(1);
                }}
              >
                <option value="ALL">All</option>
                {opts.map((o) => (
                  <option key={o} value={o}>
                    {o}
                  </option>
                ))}
              </select>
              </label>
            );
          })}

          {(search || Object.values(filterValues).some((v) => v && v !== 'ALL')) && (
            <button
              type="button"
              className="ent-btn-ghost"
              onClick={() => {
                setSearch('');
                setFilterValues({});
                setPage(1);
              }}
            >
              Reset
            </button>
          )}
        </div>

        <div className="ent-table-tools-right">
          <span className="ent-count-pill" aria-live="polite">
            {sortedRows.length} {sortedRows.length === 1 ? 'record' : 'records'}
          </span>

          <div className="ent-col-picker-wrap">
            <button
              ref={colButtonRef}
              type="button"
              className="ent-btn-secondary"
              aria-expanded={colMenuOpen}
              aria-controls={panelId}
              onClick={() => setColMenuOpen((v) => !v)}
            >
              Columns: {visibleColumns.length} of {columns.length} shown ▾
            </button>
            {colMenuOpen && (
              <div ref={colPanelRef} id={panelId} className="ent-col-dropdown" role="group" aria-label="Choose columns">
                <div className="ent-col-dropdown-head">
                  <strong>Columns shown</strong>
                  <button type="button" className="ent-btn-ghost" onClick={() => { setColMenuOpen(false); colButtonRef.current?.focus(); }}>
                    Close
                  </button>
                </div>
                <div className="ent-col-dropdown-actions">
                  <button type="button" className="ent-btn-ghost" onClick={() => resetColumns(true)}>Show all</button>
                  <button type="button" className="ent-btn-ghost" onClick={() => resetColumns(false)}>Default</button>
                </div>
                {columns.map((c) => (
                  <label key={c.key} className="ent-col-option">
                    <input
                      type="checkbox"
                      checked={!hiddenCols.has(c.key)}
                      onChange={() => toggleColumn(c.key)}
                    />
                    <span>{c.label}</span>
                  </label>
                ))}
              </div>
            )}
          </div>

          {exportFilename && sortedRows.length > 0 && (
            <button
              type="button"
              className="ent-btn-secondary"
              onClick={() => exportRowsCsv(exportFilename, exportColumns || columns, sortedRows)}
              title="Rows that match search and filters, with every column"
            >
              Export CSV ({sortedRows.length} rows · {(exportColumns || columns).length} columns)
            </button>
          )}
        </div>
      </div>

      {error ? (
        <div className="ent-state-box ent-state-error" role="alert">
          <strong>Error loading data:</strong> {error}
        </div>
      ) : loading ? (
        <div className="ent-state-box" role="status" aria-busy="true">
          Loading telemetry and cryptographic evidence...
        </div>
      ) : sortedRows.length === 0 ? (
        <div className="ent-state-box">
          <strong>{emptyTitle}</strong>
          <p>{emptyDescription}</p>
        </div>
      ) : (
        <>
          <div className="ent-table-scroll">
            <table className="ent-table">
              <thead>
                <tr>
                  {visibleColumns.map((col) => {
                    const isSorted = sortKey === col.key;
                    return (
                      <th
                        key={col.key}
                        scope="col"
                        title={col.tooltip || col.label}
                        aria-sort={col.sortable === false ? undefined : isSorted ? (sortDir === 'asc' ? 'ascending' : 'descending') : 'none'}
                        className={col.sticky ? 'ent-sticky' : undefined}
                        style={{ width: col.width || 'auto' }}
                      >
                        {col.sortable === false ? col.label : (
                          <button type="button" className="ent-th-inner ent-sort-btn" onClick={() => handleSort(col.key)}>
                            <span>{col.label}</span>
                            <span className="ent-sort-ind" aria-hidden="true">
                              {isSorted ? (sortDir === 'asc' ? '▲' : '▼') : '⇅'}
                            </span>
                          </button>
                        )}
                      </th>
                    );
                  })}
                  {(onRowClick || rowAction) && <th scope="col" className="ent-sticky-end"><span className="arx-sr">{actionsLabel}</span></th>}
                </tr>
              </thead>
              <tbody>
                {pagedRows.map((row, idx) => (
                  <tr
                    // Index added: the API can return the same record twice, and keys must be unique.
                    key={`${row.id || row.implementation_id || row.observation_id || row.component_id || ''}#${(page - 1) * pageSize + idx}`}
                    className={[onRowClick ? 'ent-row-clickable' : '', rowClassName ? rowClassName(row) || '' : ''].filter(Boolean).join(' ') || undefined}
                    onClick={onRowClick ? (e) => { if (!e.target.closest('button, a, input, select, [role=menu]')) onRowClick(row); } : undefined}
                  >
                    {visibleColumns.map((col) => (
                      <td key={col.key} className={col.sticky ? 'ent-sticky' : undefined}>
                        {col.render ? col.render(row) : (row[col.key] ?? '—')}
                      </td>
                    ))}
                    {rowAction ? (
                      <td className="ent-sticky-end ent-row-actions">{rowAction(row)}</td>
                    ) : onRowClick && (
                      <td className="ent-sticky-end">
                        <button type="button" className="rsx-add" aria-haspopup="dialog"
                          aria-label={rowLabel ? `Details for ${rowLabel(row)}` : 'Details'}
                          onClick={() => onRowClick(row)}>
                          Details
                        </button>
                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <TablePagination
            total={sortedRows.length}
            totalPages={totalPages}
            page={page}
            pageSize={pageSize}
            pageSizeOptions={[...new Set([defaultPageSize, 10, 25, 50, 100])].sort((x, y) => x - y)}
            onPageChange={setPage}
            onPageSizeChange={(sz) => {
              setPageSize(sz);
              setPage(1);
            }}
          />
        </>
      )}
    </section>
  );
}
