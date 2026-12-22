import React, { useEffect, useMemo, useState } from 'react';
import { apiFetch } from '../api.js';
import { sevBadge } from '../utils/uiHelpers.js';
import TablePagination, { usePagination } from './TablePagination.jsx';

function exportRowsToCsv(filename, rows, columns) {
  if (!rows.length || !columns.length) return;
  const esc = (v) => `"${String(v ?? '').replace(/"/g, '""')}"`;
  const header = columns.map((c) => esc(c.label)).join(',');
  const lines = rows.map((r) =>
    columns
      .map((c) => {
        const val = r[c.key];
        if (val === null || val === undefined) return esc('');
        if (Array.isArray(val)) return esc(val.map((x) => (typeof x === 'object' ? JSON.stringify(x) : String(x))).join('; '));
        if (typeof val === 'object') return esc(JSON.stringify(val));
        return esc(val);
      })
      .join(',')
  );
  const blob = new Blob([[header, ...lines].join('\n')], { type: 'text/csv;charset=utf-8;' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

const cnOf = (dn) => {
  const m = String(dn || '').match(/CN=([^/,]+)/);
  return m ? m[1] : dn;
};

const CRYPTO_COLS = ['endpoint', 'protocol_version', 'algorithm', 'purpose', 'cipher_suite', 'classical_security', 'quantum_classification', 'migration_priority'];
const SERVICE_COLS = ['endpoint', 'detected_protocol', 'crypto_status', 'tls_ssh_versions', 'pqc_status', 'product_name', 'limitations'];

// Columns worth reading per tab (raw ids / hashes are left to the CSV export).
const TAB_COLUMNS = {
  infrastructure_assets: ['host', 'port', 'application', 'environment', 'asset_type', 'reachability', 'service_count', 'confirmed_crypto_service_count', 'quantum_exposure', 'last_assessed'],
  services: SERVICE_COLS,
  coverage: SERVICE_COLS,
  cryptographic_assets: CRYPTO_COLS,
  quantum_vulnerabilities: CRYPTO_COLS,
  compliance: ['endpoint', 'protocol_version', 'algorithm', 'purpose', 'classical_security', 'compliance_status'],
  algorithms: ['name', 'purpose', 'parameter_set', 'classical_status', 'quantum_status', 'affected_services_count', 'migration_priority'],
  certificates: [
    { key: 'subject', label: 'Common name', render: (r) => cnOf(r.subject) },
    { key: 'issuer', label: 'Issuer', render: (r) => cnOf(r.issuer) },
    { key: 'pk_algorithm', label: 'Key', render: (r) => `${r.pk_algorithm || '?'}${r.pk_bits ? ` ${r.pk_bits}` : ''}` },
    'signature_algorithm',
    { key: 'not_valid_after_iso', label: 'Expires', render: (r) => (r.suspicious_flags?.length ? 'Invalid dates' : String(r.not_valid_after_iso || '').slice(0, 10)) },
    'days_remaining',
    'validity_status',
    'associated_endpoints',
  ],
  pqc_evidence: ['endpoint', 'protocol', 'algorithm', 'family_bucket', 'verification_status', 'fallback_behavior'],
  authenticated_discovery: ['domain', 'target', 'status', 'limitations'],
  software_cryptography: ['name', 'version', 'artifact_type', 'endpoint'],
  key_management: ['type', 'algorithm', 'endpoints', 'reused'],
  dependencies: ['source', 'relationship', 'target', 'confidence_type'],
  cbom: ['name', 'type', 'bom-ref'],
  hndl: ['host', 'application', 'confidentiality_lifetime_raw', 'hndl_exposed', 'quantum_exposure'],
  migration_actions: ['service_endpoint', 'current_mechanism', 'protocol', 'quantum_concern', 'treatment_target', 'priority', 'wave', 'implementation_status'],
  warnings: ['code', 'target', 'stage', 'message'],
  evidence_and_limitations: ['target', 'crypto_status', 'limitation'],
};

const HIDDEN_AUTO_KEYS = /(^id$|_id$|sha256|^evidence$|manual_overrides|application_associations|chain_peers|applicable_stages|provisional)/;

const isRealPqc = (p) => !['UnsupportedCheck', 'Unknown'].includes(p.family_bucket);

function columnsFor(tabId, sample) {
  if (!sample) return [];
  const spec = TAB_COLUMNS[tabId];
  if (spec) {
    return spec
      .map((c) => (typeof c === 'string' ? { key: c, label: c.replace(/_/g, ' ') } : c))
      .filter((c) => c.key in sample);
  }
  return Object.keys(sample)
    .filter((k) => !HIDDEN_AUTO_KEYS.test(k))
    .slice(0, 8)
    .map((k) => ({ key: k, label: k.replace(/_/g, ' ') }));
}

const TYPE_CHECK_STATUS = {
  ok: { label: 'OK', cls: 'is-ok' },
  risk: { label: 'Risk', cls: 'is-risk' },
  unknown: { label: 'No answer', cls: 'is-unknown' },
  not_checked: { label: 'Not checked', cls: 'is-off' },
  info: { label: 'Info', cls: 'is-info' },
};

// Checks the scanner ran because of what the host is (its asset type): STARTTLS, JWT keys, DNSSEC, limits.
function TypeChecks({ checks }) {
  const items = checks?.items || [];
  if (!items.length) return null;
  return (
    <section className="insp-typechecks">
      <h5>Checks for this host type{checks.asset_type ? ` · ${checks.asset_type}` : ''}</h5>
      <ul>
        {items.map((it, i) => {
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
    </section>
  );
}

function OverviewSummary({ job, tabs }) {
  if (!job) return null;
  const count = (id) => tabs.find((t) => t.id === id)?.count ?? 0;
  const rows = [
    ['Target', job.port > 0 ? `${job.host}:${job.port}` : job.host],
    ['Application', job.application],
    ['Environment', job.environment],
    ['Status', job.status],
    ['Scanner', job.active_scanner || job.assigned_scanner],
    ['Checks requested', (job.requested_engines || []).join(', ')],
    ['Started', job.started_at ? new Date(job.started_at).toLocaleString() : '—'],
    ['Completed', job.completed_at ? new Date(job.completed_at).toLocaleString() : '—'],
    ['Duration', job.elapsed_seconds != null ? `${job.elapsed_seconds}s` : '—'],
    ['Hosts found', count('infrastructure_assets')],
    ['Open ports / services', count('services')],
    ['Certificates', count('certificates')],
    ['Warnings', count('warnings')],
  ];
  return (
    <div className="table">
      <table>
        <tbody>
          {rows.map(([k, v]) => (
            <tr key={k}>
              <th style={{ width: 200, textTransform: 'none' }}>{k}</th>
              <td>{v === '' || v == null ? '—' : String(v)}</td>
            </tr>
          ))}
          {job.message && (
            <tr>
              <th style={{ textTransform: 'none' }}>Scanner message</th>
              <td>{job.message}</td>
            </tr>
          )}
        </tbody>
      </table>
    </div>
  );
}

function stateBadgeClass(state) {
  const s = String(state || '').toLowerCase();
  if (s === 'executed' || s === 'completed') return 'badge status-completed';
  if (s === 'requested' || s === 'partial') return 'badge status-warn';
  if (s === 'failed' || s === 'critical') return 'badge status-failed';
  return 'badge status-created';
}

export default function ScanInspectDrawer({
  selectedScan,
  onClose,
  apiDownload,
  setMessage,
}) {
  const [workspace, setWorkspace] = useState(null);
  const [loading, setLoading] = useState(true);
  const [activeTabId, setActiveTabId] = useState('overview');
  const [searchText, setSearchText] = useState('');

  const [filters, setFilters] = useState({
    application: 'ALL',
    environment: 'ALL',
    network: 'ALL',
    provider: 'ALL',
    asset: 'ALL',
    service: 'ALL',
  });

  useEffect(() => {
    if (!selectedScan?.id) return;
    setLoading(true);
    setActiveTabId('overview');
    setSearchText('');
    apiFetch(`/api/scans/${encodeURIComponent(selectedScan.id)}/workspace`)
      .then((ws) => setWorkspace(ws))
      .catch(() => setWorkspace(null))
      .finally(() => setLoading(false));
  }, [selectedScan?.id]);

  const meta = selectedScan?.request?.asset_metadata || {};
  const res = selectedScan?.result || null;
  const tabs = workspace?.tabs || [];
  const activeTab = tabs.find((t) => t.id === activeTabId) || tabs[0] || null;
  const dims = workspace?.filter_dimensions || {};

  const tabCount = (id) => tabs.find((t) => t.id === id)?.count ?? 0;

  const filteredItems = useMemo(() => {
    if (!activeTab?.items) return [];
    const q = searchText.trim().toLowerCase();
    return activeTab.items.filter((item) => {
      if (filters.application !== 'ALL' && item.application && item.application !== filters.application && item.application_name !== filters.application) return false;
      if (filters.environment !== 'ALL' && item.environment && item.environment !== filters.environment) return false;
      if (filters.network !== 'ALL' && item.subnet && item.subnet !== filters.network) return false;
      if (filters.provider !== 'ALL' && item.cloud_provider && item.cloud_provider !== filters.provider) return false;
      if (filters.asset !== 'ALL') {
        const assetMatch = [item.host, item.address, item.asset, item.asset_id, item.asset_name, item.target].filter(Boolean);
        if (assetMatch.length > 0 && !assetMatch.some((v) => String(v).includes(filters.asset))) return false;
      }
      if (filters.service !== 'ALL') {
        const svcMatch = [item.endpoint, item.service_endpoint, item.service].filter(Boolean);
        if (svcMatch.length > 0 && !svcMatch.some((v) => String(v).includes(filters.service))) return false;
      }
      if (q) {
        const hay = JSON.stringify(item).toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [activeTab, filters, searchText]);

  const paged = usePagination(filteredItems, 10);

  const autoColumns = useMemo(() => columnsFor(activeTab?.id, filteredItems[0]), [activeTab?.id, filteredItems]);
  const pqcCount = (tabs.find((t) => t.id === 'pqc_evidence')?.items || []).filter(isRealPqc).length;

  if (!selectedScan) return null;

  const effectiveStatus = selectedScan.status || 'Completed';
  const warningsTab = tabs.find((t) => t.id === 'warnings');
  const warningsCount = warningsTab?.count ?? 0;

  return (
    <div className="drawer-backdrop" onClick={onClose}>
      <div
        className="drawer insp-drawer"
        onClick={(e) => e.stopPropagation()}
        role="dialog"
        aria-label="Scan Assessment Workspace"
      >
        {/* Executive Dark Header (Old UI Design) */}
        <div className="insp-header">
          <div className="insp-header-top">
            <div>
              <div className="insp-header-badges">
                <span className={sevBadge(effectiveStatus)}>{effectiveStatus}</span>
                {res?.subnet && <span className="insp-subnet-pill">Subnet Scan · {res.subnet}</span>}
                <code className="insp-id-pill">{selectedScan.id}</code>
              </div>
              <h2>
                {meta.asset_name ||
                  res?.actual_asset_name ||
                  (selectedScan.port > 0 ? `${selectedScan.host}:${selectedScan.port}` : selectedScan.host)}
              </h2>
              <p className="insp-sub">
                Target: <code>{selectedScan.port > 0 ? `${selectedScan.host}:${selectedScan.port}` : selectedScan.host}</code>
                {selectedScan.worker_id ? ` · Worker: ${selectedScan.worker_id}` : ''}
                {selectedScan.duration_seconds != null ? ` · ${selectedScan.duration_seconds}s` : ''}
                {selectedScan.created_at ? ` · ${new Date(selectedScan.created_at).toLocaleString()}` : ''}
              </p>
            </div>
            <div className="insp-header-actions">
              <button
                type="button"
                className="insp-hdr-btn"
                onClick={() =>
                  apiDownload(`/api/scans/${selectedScan.id}/cbom?version=1.7&download=1`, `cbom-${selectedScan.id}-1.7.json`).catch((err) =>
                    setMessage({ type: 'error', text: err.message })
                  )
                }
              >
                CBOM 1.7
              </button>
              <button
                type="button"
                className="insp-hdr-btn"
                onClick={() =>
                  apiDownload(`/api/scans/${selectedScan.id}/cbom?version=1.6&download=1`, `cbom-${selectedScan.id}-1.6.json`).catch((err) =>
                    setMessage({ type: 'error', text: err.message })
                  )
                }
              >
                CBOM 1.6
              </button>
              <button type="button" className="insp-hdr-close" onClick={onClose} aria-label="Close">
                ✕
              </button>
            </div>
          </div>

          {/* Live Scan Summary KPI Strip (Old UI Design, Exact 20-Tab Enterprise Counts) */}
          <div className="insp-kpi-strip">
            <div className="insp-kpi">
              <span>Assets</span>
              <strong>{tabCount('infrastructure_assets')}</strong>
            </div>
            <div className="insp-kpi">
              <span>Services</span>
              <strong>{tabCount('services')}</strong>
            </div>
            <div className="insp-kpi">
              <span>Crypto Assets</span>
              <strong>{tabCount('cryptographic_assets')}</strong>
            </div>
            <div className="insp-kpi">
              <span>Algorithms</span>
              <strong>{tabCount('algorithms')}</strong>
            </div>
            <div className="insp-kpi">
              <span>Certificates</span>
              <strong>{tabCount('certificates')}</strong>
            </div>
            <div className="insp-kpi">
              <span>PQC / Hybrid</span>
              <strong>{pqcCount}</strong>
            </div>
          </div>
        </div>

        {/* Navigation Tabs (Old UI `.insp-tabs` with all 20 Enterprise Domains) */}
        <div className="insp-tabs" style={{ flexWrap: 'wrap', gap: 4 }}>
          {tabs.map((t) => (
            <button
              key={t.id}
              type="button"
              className={`insp-tab ${activeTab?.id === t.id ? 'active' : ''}`}
              onClick={() => {
                setActiveTabId(t.id);
                setSearchText('');
              }}
              title={`${t.label} — State: ${t.state} (${t.count} records)`}
            >
              {t.id === 'overview' ? t.label : `${t.label} (${t.count})`}
            </button>
          ))}
        </div>

        {/* Drawer Scrollable Body (Old UI Design) */}
        <div className="insp-body">
          {warningsCount > 0 && activeTab?.id !== 'warnings' && (
            <div className="insp-warn-banner">
              <div>
                <strong>⚠ {warningsCount} Operational Scan Warning{warningsCount > 1 ? 's' : ''}</strong>
                <span>
                  {warningsTab?.items?.[0]?.target ? `${warningsTab.items[0].target}: ` : ''}
                  {warningsTab?.items?.[0]?.message || 'Review operational scan warnings and coverage limitations.'}
                </span>
              </div>
              <button type="button" className="cbom-act-btn" onClick={() => setActiveTabId('warnings')}>
                View Warnings →
              </button>
            </div>
          )}

          {/* 6-Dimension Filter Bar */}
          <div className="insp-detail-block" style={{ padding: '12px 14px', marginBottom: 14 }}>
            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
              <strong style={{ fontSize: 12, color: '#475569' }}>Filters:</strong>
              {[
                ['application', 'Application', dims.applications || []],
                ['environment', 'Environment', dims.environments || []],
                ['network', 'Network', dims.networks || []],
                ['provider', 'Provider', dims.providers || []],
                ['asset', 'Asset', dims.assets || []],
                ['service', 'Service', dims.services || []],
              ].map(([key, lbl, opts]) => (
                <select
                  key={key}
                  aria-label={`Filter workspace by ${lbl}`}
                  value={filters[key]}
                  onChange={(e) => setFilters((prev) => ({ ...prev, [key]: e.target.value }))}
                  style={{
                    padding: '5px 8px',
                    fontSize: 12,
                    borderRadius: 6,
                    border: '1px solid #cbd5e1',
                    background: '#fff',
                    color: '#0f172a',
                  }}
                >
                  <option value="ALL">{lbl}: All</option>
                  {opts.map((o) => (
                    <option key={o} value={o}>{o}</option>
                  ))}
                </select>
              ))}
              <input
                type="search"
                value={searchText}
                onChange={(e) => setSearchText(e.target.value)}
                placeholder="Search in tab…"
                style={{
                  padding: '5px 10px',
                  fontSize: 12,
                  borderRadius: 6,
                  border: '1px solid #cbd5e1',
                  minWidth: 160,
                  marginLeft: 'auto',
                }}
              />
              {(Object.values(filters).some((v) => v !== 'ALL') || searchText) && (
                <button
                  type="button"
                  className="cbom-act-btn"
                  onClick={() => {
                    setFilters({ application: 'ALL', environment: 'ALL', network: 'ALL', provider: 'ALL', asset: 'ALL', service: 'ALL' });
                    setSearchText('');
                  }}
                >
                  Reset
                </button>
              )}
            </div>
          </div>

          {loading || !activeTab ? (
            <div className="insp-detail-block">
              <p className="muted" style={{ margin: 0 }}>Loading 20-domain scan workspace from telemetry…</p>
            </div>
          ) : (
            <div className="insp-detail-block">
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 8, marginBottom: 12 }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                  <h4 style={{ margin: 0 }}>{activeTab.id === 'overview' ? activeTab.label : `${activeTab.label} (${filteredItems.length})`}</h4>
                  <span className={stateBadgeClass(activeTab.state)}>
                    State: {activeTab.state}
                  </span>
                  {activeTab.meta && (
                    <>
                      <span className={activeTab.meta.schema_valid ? 'badge status-completed' : 'badge status-failed'}>
                        CBOM Valid: {String(activeTab.meta.schema_valid)}
                      </span>
                      <span className="badge status-created">
                        Completeness: {activeTab.meta.completeness_pct}%
                      </span>
                    </>
                  )}
                </div>
                {filteredItems.length > 0 && activeTab.id !== 'overview' && (
                  <button
                    type="button"
                    className="cbom-act-btn"
                    onClick={() =>
                      exportRowsToCsv(`zeno-scan-${selectedScan.id}-${activeTab.id}.csv`, filteredItems, autoColumns)
                    }
                  >
                    ↓ Export CSV
                  </button>
                )}
              </div>

              {activeTab.id === 'overview' ? (
                <>
                  <OverviewSummary job={workspace?.job || activeTab.items?.[0]} tabs={tabs} />
                  <TypeChecks checks={res?.type_checks} />
                </>
              ) : filteredItems.length === 0 ? (
                <div className="insp-warn-banner" style={{ marginBottom: 0 }}>
                  <div>
                    <strong>No Validated Records in {activeTab.label} (State: {activeTab.state})</strong>
                    <span>
                      {activeTab.state_reason ||
                        'Zero records were collected or matched current filters in this domain. Empty domains are never treated as clean assessments.'}
                    </span>
                  </div>
                </div>
              ) : (
                <>
                  <div className="table">
                    <table>
                      <thead>
                        <tr>
                          {autoColumns.map((col) => (
                            <th key={col.key} style={{ textTransform: 'capitalize' }}>
                              {col.label}
                            </th>
                          ))}
                        </tr>
                      </thead>
                      <tbody>
                        {paged.pageItems.map((row, idx) => (
                          <tr key={row.id || `${activeTab.id}-${idx}`}>
                            {autoColumns.map((col) => {
                              const v = col.render ? col.render(row) : row[col.key];
                              if (v === null || v === undefined || v === '') {
                                return <td key={col.key} className="muted">—</td>;
                              }
                              if (typeof v === 'boolean') {
                                return <td key={col.key}>{v ? 'Yes' : 'No'}</td>;
                              }
                              if (Array.isArray(v)) {
                                return (
                                  <td key={col.key}>
                                    {v.slice(0, 4).map((x) => (typeof x === 'object' ? JSON.stringify(x) : String(x))).join(', ') || '—'}
                                  </td>
                                );
                              }
                              if (typeof v === 'object') {
                                return <td key={col.key}><code>{JSON.stringify(v).slice(0, 80)}</code></td>;
                              }
                              if (/(status|exposure|classification|priority|state|security|severity)/i.test(col.key)) {
                                return (
                                  <td key={col.key}>
                                    <span className={sevBadge(String(v))}>{String(v)}</span>
                                  </td>
                                );
                              }
                              return <td key={col.key}>{String(v)}</td>;
                            })}
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                  <TablePagination
                    page={paged.page}
                    totalPages={paged.totalPages}
                    total={paged.total}
                    pageSize={paged.pageSize}
                    onPageChange={paged.setPage}
                    onPageSizeChange={paged.setPageSize}
                    pageSizeOptions={[10, 25, 50]}
                  />
                </>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
