import React, { useMemo, useState } from 'react';
import { sevBadge } from '../utils/uiHelpers.js';
import TablePagination, { usePagination } from '../components/TablePagination.jsx';

function ageInfo(ts) {
  if (!ts) return { label: 'Never scanned', days: Infinity, bucket: 'stale' };
  const parsed = Date.parse(ts);
  if (!Number.isFinite(parsed)) return { label: String(ts), days: Infinity, bucket: 'stale' };
  const diffMs = Math.max(0, Date.now() - parsed);
  const mins = Math.floor(diffMs / 60000);
  const hours = Math.floor(diffMs / 3600000);
  const days = diffMs / 86400000;

  let label = '';
  if (mins < 60) label = `${mins}m ago`;
  else if (hours < 48) label = `${hours}h ago`;
  else label = `${Math.floor(days)}d ago`;

  const bucket = days <= 7 ? 'fresh' : days <= 30 ? 'aging' : 'stale';
  return { label, days, bucket };
}

export default function InventoryRefreshPage({
  assets = [],
  savedScopes = [],
  scans = [],
  workers = [],
  startingScopes = false,
  handleStartSavedScopes,
  onRefresh,
  inspectScan,
  navigate,
}) {
  const [freshFilter, setFreshFilter] = useState('ALL');
  const [search, setSearch] = useState('');
  const [refreshingScopeId, setRefreshingScopeId] = useState('');

  const onlineWorkers = useMemo(
    () =>
      (workers || []).filter((w) =>
        typeof w.connected === 'boolean'
          ? w.connected
          : String(w.status || '').toLowerCase() === 'online'
      ),
    [workers]
  );

  const assetRows = useMemo(
    () =>
      (assets || []).map((a) => {
        const ctx = a.context || {};
        const latest = a.latest || null;
        const age = ageInfo(a.last_observed);
        const hostCount = (latest?.discovered_hosts || []).length;
        const weak = latest?.crypto_summary?.weak_algorithms_detected;
        const hasWeak = Boolean(weak && weak !== 'None' && weak !== 'N/A');
        return {
          id: a.id,
          name: latest?.actual_asset_name || ctx.asset_name || ctx.application_name || a.id,
          application: ctx.application_name || 'Unassigned',
          environment: ctx.environment || 'Production',
          hosting: ctx.hosting_type || 'On-premises',
          hostCount,
          hasWeak,
          lastObserved: a.last_observed || '—',
          age,
          latestScanId: a.latest_scan_id,
        };
      }),
    [assets]
  );

  const freshCount = assetRows.filter((r) => r.age.bucket === 'fresh').length;
  const agingCount = assetRows.filter((r) => r.age.bucket === 'aging').length;
  const staleCount = assetRows.filter((r) => r.age.bucket === 'stale').length;

  const filteredAssets = useMemo(() => {
    const q = search.trim().toLowerCase();
    return assetRows.filter((r) => {
      if (freshFilter !== 'ALL' && r.age.bucket !== freshFilter) return false;
      if (q) {
        const hay = [r.id, r.name, r.application, r.environment, r.hosting].join(' ').toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [assetRows, freshFilter, search]);

  const scopesPaged = usePagination(savedScopes, 10);
  const assetsPaged = usePagination(filteredAssets, 10);

  const triggerScopeRefresh = async (scopeId) => {
    if (!handleStartSavedScopes) return;
    setRefreshingScopeId(scopeId);
    try {
      await handleStartSavedScopes([scopeId]);
    } finally {
      setRefreshingScopeId('');
    }
  };

  return (
    <div className="eng-shell">
      {/* Executive Hero Banner */}
      <section className="eng-hero">
        <div className="eng-hero-grid" aria-hidden="true" />
        <div className="eng-hero-top">
          <div className="eng-hero-copy">
            <span className="eng-kicker">
              <span className="eng-kicker-dot" />
              05 DRIVE · CONTINUOUS DISCOVERY &amp; INVENTORY REFRESH
            </span>
            <h2>Inventory Refresh</h2>
            <p>
              Track cryptographic inventory freshness, spot stale or unverified assets, and trigger
              one-click scope re-scans to keep CycloneDX 1.7 CBOMs continuously synchronized.
            </p>
          </div>
          <div className="diw-hero-actions">
            <div className="diw-hero-meta">
              <span className="diw-hero-pill">{assetRows.length} Tracked Assets</span>
              <span className="diw-hero-pill diw-hero-pill-live">{freshCount} Fresh</span>
              {staleCount > 0 && <span className="diw-hero-pill cbom-pill-warn">{staleCount} Stale</span>}
              <span className="diw-hero-pill">{onlineWorkers.length} Collector Online</span>
            </div>
            <div className="ov-hero-btns">
              {onRefresh && (
                <button type="button" className="diw-hero-cta" onClick={onRefresh}>
                  ↻ Sync Telemetry
                </button>
              )}
              {navigate && (
                <button type="button" className="ov-hero-btn-ghost" onClick={() => navigate('start')}>
                  Manage All Scopes →
                </button>
              )}
            </div>
          </div>
        </div>
      </section>

      {/* Executive KPI Strip */}
      <section className="ov-kpi-grid" aria-label="Inventory freshness summary">
        <div className="ov-kpi-card ov-kpi-blue">
          <div className="ov-kpi-top">
            <span className="ov-kpi-label">Tracked Targets</span>
            <span className="ov-kpi-tag">Inventory</span>
          </div>
          <strong className="ov-kpi-val">{assetRows.length}</strong>
          <small className="ov-kpi-sub">{savedScopes.length} saved engagement scope(s)</small>
        </div>

        <div className="ov-kpi-card cbom-kpi-emerald">
          <div className="ov-kpi-top">
            <span className="ov-kpi-label">Fresh (&lt;= 7d)</span>
            <span className="ov-kpi-tag">Current</span>
          </div>
          <strong className="ov-kpi-val">{freshCount}</strong>
          <small className="ov-kpi-sub">Recently verified endpoints</small>
        </div>

        <div className="ov-kpi-card ov-kpi-high">
          <div className="ov-kpi-top">
            <span className="ov-kpi-label">Aging (8–30d)</span>
            <span className="ov-kpi-tag">Due Soon</span>
          </div>
          <strong className="ov-kpi-val">{agingCount}</strong>
          <small className="ov-kpi-sub">Schedule upcoming re-scan</small>
        </div>

        <div className="ov-kpi-card ov-kpi-critical">
          <div className="ov-kpi-top">
            <span className="ov-kpi-label">Stale / Never</span>
            <span className="ov-kpi-tag">Overdue</span>
          </div>
          <strong className="ov-kpi-val">{staleCount}</strong>
          <small className="ov-kpi-sub">&gt; 30 days or never scanned</small>
        </div>

        <div className="ov-kpi-card ov-kpi-quantum">
          <div className="ov-kpi-top">
            <span className="ov-kpi-label">Collectors Online</span>
            <span className="ov-kpi-tag">Workers</span>
          </div>
          <strong className="ov-kpi-val">{onlineWorkers.length}</strong>
          <small className="ov-kpi-sub">{scans.length} recent scan execution(s)</small>
        </div>
      </section>

      {/* Panel 01: Saved Scopes One-Click Refresh */}
      <section className="eng-panel">
        <div className="eng-panel-head">
          <span className="eng-badge-num">01</span>
          <div className="ov-panel-title-wrap">
            <h3>Saved Scopes — One-Click Refresh</h3>
            <p>Queue an immediate re-scan for any saved engagement scope using your connected collector.</p>
          </div>
          <span className="eng-count-pill">{savedScopes.length} scopes</span>
        </div>

        {savedScopes.length === 0 ? (
          <div className="ov-empty-state">
            <strong>No saved engagement scopes found</strong>
            <p>Define an engagement scope first to enable one-click inventory refresh.</p>
            {navigate && (
              <button type="button" className="button primary" onClick={() => navigate('new', 'define-scope')}>
                + Define Scope
              </button>
            )}
          </div>
        ) : (
          <>
          <div className="table cbom-table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Application &amp; Scope</th>
                  <th>Environment &amp; Hosting</th>
                  <th>Targets</th>
                  <th>Status</th>
                  <th>Refresh Action</th>
                </tr>
              </thead>
              <tbody>
                {scopesPaged.pageItems.map((sc) => {
                  const items = sc.items || [];
                  const first = items[0] || {};
                  const busy = startingScopes || refreshingScopeId === sc.id;
                  return (
                    <tr key={sc.id}>
                      <td>
                        <div className="cbom-asset-cell">
                          <strong className="ov-cell-strong">{sc.application_name || 'Untitled Scope'}</strong>
                          <code className="hist-id-chip">{sc.id}</code>
                        </div>
                      </td>
                      <td>
                        <div className="cbom-asset-meta">
                          <span className="cbom-app-tag">{sc.environment || 'Production'}</span>
                          <span>{first.hosting_type || 'On-premises'}</span>
                        </div>
                      </td>
                      <td>
                        <div className="cbom-ports-row">
                          {items.slice(0, 3).map((it, i) => (
                            <code key={i} className="diw-port-tag">{it.ip_address || it.hostname}</code>
                          ))}
                          {items.length > 3 && <span className="cbom-more-tag">+{items.length - 3}</span>}
                        </div>
                      </td>
                      <td><span className={sevBadge(sc.status || 'Ready')}>{sc.status || 'Ready'}</span></td>
                      <td>
                        <button
                          type="button"
                          className="cbom-act-btn primary"
                          disabled={busy}
                          onClick={() => triggerScopeRefresh(sc.id)}
                        >
                          {busy ? 'Queuing...' : '↻ Refresh Now'}
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
          <TablePagination
            page={scopesPaged.page}
            totalPages={scopesPaged.totalPages}
            total={scopesPaged.total}
            pageSize={scopesPaged.pageSize}
            onPageChange={scopesPaged.setPage}
            onPageSizeChange={scopesPaged.setPageSize}
          />
          </>
        )}
      </section>

      {/* Panel 02: Asset Freshness Watchlist */}
      <section className="eng-panel">
        <div className="eng-panel-head">
          <span className="eng-badge-num">02</span>
          <div className="ov-panel-title-wrap">
            <h3>Asset Freshness Watchlist</h3>
            <p>Observed targets ranked by last scan age so stale endpoints are refreshed before drift accumulates.</p>
          </div>
          <span className="eng-count-pill">{filteredAssets.length} of {assetRows.length} assets</span>
        </div>

        <div className="cov-filter-row">
          <div className="cbom-cat-tabs">
            {[
              { id: 'ALL', label: `All (${assetRows.length})` },
              { id: 'fresh', label: `Fresh <= 7d (${freshCount})` },
              { id: 'aging', label: `Aging 8–30d (${agingCount})` },
              { id: 'stale', label: `Stale / Never (${staleCount})` },
            ].map((t) => (
              <button
                key={t.id}
                type="button"
                className={`cbom-cat-tab ${freshFilter === t.id ? 'active' : ''}`}
                onClick={() => setFreshFilter(t.id)}
              >
                {t.label}
              </button>
            ))}
          </div>
          <input
            type="search"
            className="diw-search cbom-search"
            placeholder="Search target, application, hosting..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
        </div>

        {filteredAssets.length === 0 ? (
          <div className="ov-empty-state">
            <strong>No assets match this freshness filter</strong>
            <p>All tracked assets are outside this age bucket.</p>
          </div>
        ) : (
          <>
          <div className="table cbom-table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Target &amp; Application</th>
                  <th>Hosting &amp; Scope</th>
                  <th>Last Verified</th>
                  <th>Freshness</th>
                  <th>Evidence</th>
                </tr>
              </thead>
              <tbody>
                {assetsPaged.pageItems.map((r) => {
                  const tone = r.age.bucket === 'fresh' ? 'hybrid' : r.age.bucket === 'aging' ? 'conventional' : 'notls';
                  return (
                    <tr key={r.id}>
                      <td>
                        <div className="cbom-asset-cell">
                          <strong className="ov-cell-strong">{r.name}</strong>
                          <div className="cbom-asset-meta">
                            <code className="hist-id-chip">{r.id}</code>
                            <span className="cbom-app-tag">{r.application}</span>
                            {r.hostCount > 0 && <span className="cbom-hosts-pill">{r.hostCount} hosts</span>}
                          </div>
                        </div>
                      </td>
                      <td className="ov-cell-muted">{r.hosting} · {r.environment}</td>
                      <td>
                        <div className="cbom-asset-cell">
                          <strong className="ov-cell-strong">{r.age.label}</strong>
                          <small className="cbom-algo-sub">{r.lastObserved}</small>
                        </div>
                      </td>
                      <td>
                        <span className={`cbom-assess-pill tone-${tone}`}>
                          {r.age.bucket === 'fresh' ? 'Fresh' : r.age.bucket === 'aging' ? 'Aging' : 'Stale'}
                        </span>
                      </td>
                      <td>
                        {r.latestScanId && inspectScan ? (
                          <button
                            type="button"
                            className="cbom-act-btn"
                            onClick={() => inspectScan(r.latestScanId)}
                          >
                            Inspect ↗
                          </button>
                        ) : (
                          <span className="muted">—</span>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
          <TablePagination
            page={assetsPaged.page}
            totalPages={assetsPaged.totalPages}
            total={assetsPaged.total}
            pageSize={assetsPaged.pageSize}
            onPageChange={assetsPaged.setPage}
            onPageSizeChange={assetsPaged.setPageSize}
          />
          </>
        )}
      </section>
    </div>
  );
}
