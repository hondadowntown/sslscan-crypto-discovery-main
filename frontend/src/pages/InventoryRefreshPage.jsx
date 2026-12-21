import React, { useMemo, useState } from 'react';
import TablePagination, { usePagination } from '../components/TablePagination.jsx';
import ScanPicker from '../components/ScanPicker.jsx';
import { finishedNewestFirst, groupByScanId, newerScanMissing, scanTarget, shortWhen } from '../utils/scanScope.js';

/*
 * How current the inventory is. Every host carries the scan that last saw it; a host is "fresh"
 * when that scan is at most 7 days old. A host that a newer scan of the same range did not report
 * may be offline or gone, and is flagged so it is checked before it is trusted.
 */
const DAY = 86400000;

function age(ts) {
  const t = Date.parse(ts || '');
  if (!Number.isFinite(t)) return { label: 'Never', days: Infinity };
  const ms = Math.max(0, Date.now() - t);
  const h = Math.floor(ms / 3600000);
  return { label: h < 1 ? 'Just now' : h < 48 ? `${h}h ago` : `${Math.floor(ms / DAY)}d ago`, days: ms / DAY };
}
const ipNum = (ip) => {
  const p = String(ip).split('.').map(Number);
  return p.length === 4 && p.every((x) => x >= 0 && x <= 255) ? ((p[0] * 256 + p[1]) * 256 + p[2]) * 256 + p[3] : null;
};
/** True when ip is the network or broadcast address of the scan's IPv4 range (never scanned as a host). */
function isEdgeAddress(scan, ip) {
  const [net, bits] = String(scan.host || '').split('/');
  const n = ipNum(ip);
  const b = ipNum(net);
  if (bits === undefined || n === null || b === null || Number(bits) > 30) return false;
  const size = 2 ** (32 - Number(bits));
  const base = Math.floor(b / size) * size;
  return n === base || n === base + size - 1;
}
const bucketOf = (days) => (days <= 7 ? 'fresh' : days <= 30 ? 'aging' : 'stale');
const BUCKET = {
  fresh: { label: 'Fresh', tone: 'hybrid' },
  aging: { label: 'Re-scan soon', tone: 'conventional' },
  stale: { label: 'Stale', tone: 'notls' },
  missing: { label: 'Not in newer scan', tone: 'notls' },
};

export default function InventoryRefreshPage({
  enterpriseData,
  assets = [],
  scans = [],
  onRescan,
  rescanningId = '',
  onRefresh,
  inspectScan,
  navigate,
}) {
  const [scanFilter, setScanFilter] = useState('ALL');
  const [stateFilter, setStateFilter] = useState('ALL');
  const [search, setSearch] = useState('');

  const scansById = useMemo(() => new Map(scans.map((s) => [s.id, s])), [scans]);
  // Only the newest finished scan of each target still has its results; older runs were replaced.
  const finished = useMemo(() => {
    const seen = new Set();
    return finishedNewestFirst(scans).filter((s) => {
      const k = scanTarget(s);
      if (seen.has(k)) return false;
      seen.add(k);
      return true;
    });
  }, [scans]);

  // Every scan that reported each host IP: range records list their hosts, host records their scan.
  const reportedBy = useMemo(() => {
    const m = new Map();
    const add = (host, id) => {
      const ip = String(host || '').split(':')[0];
      if (!ip || !id) return;
      if (!m.has(ip)) m.set(ip, new Set());
      m.get(ip).add(id);
    };
    for (const a of assets) {
      add(a.host || a.id, a.latest_scan_id);
      for (const h of a.latest?.discovered_hosts || []) add(h.host || h.ip, a.latest_scan_id);
    }
    for (const sv of enterpriseData?.services || []) add(sv.endpoint || sv.asset_id, sv.scan_id);
    return m;
  }, [assets, enterpriseData]);

  const hosts = useMemo(
    () =>
      (enterpriseData?.assets || [])
        .filter((a) => !String(a.host || a.id).includes('/'))
        .map((a) => {
          const seen = age(a.last_observed);
          const ip = String(a.host || a.id).split(':')[0];
          const missing = newerScanMissing(
            {
              host: a.host || a.id,
              port: a.port,
              scanId: a.latest_scan_id,
              lastObserved: a.last_observed,
              reportedBy: reportedBy.get(ip),
            },
            finished.filter((sc) => !isEdgeAddress(sc, ip))
          );
          return {
            id: a.id,
            name: a.display_name && a.display_name !== a.id ? a.display_name : '',
            type: a.inferred_asset_type || a.asset_type || '',
            assessed: /assessed/i.test(a.assessment_status || '') && !/no tls/i.test(a.assessment_status || ''),
            scanId: a.latest_scan_id || 'NONE',
            lastObserved: a.last_observed,
            seen,
            missing,
            state: missing ? 'missing' : bucketOf(seen.days),
          };
        })
        .sort((a, b) => b.seen.days - a.seen.days || a.id.localeCompare(b.id, undefined, { numeric: true })),
    [enterpriseData, finished, reportedBy]
  );

  const tally = (list) => ({
    total: list.length,
    fresh: list.filter((h) => h.state === 'fresh').length,
    aging: list.filter((h) => h.state === 'aging').length,
    stale: list.filter((h) => h.state === 'stale').length,
    missing: list.filter((h) => h.state === 'missing').length,
  });

  const perScan = useMemo(
    () =>
      groupByScanId(hosts, scansById, (h) => h.scanId).map((g) => {
        const list = hosts.filter((h) => h.scanId === g.id);
        const when = g.scan?.completed_at || g.scan?.created_at || list[0]?.lastObserved;
        return { ...g, t: tally(list), when, seen: age(when) };
      }),
    [hosts, scansById]
  );

  const selected = scanFilter === 'ALL' ? null : perScan.find((g) => g.id === scanFilter) || null;
  const scoped = selected ? hosts.filter((h) => h.scanId === selected.id) : hosts;
  const t = tally(scoped);
  const due = t.aging + t.stale;

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return scoped.filter((h) => {
      if (stateFilter === 'due' ? !['aging', 'stale'].includes(h.state) : stateFilter !== 'ALL' && h.state !== stateFilter) return false;
      if (q && ![h.id, h.name, h.type, h.scanId].join(' ').toLowerCase().includes(q)) return false;
      return true;
    });
  }, [scoped, stateFilter, search]);
  const paged = usePagination(filtered, 10);

  const pickScan = (id) => {
    setScanFilter(id);
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  const RescanBtn = ({ id, primary }) =>
    onRescan && scansById.has(id) ? (
      <button type="button" className={`cbom-act-btn ${primary ? 'primary' : ''}`} disabled={Boolean(rescanningId)} onClick={() => onRescan(id)}>
        {rescanningId === id ? 'Queuing…' : '↻ Re-scan'}
      </button>
    ) : null;

  const ScanLink = ({ id }) =>
    scansById.has(id) ? (
      <button type="button" className="cbom-scan-link" onClick={() => inspectScan?.(id)}>{id}</button>
    ) : (
      <span className="cbom-scan-id-gone" title="This scan was deleted">{id}</span>
    );

  return (
    <div className="eng-shell">
      <section className="eng-hero">
        <div className="eng-hero-grid" aria-hidden="true" />
        <div className="eng-hero-top">
          <div className="eng-hero-copy">
            <span className="eng-kicker">
              <span className="eng-kicker-dot" />
              05 DRIVE · INVENTORY REFRESH
            </span>
            <h2>Inventory Refresh</h2>
          </div>
          <div className="diw-hero-actions">
            <div className="diw-hero-meta">
              <span className="diw-hero-pill diw-hero-pill-live">{t.fresh} Fresh</span>
              {due > 0 && <span className="diw-hero-pill cbom-pill-warn">{due} Due</span>}
              {t.missing > 0 && <span className="diw-hero-pill cbom-pill-warn">{t.missing} Not In Newer Scan</span>}
            </div>
            <div className="ov-hero-btns">
              {selected && <RescanBtn id={selected.id} primary />}
              {onRefresh && (
                <button type="button" className={selected ? 'ov-hero-btn-ghost' : 'diw-hero-cta'} onClick={onRefresh}>↻ Reload Results</button>
              )}
              {navigate && (
                <button type="button" className="ov-hero-btn-ghost" onClick={() => navigate('start', 'disc-run')}>New Scan →</button>
              )}
            </div>
          </div>
        </div>
      </section>

      <ScanPicker groups={perScan.map((g) => ({ ...g, count: g.t.total }))} value={scanFilter} onChange={pickScan} unit="host" inspectScan={inspectScan}>
        {selected && <RescanBtn id={selected.id} />}
      </ScanPicker>

      <section className="ov-kpi-grid" style={{ gridTemplateColumns: 'repeat(4, minmax(0, 1fr))' }} aria-label="Inventory freshness">
        <div className="ov-kpi-card ov-kpi-blue">
          <div className="ov-kpi-top"><span className="ov-kpi-label">Hosts In Inventory</span><span className="ov-kpi-tag">Tracked</span></div>
          <strong className="ov-kpi-val">{t.total}</strong>
          <small className="ov-kpi-sub">{selected ? `Last seen by ${selected.id}` : `From ${perScan.length} scans`}</small>
        </div>
        <div className="ov-kpi-card cbom-kpi-emerald">
          <div className="ov-kpi-top"><span className="ov-kpi-label">Fresh</span><span className="ov-kpi-tag">≤ 7 days</span></div>
          <strong className="ov-kpi-val">{t.fresh} <small className="qr-kpi-of">/ {t.total}</small></strong>
          <small className="ov-kpi-sub">Scanned in the last week</small>
        </div>
        <div className="ov-kpi-card ov-kpi-high">
          <div className="ov-kpi-top"><span className="ov-kpi-label">Due For Re-scan</span><span className="ov-kpi-tag">&gt; 7 days</span></div>
          <strong className="ov-kpi-val">{due}</strong>
          <small className="ov-kpi-sub">{t.stale} older than 30 days</small>
        </div>
        <div className="ov-kpi-card ov-kpi-critical">
          <div className="ov-kpi-top"><span className="ov-kpi-label">Not In Newer Scan</span><span className="ov-kpi-tag">Check</span></div>
          <strong className="ov-kpi-val">{t.missing}</strong>
          <small className="ov-kpi-sub">A later scan of the range did not find them</small>
        </div>
      </section>

      <section className="eng-panel">
        <div className="eng-panel-head">
          <span className="eng-badge-num">01</span>
          <div className="ov-panel-title-wrap">
            <h3>Results by scan</h3>
            <p>Each host counts under the scan that last saw it. Re-scan a target to refresh its hosts.</p>
          </div>
          <span className="eng-count-pill">{perScan.length} scans</span>
        </div>
        <div className="table cbom-table-wrap">
          <table>
            <thead>
              <tr>
                <th>Scan</th>
                <th>Scanned</th>
                <th>Hosts</th>
                <th>Fresh</th>
                <th>Not in newer scan</th>
                <th>Status</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {perScan.map((g) => {
                const active = g.id === scanFilter;
                const b = bucketOf(g.seen.days);
                return (
                  <tr key={g.id} className={active ? 'qr-res-active' : undefined}>
                    <td>
                      <div className="cbom-scan-cell">
                        <ScanLink id={g.id} />
                        <small>{g.scan ? scanTarget(g.scan) : 'Deleted; results kept'}</small>
                      </div>
                    </td>
                    <td>
                      <div className="cbom-asset-cell">
                        <strong className="ov-cell-strong">{g.seen.label}</strong>
                        <small className="cbom-algo-sub">{shortWhen(g.when)}</small>
                      </div>
                    </td>
                    <td>{g.t.total}</td>
                    <td>{g.t.fresh}</td>
                    <td>{g.t.missing ? <span className="cbom-weak-badge">{g.t.missing}</span> : <span className="cbom-clean-tag">0</span>}</td>
                    <td><span className={`cbom-assess-pill tone-${BUCKET[b].tone}`}>{BUCKET[b].label}</span></td>
                    <td>
                      <div className="cbom-actions">
                        <RescanBtn id={g.id} />
                        <button type="button" className="cbom-act-btn" onClick={() => pickScan(active ? 'ALL' : g.id)}>
                          {active ? 'Show all' : 'Show'}
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>

      <section className="eng-panel">
        <div className="eng-panel-head">
          <span className="eng-badge-num">02</span>
          <div className="ov-panel-title-wrap">
            <h3>Hosts{selected ? ` · ${selected.id}` : ''}</h3>
            <p>When each host was last scanned, oldest first.</p>
          </div>
          <span className="eng-count-pill">{filtered.length} of {scoped.length}</span>
        </div>

        <div className="cov-filter-row">
          <div className="cbom-cat-tabs">
            {[
              { id: 'ALL', label: `All (${t.total})` },
              { id: 'fresh', label: `Fresh (${t.fresh})` },
              { id: 'due', label: `Due (${due})` },
              { id: 'missing', label: `Not in newer scan (${t.missing})` },
            ].map((x) => (
              <button key={x.id} type="button" className={`cbom-cat-tab ${stateFilter === x.id ? 'active' : ''}`} onClick={() => setStateFilter(x.id)}>
                {x.label}
              </button>
            ))}
          </div>
          <input type="search" className="diw-search cbom-search" placeholder="Search host, name, type, scan..." value={search} onChange={(e) => setSearch(e.target.value)} />
        </div>

        {filtered.length === 0 ? (
          <div className="ov-empty-state">
            <strong>No hosts match</strong>
            <p>Change the filter, or pick another scan.</p>
          </div>
        ) : (
          <>
            <div className="table cbom-table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Host</th>
                    <th>Last scanned</th>
                    <th>By scan</th>
                    <th>Crypto checked</th>
                    <th>Status</th>
                  </tr>
                </thead>
                <tbody>
                  {paged.pageItems.map((h) => (
                    <tr key={h.id}>
                      <td>
                        <div className="cbom-asset-cell">
                          <strong className="ov-cell-strong">{h.id}</strong>
                          {(h.name || h.type) && <small className="cbom-algo-sub">{[h.name, h.type].filter(Boolean).join(' · ')}</small>}
                        </div>
                      </td>
                      <td>
                        <div className="cbom-asset-cell">
                          <strong className="ov-cell-strong">{h.seen.label}</strong>
                          <small className="cbom-algo-sub">{shortWhen(h.lastObserved)}</small>
                        </div>
                      </td>
                      <td><ScanLink id={h.scanId} /></td>
                      <td>{h.assessed ? <span className="cbom-clean-tag">Yes</span> : <span className="muted">No TLS / SSH found</span>}</td>
                      <td>
                        <span className={`cbom-assess-pill tone-${BUCKET[h.state].tone}`} title={h.missing ? `${h.missing.id} (${shortWhen(h.missing.completed_at)}) covered this host and did not report it` : undefined}>
                          {BUCKET[h.state].label}
                        </span>
                        {h.missing && <small className="cbom-algo-sub" style={{ display: 'block' }}>{h.missing.id}</small>}
                      </td>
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
            />
          </>
        )}
      </section>

    </div>
  );
}
