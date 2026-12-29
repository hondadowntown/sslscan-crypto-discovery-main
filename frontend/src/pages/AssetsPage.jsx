import React, { useEffect, useMemo, useRef, useState } from 'react';
import { apiDownload } from '../api.js';
import EnterpriseDataTable from '../components/EnterpriseDataTable.jsx';
import {
  ASSESSMENTS, CATEGORIES, CATEGORY_LABEL, TLS_STATE, buildAssetRow, buildCsv, discoveredHostRow,
  filterAssets, filterSummary, isDeprecatedProto, summarize,
} from '../utils/cbomLibraryView.js';
import MoreInfo from '../components/MoreInfo.jsx';
import ActionMenu from '../components/ActionMenu.jsx';

const plural = (n, w, many = `${w}s`) => `${n} ${n === 1 ? w : many}`;
const fmtDay = (v) => {
  const d = new Date(v || '');
  return Number.isNaN(d.getTime()) ? '' : d.toLocaleDateString(undefined, { day: '2-digit', month: 'short', year: 'numeric' });
};

function ProtoChips({ protocols }) {
  return protocols.map((p) => (
    <span key={p} className={`cbom-proto-chip ${isDeprecatedProto(p) ? 'deprecated' : p.includes('1.3') ? 'modern' : 'standard'}`}>{p}</span>
  ));
}

function TlsCell({ state, protocols }) {
  const s = TLS_STATE[state];
  if (state === 'tls') return <div className="cbom-proto-list"><ProtoChips protocols={protocols} />{!protocols.length && <span className="cbx-tls tone-tls">TLS observed</span>}</div>;
  return (
    <>
      <span className={`cbx-tls tone-${s.tone}`}>{s.label}</span>
      <small className="cbx-hint">{s.hint}</small>
    </>
  );
}

const portList = (ports) => (ports || []).map((p) => (typeof p === 'object' && p ? p.port : p));
const dash = (v) => (v && v !== '-' ? v : '—');

// Asset register columns. The first five are shown by default; the others are under Columns.
const REGISTER_COLUMNS = [
  { key: 'name', label: 'Asset', sticky: true, searchValue: (r) => `${r.name} ${r.target}`, render: (r) => {
    const ports = portList(r.openPorts);
    return (
      <>
        <strong>{r.name}</strong>
        <small><code>{r.target}</code></small>
        <small>
          <span className={`cbx-kind kind-${r.kind}`}>{r.kind === 'range' ? `Range · ${plural(r.liveHosts, 'host')}` : 'Host'}</span>
          {r.kind === 'host' && ` ${r.category}`}
          {ports.length > 0 && ` · ports ${ports.slice(0, 4).join(', ')}${ports.length > 4 ? ` +${ports.length - 4}` : ''}`}
        </small>
      </>
    );
  } },
  { key: 'application', label: 'Application · hosting', render: (r) => <>{r.application}<small>{r.source} · {r.environment}</small></> },
  { key: 'tls', label: 'TLS', sortValue: (r) => `${r.tls} ${r.protocols.join(' ')}`, exportValue: (r) => (r.protocols.length ? r.protocols.join('; ') : TLS_STATE[r.tls]?.label), render: (r) => <TlsCell state={r.tls} protocols={r.protocols} /> },
  { key: 'assessment', label: 'PQC · risk', render: (r) => (
    <>
      <span className={`cbom-assess-pill tone-${r.assessTone}`}>{r.assessment}</span>
      {r.hasWeak && <small className="cbx-weak" title={r.weakTokens.join(', ')}>{r.weakTokens.length ? plural(r.weakTokens.length, 'weak algorithm') : 'Deprecated protocol'}</small>}
    </>
  ) },
  { key: 'lastObserved', label: 'Evidence', sortValue: (r) => r.lastObserved || null, render: (r) => (r.latestScanId
    ? <><code>{r.latestScanId}</code><small>{fmtDay(r.lastObserved)}{r.certCount ? ` · ${plural(r.certCount, 'certificate')}` : ''}</small></>
    : <small className="cbx-hint">No scan result yet</small>) },
  { key: 'category', label: 'Category', defaultHidden: true },
  { key: 'environment', label: 'Environment', defaultHidden: true },
  { key: 'openPorts', label: 'Open ports', defaultHidden: true, sortValue: (r) => portList(r.openPorts).length, exportValue: (r) => portList(r.openPorts), render: (r) => dash(portList(r.openPorts).join(', ')) },
  { key: 'keyExchange', label: 'Key exchange', defaultHidden: true, render: (r) => dash(r.keyExchange) },
  { key: 'signatureAlgo', label: 'Signature', defaultHidden: true, render: (r) => dash(r.signatureAlgo) },
  { key: 'certIssuer', label: 'Certificate issuer', defaultHidden: true, render: (r) => dash(r.certIssuer) },
  { key: 'certExpiry', label: 'Certificate expiry', defaultHidden: true, render: (r) => dash(r.certExpiry) },
  { key: 'latestScanId', label: 'Scan ID', defaultHidden: true, render: (r) => (r.latestScanId ? <code>{r.latestScanId}</code> : '—') },
];

// Row details: the asset's cryptographic primitives, certificate, weaknesses and scan evidence.
function EvidenceDrawer({ row, rows, onClose, inspectScan, download }) {
  const ref = useRef(null);
  useEffect(() => {
    ref.current?.querySelector('h2')?.focus();
    const onKey = (e) => {
      if (e.key === 'Escape') { e.preventDefault(); onClose(); return; }
      if (e.key !== 'Tab' || !ref.current) return;
      const f = [...ref.current.querySelectorAll('button:not([disabled]), [href], [tabindex="0"]')];
      if (!f.length) return;
      const first = f[0]; const last = f[f.length - 1];
      if (e.shiftKey && (document.activeElement === first || !ref.current.contains(document.activeElement))) { e.preventDefault(); last.focus(); }
      else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [onClose]);

  // Other register rows whose latest result came from the same scan: that scan's CBOM covers them too.
  const sameScan = row.latestScanId ? rows.filter((r) => r.latestScanId === row.latestScanId && r.id !== row.id) : [];
  const rangeOfScan = sameScan.find((r) => r.kind === 'range');
  const hosts = row.discoveredHosts.map(discoveredHostRow);

  return (
    <div className="drawer-backdrop cbx-backdrop" onClick={onClose}>
      <aside ref={ref} className="drawer cbx-drawer" role="dialog" aria-modal="true" aria-labelledby="cbx-drawer-title" onClick={(e) => e.stopPropagation()}>
        <div className="cbx-drawer-head">
          <div>
            <span className="cbx-kicker">{row.kind === 'range' ? `Scanned range · ${plural(row.liveHosts, 'host')}` : 'Host'} · {row.application}</span>
            <h2 id="cbx-drawer-title" tabIndex={-1}>{row.name}</h2>
            <code>{row.target}</code>
          </div>
          <button type="button" className="esx-btn-ghost" onClick={onClose} aria-label="Close details">Close</button>
        </div>

        <section className="cbx-sect" aria-labelledby="cbx-d-tls">
          <h3 id="cbx-d-tls">TLS and PQC</h3>
          <TlsCell state={row.tls} protocols={row.protocols} />
          <p>PQC assessment: <span className={`cbom-assess-pill tone-${row.assessTone}`}>{row.assessment}</span></p>
        </section>

        {row.inCbom && (
          <section className="cbx-sect" aria-labelledby="cbx-d-prim">
            <h3 id="cbx-d-prim">Cryptographic primitives</h3>
            <dl className="cbom-dl">
              <div><dt>Algorithms</dt><dd>{row.algorithm}</dd></div>
              <div><dt>Key lengths</dt><dd>{row.keyLength}</dd></div>
              <div><dt>Hashing</dt><dd>{row.hashing}</dd></div>
              <div><dt>Key exchange</dt><dd>{row.keyExchange}</dd></div>
              <div><dt>Signature</dt><dd>{row.signatureAlgo}</dd></div>
              <div><dt>Cipher suites</dt><dd className="cbom-cipher-val">{row.cipherSuites}</dd></div>
            </dl>
          </section>
        )}

        {row.inCbom && (
          <section className="cbx-sect" aria-labelledby="cbx-d-cert">
            <h3 id="cbx-d-cert">Certificate and weaknesses</h3>
            <dl className="cbom-dl">
              <div><dt>Certificates</dt><dd>{row.certCount}</dd></div>
              <div><dt>Issuer</dt><dd>{row.certIssuer}</dd></div>
              <div><dt>Key size</dt><dd>{row.certKeyLength}</dd></div>
              <div><dt>Expiry</dt><dd>{row.certExpiry}</dd></div>
              <div><dt>Self-signed</dt><dd>{row.selfSigned}</dd></div>
            </dl>
            {row.weakTokens.length > 0 ? (
              <div className="cbom-weak-chips" aria-label="Weak or deprecated algorithms">
                {row.weakTokens.map((w) => <span key={w} className="cbom-weak-chip">{w}</span>)}
              </div>
            ) : row.hasWeak ? (
              <p className="cbx-hint">Deprecated protocol version in use: {row.protocols.filter(isDeprecatedProto).join(', ')}.</p>
            ) : <p className="cbom-clean-tag">No weak algorithms detected</p>}
          </section>
        )}

        {hosts.length > 0 && (
          <section className="cbx-sect" aria-labelledby="cbx-d-hosts">
            <h3 id="cbx-d-hosts">Hosts in this range ({hosts.length})</h3>
            <div className="arx-table cbx-subtable" tabIndex={0} role="region" aria-labelledby="cbx-d-hosts">
              <table>
                <thead><tr><th scope="col">Host</th><th scope="col">Type · ports</th><th scope="col">TLS</th><th scope="col">Weaknesses</th></tr></thead>
                <tbody>
                  {hosts.map((h) => (
                    <tr key={h.host}>
                      <td><code>{h.host}</code>{h.name && <small>{h.name}</small>}</td>
                      <td>{h.assetType}<small>{h.openPorts.join(', ') || 'No open ports'}</small></td>
                      <td>{h.tls === 'tls' ? <div className="cbom-proto-list"><ProtoChips protocols={h.protocols} /></div> : <span className={`cbx-tls tone-${TLS_STATE[h.tls].tone}`}>{TLS_STATE[h.tls].label}</span>}</td>
                      <td>{h.weakTokens.length ? h.weakTokens.join(', ') : h.hasWeak ? 'Deprecated protocol' : 'None found'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        )}

        <section className="cbx-sect" aria-labelledby="cbx-d-ev">
          <h3 id="cbx-d-ev">Evidence</h3>
          {row.latestScanId ? (
            <>
              <p>From scan <code>{row.latestScanId}</code>{row.lastObserved ? `, last observed ${fmtDay(row.lastObserved)}` : ''}.</p>
              {row.inCbom && (
                <p className="cbx-hint">
                  The scan's CBOM covers everything scan {row.latestScanId} found
                  {rangeOfScan ? `, including the other hosts of range ${rangeOfScan.target}` : sameScan.length ? `, including ${plural(sameScan.length, 'other asset')}` : ''}.
                </p>
              )}
              <div className="cbx-drawer-actions">
                <button type="button" className="esx-btn-primary" onClick={() => { onClose(); inspectScan(row.latestScanId); }}>Open scan evidence</button>
                {row.inCbom && (
                  <button type="button" className="esx-btn-ghost" onClick={() => download(`/api/scans/${encodeURIComponent(row.latestScanId)}/cbom?version=1.7&download=1`, `cbom-${row.latestScanId}-1.7.json`)}>
                    Download scan CBOM 1.7
                  </button>
                )}
              </div>
            </>
          ) : <p className="cbx-hint">No scan result yet. This asset is not in the CBOM export until a scan of it finishes.</p>}
        </section>
      </aside>
    </div>
  );
}

export default function AssetsPage({ assets, assetsLoad = 'ok', setMessage, inspectScan }) {
  const [search, setSearch] = useState('');
  const [categoryFilter, setCategoryFilter] = useState('ALL');
  const [sourceFilter, setSourceFilter] = useState('ALL');
  const [assessFilter, setAssessFilter] = useState('ALL');
  const [riskFilter, setRiskFilter] = useState('ALL');
  const [openId, setOpenId] = useState(null);
  const opener = useRef(null);

  const rows = useMemo(() => (assets || []).map(buildAssetRow), [assets]);
  const sum = useMemo(() => summarize(rows), [rows]);
  const sources = useMemo(() => Array.from(new Set(rows.map((r) => r.source))).sort(), [rows]);
  const filters = { category: categoryFilter, source: sourceFilter, assess: assessFilter, risk: riskFilter, search };
  const { rows: filtered, categoryCounts } = useMemo(
    () => filterAssets(rows, filters),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [rows, categoryFilter, sourceFilter, assessFilter, riskFilter, search],
  );
  const active = filterSummary(filters);
  const openRow = openId ? rows.find((r) => r.id === openId) : null;

  // A filter change starts the register again from its first page.
  const [regPage, setRegPage] = useState(1);
  const set = (fn) => (v) => { fn(v); setRegPage(1); };
  const reset = () => { setRegPage(1); setSearch(''); setCategoryFilter('ALL'); setSourceFilter('ALL'); setAssessFilter('ALL'); setRiskFilter('ALL'); };
  const download = (path, name) => apiDownload(path, name).catch((err) => setMessage({ type: 'error', text: err.message }));
  const openDetails = (r, e) => { opener.current = e?.currentTarget || document.activeElement || null; setOpenId(r.id); };
  const closeDetails = () => { setOpenId(null); setTimeout(() => opener.current?.focus(), 0); };

  const exportCsv = () => {
    const blob = new Blob([buildCsv(filtered)], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'zeno-cbom-inventory.csv';
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  const loading = assetsLoad === 'loading' && rows.length === 0;
  const failed = assetsLoad === 'error' && rows.length === 0;
  const notInCbom = rows.length - sum.inCbom;
  const emptyText = loading ? 'Loading assets…'
    : failed ? 'Assets could not be loaded. Reload the page to try again.'
      : rows.length === 0 ? 'No scanned assets yet. Start a scan from Run Scan; its results appear here when it finishes.'
        : 'No assets match these filters.';

  return (
    <div className="esx esx-define arx-page cbx-page">
      <section className="esx-card cbx-intro" aria-labelledby="cbx-sum-title">
        <div className="esx-head">
          <h2 id="cbx-sum-title">Library summary</h2>
          <span className="cbx-hint">All assets, before filters</span>
        </div>
        {loading || failed ? <p className="cbx-hint" role={failed ? 'alert' : 'status'}>{emptyText}</p> : (
          <dl className="cbx-stats">
            <div><dt>Hosts</dt><dd>{sum.hosts}</dd><small>Counted once, also those found inside {plural(sum.ranges, 'scanned range')}</small></div>
            <div><dt>TLS observed</dt><dd>{sum.tls}</dd><small>Hosts with TLS on at least one port</small></div>
            <div><dt>No TLS</dt><dd>{sum.noTls}</dd><small>Scanned; open ports answered without TLS</small></div>
            <div><dt>Not assessed</dt><dd>{sum.notAssessed}</dd><small>No scan result yet, or TLS not determined</small></div>
            <div className="is-warn"><dt>Weak crypto</dt><dd>{sum.weak}</dd><small>Hosts with deprecated TLS, RC4, DES or RSA-1024</small></div>
            <div><dt>Hybrid PQC</dt><dd>{sum.hybrid}</dd><small>Hosts offering a hybrid post-quantum key exchange</small></div>
            <div><dt>Certificates</dt><dd>{sum.certificates}</dd><small>Distinct certificates seen</small></div>
          </dl>
        )}
        <MoreInfo id="cbom-summary">
          <p className="cbx-lead">
            Each register row is a scanned <strong>asset</strong>: a host, or a range scanned as one target.
            The CBOM file lists the cryptographic <strong>components</strong> found on those assets: algorithms, protocols, certificates and keys.
          </p>
        </MoreInfo>
      </section>

      <section className="esx-card cbx-export" aria-labelledby="cbx-export-title">
        <div className="esx-head"><h2 id="cbx-export-title">Export</h2></div>
        <ul className="cbx-formats">
          <li>
            <div>
              <strong>CycloneDX CBOM 1.7</strong> <span className="cbx-fmt">JSON</span>
              <small>Whole library: the {plural(sum.inCbom, 'asset')} with a scan result{notInCbom > 0 ? ` (${notInCbom} not yet assessed ${notInCbom === 1 ? 'is' : 'are'} left out)` : ''}. Filters are not applied.</small>
            </div>
            <button type="button" className="esx-btn-primary" disabled={!sum.inCbom} onClick={() => download('/api/cbom?version=1.7&download=1', 'zeno-cbom-1.7.json')}>Download CBOM 1.7</button>
          </li>
          <li className="cbx-format-more">
            <div>
              <strong>Other formats</strong>
              <small><b>CycloneDX CBOM 1.6</b> (JSON): same assets in the 1.6 schema, for tools that do not read 1.7 yet. Filters are not applied.</small>
              <small><b>Asset register</b> (CSV): the {plural(filtered.length, 'row')} shown below{active.length ? `, filtered by ${active.join(', ')}` : ', no filters'}. One line per asset, not per component.</small>
            </div>
            <ActionMenu label="More exports" items={[
              { id: 'cbom16', label: 'Download CBOM 1.6 (JSON)', disabled: !sum.inCbom, onSelect: () => download('/api/cbom?version=1.6&download=1', 'zeno-cbom-1.6.json') },
              { id: 'csv', label: `Download CSV (${filtered.length})`, disabled: !filtered.length, onSelect: () => exportCsv() },
            ]} />
          </li>
        </ul>
      </section>

      <div className="esx-bar cbx-filterbar">
        <div className="hsx-filters" role="group" aria-label="Filter by asset category">
          {CATEGORIES.filter((c) => c !== 'Range' || sum.ranges > 0).map((c) => (
            <button key={c} type="button" aria-pressed={categoryFilter === c} className={`hsx-filter ${categoryFilter === c ? 'is-on' : ''}`} onClick={() => set(setCategoryFilter)(c)}>
              {CATEGORY_LABEL[c] || c}<span>{categoryCounts[c] ?? 0}</span>
            </button>
          ))}
        </div>
        <div className="cbx-controls">
          <label className="hsx-field"><span>Search</span>
            <input type="search" className="arx-search" placeholder="Host, IP, application, algorithm, issuer, port, scan…" value={search} onChange={(e) => set(setSearch)(e.target.value)} />
          </label>
          <label className="hsx-field"><span>Hosting</span>
            <select value={sourceFilter} onChange={(e) => set(setSourceFilter)(e.target.value)}>
              <option value="ALL">All hosting</option>
              {sources.map((s) => <option key={s} value={s}>{s}</option>)}
            </select>
          </label>
          <label className="hsx-field"><span>PQC assessment</span>
            <select value={assessFilter} onChange={(e) => set(setAssessFilter)(e.target.value)}>
              <option value="ALL">All assessments</option>
              {ASSESSMENTS.map((a) => <option key={a} value={a}>{a}</option>)}
            </select>
          </label>
          <label className="hsx-field"><span>Crypto risk</span>
            <select value={riskFilter} onChange={(e) => set(setRiskFilter)(e.target.value)}>
              <option value="ALL">All</option>
              <option value="WEAK">Weak crypto only</option>
              <option value="CLEAN">No weak crypto</option>
            </select>
          </label>
        </div>
      </div>

      <section className="esx-card cbx-card" aria-labelledby="cbx-reg-title">
        <div className="esx-head">
          <h2 id="cbx-reg-title">Asset register</h2>
          <span className="esx-num">{filtered.length}</span>
          <span className="cbx-hint" role="status">
            {filtered.length ? `${filtered.length} of ${plural(rows.length, 'asset')}` : 'No assets shown'}{active.length ? ` · ${active.join(' · ')}` : ''}
          </span>
          {active.length > 0 && <button type="button" className="arx-link esx-head-action" onClick={reset}>Clear filters</button>}
        </div>
        <EnterpriseDataTable
          tableId="cbom-asset-register"
          title="Asset register"
          rows={filtered}
          columns={REGISTER_COLUMNS}
          searchable={false}
          loading={loading}
          error={failed ? 'Assets could not be loaded. Reload the page to try again.' : ''}
          emptyTitle={rows.length === 0 ? 'No scanned assets yet' : 'No assets match these filters'}
          emptyDescription={rows.length === 0 ? 'Start a scan from Run Scan; its results appear here when it finishes.' : 'Change or clear the filters above.'}
          defaultPageSize={10}
          page={regPage}
          onPageChange={setRegPage}
          onRowClick={(r) => openDetails(r)}
          rowClassName={(r) => (openId === r.id ? 'is-open' : '')}
          rowAction={(r) => (
            <span className="cbx-actions">
              <button type="button" className="rsx-add" aria-haspopup="dialog" aria-label={`Details for ${r.name} (${r.target})`} onClick={(e) => openDetails(r, e)}>Details</button>
              {r.latestScanId && (
                <ActionMenu label="More" ariaLabel={`More actions for ${r.name} (${r.target})`} items={[
                  { id: 'evidence', label: 'Open scan evidence', onSelect: () => inspectScan(r.latestScanId) },
                  ...(r.inCbom ? [{ id: 'cbom', label: 'Download scan CBOM 1.7', onSelect: () => download(`/api/scans/${encodeURIComponent(r.latestScanId)}/cbom?version=1.7&download=1`, `cbom-${r.latestScanId}-1.7.json`) }] : []),
                ]} />
              )}
            </span>
          )}
        />
      </section>

      {openRow && <EvidenceDrawer row={openRow} rows={rows} onClose={closeDetails} inspectScan={inspectScan} download={download} />}
    </div>
  );
}
