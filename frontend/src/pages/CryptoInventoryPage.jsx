import React, { useMemo, useRef, useState } from 'react';
import EnterpriseDataTable from '../components/EnterpriseDataTable.jsx';
import RecordDrawer from '../components/RecordDrawer.jsx';
import { TLS_STATE, isDeprecatedProto } from '../utils/cbomLibraryView.js';
import {
  CERT_FIELDS, HEALTH, HOST_CATEGORIES, VIEWS, buildHostsCsv, buildInventory, certRecord, filterInventory, scopeSummary,
  summarizeInventory,
} from '../utils/inventoryView.js';
import MoreInfo from '../components/MoreInfo.jsx';

const plural = (n, w, many = `${w}s`) => `${n} ${n === 1 ? w : many}`;

export const INVENTORY_DEFAULT_UI = {
  view: 'hosts', app: 'ALL', category: 'ALL', health: 'ALL', search: '',
  page: { hosts: 1, certs: 1 }, size: { hosts: 10, certs: 10 },
};

// The one way to move between the six inventory views: shown at the top of each of them. The sidebar
// has a single Cryptographic Inventory item, current on all six.
export const INVENTORY_PAGES = [
  { tab: 'inventory', key: 'disc-inv', label: 'Hosts' },
  { tab: 'crypto_register', key: 'disc-inv', label: 'Cryptographic Assets' },
  { tab: 'algorithm_inventory', key: 'disc-inv', label: 'Algorithms' },
  { tab: 'protocol_inventory', key: 'disc-inv', label: 'Protocols' },
  { tab: 'certificate_inventory', key: 'disc-inv', label: 'Certificates' },
  { tab: 'cryptographic_keys', key: 'disc-inv', label: 'Keys' },
  { tab: 'dependencies', key: 'disc-inv', label: 'Dependencies' },
];

export function InventorySubnav({ current, navigate }) {
  return (
    <nav className="ivx-subnav" aria-label="Cryptographic Inventory pages">
      <ul>
        {INVENTORY_PAGES.map((p) => (
          <li key={p.tab}>
            <a
              href={`/${p.tab}`}
              aria-current={current === p.tab ? 'page' : undefined}
              onClick={(e) => { e.preventDefault(); navigate(p.tab, p.key); }}
            >
              {p.label}
            </a>
          </li>
        ))}
      </ul>
      {current !== 'inventory' && current !== 'protocol_inventory' && (
        <p className="ivx-subnav-note">
          Built from the evidence of all scans; the Hosts view counts only each asset's latest result.
        </p>
      )}
    </nav>
  );
}

function ProtoChips({ protocols }) {
  return protocols.map((p) => (
    <span key={p} className={`cbom-proto-chip ${isDeprecatedProto(p) ? 'deprecated' : p.includes('1.3') ? 'modern' : 'standard'}`}>{p}</span>
  ));
}

function TlsCell({ state, protocols }) {
  const s = TLS_STATE[state];
  if (state === 'tls') return <div className="cbom-proto-list"><ProtoChips protocols={protocols} />{!protocols.length && <span className="cbx-tls tone-tls">TLS observed</span>}</div>;
  return (<><span className={`cbx-tls tone-${s.tone}`}>{s.label}</span><small className="cbx-hint">{s.hint}</small></>);
}

const portList = (ports) => (ports || []).map((p) => (typeof p === 'object' && p ? p.port : p));

// Hosts: the five essential columns shown; the rest under Columns.
const HOST_COLUMNS = [
  { key: 'host', label: 'Host', sticky: true, render: (h) => {
    const ports = portList(h.openPorts);
    return (
      <>
        <strong>{h.host}</strong>
        {h.name && <small>{h.name}</small>}
        <small>
          {h.category}
          {h.rangeId && <> · found in range <code>{h.rangeId}</code></>}
          {ports.length > 0 && ` · ports ${ports.slice(0, 4).join(', ')}${ports.length > 4 ? ` +${ports.length - 4}` : ''}`}
        </small>
      </>
    );
  } },
  { key: 'application', label: 'Application · hosting', render: (h) => <>{h.application}<small>{h.hosting} · {h.environment}</small></> },
  { key: 'tls', label: 'TLS', sortValue: (h) => `${h.tls} ${h.protocols.join(' ')}`, render: (h) => <TlsCell state={h.tls} protocols={h.protocols} /> },
  { key: 'algos', label: 'Algorithms · certificate key', sortValue: (h) => h.algos.length, render: (h) => (
    <>
      {h.algos.length ? <code className="ivx-algos">{h.algos.join(', ')}</code> : <small className="cbx-hint">None recorded</small>}
      <small>{h.certKeyLength ? `Certificate key ${h.certKeyLength}` : 'No certificate'}</small>
    </>
  ) },
  { key: 'assessment', label: 'PQC · risk', render: (h) => (
    <>
      <span className={`cbom-assess-pill tone-${h.assessTone}`}>{h.assessment}</span>
      {h.hasWeak && <small className="cbx-weak" title={h.weakTokens.join(', ')}>{h.weakTokens.length ? h.weakTokens.slice(0, 3).join(', ') + (h.weakTokens.length > 3 ? ` +${h.weakTokens.length - 3}` : '') : 'Deprecated protocol'}</small>}
    </>
  ) },
  { key: 'category', label: 'Category', defaultHidden: true },
  { key: 'environment', label: 'Environment', defaultHidden: true },
  { key: 'openPorts', label: 'Open ports', defaultHidden: true, sortValue: (h) => portList(h.openPorts).length, render: (h) => portList(h.openPorts).join(', ') || '—' },
  { key: 'rangeId', label: 'Found in range', defaultHidden: true, render: (h) => (h.rangeId ? <code>{h.rangeId}</code> : '—') },
  { key: 'scanId', label: 'Scan ID', defaultHidden: true, render: (h) => (h.scanId ? <code>{h.scanId}</code> : '—') },
];

// Certificates: subject, key, expiry and hosts shown; the parts under Columns; every field in the drawer.
const CERT_COLUMNS = [
  { key: 'subject', label: 'Subject · issuer', sticky: true, render: (c) => (
    <><strong className="ivx-wrap">{c.subject || 'Subject not recorded'}</strong><small className="ivx-wrap">Issuer: {c.issuer || 'not recorded'}</small>{c.serial && <small>Serial <code>{c.serial}</code></small>}</>
  ) },
  { key: 'pkAlg', label: 'Key · signature', render: (c) => (
    <>
      <code>{c.pkAlg || 'Key type not recorded'}{c.bits ? `-${c.bits}` : ''}</code>
      <small>{c.sig || 'Signature not recorded'}</small>
      {c.weakKey && <small className="cbx-weak">Weak key (RSA under 2048 bits)</small>}
      {c.weakSig && <small className="cbx-weak">Weak signature</small>}
    </>
  ) },
  { key: 'expiry', label: 'Expiry · trust', sortValue: (c) => { const t = Date.parse(c.expiry); return Number.isNaN(t) ? null : t; }, render: (c) => (
    <>
      {c.expiry || <span className="cbx-hint">Not recorded</span>}
      {c.expired && <small className="cbx-weak">Expired</small>}
      {c.selfSigned && <small>Self-signed</small>}
    </>
  ) },
  { key: 'hostList', label: 'Presented by', sortValue: (c) => c.hostList.length, searchValue: (c) => c.hostList, render: (c) => (
    <>
      {c.hostList.slice(0, 3).map((k) => <code key={k} className="ivx-host">{k}</code>)}
      {c.hostList.length > 3 && <small>+{c.hostList.length - 3} more</small>}
      {c.appList.length > 0 && <small>{c.appList.join(', ')}</small>}
    </>
  ) },
  { key: 'issuer', label: 'Issuer', defaultHidden: true, render: (c) => c.issuer || '—' },
  { key: 'serial', label: 'Serial', defaultHidden: true, render: (c) => (c.serial ? <code>{c.serial}</code> : '—') },
  { key: 'sig', label: 'Signature', defaultHidden: true, render: (c) => c.sig || '—' },
  { key: 'selfSigned', label: 'Self-signed', defaultHidden: true, sortValue: (c) => (c.selfSigned ? 1 : 0), render: (c) => (c.selfSigned ? 'Yes' : 'No') },
  { key: 'appList', label: 'Applications', defaultHidden: true, sortValue: (c) => c.appList.join(', '), render: (c) => c.appList.join(', ') || '—' },
];

function DetailLink({ tab, keyName, navigate, children }) {
  return (
    <a className="arx-link ivx-detail-link" href={`/${tab}`} onClick={(e) => { e.preventDefault(); navigate(tab, keyName); }}>{children}</a>
  );
}

function downloadText(text, name) {
  const blob = new Blob([text], { type: 'text/csv;charset=utf-8;' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

export default function CryptoInventoryPage({ assets, assetsLoad = 'ok', inspectScan, navigate, ui = INVENTORY_DEFAULT_UI, setUi }) {
  const tabRefs = useRef({});
  const inv = useMemo(() => buildInventory(assets), [assets]);
  const sum = useMemo(() => summarizeInventory(inv), [inv]);
  const apps = useMemo(() => Array.from(new Set(inv.hosts.map((h) => h.application))).sort(), [inv]);
  const scope = { app: ui.app, category: ui.category, health: ui.health, search: ui.search };
  const f = useMemo(() => filterInventory(inv, scope), [inv, ui.app, ui.category, ui.health, ui.search]); // eslint-disable-line react-hooks/exhaustive-deps
  const active = scopeSummary(scope);
  const update = (patch) => setUi((prev) => ({ ...prev, ...patch }));
  // A filter change starts every list again from its first page.
  const setFilter = (patch) => setUi((prev) => ({ ...prev, ...patch, page: { hosts: 1, certs: 1 } }));
  const reset = () => setFilter({ app: 'ALL', category: 'ALL', health: 'ALL', search: '' });
  const setPage = (k) => (p) => setUi((prev) => ({ ...prev, page: { ...prev.page, [k]: p } }));
  const setSize = (k) => (s) => setUi((prev) => ({ ...prev, size: { ...prev.size, [k]: s }, page: { ...prev.page, [k]: 1 } }));

  const [cert, setCert] = useState(null);

  const loading = assetsLoad === 'loading' && inv.hosts.length === 0;
  const failed = assetsLoad === 'error' && inv.hosts.length === 0;
  const stateText = loading ? 'Loading the inventory…'
    : failed ? 'The inventory could not be loaded. Reload the page to try again.'
      : inv.hosts.length === 0 ? 'No scanned hosts yet. Start a scan from Run Scan; its results appear here when it finishes.'
        : '';
  const clear = active.length > 0 && <button type="button" className="arx-link" onClick={reset}>Clear filters</button>;
  const noMatch = (what) => <>No {what} match these filters. {clear}</>;

  // Tabs: arrow keys, Home and End move between tabs (WAI-ARIA tabs pattern, automatic activation).
  const onTabKey = (e) => {
    const i = VIEWS.findIndex((v) => v.id === ui.view);
    const next = { ArrowRight: i + 1, ArrowLeft: i - 1, Home: 0, End: VIEWS.length - 1 }[e.key];
    if (next === undefined) return;
    e.preventDefault();
    const v = VIEWS[(next + VIEWS.length) % VIEWS.length];
    update({ view: v.id });
    tabRefs.current[v.id]?.focus();
  };

  return (
    <div className="esx esx-define arx-page cbx-page ivx-page">
      <InventorySubnav current="inventory" navigate={navigate} />

      <section className="esx-card cbx-intro" aria-labelledby="ivx-sum-title">
        <div className="esx-head">
          <h2 id="ivx-sum-title">Inventory overview</h2>
          <span className="cbx-hint">All hosts, before filters</span>
        </div>
        {stateText && (loading || failed) ? <p className="cbx-hint" role={failed ? 'alert' : 'status'}>{stateText}</p> : (
          <dl className="cbx-stats">
            <div><dt>Hosts</dt><dd>{sum.hosts}</dd><small>Counted once, also those found inside {plural(sum.ranges, 'scanned range')}</small></div>
            <div><dt>TLS observed</dt><dd>{sum.tls}</dd><small>Hosts with TLS on at least one port</small></div>
            <div><dt>No TLS</dt><dd>{sum.noTls}</dd><small>Scanned; open ports answered without TLS</small></div>
            <div><dt>Not assessed</dt><dd>{sum.unknown}</dd><small>No scan result yet, or TLS not determined</small></div>
            <div className="is-warn"><dt>Weak crypto</dt><dd>{sum.weak}</dd><small>Hosts with deprecated TLS, RC4, DES or RSA-1024</small></div>
            <div><dt>Certificates</dt><dd>{sum.certs}</dd><small>{sum.flaggedCerts} expired, weak key or weak signature</small></div>
            <div><dt>Algorithms</dt><dd>{sum.algorithms}</dd><small>Distinct ciphers, key exchanges and hashes, plus {plural(sum.protocols, 'protocol')}</small></div>
          </dl>
        )}
        <MoreInfo id="inventory-summary">
          <p className="cbx-lead">
            One line per <strong>host</strong>, from the latest scan result of each asset; hosts found inside a scanned range are counted once.
            The same counts appear in the CBOM Library. The other inventory views (Cryptographic Assets, Algorithms, Certificates, Keys, Dependencies)
            list every cryptographic <strong>component</strong> from the evidence register.
          </p>
        </MoreInfo>
      </section>

      <div className="esx-bar cbx-filterbar ivx-filterbar">
        <div className="hsx-filters" role="group" aria-label="Filter hosts by category">
          {HOST_CATEGORIES.map((c) => (
            <button key={c} type="button" aria-pressed={ui.category === c} className={`hsx-filter ${ui.category === c ? 'is-on' : ''}`} onClick={() => setFilter({ category: c })}>
              {c === 'ALL' ? 'All categories' : c}<span>{f.categoryCounts[c] ?? 0}</span>
            </button>
          ))}
        </div>
        <div className="cbx-controls">
          <label className="hsx-field"><span>Search</span>
            <input type="search" className="arx-search" placeholder="Host, application, protocol, algorithm, issuer…" value={ui.search} onChange={(e) => setFilter({ search: e.target.value })} />
          </label>
          <label className="hsx-field"><span>Application</span>
            <select value={ui.app} onChange={(e) => setFilter({ app: e.target.value })}>
              <option value="ALL">All applications</option>
              {apps.map((a) => <option key={a} value={a}>{a}</option>)}
            </select>
          </label>
          <label className="hsx-field"><span>Crypto health</span>
            <select value={ui.health} onChange={(e) => setFilter({ health: e.target.value })}>
              {HEALTH.map((h) => <option key={h.id} value={h.id}>{h.label}</option>)}
            </select>
          </label>
        </div>
        <p className="cbx-hint ivx-scope" role="status">
          {active.length ? `Filtered by ${active.join(' · ')}: ` : 'No filters: '}
          {plural(f.scopedHosts, 'host')} in scope. Filters apply to all three tabs.
          {active.length > 0 && <> {clear}</>}
        </p>
      </div>

      <section className="esx-card cbx-card ivx-card" aria-label="Inventory lists">
        <div className="ivx-tabbar">
        <div className="ivx-tabs" role="tablist" aria-label="Inventory list">
          {VIEWS.map((v) => (
            <button
              key={v.id}
              ref={(el) => { tabRefs.current[v.id] = el; }}
              type="button"
              role="tab"
              id={`ivx-tab-${v.id}`}
              aria-selected={ui.view === v.id}
              aria-controls={`ivx-panel-${v.id}`}
              tabIndex={ui.view === v.id ? 0 : -1}
              className={ui.view === v.id ? 'is-on' : ''}
              onClick={() => update({ view: v.id })}
              onKeyDown={onTabKey}
            >
              {v.label}<span aria-hidden="true">{f.counts[v.id]}</span><span className="arx-sr">, {f.counts[v.id]} shown</span>
            </button>
          ))}
        </div>
          <button type="button" className="esx-btn-ghost ivx-csv" disabled={!f.hosts.length} onClick={() => downloadText(buildHostsCsv(f.hosts), 'zeno-cryptographic-inventory-hosts.csv')}>
            Download hosts CSV ({f.hosts.length})
          </button>
        </div>

        {ui.view === 'hosts' && (
          <div role="tabpanel" id="ivx-panel-hosts" aria-labelledby="ivx-tab-hosts" tabIndex={0} className="ivx-panel">
            <p className="cbx-hint">{f.hosts.length} of {plural(inv.hosts.length, 'host')}</p>
            <EnterpriseDataTable
              tableId="inventory-hosts"
              title="Hosts and endpoints"
              rows={f.hosts}
              columns={HOST_COLUMNS}
              searchable={false}
              loading={loading}
              error={failed ? stateText : ''}
              emptyTitle={inv.hosts.length ? 'No hosts match these filters' : 'No scanned hosts yet'}
              emptyDescription={inv.hosts.length ? 'Change or clear the filters above.' : 'Start a scan from Run Scan; its results appear here when it finishes.'}
              defaultPageSize={10}
              page={ui.page.hosts}
              onPageChange={setPage('hosts')}
              pageSize={ui.size.hosts}
              onPageSizeChange={setSize('hosts')}
              onRowClick={inspectScan ? (h) => { if (h.scanId) inspectScan(h.scanId); } : null}
              rowAction={(h) => (h.scanId ? (
                <button type="button" className="rsx-add" aria-haspopup="dialog" data-inspect={h.scanId} aria-label={`Inspect scan ${h.scanId} for ${h.host}`} onClick={() => inspectScan(h.scanId)}>Inspect</button>
              ) : <small className="cbx-hint">No scan result yet</small>)}
            />
            <p className="ivx-more">
              Every cryptographic component on these hosts (cipher suites, key exchanges, signatures, with claim type and confidence):{' '}
              <DetailLink tab="crypto_register" keyName="disc-inv" navigate={navigate}>Cryptographic Assets</DetailLink>
            </p>
          </div>
        )}

        {ui.view === 'certs' && (
          <div role="tabpanel" id="ivx-panel-certs" aria-labelledby="ivx-tab-certs" tabIndex={0} className="ivx-panel">
            <p className="cbx-hint">{f.certs.length} of {plural(inv.certs.length, 'certificate')}, each counted once{active.length ? ', presented by hosts in scope' : ''}.</p>
            <EnterpriseDataTable
              tableId="inventory-certificates"
              title="Certificates"
              rows={f.certs}
              columns={CERT_COLUMNS}
              searchable={false}
              loading={loading}
              error={failed ? stateText : ''}
              emptyTitle={inv.certs.length ? 'No certificates match these filters' : 'No certificates recorded'}
              emptyDescription={inv.certs.length ? 'Change or clear the filters above.' : 'TLS certificates appear here after a scan of HTTPS/TLS services.'}
              defaultPageSize={10}
              page={ui.page.certs}
              onPageChange={setPage('certs')}
              pageSize={ui.size.certs}
              onPageSizeChange={setSize('certs')}
              onRowClick={(c) => setCert(c)}
              rowLabel={(c) => c.subject || 'certificate'}
              rowClassName={(c) => (cert && cert.key === c.key ? 'is-open' : '')}
            />
            <p className="ivx-more">
              Chains, DER fingerprints, key reuse and expiry by report date:{' '}
              <DetailLink tab="certificate_inventory" keyName="disc-inv" navigate={navigate}>Certificates</DetailLink>
            </p>
          </div>
        )}

        {ui.view === 'algos' && (
          <div role="tabpanel" id="ivx-panel-algos" aria-labelledby="ivx-tab-algos" tabIndex={0} className="ivx-panel">
            <p className="cbx-hint">Share of the {plural(f.scopedHosts, 'host')} in scope that use each protocol or algorithm.</p>
            {stateText ? <p className="arx-empty" role={failed ? 'alert' : 'status'}>{stateText}</p> : (
              <div className="ivx-prims">
                {[['Protocols', f.protocols, 'protocols'], ['Algorithms and hashes', f.algorithms, 'algorithms']].map(([title, list, what]) => (
                  <div key={what} className="arx-table cbx-scroll" tabIndex={0} role="region" aria-label={title}>
                    <table className="cbx-table ivx-prim-table">
                      <caption>{title}</caption>
                      <thead><tr><th scope="col">Name</th><th scope="col">Hosts</th><th scope="col">Status</th></tr></thead>
                      <tbody>
                        {list.length === 0 ? (
                          <tr><td colSpan={3} className="arx-empty">{noMatch(what)}</td></tr>
                        ) : list.map((x) => {
                          const pct = f.scopedHosts ? Math.round((x.count / f.scopedHosts) * 100) : 0;
                          return (
                            <tr key={x.name}>
                              <td><code>{x.name}</code>{x.kind === 'hash' && <small>Hash</small>}</td>
                              <td>
                                <span className="ivx-count">{x.count} ({pct}%)</span>
                                <span className="ivx-bar" aria-hidden="true"><span className={x.weak ? 'is-weak' : x.quantumVuln ? 'is-quantum' : ''} style={{ width: `${Math.max(2, pct)}%` }} /></span>
                              </td>
                              <td>
                                {x.weak ? <span className="cbx-weak">Deprecated or weak</span>
                                  : x.quantumVuln ? <span className="cbom-assess-pill tone-conventional">Quantum-vulnerable</span>
                                    : <span className="cbx-hint">No issue flagged</span>}
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                ))}
              </div>
            )}
            <p className="ivx-more">
              Algorithm families, parameter sets, quantum status and migration direction:{' '}
              <DetailLink tab="algorithm_inventory" keyName="disc-inv" navigate={navigate}>Algorithms</DetailLink>
            </p>
          </div>
        )}
      </section>

      {cert && (
        <RecordDrawer row={certRecord(cert)} raw={null} fields={CERT_FIELDS} title={cert.subject || 'Subject not recorded'}
          kicker={`Certificate · presented by ${plural(cert.hostList.length, 'host')}`} onClose={() => setCert(null)} />
      )}
    </div>
  );
}
