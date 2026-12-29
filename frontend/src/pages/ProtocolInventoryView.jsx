import React, { useMemo, useState } from 'react';
import { isDeprecatedProto } from '../utils/cbomLibraryView.js';
import { buildInventory, primitivesOf } from '../utils/inventoryView.js';

// Protocols tab of the Cryptographic Inventory: every TLS/SSL version seen, and the hosts that use it.
// Same source and counting as the Hosts view (each asset's latest scan result). Reads only.
export default function ProtocolInventoryView({ assets, assetsLoad = 'ok' }) {
  const [q, setQ] = useState('');
  const [open, setOpen] = useState('');
  const { hosts, list } = useMemo(() => {
    const inv = buildInventory(Array.isArray(assets) ? assets : []);
    return { hosts: inv.hosts, list: primitivesOf(inv.hosts).protocols };
  }, [assets]);
  const names = useMemo(() => new Map(hosts.map((h) => [h.host, h.name && h.name !== h.host ? `${h.name} (${h.host})` : h.host])), [hosts]);
  const term = q.trim().toLowerCase();
  const rows = term ? list.filter((p) => p.name.toLowerCase().includes(term) || p.hostList.some((h) => String(names.get(h) || h).toLowerCase().includes(term))) : list;
  const withTls = hosts.filter((h) => h.protocols.length).length;
  const deprecated = hosts.filter((h) => h.protocols.some(isDeprecatedProto)).length;
  const state = assetsLoad === 'loading' ? 'Loading the protocols…' : assetsLoad === 'error' ? 'The protocols could not be loaded. Reload the page to try again.' : '';

  return (
    <div className="esx esx-define arx-page cbx-page ivx-page">
      <section className="esx-card cbx-intro" aria-labelledby="ptx-sum-title">
        <div className="esx-head"><h2 id="ptx-sum-title">Protocol summary</h2></div>
        {state ? <p className="cbx-hint" role={assetsLoad === 'error' ? 'alert' : 'status'}>{state}</p> : (
          <dl className="cbx-stats">
            <div><dt>Protocols</dt><dd>{list.length}</dd><small>Distinct versions seen</small></div>
            <div><dt>Hosts with a protocol</dt><dd>{withTls}</dd><small>Of {hosts.length} hosts</small></div>
            <div><dt>On a deprecated version</dt><dd>{deprecated}</dd><small>SSL, TLS 1.0 or TLS 1.1</small></div>
          </dl>
        )}
      </section>

      {!state && (
        <section className="esx-card cbx-card ivx-card" aria-labelledby="ptx-list-title">
          <div className="alx-toolbar" role="search" aria-label="Filter protocols">
            <label className="ent-field ent-field-search">
              <span>Search</span>
              <input type="search" className="ent-search-input" placeholder="Protocol, host or name…" value={q} onChange={(e) => setQ(e.target.value)} />
            </label>
            <p className="cbx-hint alx-showing" aria-live="polite">{rows.length} of {list.length} protocols</p>
          </div>
          <div className="arx-table cbx-scroll" tabIndex={0} role="region" aria-label="Protocols">
            <table className="cbx-table ivx-prim-table">
              <caption id="ptx-list-title">Protocols</caption>
              <thead><tr><th scope="col">Protocol</th><th scope="col">Hosts</th><th scope="col">Status</th><th scope="col">Used by</th></tr></thead>
              <tbody>
                {rows.length === 0 ? (
                  <tr><td colSpan={4} className="arx-empty">{list.length ? 'No protocol matches this search.' : 'No protocol observed yet. Run a scan to check.'}</td></tr>
                ) : rows.map((p) => {
                  const pct = hosts.length ? Math.round((p.count / hosts.length) * 100) : 0;
                  return (
                    <tr key={p.name}>
                      <td><code>{p.name}</code></td>
                      <td>
                        <span className="ivx-count">{p.count} ({pct}%)</span>
                        <span className="ivx-bar" aria-hidden="true"><span className={p.weak ? 'is-weak' : ''} style={{ width: `${Math.max(2, pct)}%` }} /></span>
                      </td>
                      <td>{p.weak ? <span className="cbx-weak">Deprecated or weak</span> : <span className="cbx-hint">No issue flagged</span>}</td>
                      <td>
                        <button type="button" className="esx-btn-ghost" aria-expanded={open === p.name} aria-label={`Hosts using ${p.name}`} onClick={() => setOpen(open === p.name ? '' : p.name)}>
                          {open === p.name ? 'Hide hosts' : 'Show hosts'}
                        </button>
                        {open === p.name && <ul className="ptx-hosts">{p.hostList.map((h) => <li key={h}>{names.get(h) || h}</li>)}</ul>}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </div>
  );
}
