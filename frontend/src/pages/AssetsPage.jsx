import React, { useMemo, useState } from 'react';
import { apiDownload } from '../api.js';

function getAssetSummary(asset) {
  const ctx = asset.context || {};
  const latest = asset.latest || null;
  const hybridGroups = latest?.hybrid_groups || [];
  const certs = latest?.certificates || [];
  const ciphers = latest?.ciphers || [];

  let algorithm = 'Unknown';
  if (hybridGroups.length) {
    algorithm = hybridGroups[0];
  } else if (certs.length && certs[0].pk_algorithm) {
    algorithm = certs[0].pk_bits ? `${certs[0].pk_algorithm}-${certs[0].pk_bits}` : certs[0].pk_algorithm;
  } else if (ciphers.length && ciphers[0].cipher) {
    algorithm = ciphers[0].cipher;
  }

  let assessment = 'Not assessed';
  let pillClass = 'pill-unassessed';
  if (latest) {
    if (hybridGroups.length > 0) {
      assessment = 'Hybrid (negotiated)';
      pillClass = 'pill-hybrid';
    } else {
      assessment = 'Conventional';
      pillClass = 'pill-conventional';
    }
  }

  const cryptoType = hybridGroups.length
    ? 'Key exchange'
    : certs.length
      ? 'Certificate'
      : latest
        ? 'TLS Service'
        : (ctx.asset_type || 'Endpoint');

  return {
    source: ctx.hosting_type || 'On-premises',
    application: ctx.application_name || '-',
    assetType: latest?.detected_asset_type || ctx.asset_type || 'Auto-detect',
    cryptoType,
    openPorts: (latest?.discovered_open_ports || []).join(', ') || (asset.port > 0 ? String(asset.port) : '-'),
    algorithm,
    assessment,
    pillClass,
    name: latest?.actual_asset_name || ctx.asset_name || ctx.application_name || asset.id,
    target: asset.id,
    environment: ctx.environment || 'Production',
    latestScanId: asset.latest_scan_id,
  };
}

export default function AssetsPage({ assets, setMessage, inspectScan }) {
  const [sourceFilter, setSourceFilter] = useState('ALL');
  const [typeFilter, setTypeFilter] = useState('ALL');
  const [algoFilter, setAlgoFilter] = useState('ALL');
  const [assessFilter, setAssessFilter] = useState('ALL');

  const rows = useMemo(() => assets.map((a) => ({ raw: a, ...getAssetSummary(a) })), [assets]);

  const sources = useMemo(() => Array.from(new Set(rows.map((r) => r.source))).sort(), [rows]);
  const types = useMemo(() => Array.from(new Set(rows.map((r) => r.assetType))).sort(), [rows]);
  const algos = useMemo(() => Array.from(new Set(rows.map((r) => r.algorithm))).sort(), [rows]);

  const filtered = rows.filter((r) => {
    if (sourceFilter !== 'ALL' && r.source !== sourceFilter) return false;
    if (typeFilter !== 'ALL' && r.assetType !== typeFilter) return false;
    if (algoFilter !== 'ALL' && r.algorithm !== algoFilter) return false;
    if (assessFilter !== 'ALL' && r.assessment !== assessFilter) return false;
    return true;
  });

  const exportCsv = () => {
    const header = ['Source Asset', 'Target', 'Source Platform', 'Crypto Type', 'Algorithm / Function', 'Assessment', 'Environment', 'Latest Scan'];
    const lines = [
      header.join(','),
      ...filtered.map((r) =>
        [r.name, r.target, r.source, r.cryptoType, r.algorithm, r.assessment, r.environment, r.latestScanId || '']
          .map((v) => `"${String(v).replace(/"/g, '""')}"`)
          .join(',')
      ),
    ];
    const blob = new Blob([lines.join('\n')], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'zeno-cryptographic-inventory.csv';
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  return (
    <>
      <div className="inv-filters">
        <label className="inv-filter-item">
          Source
          <select value={sourceFilter} onChange={(e) => setSourceFilter(e.target.value)}>
            <option value="ALL">All sources</option>
            {sources.map((s) => <option key={s} value={s}>{s}</option>)}
          </select>
        </label>
        <label className="inv-filter-item">
          Asset type
          <select value={typeFilter} onChange={(e) => setTypeFilter(e.target.value)}>
            <option value="ALL">All asset types</option>
            {types.map((t) => <option key={t} value={t}>{t}</option>)}
          </select>
        </label>
        <label className="inv-filter-item">
          Algorithm
          <select value={algoFilter} onChange={(e) => setAlgoFilter(e.target.value)}>
            <option value="ALL">All algorithms</option>
            {algos.map((al) => <option key={al} value={al}>{al}</option>)}
          </select>
        </label>
        <label className="inv-filter-item">
          PQC assessment
          <select value={assessFilter} onChange={(e) => setAssessFilter(e.target.value)}>
            <option value="ALL">All assessments</option>
            <option value="Hybrid (negotiated)">Hybrid (negotiated)</option>
            <option value="Conventional">Conventional</option>
            <option value="Not assessed">Not assessed</option>
          </select>
        </label>
      </div>

      <section className="card">
        <div className="section-head" style={{ marginBottom: 12 }}>
          <span className="muted">{filtered.length} cryptographic asset(s)</span>
          <div className="inline">
            <button type="button" className="secondary" onClick={exportCsv}>
              Export CSV
            </button>
            <button
              type="button"
              className="secondary"
              onClick={() => apiDownload('/api/cbom?version=1.7&download=1', 'zeno-cbom-1.7.json').catch((err) => setMessage({ type: 'error', text: err.message }))}
            >
              Export CBOM 1.7
            </button>
            <button
              type="button"
              className="secondary"
              onClick={() => apiDownload('/api/cbom?version=1.6&download=1', 'zeno-cbom-1.6.json').catch((err) => setMessage({ type: 'error', text: err.message }))}
            >
              Export CBOM 1.6
            </button>
          </div>
        </div>

        <div className="table">
          <table>
            <thead>
              <tr>
                <th>Source asset</th>
                <th>Asset type</th>
                <th>Open ports</th>
                <th>Crypto type</th>
                <th>Algorithm / function</th>
                <th>Assessment</th>
                <th>Evidence</th>
              </tr>
            </thead>
            <tbody>
              {filtered.length === 0 ? (
                <tr>
                  <td colSpan={7} className="muted" style={{ textAlign: 'center', padding: 18 }}>
                    No cryptographic assets match your current filters.
                  </td>
                </tr>
              ) : (
                filtered.map((r) => (
                  <tr key={r.raw.id}>
                    <td>
                      <strong>{r.name}</strong>
                      <small style={{ display: 'block' }} className="muted">
                        {r.target} · {r.application} · {r.source} · {r.environment}
                      </small>
                    </td>
                    <td>{r.assetType}</td>
                    <td><code>{r.openPorts}</code></td>
                    <td>{r.cryptoType}</td>
                    <td><code>{r.algorithm}</code></td>
                    <td><span className={r.pillClass}>{r.assessment}</span></td>
                    <td>
                      {r.latestScanId ? (
                        <button
                          type="button"
                          className="link-btn"
                          onClick={() => inspectScan(r.latestScanId)}
                        >
                          View evidence &#8599;
                        </button>
                      ) : (
                        <span className="muted">Pending</span>
                      )}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>

      <div className="info-banner">
        <span className="info-banner-icon" aria-hidden="true">i</span>
        <div>
          <strong style={{ display: 'block', marginBottom: 2 }}>Discover &amp; Cryptographic Evidence</strong>
          <span className="muted" style={{ fontSize: 13 }}>
            Collect TLS/PQC evidence, consolidate CycloneDX CBOMs (1.6 / 1.7), filter the inventory, and export CSV reports.
          </span>
        </div>
      </div>
    </>
  );
}
