import React, { useMemo, useState } from 'react';
import QuantumReadinessView from '../QuantumReadinessView.jsx';
import { sevBadge } from '../utils/uiHelpers.js';

function classifyCategory(assetType = '') {
  const t = String(assetType || '').toLowerCase();
  if (
    t.includes('network') ||
    t.includes('firewall') ||
    t.includes('router') ||
    t.includes('switch') ||
    t.includes('load balancer') ||
    t.includes('gateway')
  ) {
    return 'Network';
  }
  if (t.includes('database') || t.includes('db') || t.includes('sql')) {
    return 'Database';
  }
  if (
    t.includes('server') ||
    t.includes('web') ||
    t.includes('mail') ||
    t.includes('directory') ||
    t.includes('container') ||
    t.includes('kubernetes') ||
    t.includes('linux')
  ) {
    return 'Server';
  }
  if (t.includes('endpoint') || t.includes('windows') || t.includes('storage') || t.includes('cctv')) {
    return 'Endpoint & Storage';
  }
  return 'Server';
}

const CATEGORY_ORDER = ['Network', 'Database', 'Server', 'Endpoint & Storage'];

const CATEGORY_META = {
  Network: {
    color: '#0284c7',
    bg: '#f0f9ff',
    border: '#bae6fd',
    subtitle: 'Firewalls, Load Balancers, Routers, Switches & Gateways',
  },
  Database: {
    color: '#7c3aed',
    bg: '#f5f3ff',
    border: '#ddd6fe',
    subtitle: 'PostgreSQL, MySQL, MSSQL, Redis & Data Stores',
  },
  Server: {
    color: '#0f766e',
    bg: '#f0fdfa',
    border: '#99f6e4',
    subtitle: 'Web Servers, Application Servers, Mail, Linux & Containers',
  },
  'Endpoint & Storage': {
    color: '#b45309',
    bg: '#fffbeb',
    border: '#fde68a',
    subtitle: 'Windows Endpoints, File Storage & Other Appliances',
  },
};

function cryptoRowsForObject(obj) {
  if (!obj) return [];
  const cs = obj.crypto_summary;
  if (cs) {
    return [
      ['1. Encryption Enabled', cs.encryption_enabled],
      ['2. Encryption Type', cs.encryption_type],
      ['3. Cryptographic Algorithm', cs.cryptographic_algorithm],
      ['4. Key Length', cs.key_length],
      ['5. Hashing Algorithm', cs.hashing_algorithm],
      ['6. Encryption at Rest', cs.encryption_at_rest],
      ['7. Encryption in Transit', cs.encryption_in_transit],
      ['8. TLS Version', cs.tls_version],
      ['9. SSL Version', cs.ssl_version],
      ['10. SSH Version', cs.ssh_version],
      ['11. Cipher Suites', cs.cipher_suites],
      ['12. Key Exchange Algorithm', cs.key_exchange_algorithm],
      ['13. Digital Signature Algorithm', cs.digital_signature_algorithm],
      ['14. Certificate Installed', cs.certificate_installed],
      ['15. Certificate Issuer', cs.certificate_issuer],
      ['16. Certificate Expiry Date', cs.certificate_expiry_date],
      ['17. Certificate Signature Algorithm', cs.certificate_signature_algorithm],
      ['18. Certificate Key Length', cs.certificate_key_length],
      ['19. Weak Algorithms Detected', cs.weak_algorithms_detected],
      ['20. Self-Signed Certificate', cs.self_signed_certificate],
    ];
  }
  const protos = obj.protocols || [];
  const tls = protos.filter((p) => p.enabled && p.type === 'tls').map((p) => `TLS ${p.version}`);
  const ssl = protos.filter((p) => p.enabled && p.type === 'ssl').map((p) => `SSL ${p.version}`);
  const ciphers = (obj.ciphers || []).filter((c) => c.status === 'accepted' || c.status === 'preferred');
  const cert = (obj.certificates || [])[0] || {};
  const enc = tls.length > 0 || ssl.length > 0 || ciphers.length > 0;
  return [
    ['1. Encryption Enabled', enc ? 'Yes' : 'No'],
    ['2. Encryption Type', enc ? 'Symmetric / Asymmetric / Hashing' : 'None'],
    ['3. Cryptographic Algorithm', cert.public_key_algorithm || cert.pk_algorithm || (enc ? 'AES / RSA' : 'None')],
    ['4. Key Length', cert.public_key_bits || cert.pk_bits ? `${cert.public_key_bits || cert.pk_bits} bits` : 'N/A'],
    ['5. Hashing Algorithm', enc ? 'SHA-256 / SHA-384' : 'N/A'],
    ['6. Encryption at Rest', 'N/A (Network TLS Scan)'],
    ['7. Encryption in Transit', enc ? 'Enabled' : 'Disabled'],
    ['8. TLS Version', tls.join(', ') || 'Disabled'],
    ['9. SSL Version', ssl.join(', ') || 'Disabled'],
    ['10. SSH Version', (obj.open_ports || []).includes(22) ? 'SSH Detected (Port 22)' : 'N/A'],
    ['11. Cipher Suites', ciphers.map((c) => c.cipher).slice(0, 10).join(', ') || 'None'],
    ['12. Key Exchange Algorithm', (obj.groups || []).map((g) => g.name).filter(Boolean).slice(0, 8).join(', ') || 'N/A'],
    ['13. Digital Signature Algorithm', (obj.signature_algorithms || []).map((s) => s.name).filter(Boolean).slice(0, 6).join(', ') || cert.signature_algorithm || 'N/A'],
    ['14. Certificate Installed', (obj.certificates || []).length ? 'Yes' : 'No'],
    ['15. Certificate Issuer', cert.issuer || 'N/A'],
    ['16. Certificate Expiry Date', cert.not_valid_after || 'N/A'],
    ['17. Certificate Signature Algorithm', cert.signature_algorithm || 'N/A'],
    ['18. Certificate Key Length', cert.public_key_bits || cert.pk_bits ? `${cert.public_key_bits || cert.pk_bits} bits` : 'N/A'],
    ['19. Weak Algorithms Detected', (obj.findings || []).map((f) => f.message).join('; ') || 'None'],
    ['20. Self-Signed Certificate', cert.self_signed ? 'Yes' : ((obj.certificates || []).length ? 'No' : 'N/A')],
  ];
}

export default function ScanInspectDrawer({
  selectedScan,
  onClose,
  deletingId,
  handleDeleteScan,
  apiDownload,
  setMessage,
}) {
  const meta = selectedScan.request?.asset_metadata || {};
  const res = selectedScan.result || null;

  const discoveredAssets = useMemo(() => {
    if (Array.isArray(res?.discovered_hosts) && res.discovered_hosts.length > 0) {
      return res.discovered_hosts.map((h) => ({
        ...h,
        category: classifyCategory(h.asset_type),
      }));
    }
    if (res) {
      const atype = res.detected_asset_type || meta.asset_type || 'Server';
      return [{
        host: selectedScan.host,
        actual_name: res.actual_asset_name || meta.asset_name || selectedScan.host,
        asset_type: atype,
        category: classifyCategory(atype),
        open_ports: res.discovered_open_ports || (selectedScan.port > 0 ? [selectedScan.port] : []),
        tls_ports: res.tls_ports || (selectedScan.port > 0 ? [selectedScan.port] : []),
        protocols: res.protocols || [],
        ciphers: res.ciphers || [],
        groups: res.groups || [],
        hybrid_groups: res.hybrid_groups || [],
        certificates: res.certificates || [],
        certificates_count: (res.certificates || []).length,
        findings: res.findings || [],
        crypto_summary: res.crypto_summary || null,
      }];
    }
    return [];
  }, [res, meta, selectedScan]);

  const isMultiAsset = discoveredAssets.length > 1 || Boolean(res?.subnet);
  const [activeTab, setActiveTab] = useState(isMultiAsset ? 'assets' : 'assets');
  const [catFilter, setCatFilter] = useState('ALL');
  const [assetSearch, setAssetSearch] = useState('');
  const [expandedHostKey, setExpandedHostKey] = useState(
    discoveredAssets.length === 1 ? `${discoveredAssets[0].host}-0` : ''
  );

  const groupedByCategory = useMemo(() => {
    const q = assetSearch.trim().toLowerCase();
    const groups = new Map(CATEGORY_ORDER.map((c) => [c, []]));
    for (const h of discoveredAssets) {
      if (q) {
        const hay = [h.actual_name, h.host, h.asset_type, h.category, ...(h.open_ports || []).map(String)]
          .filter(Boolean)
          .join(' ')
          .toLowerCase();
        if (!hay.includes(q)) continue;
      }
      const cat = groups.has(h.category) ? h.category : 'Server';
      groups.get(cat).push(h);
    }
    return groups;
  }, [discoveredAssets, assetSearch]);

  const categoryCounts = useMemo(() => {
    const counts = { Network: 0, Database: 0, Server: 0, 'Endpoint & Storage': 0 };
    for (const h of discoveredAssets) {
      counts[h.category] = (counts[h.category] || 0) + 1;
    }
    return counts;
  }, [discoveredAssets]);

  const enabledProtocols = (res?.protocols || []).filter((p) => p.enabled);
  const uniqueEnabledProtos = Array.from(new Set(enabledProtocols.map((p) => `${String(p.type || '').toUpperCase()} ${p.version}`)));
  const acceptedCiphers = (res?.ciphers || []).filter((c) => c.status === 'accepted' || c.status === 'preferred');
  const allCerts = res?.certificates || [];
  const allFindings = res?.findings || [];
  const hybridGroups = res?.hybrid_groups || [];
  const scanWarnings = useMemo(() => {
    if (Array.isArray(selectedScan?.warnings) && selectedScan.warnings.length > 0) return selectedScan.warnings;
    if (Array.isArray(res?.warnings) && res.warnings.length > 0) return res.warnings;
    const derived = [];
    const portLabels = { 445: 'SMB', 3306: 'MySQL', 5432: 'PostgreSQL', 1433: 'MSSQL', 1521: 'Oracle' };
    for (const h of discoveredAssets) {
      const open = (h.open_ports || []).map(Number);
      const hasTls = Boolean((h.ciphers && h.ciphers.length) || (h.certificates && h.certificates.length));
      const unsup = open.filter((p) => portLabels[p]).map((p) => `${portLabels[p]}:${p}`);
      if (unsup.length > 0 && !hasTls) {
        derived.push({
          code: 'TLS_PROBE_UNSUPPORTED',
          target: h.host,
          stage: 'collect',
          message: `Raw TLS probe unsupported for ${unsup.join(', ')}; protocol-specific STARTTLS/encryption probe was not run.`,
        });
      }
    }
    return derived;
  }, [selectedScan, res, discoveredAssets]);

  const effectiveStatus =
    selectedScan.status === 'Completed with Warnings' && scanWarnings.length === 0
      ? 'Completed'
      : selectedScan.status;

  return (
    <div className="drawer-backdrop" onClick={onClose}>
      <div className="drawer insp-drawer" onClick={(e) => e.stopPropagation()}>
        {/* Executive Dark Header */}
        <div className="insp-header">
          <div className="insp-header-top">
            <div>
              <div className="insp-header-badges">
                <span className={sevBadge(effectiveStatus)}>{effectiveStatus}</span>
                {res?.subnet && <span className="insp-subnet-pill">Subnet Scan · {res.subnet}</span>}
                <code className="insp-id-pill">{selectedScan.id}</code>
              </div>
              <h2>{meta.asset_name || res?.actual_asset_name || (selectedScan.port > 0 ? `${selectedScan.host}:${selectedScan.port}` : selectedScan.host)}</h2>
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
                onClick={() => apiDownload(`/api/scans/${selectedScan.id}/cbom?version=1.7&download=1`, `cbom-${selectedScan.id}-1.7.json`).catch((err) => setMessage({ type: 'error', text: err.message }))}
              >
                CBOM 1.7
              </button>
              <button
                type="button"
                className="insp-hdr-btn"
                onClick={() => apiDownload(`/api/scans/${selectedScan.id}/cbom?version=1.6&download=1`, `cbom-${selectedScan.id}-1.6.json`).catch((err) => setMessage({ type: 'error', text: err.message }))}
              >
                CBOM 1.6
              </button>
              <button
                type="button"
                className="insp-hdr-danger"
                disabled={deletingId === selectedScan.id}
                onClick={() => handleDeleteScan(selectedScan.id)}
              >
                {deletingId === selectedScan.id ? 'Deleting…' : 'Delete'}
              </button>
              <button type="button" className="insp-hdr-close" onClick={onClose} aria-label="Close">
                ✕
              </button>
            </div>
          </div>

          {/* Live Scan Summary KPI Strip */}
          <div className="insp-kpi-strip">
            <div className="insp-kpi">
              <span>Assets Found</span>
              <strong>{discoveredAssets.length}</strong>
            </div>
            <div className="insp-kpi">
              <span>Network</span>
              <strong>{categoryCounts.Network}</strong>
            </div>
            <div className="insp-kpi">
              <span>Database</span>
              <strong>{categoryCounts.Database}</strong>
            </div>
            <div className="insp-kpi">
              <span>Server</span>
              <strong>{categoryCounts.Server}</strong>
            </div>
            <div className="insp-kpi">
              <span>Certificates</span>
              <strong>{allCerts.length}</strong>
            </div>
            <div className="insp-kpi">
              <span>Hybrid PQC</span>
              <strong>{hybridGroups.length}</strong>
            </div>
          </div>
        </div>

        {/* Navigation Tabs */}
        <div className="insp-tabs">
          {[
            ['assets', `Discovered Assets (${discoveredAssets.length})`],
            ...(scanWarnings.length > 0 ? [['warnings', `Warnings (${scanWarnings.length})`]] : []),
            ['quantum', 'Quantum Assessment'],
            ['crypto', 'Cryptographic Config (20)'],
            ['protocols', `Protocols, Certs & Ciphers`],
            ['meta', 'Scope & Metadata'],
          ].map(([id, label]) => (
            <button
              key={id}
              type="button"
              className={`insp-tab ${activeTab === id ? 'active' : ''}`}
              onClick={() => setActiveTab(id)}
            >
              {label}
            </button>
          ))}
        </div>

        {/* Drawer Scrollable Body */}
        <div className="insp-body">
          {scanWarnings.length > 0 && activeTab !== 'warnings' && (
            <div className="insp-warn-banner">
              <div>
                <strong>⚠ {scanWarnings.length} Operational Scan Warning{scanWarnings.length > 1 ? 's' : ''}</strong>
                <span>{scanWarnings[0].target}: {scanWarnings[0].message}</span>
              </div>
              <button type="button" className="cbom-act-btn" onClick={() => setActiveTab('warnings')}>
                View Warnings →
              </button>
            </div>
          )}

          {activeTab === 'warnings' && (
            <div className="insp-detail-block">
              <h4>Operational Scan Warnings ({scanWarnings.length})</h4>
              <div className="table">
                <table>
                  <thead>
                    <tr>
                      <th>Code</th>
                      <th>Stage</th>
                      <th>Target</th>
                      <th>Warning Details</th>
                    </tr>
                  </thead>
                  <tbody>
                    {scanWarnings.map((w, idx) => (
                      <tr key={idx}>
                        <td><code className="hist-id-chip">{w.code || 'WARNING'}</code></td>
                        <td><span className="cbom-app-tag">{w.stage || 'collect'}</span></td>
                        <td><strong className="ov-cell-strong">{w.target || '—'}</strong></td>
                        <td className="ov-cell-muted">{w.message}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* TAB 1: Discovered Assets Grouped by Network / Database / Server / Endpoint */}
          {activeTab === 'assets' && (
            <>
              <div className="insp-filter-bar">
                <input
                  type="search"
                  className="diw-search"
                  placeholder="Search discovered assets by IP, hostname, type, or port..."
                  value={assetSearch}
                  onChange={(e) => setAssetSearch(e.target.value)}
                />
                <div className="pill-group">
                  <button
                    type="button"
                    className={`pill-btn ${catFilter === 'ALL' ? 'active' : ''}`}
                    onClick={() => setCatFilter('ALL')}
                  >
                    All ({discoveredAssets.length})
                  </button>
                  {CATEGORY_ORDER.map((cat) => (
                    <button
                      key={cat}
                      type="button"
                      className={`pill-btn ${catFilter === cat ? 'active' : ''}`}
                      onClick={() => setCatFilter(cat)}
                    >
                      {cat} ({categoryCounts[cat] || 0})
                    </button>
                  ))}
                </div>
              </div>

              {discoveredAssets.length === 0 ? (
                <div className="start-empty">
                  <h4>No scan results yet</h4>
                  <p className="muted">{selectedScan.message || 'Scan is still queued or no live hosts responded.'}</p>
                </div>
              ) : (
                <div className="insp-cat-stack">
                  {CATEGORY_ORDER.filter((cat) => catFilter === 'ALL' || catFilter === cat).map((cat) => {
                    const list = groupedByCategory.get(cat) || [];
                    if (list.length === 0) return null;
                    const cMeta = CATEGORY_META[cat];
                    return (
                      <section
                        key={cat}
                        className="insp-cat-group"
                        style={{ borderTopColor: cMeta.color }}
                      >
                        <div className="insp-cat-head">
                          <div>
                            <div className="insp-cat-title-row">
                              <span
                                className="insp-cat-pill"
                                style={{ color: cMeta.color, background: cMeta.bg, borderColor: cMeta.border }}
                              >
                                {cat}
                              </span>
                              <strong>{list.length} Asset{list.length === 1 ? '' : 's'}</strong>
                            </div>
                            <small className="muted">{cMeta.subtitle}</small>
                          </div>
                        </div>

                        <div className="insp-asset-cards">
                          {list.map((h, idx) => {
                            const key = `${h.host}-${idx}`;
                            const isOpen = expandedHostKey === key;
                            const hProtos = Array.from(
                              new Set((h.protocols || []).filter((p) => p.enabled).map((p) => `${String(p.type || '').toUpperCase()} ${p.version}`))
                            );
                            const hCiphers = (h.ciphers || []).filter((c) => c.status === 'accepted' || c.status === 'preferred');
                            const hCerts = h.certificates || [];
                            const hFindings = h.findings || [];
                            const hHybrid = h.hybrid_groups || [];

                            return (
                              <div className={`insp-asset-card ${isOpen ? 'open' : ''}`} key={key}>
                                <button
                                  type="button"
                                  className="insp-asset-summary"
                                  onClick={() => setExpandedHostKey(isOpen ? '' : key)}
                                >
                                  <div className="insp-asset-left">
                                    <div className="insp-asset-name-row">
                                      <strong>{h.actual_name || h.host}</strong>
                                      <code className="hist-id-chip">{h.host}</code>
                                      <span className="start-target-type">{h.asset_type || cat}</span>
                                    </div>
                                    <div className="insp-asset-chips">
                                      <span className="insp-mini-chip">
                                        Open Ports: {(h.open_ports || []).join(', ') || 'None'}
                                      </span>
                                      <span className="insp-mini-chip">
                                        TLS Ports: {(h.tls_ports || []).join(', ') || 'None'}
                                      </span>
                                      <span className="insp-mini-chip">
                                        Certs: {h.certificates_count ?? hCerts.length}
                                      </span>
                                      <span className="insp-mini-chip">
                                        Ciphers: {hCiphers.length}
                                      </span>
                                      <span className={hHybrid.length > 0 ? 'pill-hybrid' : hProtos.length > 0 ? 'pill-conventional' : 'pill-unassessed'}>
                                        {hHybrid.length > 0 ? `Hybrid: ${hHybrid[0]}` : hProtos.length > 0 ? hProtos.join(', ') : 'No TLS'}
                                      </span>
                                    </div>
                                  </div>
                                  <span className="insp-expand-chevron" aria-hidden="true">
                                    {isOpen ? '▲ Hide Details' : '▼ View Full Scan'}
                                  </span>
                                </button>

                                {isOpen && (
                                  <div className="insp-asset-detail">
                                    {/* Per-Asset Findings */}
                                    {hFindings.length > 0 && (
                                      <div className="insp-detail-block">
                                        <h4>Detected Findings ({hFindings.length})</h4>
                                        <div className="insp-findings-list">
                                          {hFindings.map((f, fIdx) => (
                                            <div className="insp-finding-item" key={fIdx}>
                                              <span className={sevBadge(f.severity)}>{f.severity || 'info'}</span>
                                              <span>{f.message}</span>
                                            </div>
                                          ))}
                                        </div>
                                      </div>
                                    )}

                                    {/* Per-Asset Certificates */}
                                    {hCerts.length > 0 && (
                                      <div className="insp-detail-block">
                                        <h4>X.509 Certificates ({hCerts.length})</h4>
                                        <div className="insp-cert-grid">
                                          {hCerts.map((c, cIdx) => (
                                            <div className="insp-cert-card" key={cIdx}>
                                              <div className="insp-cert-row"><span>Subject</span><strong>{c.subject || '—'}</strong></div>
                                              <div className="insp-cert-row"><span>Issuer</span><strong>{c.issuer || '—'}</strong></div>
                                              <div className="insp-cert-row"><span>Key</span><strong>{c.public_key_algorithm || c.pk_algorithm || '—'} {c.public_key_bits || c.pk_bits ? `(${c.public_key_bits || c.pk_bits} bits)` : ''}</strong></div>
                                              <div className="insp-cert-row"><span>Signature</span><strong>{c.signature_algorithm || '—'}</strong></div>
                                              <div className="insp-cert-row"><span>Valid Until</span><strong>{c.not_valid_after || '—'}</strong></div>
                                              <div className="insp-cert-row"><span>Self-Signed</span><strong>{c.self_signed ? 'Yes' : 'No'}</strong></div>
                                            </div>
                                          ))}
                                        </div>
                                      </div>
                                    )}

                                    {/* Per-Asset 20-Point Crypto Config */}
                                    <div className="insp-detail-block">
                                      <h4>Cryptographic Configuration (20 Fields)</h4>
                                      <div className="insp-kv-2col">
                                        {cryptoRowsForObject(h).map(([k, v]) => (
                                          <div className="insp-kv-cell" key={k}>
                                            <span>{k}</span>
                                            <strong>{v || '—'}</strong>
                                          </div>
                                        ))}
                                      </div>
                                    </div>
                                  </div>
                                )}
                              </div>
                            );
                          })}
                        </div>
                      </section>
                    );
                  })}
                </div>
              )}
            </>
          )}

          {/* TAB 2: Quantum Assessment */}
          {activeTab === 'quantum' && (
            <QuantumReadinessView
              records={[selectedScan]}
              appName={meta.application_name || meta.asset_name || selectedScan.host}
              environment={meta.environment || 'Production'}
              reference={`PQC-${String(selectedScan.id || '').toUpperCase()}`}
            />
          )}

          {/* TAB 3: 20-Point Cryptographic Config */}
          {activeTab === 'crypto' && (
            res ? (
              <div className="insp-kv-2col">
                {cryptoRowsForObject(res).map(([label, value]) => (
                  <div className="insp-kv-cell" key={label}>
                    <span>{label}</span>
                    <strong>{value || '—'}</strong>
                  </div>
                ))}
              </div>
            ) : (
              <p className="muted">{selectedScan.message || 'No scan result available yet.'}</p>
            )
          )}

          {/* TAB 4: Protocols, Certificates, Ciphers & Findings */}
          {activeTab === 'protocols' && (
            res ? (
              <div style={{ display: 'grid', gap: 16 }}>
                <div className="insp-detail-block">
                  <h4>Negotiated &amp; Enabled Protocols / PQC Groups</h4>
                  <div className="insp-asset-chips">
                    {uniqueEnabledProtos.length > 0
                      ? uniqueEnabledProtos.map((p) => <span key={p} className="start-target-type">{p}</span>)
                      : <span className="muted">No TLS/SSL protocols enabled</span>}
                    {hybridGroups.map((g) => <span key={g} className="pill-hybrid">Hybrid PQC: {g}</span>)}
                  </div>
                </div>

                {allFindings.length > 0 && (
                  <div className="insp-detail-block">
                    <h4>Security &amp; Cryptographic Findings ({allFindings.length})</h4>
                    <div className="insp-findings-list">
                      {allFindings.map((f, idx) => (
                        <div className="insp-finding-item" key={idx}>
                          <span className={sevBadge(f.severity)}>{f.severity || 'info'}</span>
                          <span>{f.message}</span>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {allCerts.length > 0 && (
                  <div className="insp-detail-block">
                    <h4>Certificates ({allCerts.length})</h4>
                    <div className="insp-cert-grid">
                      {allCerts.map((c, idx) => (
                        <div className="insp-cert-card" key={idx}>
                          <div className="insp-cert-row"><span>Subject</span><strong>{c.subject || '—'}</strong></div>
                          <div className="insp-cert-row"><span>Issuer</span><strong>{c.issuer || '—'}</strong></div>
                          <div className="insp-cert-row"><span>Public Key</span><strong>{c.public_key_algorithm || c.pk_algorithm || '—'} {c.public_key_bits || c.pk_bits ? `(${c.public_key_bits || c.pk_bits} bits)` : ''}</strong></div>
                          <div className="insp-cert-row"><span>Signature</span><strong>{c.signature_algorithm || '—'}</strong></div>
                          <div className="insp-cert-row"><span>Expires</span><strong>{c.not_valid_after || '—'}</strong></div>
                          <div className="insp-cert-row"><span>Self-Signed</span><strong>{c.self_signed ? 'Yes' : 'No'}</strong></div>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                <div className="insp-detail-block">
                  <h4>Accepted Cipher Suites ({acceptedCiphers.length})</h4>
                  <div className="table">
                    <table>
                      <thead>
                        <tr>
                          <th>Status</th>
                          <th>TLS Version</th>
                          <th>Cipher Suite</th>
                          <th>Bits</th>
                          <th>Strength</th>
                        </tr>
                      </thead>
                      <tbody>
                        {acceptedCiphers.length === 0 ? (
                          <tr><td colSpan={5} className="muted" style={{ textAlign: 'center', padding: 14 }}>No cipher suites recorded.</td></tr>
                        ) : (
                          acceptedCiphers.slice(0, 80).map((c, idx) => (
                            <tr key={idx}>
                              <td>{c.status}</td>
                              <td>{c.sslversion}</td>
                              <td><code>{c.cipher}</code></td>
                              <td>{c.bits || '—'}</td>
                              <td>{c.strength || '—'}</td>
                            </tr>
                          ))
                        )}
                      </tbody>
                    </table>
                  </div>
                </div>
              </div>
            ) : (
              <p className="muted">No protocol/cipher evidence available yet.</p>
            )
          )}

          {/* TAB 5: Scope & Metadata */}
          {activeTab === 'meta' && (
            <div className="insp-kv-2col">
              {[
                ['Application Name', meta.application_name],
                ['Environment', meta.environment],
                ['Application Criticality', meta.application_criticality],
                ['Data Classification', meta.data_classification],
                ['Confidentiality Period', meta.confidentiality_period],
                ['Deployment Model', meta.deployment_type],
                ['Hosting Platform', meta.hosting_type],
                ['Data Center / Location', meta.location],
                ['Discovery Method', meta.discovery_method],
                ['Target / Subnet', meta.ip_address || meta.hostname || selectedScan.host],
                ['Detected Asset Type', res?.detected_asset_type || meta.asset_type],
                ['Discovered Open Ports', res?.discovered_open_ports?.join(', ') || (selectedScan.port > 0 ? String(selectedScan.port) : 'Auto-detect')],
              ].map(([k, v]) => (
                <div className="insp-kv-cell" key={k}>
                  <span>{k}</span>
                  <strong>{v || '—'}</strong>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
