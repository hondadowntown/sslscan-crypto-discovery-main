import React, { useMemo, useState } from 'react';
import { sevBadge } from '../utils/uiHelpers.js';
import ScopeSelect from '../components/ScopeSelect.jsx';

function computeHndlRisk(classification = 'Unknown', period = 'Unknown', hasHybrid = false) {
  if (hasHybrid) return { label: 'Mitigated (Hybrid PQC)', cls: 'pill-hybrid' };
  const p = String(period).toLowerCase();
  const c = String(classification).toLowerCase();
  if (p.includes('more than 20') || p.includes('10–20') || p.includes('10-20') || c.includes('highly confidential')) {
    return { label: 'Critical HNDL', cls: 'badge critical' };
  }
  if (p.includes('5–10') || p.includes('5-10') || c.includes('confidential')) {
    return { label: 'High HNDL', cls: 'badge high' };
  }
  if (p.includes('1–5') || p.includes('1-5') || c.includes('internal')) {
    return { label: 'Medium HNDL', cls: 'badge medium' };
  }
  return { label: 'Low / Baseline', cls: 'badge low' };
}

export default function ArchitectureDiwsPage({
  savedScopes,
  assets,
  workers,
  activeScopeId,
  setActiveScopeId,
  inspectScan,
  navigate,
}) {
  const [diwFilter, setDiwFilter] = useState('ALL');
  const [diwQuery, setDiwQuery] = useState('');

  const selectedScope =
    savedScopes.find((s) => s.id === activeScopeId) ||
    savedScopes[0] ||
    null;

  const assetIndex = useMemo(() => {
    const map = new Map();
    for (const a of assets || []) {
      map.set(a.id, a);
      map.set(a.host, a);
    }
    return map;
  }, [assets]);

  if (!selectedScope) {
    return (
      <div className="eng-shell">
        <section className="eng-hero">
          <div className="eng-hero-grid" aria-hidden="true" />
          <div className="eng-hero-top">
            <div className="eng-hero-copy">
              <span className="eng-kicker">
                <span className="eng-kicker-dot" />
                01 DEFINE · ARCHITECTURE &amp; DIWS
              </span>
              <h2>Architecture &amp; Data-in-Transit Workflows</h2>
              <p>No saved engagement scope found yet. Define a scope first to generate its cryptographic topology and DIW map.</p>
            </div>
          </div>
        </section>
        <section className="eng-panel" style={{ textAlign: 'center', padding: '42px 24px' }}>
          <h3 style={{ marginTop: 0 }}>Create Your First Scope</h3>
          <p className="muted" style={{ maxWidth: 460, margin: '0 auto 18px' }}>
            Once a scope is saved, Zeno automatically builds its trust-boundary topology and end-to-end DIW register.
          </p>
          <button
            type="button"
            className="eng-submit-btn"
            style={{ width: 'auto', padding: '0 24px' }}
            onClick={() => navigate('new', 'define-scope')}
          >
            Go to Engagement &amp; Scope &rarr;
          </button>
        </section>
      </div>
    );
  }

  const items = selectedScope.items || [];
  const firstItem = items[0] || {};
  const criticality = firstItem.application_criticality || 'Unknown';
  const classification = firstItem.data_classification || 'Unknown';
  const confPeriod = firstItem.confidentiality_period || 'Unknown';

  // Group targets into Infrastructure Hosting Zones
  const zoneMap = new Map();
  for (const it of items) {
    const hosting = it.hosting_type || 'On-premises';
    const location = it.location || 'Primary Zone';
    const key = `${hosting}::${location}`;
    if (!zoneMap.has(key)) {
      zoneMap.set(key, { hosting, location, targets: [] });
    }
    const targetAddr = it.ip_address || it.hostname || it.host || '';
    const liveAsset = assetIndex.get(targetAddr) || assetIndex.get(`${targetAddr}:443`) || null;
    const isSubnet = String(targetAddr).includes('/');
    const latest = liveAsset?.latest || null;
    const hybridGroups = latest?.hybrid_groups || [];
    const openPorts = latest?.discovered_open_ports || (liveAsset?.port > 0 ? [liveAsset.port] : []);
    const tlsPorts = latest?.tls_ports || [];

    zoneMap.get(key).targets.push({
      raw: it,
      address: targetAddr,
      isSubnet,
      name: latest?.actual_asset_name || it.asset_name || targetAddr,
      assetType: latest?.detected_asset_type || it.asset_type || (isSubnet ? 'Subnet' : 'Auto-detect'),
      liveAsset,
      latest,
      hybridGroups,
      openPorts,
      tlsPorts,
      discoveredHosts: latest?.discovered_hosts || [],
    });
  }

  const zones = Array.from(zoneMap.values());
  const totalSubnets = items.filter((it) => String(it.ip_address || it.hostname || '').includes('/')).length;
  const totalIndividual = items.length - totalSubnets;
  const scannedCount = zones.reduce((acc, z) => acc + z.targets.filter((t) => Boolean(t.latest)).length, 0);
  const hybridCount = zones.reduce((acc, z) => acc + z.targets.filter((t) => t.hybridGroups.length > 0).length, 0);
  const onlineWorkers = (workers || []).filter((w) => String(w.status || '').toLowerCase() === 'online').length;

  // Build Data-in-Transit & Integration Workflows (DIWs)
  const diws = [];
  let diwSeq = 1;
  for (const z of zones) {
    for (const t of z.targets) {
      const hndl = computeHndlRisk(classification, confPeriod, t.hybridGroups.length > 0);
      const protoList = (t.latest?.protocols || []).filter((p) => p.enabled).map((p) => `${p.type} ${p.version}`);
      diws.push({
        id: `DIW-${String(diwSeq++).padStart(2, '0')}`,
        flowName: t.isSubnet
          ? `Subnet Discovery Boundary (${t.address})`
          : `${selectedScope.application_name} ↔ ${t.name}`,
        sourceZone: selectedScope.deployment_model === 'Hybrid' ? `Hybrid (${z.hosting})` : z.hosting,
        target: t.address,
        assetType: t.assetType,
        channel: t.isSubnet
          ? `${t.discoveredHosts.length} live host(s) · Ports: ${t.openPorts.join(', ') || 'Auto'}`
          : `${protoList.join(', ') || 'TLS / Network'} · Ports: ${t.openPorts.join(', ') || 'Auto'}`,
        pqcState: !t.latest ? 'PENDING' : t.hybridGroups.length > 0 ? 'HYBRID' : 'CONVENTIONAL',
        pqcStatus: !t.latest
          ? { label: 'Pending Scan', cls: 'pill-unassessed' }
          : t.hybridGroups.length > 0
            ? { label: `Hybrid (${t.hybridGroups[0]})`, cls: 'pill-hybrid' }
            : { label: 'Conventional', cls: 'pill-conventional' },
        hndl,
        scanId: t.liveAsset?.latest_scan_id || null,
        isControlPlane: false,
      });
    }
  }

  // Control Plane Collector DIW
  diws.push({
    id: `DIW-${String(diwSeq).padStart(2, '0')}`,
    flowName: 'Distributed Scanner Collector → Zeno SaaS Control Plane',
    sourceZone: `Local Worker (${onlineWorkers} online)`,
    target: 'Outbound HTTPS API',
    assetType: 'Collector Pipeline',
    channel: 'HTTPS + Bearer Token (Metadata & CBOM Only, Zero Private Keys)',
    pqcState: 'HYBRID',
    pqcStatus: { label: 'Read-Only Telemetry', cls: 'pill-hybrid' },
    hndl: { label: 'Sanitized Metadata', cls: 'badge low' },
    scanId: null,
    isControlPlane: true,
  });

  const filteredDiws = diws.filter((d) => {
    if (diwFilter === 'SCANNED' && d.pqcState === 'PENDING') return false;
    if (diwFilter === 'PENDING' && d.pqcState !== 'PENDING') return false;
    if (diwFilter === 'HYBRID' && d.pqcState !== 'HYBRID') return false;
    const q = diwQuery.trim().toLowerCase();
    if (!q) return true;
    return [d.id, d.flowName, d.sourceZone, d.target, d.assetType, d.channel]
      .filter(Boolean)
      .some((v) => String(v).toLowerCase().includes(q));
  });

  return (
    <div className="eng-shell">
      {/* Executive Hero Banner */}
      <section className="eng-hero">
        <div className="eng-hero-grid" aria-hidden="true" />
        <div className="eng-hero-top">
          <div className="eng-hero-copy">
            <span className="eng-kicker">
              <span className="eng-kicker-dot" />
              01 DEFINE · ARCHITECTURE &amp; DATA-IN-TRANSIT WORKFLOWS
            </span>
            <h2>Architecture &amp; DIW Topology</h2>
            <p>
              Visualize logical trust boundaries, hosting zones, cryptographic endpoints, and
              Harvest-Now-Decrypt-Later (HNDL) exposure across your engagement scope.
            </p>
          </div>
          <div className="diw-hero-actions">
            <div className="diw-hero-meta">
              <span className="diw-hero-pill">{selectedScope.deployment_model}</span>
              <span className="diw-hero-pill">{selectedScope.environment}</span>
              <span className="diw-hero-pill diw-hero-pill-live">{onlineWorkers} Worker{onlineWorkers === 1 ? '' : 's'} Online</span>
            </div>
            <button
              type="button"
              className="diw-hero-cta"
              onClick={() => navigate('start', 'disc-run')}
            >
              <span>Run Scan for Scope</span>
              <span aria-hidden="true">&rarr;</span>
            </button>
          </div>
        </div>
      </section>

      {/* Scope Selector & Executive KPI Strip */}
      <section className="eng-panel">
        <div className="diw-selector-bar">
          <div className="diw-selector-col">
            <ScopeSelect
              label="Active Engagement Scope"
              scopes={savedScopes}
              selectedScope={selectedScope}
              onSelect={(s) => setActiveScopeId(s.id)}
            />
          </div>
          <div className="diw-kpi-strip">
            <div className="diw-kpi-tile">
              <span>Hosting Zones</span>
              <strong>{zones.length}</strong>
            </div>
            <div className="diw-kpi-tile">
              <span>Subnets / Assets</span>
              <strong>{totalSubnets} / {totalIndividual}</strong>
            </div>
            <div className="diw-kpi-tile">
              <span>Scanned / Hybrid</span>
              <strong>{scannedCount} / {hybridCount}</strong>
            </div>
            <div className="diw-kpi-tile">
              <span>Criticality · Class</span>
              <strong className="diw-kpi-sm">{criticality} · {classification}</strong>
            </div>
            <div className="diw-kpi-tile">
              <span>HNDL Horizon</span>
              <strong className="diw-kpi-sm">{confPeriod}</strong>
            </div>
          </div>
        </div>
      </section>

      {/* Architectural Blueprint Canvas */}
      <section className="eng-panel">
        <div className="eng-panel-head">
          <div className="eng-panel-title">
            <span className="eng-badge-num">01</span>
            <div>
              <h3>System &amp; Cryptographic Architecture Topology</h3>
              <p>Logical trust boundaries from application layer through hosting platforms to discovered cryptographic endpoints.</p>
            </div>
          </div>
          <span className="eng-count-pill">{zones.length} Zone{zones.length === 1 ? '' : 's'} · {items.length} Target{items.length === 1 ? '' : 's'}</span>
        </div>

        <div className="diw-blueprint">
          {/* Top Application Core Node */}
          <div className="diw-app-core">
            <div className="diw-app-core-top">
              <span className="diw-core-kicker">01 · APPLICATION LAYER</span>
              <code className="diw-core-id">{selectedScope.id}</code>
            </div>
            <h4>{selectedScope.application_name}</h4>
            <p>
              {selectedScope.environment} · {selectedScope.deployment_model} Architecture
            </p>
            <div className="diw-core-badges">
              <span className={sevBadge(criticality)}>Criticality: {criticality}</span>
              <span className="diw-core-chip">Data: {classification}</span>
              <span className="diw-core-chip">HNDL Horizon: {confPeriod}</span>
            </div>
          </div>

          <div className="diw-connector" aria-hidden="true">
            <span className="diw-connector-line" />
            <span className="diw-connector-pill">
              ▼ Encrypted &amp; Network Trust Boundaries ({zones.length} Zone{zones.length === 1 ? '' : 's'}) ▼
            </span>
            <span className="diw-connector-line" />
          </div>

          {/* Hosting Zones Grid */}
          <div className="diw-zones-grid">
            {zones.map((z, idx) => (
              <div className="diw-zone-card" key={`${z.hosting}-${z.location}-${idx}`}>
                <div className="diw-zone-head">
                  <div>
                    <span className="diw-zone-badge">ZONE {String(idx + 1).padStart(2, '0')}</span>
                    <h5>{z.hosting}</h5>
                  </div>
                  <span className="diw-zone-loc">{z.location}</span>
                </div>

                <div className="diw-targets-stack">
                  {z.targets.map((t, tIdx) => (
                    <div className="diw-target-card" key={`${t.address}-${tIdx}`}>
                      <div className="diw-target-top">
                        <strong>{t.name}</strong>
                        <span className={t.hybridGroups.length ? 'pill-hybrid' : t.latest ? 'pill-conventional' : 'pill-unassessed'}>
                          {t.hybridGroups.length ? t.hybridGroups[0] : t.latest ? 'Conventional' : 'Not Scanned'}
                        </span>
                      </div>
                      <div className="diw-target-meta">
                        <code>{t.address}</code>
                        <span>· {t.assetType}</span>
                        {t.openPorts.length > 0 && (
                          <span className="diw-port-tag">Ports: {t.openPorts.join(', ')}</span>
                        )}
                      </div>
                      {t.isSubnet && t.discoveredHosts.length > 0 && (
                        <div className="diw-subnet-hosts">
                          {t.discoveredHosts.map((dh) => (
                            <span key={dh.host} className="diw-host-chip">
                              {dh.actual_name || dh.host} ({dh.asset_type || 'Server'})
                            </span>
                          ))}
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* DIWs Register Table */}
      <section className="eng-panel">
        <div className="eng-panel-head">
          <div className="eng-panel-title">
            <span className="eng-badge-num">02</span>
            <div>
              <h3>DIWs — Data-in-Transit &amp; Cryptographic Workflows</h3>
              <p>End-to-end cryptographic flows, protocol exposure, and Harvest-Now-Decrypt-Later (HNDL) risk posture.</p>
            </div>
          </div>
          <span className="eng-count-pill">{filteredDiws.length} of {diws.length} Flow{diws.length === 1 ? '' : 's'}</span>
        </div>

        <div className="diw-toolbar">
          <input
            type="search"
            className="diw-search"
            placeholder="Filter workflows by DIW ID, target, zone, or protocol..."
            value={diwQuery}
            onChange={(e) => setDiwQuery(e.target.value)}
          />
          <div className="pill-group" role="group" aria-label="Filter DIWs">
            {[
              { id: 'ALL', label: 'All Flows' },
              { id: 'SCANNED', label: 'Scanned' },
              { id: 'PENDING', label: 'Pending' },
              { id: 'HYBRID', label: 'Hybrid / Safe' },
            ].map((f) => (
              <button
                key={f.id}
                type="button"
                className={`pill-btn ${diwFilter === f.id ? 'active' : ''}`}
                onClick={() => setDiwFilter(f.id)}
              >
                {f.label}
              </button>
            ))}
          </div>
        </div>

        <div className="table">
          <table>
            <thead>
              <tr>
                <th>DIW ID</th>
                <th>Workflow / Data Flow</th>
                <th>Hosting Zone</th>
                <th>Target Boundary</th>
                <th>Channel / Ports</th>
                <th>PQC Posture</th>
                <th>HNDL Risk</th>
                <th>Evidence</th>
              </tr>
            </thead>
            <tbody>
              {filteredDiws.length === 0 ? (
                <tr>
                  <td colSpan={8} className="muted" style={{ textAlign: 'center', padding: 20 }}>
                    No workflows match the current filter.
                  </td>
                </tr>
              ) : (
                filteredDiws.map((d) => (
                  <tr key={d.id} className={d.isControlPlane ? 'diw-row-control' : undefined}>
                    <td><code>{d.id}</code></td>
                    <td>
                      <strong>{d.flowName}</strong>
                      <small className="muted" style={{ display: 'block' }}>{d.assetType}</small>
                    </td>
                    <td>{d.sourceZone}</td>
                    <td><code>{d.target}</code></td>
                    <td style={{ fontSize: 12.5 }}>{d.channel}</td>
                    <td><span className={d.pqcStatus.cls}>{d.pqcStatus.label}</span></td>
                    <td><span className={d.hndl.cls}>{d.hndl.label}</span></td>
                    <td>
                      {d.scanId ? (
                        <button type="button" className="link-btn" onClick={() => inspectScan(d.scanId)}>
                          Inspect &#8599;
                        </button>
                      ) : (
                        <span className="muted">—</span>
                      )}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
