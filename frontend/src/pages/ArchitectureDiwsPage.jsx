import React, { useMemo } from 'react';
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
      <section className="scope-card">
        <h2>Architecture &amp; DIWs</h2>
        <p className="muted">No saved scope found yet. Create a scope in Engagement &amp; Scope to generate its Architecture &amp; DIW map.</p>
        <button type="button" className="primary" onClick={() => navigate('new', 'define-scope')}>
          Go to Engagement &amp; Scope
        </button>
      </section>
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
        pqcStatus: !t.latest
          ? { label: 'Pending Scan', cls: 'pill-unassessed' }
          : t.hybridGroups.length > 0
            ? { label: `Hybrid (${t.hybridGroups[0]})`, cls: 'pill-hybrid' }
            : { label: 'Conventional', cls: 'pill-conventional' },
        hndl,
        scanId: t.liveAsset?.latest_scan_id || null,
      });
    }
  }

  // Add Control Plane Collector DIW
  diws.push({
    id: `DIW-${String(diwSeq).padStart(2, '0')}`,
    flowName: 'Distributed Scanner Collector → Zeno SaaS Control Plane',
    sourceZone: `Local Worker (${workers?.length || 0} online)`,
    target: 'Outbound HTTPS API',
    assetType: 'Collector Pipeline',
    channel: 'HTTPS + Bearer Token (Metadata & CBOM Only, Zero Private Keys)',
    pqcStatus: { label: 'Read-Only Telemetry', cls: 'pill-hybrid' },
    hndl: { label: 'Sanitized Metadata', cls: 'badge low' },
    scanId: null,
  });

  return (
    <>
      <section className="scope-card" style={{ maxWidth: '100%', marginBottom: 16 }}>
        <div className="scope-header">
          <div className="scope-title-wrap">
            <div className="scope-icon" aria-hidden="true">&#127760;</div>
            <div>
              <h2 style={{ marginBottom: 2 }}>Architecture &amp; DIWs (Data-in-Transit Workflows)</h2>
              <p className="muted" style={{ marginBottom: 0 }}>
                Cryptographic topology, hosting boundaries, and HNDL exposure map for your defined scope.
              </p>
            </div>
          </div>
          <span className="scope-pill">{selectedScope.deployment_model} · {selectedScope.environment}</span>
        </div>

        <ScopeSelect
          label="Select Scope"
          scopes={savedScopes}
          selectedScope={selectedScope}
          onSelect={(s) => setActiveScopeId(s.id)}
        />

        <div className="cards" style={{ marginBottom: 0 }}>
          <div className="metric">
            <span>Infrastructure Zones</span>
            <strong>{zones.length}</strong>
          </div>
          <div className="metric">
            <span>Subnets / Individual</span>
            <strong>{totalSubnets} / {totalIndividual}</strong>
          </div>
          <div className="metric">
            <span>Scanned / Hybrid PQC</span>
            <strong>{scannedCount} / {hybridCount}</strong>
          </div>
          <div className="metric">
            <span>Criticality / Class</span>
            <strong style={{ fontSize: 16 }}>{criticality} · {classification}</strong>
          </div>
          <div className="metric">
            <span>Confidentiality Window</span>
            <strong style={{ fontSize: 16 }}>{confPeriod}</strong>
          </div>
        </div>
      </section>

      <section className="card" style={{ marginBottom: 16 }}>
        <div className="section-head" style={{ marginBottom: 12 }}>
          <div>
            <h2 style={{ marginBottom: 2 }}>System &amp; Cryptographic Architecture Topology</h2>
            <p className="muted" style={{ marginBottom: 0 }}>
              Logical trust boundaries from application layer through hosting platforms to discovered cryptographic endpoints.
            </p>
          </div>
          <button type="button" className="primary" onClick={() => navigate('start', 'disc-run')}>
            Run Scan for Scope
          </button>
        </div>

        <div className="arch-canvas">
          <div className="arch-app-node">
            <div className="arch-node-badge">01 APPLICATION LAYER</div>
            <h3>{selectedScope.application_name}</h3>
            <p className="muted" style={{ marginBottom: 6 }}>
              {selectedScope.environment} · {selectedScope.deployment_model} · Scope ID <code>{selectedScope.id}</code>
            </p>
            <div className="inline">
              <span className={sevBadge(criticality)}>Criticality: {criticality}</span>
              <span className="pill-unassessed">Data: {classification}</span>
              <span className="pill-unassessed">HNDL Horizon: {confPeriod}</span>
            </div>
          </div>

          <div className="arch-connector" aria-hidden="true">
            <span>▼ Encrypted &amp; Network Trust Boundaries ({zones.length} Zone{zones.length > 1 ? 's' : ''}) ▼</span>
          </div>

          <div className="arch-zones-grid">
            {zones.map((z, idx) => (
              <div className="arch-zone-card" key={`${z.hosting}-${z.location}-${idx}`}>
                <div className="arch-zone-head">
                  <div>
                    <span className="arch-node-badge">ZONE {idx + 1}</span>
                    <strong style={{ display: 'block', marginTop: 4 }}>{z.hosting}</strong>
                  </div>
                  <span className="muted" style={{ fontSize: 12 }}>{z.location}</span>
                </div>

                <div className="arch-targets-list">
                  {z.targets.map((t, tIdx) => (
                    <div className="arch-target-node" key={`${t.address}-${tIdx}`}>
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
                        <strong>{t.name}</strong>
                        <span className={t.hybridGroups.length ? 'pill-hybrid' : t.latest ? 'pill-conventional' : 'pill-unassessed'}>
                          {t.hybridGroups.length ? t.hybridGroups[0] : t.latest ? 'Conventional' : 'Not Scanned'}
                        </span>
                      </div>
                      <small className="muted" style={{ display: 'block', marginTop: 3 }}>
                        <code>{t.address}</code> · {t.assetType}
                        {t.openPorts.length ? ` · Ports: ${t.openPorts.join(', ')}` : ''}
                      </small>
                      {t.isSubnet && t.discoveredHosts.length > 0 && (
                        <div className="arch-subnet-hosts">
                          {t.discoveredHosts.map((dh) => (
                            <span key={dh.host} className="arch-host-chip">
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

      <section className="card">
        <div className="section-head" style={{ marginBottom: 10 }}>
          <div>
            <h2 style={{ marginBottom: 2 }}>DIWs — Data-in-Transit &amp; Cryptographic Workflows ({diws.length})</h2>
            <p className="muted" style={{ marginBottom: 0 }}>
              End-to-end cryptographic flows, protocol exposure, and Harvest-Now-Decrypt-Later (HNDL) risk posture.
            </p>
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
              {diws.map((d) => (
                <tr key={d.id}>
                  <td><code>{d.id}</code></td>
                  <td>
                    <strong>{d.flowName}</strong>
                    <small className="muted" style={{ display: 'block' }}>{d.assetType}</small>
                  </td>
                  <td>{d.sourceZone}</td>
                  <td><code>{d.target}</code></td>
                  <td>{d.channel}</td>
                  <td><span className={d.pqcStatus.cls}>{d.pqcStatus.label}</span></td>
                  <td><span className={d.hndl.cls}>{d.hndl.label}</span></td>
                  <td>
                    {d.scanId ? (
                      <button type="button" className="link-btn" onClick={() => inspectScan(d.scanId)}>
                        Inspect &#8599;
                      </button>
                    ) : (
                      <span className="muted">-</span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </>
  );
}
