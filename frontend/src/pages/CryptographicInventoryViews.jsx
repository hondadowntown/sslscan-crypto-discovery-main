import React, { useEffect, useMemo, useState } from 'react';
import { apiFetch } from '../api.js';
import EnterpriseDataTable, { SemanticBadge } from '../components/EnterpriseDataTable.jsx';
import '../enterprise-drawer.css';
import { groupByScanId, scanOptionLabel, scanTarget, shortWhen } from '../utils/scanScope.js';
import ScanPicker from '../components/ScanPicker.jsx';

// ============================================================================
// Cryptographic Asset Register: algorithms, where each one is used, and the assets affected.
// Every view and card follows the selected scan.
// ============================================================================
// "Legacy" items (e.g. HMAC-SHA1, RSA key transport) are planned work, not weak crypto.
const WEAK_RE = /broken|weak|deprecated|insecure|insufficient/i;
const isShor = (r) => /shor/i.test(r.quantum_classification || '');
const isWeak = (r) => WEAK_RE.test(r.classical_security || '');

function ScanCell({ id, scan, onOpen }) {
  if (!id) return <span className="muted">—</span>;
  return (
    <div className="cbom-scan-cell">
      {scan ? (
        <button type="button" className="cbom-scan-link" onClick={(e) => { e.stopPropagation(); onOpen?.(id); }}>{id}</button>
      ) : (
        <span className="cbom-scan-id-gone" title="This scan was deleted">{id}</span>
      )}
      <small>{scan ? scanTarget(scan) : 'Scan deleted'}</small>
    </div>
  );
}

export function CryptoRegisterView({ enterpriseData, loading, scans, inspectScan }) {
  const [subView, setSubView] = useState('algorithms');
  const [scanFilter, setScanFilter] = useState('ALL');
  const reg = enterpriseData?.crypto_register || {};

  const scansById = useMemo(() => new Map((scans || []).map((s) => [s.id, s])), [scans]);
  const scanTime = (id) => String(scansById.get(id)?.completed_at || scansById.get(id)?.created_at || '');

  // Each implementation belongs to the scan of its service.
  const allImpls = useMemo(() => {
    const svcScan = new Map((enterpriseData?.services || []).map((s) => [s.id, s.scan_id]));
    return (reg.implementations || [])
      .map((r) => ({ ...r, scan_id: svcScan.get(r.service_id) || null }))
      .sort(
        (a, b) =>
          scanTime(b.scan_id).localeCompare(scanTime(a.scan_id)) ||
          String(a.endpoint).localeCompare(String(b.endpoint), undefined, { numeric: true }) ||
          String(a.algorithm).localeCompare(String(b.algorithm))
      );
  }, [reg.implementations, enterpriseData?.services, scansById]);

  // Scan options, counted in endpoints.
  const scanGroups = useMemo(() => {
    const eps = new Map();
    for (const r of allImpls) {
      const id = r.scan_id || 'NONE';
      if (!eps.has(id)) eps.set(id, new Set());
      eps.get(id).add(r.endpoint);
    }
    return groupByScanId(Array.from(eps.keys()).map((id) => ({ scanId: id })), scansById).map((g) => ({ ...g, count: eps.get(g.id).size }));
  }, [allImpls, scansById]);
  const selectedGroup = scanFilter === 'ALL' ? null : scanGroups.find((g) => g.id === scanFilter) || null;

  // One row per algorithm on each endpoint: the raw data repeats it for every cipher suite and protocol.
  const impls = useMemo(() => {
    const scoped = scanFilter === 'ALL' ? allImpls : allImpls.filter((r) => (r.scan_id || 'NONE') === scanFilter);
    const m = new Map();
    for (const r of scoped) {
      const k = [r.scan_id, r.asset_id, r.endpoint, r.component_id, r.purpose].join('|');
      if (!m.has(k)) m.set(k, { ...r, protocols: new Set(), suites: new Set(), groups: new Set() });
      const e = m.get(k);
      if (r.protocol_version) e.protocols.add(r.protocol_version);
      if (r.cipher_suite && r.cipher_suite !== '—') e.suites.add(r.cipher_suite);
      if (r.named_group && r.named_group !== '—') e.groups.add(r.named_group);
    }
    return Array.from(m.values()).map((e) => ({
      ...e,
      protocol_version: [...e.protocols].sort().join(', '),
      cipher_suite: e.suites.size ? `${e.suites.size} suite${e.suites.size === 1 ? '' : 's'}: ${[...e.suites].join(', ')}` : '—',
      named_group: [...e.groups].join(', ') || '—',
    }));
  }, [allImpls, scanFilter]);

  // One row per algorithm, counted over the selected scan only.
  const algorithms = useMemo(() => {
    const meta = new Map((reg.unique_components || []).map((c) => [c.component_id, c]));
    const m = new Map();
    for (const r of impls) {
      if (!m.has(r.component_id)) {
        const c = meta.get(r.component_id) || r;
        m.set(r.component_id, { ...c, endpointSet: new Set(), assetSet: new Set() });
      }
      const e = m.get(r.component_id);
      e.endpointSet.add(r.endpoint);
      e.assetSet.add(r.asset_id);
    }
    const rank = (p) => (/^P1/.test(p) ? 0 : /^P2/.test(p) ? 1 : /^P3/.test(p) ? 2 : /^P4/.test(p) ? 3 : 4);
    return Array.from(m.values())
      .map((e) => ({ ...e, endpoint_count: e.endpointSet.size, asset_count: e.assetSet.size }))
      .sort((a, b) => rank(a.migration_priority) - rank(b.migration_priority) || b.endpoint_count - a.endpoint_count);
  }, [impls, reg.unique_components]);

  // Assets with at least one implementation in the selected scan.
  const affected = useMemo(() => {
    const byAsset = new Map();
    for (const r of impls) {
      const e = byAsset.get(r.asset_id) || { algs: new Set(), weak: new Set(), shor: new Set(), scanIds: new Set() };
      e.algs.add(r.component_id);
      if (isWeak(r)) e.weak.add(r.component_id);
      if (isShor(r)) e.shor.add(r.component_id);
      if (r.scan_id) e.scanIds.add(r.scan_id);
      byAsset.set(r.asset_id, e);
    }
    return (reg.affected_assets || [])
      .filter((a) => byAsset.has(a.id))
      .map((a) => {
        const e = byAsset.get(a.id);
        const ids = [...e.scanIds].sort((x, y) => scanTime(y).localeCompare(scanTime(x)));
        return { ...a, uses: e.algs.size, weak_uses: e.weak.size, shor_uses: e.shor.size, scan_id: ids[0] || a.latest_scan_id };
      })
      .sort((a, b) => b.weak_uses - a.weak_uses || String(a.host).localeCompare(String(b.host), undefined, { numeric: true }));
  }, [impls, reg.affected_assets, scansById]);

  const endpoints = new Set(impls.map((r) => r.endpoint)).size;
  const epCount = (pred) => new Set(impls.filter(pred).map((r) => r.endpoint)).size;
  const shorEps = epCount(isShor);
  const weakEps = epCount(isWeak);
  const hybrid = epCount((r) => /hybrid/i.test(r.quantum_classification || '') || /mlkem|ml-kem|kyber|sntrup/i.test(r.algorithm || ''));
  const ep = (n) => `${n} endpoint${n === 1 ? '' : 's'}`;

  const algCols = [
    { key: 'algorithm', label: 'Algorithm', render: (r) => <><strong>{r.algorithm}</strong>{r.parameter_set && r.parameter_set !== r.algorithm && <div className="muted" style={{ fontSize: 11 }}>{r.parameter_set}</div>}</> },
    { key: 'purpose', label: 'Used For' },
    { key: 'classical_security', label: 'Classical', render: (r) => <SemanticBadge status={r.classical_security}>{r.classical_security}</SemanticBadge> },
    { key: 'quantum_classification', label: 'Quantum', render: (r) => <SemanticBadge status={r.quantum_classification}>{r.quantum_classification}</SemanticBadge> },
    { key: 'migration_priority', label: 'Priority', render: (r) => <SemanticBadge status={r.migration_priority}>{r.migration_priority}</SemanticBadge> },
    { key: 'endpoint_count', label: 'Endpoints' },
    { key: 'migration_direction', label: 'What To Do', defaultHidden: true },
  ];

  const implCols = [
    { key: 'endpoint', label: 'Endpoint', render: (r) => <code>{r.endpoint}</code> },
    { key: 'scan_id', label: 'Found By Scan', render: (r) => <ScanCell id={r.scan_id} scan={scansById.get(r.scan_id)} onOpen={inspectScan} /> },
    { key: 'application', label: 'Application' },
    { key: 'protocol_version', label: 'Protocols' },
    { key: 'algorithm', label: 'Algorithm', render: (r) => <strong>{r.algorithm}</strong> },
    { key: 'purpose', label: 'Used For' },
    { key: 'parameter_set', label: 'Parameters' },
    { key: 'classical_security', label: 'Classical', render: (r) => <SemanticBadge status={r.classical_security}>{r.classical_security}</SemanticBadge> },
    { key: 'quantum_classification', label: 'Quantum', render: (r) => <SemanticBadge status={r.quantum_classification}>{r.quantum_classification}</SemanticBadge> },
    { key: 'migration_priority', label: 'Priority', render: (r) => <SemanticBadge status={r.migration_priority}>{r.migration_priority}</SemanticBadge> },
    { key: 'cipher_suite', label: 'Cipher Suites', defaultHidden: true },
    { key: 'named_group', label: 'Groups', defaultHidden: true },
    { key: 'observed_at', label: 'Observed', defaultHidden: true, render: (r) => shortWhen(r.observed_at) },
  ];

  const assetCols = [
    { key: 'host', label: 'Asset', render: (r) => <><code>{r.host}</code>{r.display_name && r.display_name !== r.host && <div className="muted" style={{ fontSize: 11 }}>{r.display_name}</div>}</> },
    { key: 'scan_id', label: 'Found By Scan', render: (r) => <ScanCell id={r.scan_id} scan={scansById.get(r.scan_id)} onOpen={inspectScan} /> },
    { key: 'application', label: 'Application' },
    { key: 'uses', label: 'Algorithms' },
    { key: 'weak_uses', label: 'Weak / Deprecated' },
    { key: 'shor_uses', label: 'Shor-Vulnerable' },
    { key: 'quantum_exposure', label: 'Quantum Exposure', render: (r) => <SemanticBadge status={r.quantum_exposure}>{r.quantum_exposure}</SemanticBadge> },
  ];

  const scopeName = selectedGroup ? scanOptionLabel(selectedGroup) : 'All scans';


  return (
    <div className="eng-shell">
      <section className="eng-hero">
        <div className="eng-hero-grid" aria-hidden="true" />
        <div className="eng-hero-top">
          <div className="eng-hero-copy">
            <span className="eng-kicker">
              <span className="eng-kicker-dot" />
              03 CRYPTOGRAPHIC INVENTORY · ASSET REGISTER
            </span>
            <h2>Cryptographic Asset Register</h2>
          </div>
          <div className="diw-hero-actions">
            <div className="diw-hero-meta">
              {selectedGroup && <span className="diw-hero-pill">{scopeName}</span>}
              <span className="diw-hero-pill">{algorithms.length} Algorithm{algorithms.length === 1 ? '' : 's'}</span>
              <span className="diw-hero-pill">{endpoints} Endpoint{endpoints === 1 ? '' : 's'}</span>
              <span className="diw-hero-pill">{affected.length} Asset{affected.length === 1 ? '' : 's'}</span>
            </div>
          </div>
        </div>
      </section>

      <ScanPicker groups={scanGroups} value={scanFilter} onChange={setScanFilter} unit="endpoint" inspectScan={inspectScan} />

      <section className="ov-kpi-grid" style={{ gridTemplateColumns: 'repeat(4, minmax(0, 1fr))' }}>
        <div className="ov-kpi-card ov-kpi-blue">
          <div className="ov-kpi-top"><span className="ov-kpi-label">Algorithms</span><span className="ov-kpi-tag">Distinct</span></div>
          <strong className="ov-kpi-val">{algorithms.length}</strong>
          <small className="ov-kpi-sub">Used on {ep(endpoints)}</small>
        </div>
        <div className="ov-kpi-card ov-kpi-critical">
          <div className="ov-kpi-top"><span className="ov-kpi-label">Weak / Deprecated</span><span className="ov-kpi-tag">Fix now</span></div>
          <strong className="ov-kpi-val">{algorithms.filter(isWeak).length}</strong>
          <small className="ov-kpi-sub">{algorithms.filter(isWeak).length === 1 ? 'Algorithm' : 'Algorithms'}, found on {ep(weakEps)}</small>
        </div>
        <div className="ov-kpi-card ov-kpi-quantum">
          <div className="ov-kpi-top"><span className="ov-kpi-label">Shor-Vulnerable</span><span className="ov-kpi-tag">Quantum</span></div>
          <strong className="ov-kpi-val">{algorithms.filter(isShor).length}</strong>
          <small className="ov-kpi-sub">Key exchange &amp; signatures, on {ep(shorEps)}</small>
        </div>
        <div className="ov-kpi-card ov-kpi-high">
          <div className="ov-kpi-top"><span className="ov-kpi-label">Affected Assets</span><span className="ov-kpi-tag">Inventory</span></div>
          <strong className="ov-kpi-val">{affected.length}</strong>
          <small className="ov-kpi-sub">{hybrid ? `Hybrid PQC on ${ep(hybrid)}` : 'No hybrid PQC found'}</small>
        </div>
      </section>

      <section className="eng-panel">
        <div className="ent-pill-tabs" role="tablist">
          {[
            ['algorithms', `Algorithms (${algorithms.length})`],
            ['implementations', `Where Used (${impls.length})`],
            ['assets', `Affected Assets (${affected.length})`],
          ].map(([k, lbl]) => (
            <button
              key={k}
              type="button"
              className={`ent-pill-tab ${subView === k ? 'ent-pill-tab-active' : ''}`}
              onClick={() => setSubView(k)}
            >
              {lbl}
            </button>
          ))}
        </div>

        {subView === 'algorithms' && (
          <EnterpriseDataTable
            hideKeys={scanFilter === 'ALL' ? [] : ['scan_id', 'scanIds']}
            tableId="crypto-reg-algorithms"
            title="Algorithms"
            subtitle={`Every algorithm seen in ${scopeName.toLowerCase() === 'all scans' ? 'all scans' : scopeName}, most urgent first.`}
            rows={algorithms}
            columns={algCols}
            loading={loading}
            filters={[{ key: 'purpose', label: 'Used For' }, { key: 'quantum_classification', label: 'Quantum' }, { key: 'migration_priority', label: 'Priority' }]}
            exportFilename="zeno-register-algorithms.csv"
          />
        )}

        {subView === 'implementations' && (
          <EnterpriseDataTable
            hideKeys={scanFilter === 'ALL' ? [] : ['scan_id', 'scanIds']}
            tableId="crypto-reg-where-used"
            title="Where Used"
            subtitle="One row per algorithm on each endpoint, newest scan first. Cipher suites and groups under Columns ▾."
            rows={impls}
            columns={implCols}
            loading={loading}
            filters={[
              { key: 'application', label: 'Application' },
              { key: 'purpose', label: 'Used For' },
              { key: 'classical_security', label: 'Classical' },
              { key: 'quantum_classification', label: 'Quantum' },
              { key: 'migration_priority', label: 'Priority' },
            ]}
            exportFilename="zeno-register-where-used.csv"
          />
        )}

        {subView === 'assets' && (
          <EnterpriseDataTable
            hideKeys={scanFilter === 'ALL' ? [] : ['scan_id', 'scanIds']}
            tableId="crypto-reg-affected-assets"
            title="Affected Assets"
            subtitle="Assets with cryptography in the selected scan, the weakest first."
            rows={affected}
            columns={assetCols}
            loading={loading}
            filters={[{ key: 'quantum_exposure', label: 'Exposure' }, { key: 'application', label: 'Application' }]}
            exportFilename="zeno-register-affected-assets.csv"
          />
        )}
      </section>
    </div>
  );
}

// ============================================================================
// Algorithm Inventory: every algorithm by function group, with the endpoints using it.
// Everything follows the selected scan.
// ============================================================================
const FUNCTION_GROUPS = [
  'Key Establishment',
  'Public-Key Encryption',
  'Signatures',
  'Symmetric Encryption',
  'Hashes',
  'MAC',
  'Derivation',
  'Wrapping',
  'Other',
];
const PRIORITY_RANK = (p) => (/^P1/.test(p) ? 0 : /^P2/.test(p) ? 1 : /^P3/.test(p) ? 2 : /^P4/.test(p) ? 3 : 4);

export function AlgorithmInventoryView({ enterpriseData, loading, scans, inspectScan }) {
  const [selectedGroup, setSelectedGroup] = useState('ALL');
  const [scanFilter, setScanFilter] = useState('ALL');
  const [drillAlg, setDrillAlg] = useState(null);
  const inv = enterpriseData?.algorithm_inventory || { groups: {}, all: [] };

  const scansById = useMemo(() => new Map((scans || []).map((s) => [s.id, s])), [scans]);
  const scanTime = (id) => String(scansById.get(id)?.completed_at || scansById.get(id)?.created_at || '');

  // Endpoint -> scans that reported it (one endpoint can be in a subnet scan and a direct scan).
  const epScans = useMemo(() => {
    const m = new Map();
    for (const s of enterpriseData?.services || []) {
      if (!s.endpoint || !s.scan_id) continue;
      if (!m.has(s.endpoint)) m.set(s.endpoint, new Set());
      m.get(s.endpoint).add(s.scan_id);
    }
    return m;
  }, [enterpriseData?.services]);

  const scanGroups = useMemo(() => {
    const eps = new Map();
    for (const a of inv.all || []) {
      for (const ep of a.endpoints || []) {
        for (const id of epScans.get(ep) || ['NONE']) {
          if (!eps.has(id)) eps.set(id, new Set());
          eps.get(id).add(ep);
        }
      }
    }
    return groupByScanId(Array.from(eps.keys()).map((id) => ({ scanId: id })), scansById).map((g) => ({ ...g, count: eps.get(g.id).size }));
  }, [inv.all, epScans, scansById]);
  const selectedScan = scanFilter === 'ALL' ? null : scanGroups.find((g) => g.id === scanFilter) || null;

  // Algorithms seen in the selected scan, with only that scan's endpoints.
  const allAlgs = useMemo(() => {
    const inScope = (ep) => scanFilter === 'ALL' || (epScans.get(ep) || new Set(['NONE'])).has(scanFilter);
    return (inv.all || [])
      .map((a) => {
        const endpoints = (a.endpoints || []).filter(inScope);
        return { ...a, endpoints, endpoint_count: endpoints.length };
      })
      .filter((a) => a.endpoint_count > 0)
      .sort((a, b) => PRIORITY_RANK(a.migration_priority) - PRIORITY_RANK(b.migration_priority) || b.endpoint_count - a.endpoint_count);
  }, [inv.all, epScans, scanFilter]);

  const groups = FUNCTION_GROUPS.map((g) => [g, allAlgs.filter((a) => a.function_group === g)]).filter(([, list]) => list.length > 0);
  const activeGroup = selectedGroup === 'ALL' || groups.some(([g]) => g === selectedGroup) ? selectedGroup : 'ALL';
  const rows = activeGroup === 'ALL' ? allAlgs : allAlgs.filter((a) => a.function_group === activeGroup);

  const cols = [
    {
      key: 'name',
      label: 'Algorithm',
      render: (r) => (
        <>
          <strong>{r.name}</strong>
          {r.parameter_set && r.parameter_set !== r.name && <div className="muted" style={{ fontSize: 11 }}>{r.parameter_set}</div>}
        </>
      ),
    },
    { key: 'function_group', label: 'Used For' },
    { key: 'classical_status', label: 'Classical', render: (r) => <SemanticBadge status={r.classical_status}>{r.classical_status}</SemanticBadge> },
    { key: 'quantum_status', label: 'Quantum', render: (r) => <SemanticBadge status={r.quantum_status}>{r.quantum_status}</SemanticBadge> },
    { key: 'migration_priority', label: 'Priority', render: (r) => <SemanticBadge status={r.migration_priority}>{r.migration_priority}</SemanticBadge> },
    { key: 'endpoint_count', label: 'Endpoints' },
    { key: 'migration_direction', label: 'What To Do', defaultHidden: true },
  ];

  const shorCount = allAlgs.filter((a) => /shor/i.test(a.quantum_status || '')).length;
  const weakCount = allAlgs.filter((a) => /(broken|weak|deprecated)/i.test(a.classical_status || '')).length;
  const hybridCount = allAlgs.filter((a) => /hybrid|pqc|resistant/i.test(a.quantum_status || '')).length;
  const p1Count = allAlgs.filter((a) => /^P1/.test(a.migration_priority || '')).length;
  const plural = (n, w) => `${n} ${w}${n === 1 ? '' : 's'}`;

  return (
    <div className="eng-shell">
      <section className="eng-hero">
        <div className="eng-hero-grid" aria-hidden="true" />
        <div className="eng-hero-top">
          <div className="eng-hero-copy">
            <span className="eng-kicker">
              <span className="eng-kicker-dot" />
              03 CRYPTOGRAPHIC INVENTORY · ALGORITHM INVENTORY
            </span>
            <h2>Cryptographic Algorithm Inventory</h2>
          </div>
          <div className="diw-hero-actions">
            <div className="diw-hero-meta">
              <span className="diw-hero-pill">{plural(allAlgs.length, 'Algorithm')}</span>
              {weakCount > 0 && <span className="diw-hero-pill cbom-pill-warn">{weakCount} Weak / Broken</span>}
              <span className="diw-hero-pill">{shorCount} Shor-Vulnerable</span>
              <span className="diw-hero-pill diw-hero-pill-live">{hybridCount} Hybrid PQC</span>
            </div>
          </div>
        </div>
      </section>

      <ScanPicker groups={scanGroups} value={scanFilter} onChange={setScanFilter} unit="endpoint" inspectScan={inspectScan} />

      <section className="ov-kpi-grid" style={{ gridTemplateColumns: 'repeat(4, minmax(0, 1fr))' }}>
        <div className="ov-kpi-card ov-kpi-blue">
          <div className="ov-kpi-top"><span className="ov-kpi-label">Algorithms</span><span className="ov-kpi-tag">Distinct</span></div>
          <strong className="ov-kpi-val">{allAlgs.length}</strong>
          <small className="ov-kpi-sub">In {plural(groups.length, 'function group')}</small>
        </div>
        <div className="ov-kpi-card ov-kpi-critical">
          <div className="ov-kpi-top"><span className="ov-kpi-label">Fix Now (P1)</span><span className="ov-kpi-tag">Urgent</span></div>
          <strong className="ov-kpi-val">{p1Count}</strong>
          <small className="ov-kpi-sub">{weakCount} weak or broken classically</small>
        </div>
        <div className="ov-kpi-card ov-kpi-quantum">
          <div className="ov-kpi-top"><span className="ov-kpi-label">Shor-Vulnerable</span><span className="ov-kpi-tag">Quantum</span></div>
          <strong className="ov-kpi-val">{shorCount}</strong>
          <small className="ov-kpi-sub">Key exchange &amp; signatures to move to PQC</small>
        </div>
        <div className="ov-kpi-card cbom-kpi-emerald">
          <div className="ov-kpi-top"><span className="ov-kpi-label">Hybrid PQC</span><span className="ov-kpi-tag">ML-KEM</span></div>
          <strong className="ov-kpi-val">{hybridCount}</strong>
          <small className="ov-kpi-sub">{hybridCount ? 'Quantum-safe key exchange in use' : 'No quantum-safe key exchange yet'}</small>
        </div>
      </section>

      <section className="eng-panel">
        <div className="ent-pill-tabs">
          {[['ALL', allAlgs], ...groups].map(([grp, list]) => (
            <button
              key={grp}
              type="button"
              className={`ent-pill-tab ${activeGroup === grp ? 'ent-pill-tab-active' : ''}`}
              onClick={() => setSelectedGroup(grp)}
            >
              {grp === 'ALL' ? 'All' : grp} ({list.length})
            </button>
          ))}
        </div>

        <EnterpriseDataTable
            hideKeys={scanFilter === 'ALL' ? [] : ['scan_id', 'scanIds']}
          tableId="alg-inventory"
          title={activeGroup === 'ALL' ? 'All algorithms' : activeGroup}
          subtitle="Most urgent first. Click an algorithm to see where it is used."
          rows={rows}
          columns={cols}
          loading={loading}
          filters={[{ key: 'classical_status', label: 'Classical' }, { key: 'quantum_status', label: 'Quantum' }, { key: 'migration_priority', label: 'Priority' }]}
          onRowClick={setDrillAlg}
          exportFilename="zeno-algorithm-inventory.csv"
        />
      </section>

      {drillAlg && (
        <div className="ent-modal-backdrop" onClick={() => setDrillAlg(null)}>
          <div className="ent-modal-panel" onClick={(e) => e.stopPropagation()}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 10 }}>
              <h3 style={{ margin: 0 }}>
                {drillAlg.name}
                {drillAlg.parameter_set && drillAlg.parameter_set !== drillAlg.name ? ` (${drillAlg.parameter_set})` : ''}
              </h3>
              <button type="button" className="button" onClick={() => setDrillAlg(null)}>Close ✕</button>
            </div>
            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginBottom: 10 }}>
              <SemanticBadge status={drillAlg.classical_status}>{drillAlg.classical_status}</SemanticBadge>
              <SemanticBadge status={drillAlg.quantum_status}>{drillAlg.quantum_status}</SemanticBadge>
              <SemanticBadge status={drillAlg.migration_priority}>{drillAlg.migration_priority}</SemanticBadge>
            </div>
            {drillAlg.migration_direction && (
              <p style={{ fontSize: 13 }}><strong>What to do:</strong> {drillAlg.migration_direction}</p>
            )}
            <strong style={{ fontSize: 13 }}>Used on {plural(drillAlg.endpoints.length, 'endpoint')}:</strong>
            <div className="table" style={{ marginTop: 6 }}>
              <table>
                <thead>
                  <tr><th>Endpoint</th><th>Found by scan</th></tr>
                </thead>
                <tbody>
                  {[...drillAlg.endpoints]
                    .sort((a, b) => a.localeCompare(b, undefined, { numeric: true }))
                    .map((ep) => {
                      const ids = [...(epScans.get(ep) || [])].sort((x, y) => scanTime(y).localeCompare(scanTime(x)));
                      return (
                        <tr key={ep}>
                          <td><code>{ep}</code></td>
                          <td>
                            {ids.length ? ids.map((id) => (
                              scansById.get(id) ? (
                                <button key={id} type="button" className="cbom-scan-link" style={{ marginRight: 8 }} onClick={() => { setDrillAlg(null); inspectScan?.(id); }}>{id}</button>
                              ) : (
                                <span key={id} className="cbom-scan-id-gone" style={{ marginRight: 8 }} title="This scan was deleted">{id}</span>
                              )
                            )) : <span className="muted">—</span>}
                          </td>
                        </tr>
                      );
                    })}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

// ============================================================================
// Certificate Inventory: server certificates, where they are used, and what is wrong with them.
// Everything follows the selected scan.
// ============================================================================
const certCn = (dn) => {
  const m = String(dn || '').match(/CN=([^/,]+)/);
  return m ? m[1].trim() : String(dn || '—');
};

/** Plain problems of one certificate, worst first. */
function certIssues(c) {
  const out = [];
  if (c.validity_status === 'suspicious_metadata') out.push(['bad', 'Invalid dates', 'Issued with a 1970 clock; clients treat it as expired']);
  else if (c.validity_status === 'expired') out.push(['bad', 'Expired', `Expired ${-(c.days_remaining || 0)} days ago`]);
  else if (c.validity_status === 'expiring' || (c.days_remaining != null && c.days_remaining >= 0 && c.days_remaining <= 30)) out.push(['warn', 'Expiring soon', `${c.days_remaining} days left`]);
  if (/RSA|DSA/i.test(c.pk_algorithm || '') && c.pk_bits && c.pk_bits < 2048) out.push(['bad', `${c.pk_algorithm}-${c.pk_bits} key`, 'Keys below 2048 bits can be broken today']);
  if (/md5|sha1With|sha-1/i.test(c.signature_algorithm || '')) out.push(['bad', 'SHA-1/MD5 signature', c.signature_algorithm]);
  if (c.trust_status === 'self_signed' || c.self_signed) out.push(['warn', 'Self-signed', 'Browsers and clients will not trust it']);
  if (c.public_key_reused) out.push(['warn', 'Reused key', `Same public key on ${c.public_key_reuse_endpoints} endpoints`]);
  return out;
}

const ISSUE_STYLE = { bad: 'expired', warn: 'expiring' };

export function CertificateInventoryView({ enterpriseData, loading, scans, inspectScan }) {
  const [scanFilter, setScanFilter] = useState('ALL');
  const [selectedCert, setSelectedCert] = useState(null);
  const data = enterpriseData?.certificates || { items: [] };

  const scansById = useMemo(() => new Map((scans || []).map((s) => [s.id, s])), [scans]);
  const scanTime = (id) => String(scansById.get(id)?.completed_at || scansById.get(id)?.created_at || '');
  const epScans = useMemo(() => {
    const m = new Map();
    for (const s of enterpriseData?.services || []) {
      if (!s.endpoint || !s.scan_id) continue;
      if (!m.has(s.endpoint)) m.set(s.endpoint, new Set());
      m.get(s.endpoint).add(s.scan_id);
    }
    return m;
  }, [enterpriseData?.services]);
  const scansOf = (endpoints) =>
    [...new Set((endpoints || []).flatMap((ep) => [...(epScans.get(ep) || [])]))].sort((a, b) => scanTime(b).localeCompare(scanTime(a)));

  const allCerts = useMemo(
    () => (data.items || []).filter((c) => !c.chain_role || c.chain_role === 'leaf'),
    [data.items]
  );

  const scanGroups = useMemo(() => {
    const per = new Map();
    for (const c of allCerts) {
      const ids = scansOf(c.associated_endpoints);
      for (const id of ids.length ? ids : ['NONE']) per.set(id, (per.get(id) || 0) + 1);
    }
    return groupByScanId(Array.from(per.keys()).map((id) => ({ scanId: id })), scansById).map((g) => ({ ...g, count: per.get(g.id) }));
  }, [allCerts, epScans, scansById]);
  const selectedScan = scanFilter === 'ALL' ? null : scanGroups.find((g) => g.id === scanFilter) || null;

  const certs = useMemo(() => {
    const rank = (c) => (c.issues.some((i) => i[0] === 'bad') ? 0 : c.issues.length ? 1 : 2);
    return allCerts
      .map((c) => {
        const endpoints = scanFilter === 'ALL'
          ? c.associated_endpoints || []
          : (c.associated_endpoints || []).filter((ep) => (epScans.get(ep) || new Set(['NONE'])).has(scanFilter));
        return { ...c, endpoints, scanIds: scansOf(c.associated_endpoints), issues: certIssues(c), cn: certCn(c.subject), issuerCn: certCn(c.issuer) };
      })
      .filter((c) => c.endpoints.length > 0)
      .sort((a, b) => rank(a) - rank(b) || String(a.endpoints[0]).localeCompare(String(b.endpoints[0]), undefined, { numeric: true }));
  }, [allCerts, scanFilter, epScans, scansById]);

  const count = (pred) => certs.filter(pred).length;
  const invalidOrExpired = count((c) => ['expired', 'suspicious_metadata'].includes(c.validity_status));
  const weakKey = count(
    (c) => (/RSA|DSA/i.test(c.pk_algorithm || '') && c.pk_bits && c.pk_bits < 2048) || /md5|sha1With|sha-1/i.test(c.signature_algorithm || '')
  );
  const selfSigned = count((c) => c.trust_status === 'self_signed' || c.self_signed);
  const expiring = count((c) => c.issues.some((i) => i[1] === 'Expiring soon'));
  const healthy = count((c) => c.issues.length === 0);
  const plural = (n, w) => `${n} ${w}${n === 1 ? '' : 's'}`;

  const cols = [
    {
      key: 'cn',
      label: 'Certificate',
      render: (r) => (
        <>
          <strong>{r.cn}</strong>
          <div className="muted" style={{ fontSize: 11 }}>Issuer: {r.issuerCn === r.cn ? 'itself (self-signed)' : r.issuerCn}</div>
        </>
      ),
    },
    {
      key: 'endpoints',
      label: 'Used On',
      render: (r) => (
        <>
          {r.endpoints.slice(0, 3).map((ep) => <div key={ep}><code>{ep}</code></div>)}
          {r.endpoints.length > 3 && <div className="muted" style={{ fontSize: 11 }}>+{r.endpoints.length - 3} more</div>}
        </>
      ),
    },
    {
      key: 'scanIds',
      label: 'Found By Scan',
      render: (r) => (
        <div className="cbom-scan-cell">
          {(scanFilter === 'ALL' ? r.scanIds : [scanFilter]).slice(0, 2).map((id) =>
            scansById.get(id) ? (
              <button key={id} type="button" className="cbom-scan-link" onClick={(e) => { e.stopPropagation(); inspectScan?.(id); }}>{id}</button>
            ) : (
              <span key={id} className="cbom-scan-id-gone" title="This scan was deleted">{id}</span>
            )
          )}
          {scanFilter === 'ALL' && r.scanIds.length > 2 && <small>+{r.scanIds.length - 2} more</small>}
        </div>
      ),
    },
    { key: 'pk_algorithm', label: 'Key', render: (r) => `${r.pk_algorithm || '?'}${r.pk_bits ? `-${r.pk_bits}` : ''}` },
    { key: 'signature_algorithm', label: 'Signature' },
    {
      key: 'days_remaining',
      label: 'Expires',
      render: (r) =>
        r.validity_status === 'suspicious_metadata' ? (
          <span className="muted">Invalid dates</span>
        ) : (
          <>
            {String(r.not_valid_after_iso || '').slice(0, 10) || '—'}
            {r.days_remaining != null && (
              <div className="muted" style={{ fontSize: 11 }}>
                {r.days_remaining < 0 ? `Expired ${-r.days_remaining}d ago` : `${r.days_remaining} days left`}
              </div>
            )}
          </>
        ),
    },
    {
      key: 'issues',
      label: 'Issues',
      render: (r) =>
        r.issues.length ? (
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 4, minWidth: 200, maxWidth: 260, whiteSpace: 'normal' }}>
            {r.issues.map(([tone, label, hint]) => (
              <SemanticBadge key={label} status={ISSUE_STYLE[tone]} title={hint}>{label}</SemanticBadge>
            ))}
          </div>
        ) : (
          <SemanticBadge status="valid">OK</SemanticBadge>
        ),
    },
  ];

  return (
    <div className="eng-shell">
      <section className="eng-hero">
        <div className="eng-hero-grid" aria-hidden="true" />
        <div className="eng-hero-top">
          <div className="eng-hero-copy">
            <span className="eng-kicker">
              <span className="eng-kicker-dot" />
              03 CRYPTOGRAPHIC INVENTORY · X.509 CERTIFICATES
            </span>
            <h2>Certificate Inventory</h2>
          </div>
          <div className="diw-hero-actions">
            <div className="diw-hero-meta">
              <span className="diw-hero-pill">{plural(certs.length, 'Certificate')}</span>
              {invalidOrExpired > 0 && <span className="diw-hero-pill cbom-pill-warn">{invalidOrExpired} Expired / Invalid</span>}
              <span className="diw-hero-pill">{healthy} OK</span>
            </div>
          </div>
        </div>
      </section>

      <ScanPicker groups={scanGroups} value={scanFilter} onChange={setScanFilter} unit="certificate" inspectScan={inspectScan} />

      <section className="ov-kpi-grid" style={{ gridTemplateColumns: 'repeat(4, minmax(0, 1fr))' }}>
        <div className="ov-kpi-card ov-kpi-blue">
          <div className="ov-kpi-top"><span className="ov-kpi-label">Certificates</span><span className="ov-kpi-tag">X.509</span></div>
          <strong className="ov-kpi-val">{certs.length}</strong>
          <small className="ov-kpi-sub">{healthy} with no issues</small>
        </div>
        <div className="ov-kpi-card ov-kpi-critical">
          <div className="ov-kpi-top"><span className="ov-kpi-label">Expired / Invalid</span><span className="ov-kpi-tag">Replace</span></div>
          <strong className="ov-kpi-val">{invalidOrExpired}</strong>
          <small className="ov-kpi-sub">{expiring ? `${expiring} more expiring within 30 days` : 'Clients reject these'}</small>
        </div>
        <div className="ov-kpi-card ov-kpi-high">
          <div className="ov-kpi-top"><span className="ov-kpi-label">Weak Key / Signature</span><span className="ov-kpi-tag">Reissue</span></div>
          <strong className="ov-kpi-val">{weakKey}</strong>
          <small className="ov-kpi-sub">RSA below 2048 bits or SHA-1</small>
        </div>
        <div className="ov-kpi-card ov-kpi-quantum">
          <div className="ov-kpi-top"><span className="ov-kpi-label">Self-Signed</span><span className="ov-kpi-tag">Trust</span></div>
          <strong className="ov-kpi-val">{selfSigned}</strong>
          <small className="ov-kpi-sub">Not trusted by browsers</small>
        </div>
      </section>

      <section className="eng-panel">
        <EnterpriseDataTable
            hideKeys={scanFilter === 'ALL' ? [] : ['scan_id', 'scanIds']}
          tableId="cert-inventory"
          title="Certificates"
          subtitle="Worst first. Every certificate found uses RSA or ECDSA, which a quantum computer can break; post-quantum (ML-DSA) certificates will show here once deployed. Click a row for details."
          rows={certs}
          columns={cols}
          loading={loading}
          filters={[{ key: 'validity_status', label: 'Validity' }, { key: 'trust_status', label: 'Trust' }, { key: 'pk_algorithm', label: 'Key Type' }]}
          onRowClick={setSelectedCert}
          exportFilename="zeno-certificate-inventory.csv"
        />
      </section>

      {selectedCert && (
        <div className="ent-modal-backdrop" onClick={() => setSelectedCert(null)}>
          <div className="ent-modal-panel" onClick={(e) => e.stopPropagation()}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 12 }}>
              <h3 style={{ margin: 0 }}>{selectedCert.cn}</h3>
              <button type="button" className="button" onClick={() => setSelectedCert(null)}>Close ✕</button>
            </div>
            <div style={{ fontSize: 13, lineHeight: 1.8 }}>
              <div><strong>Subject:</strong> {selectedCert.subject}</div>
              <div><strong>Issuer:</strong> {selectedCert.issuer}</div>
              {(selectedCert.sans || []).length > 0 && <div><strong>Other names (SAN):</strong> {selectedCert.sans.join(', ')}</div>}
              <div><strong>Key / Signature:</strong> {selectedCert.pk_algorithm}{selectedCert.pk_bits ? `-${selectedCert.pk_bits}` : ''} · {selectedCert.signature_algorithm}</div>
              <div><strong>Valid:</strong> {selectedCert.raw_not_valid_before || '?'} → {selectedCert.raw_not_valid_after || '?'}</div>
              {selectedCert.der_sha256 && <div><strong>SHA-256 fingerprint:</strong> <code style={{ fontSize: 11 }}>{selectedCert.der_sha256}</code></div>}
            </div>
            {selectedCert.issues.length > 0 && (
              <>
                <h4 style={{ marginTop: 14, marginBottom: 6 }}>Issues</h4>
                <ul style={{ margin: 0, paddingLeft: 18, fontSize: 13 }}>
                  {selectedCert.issues.map(([, label, hint]) => <li key={label}><strong>{label}:</strong> {hint}</li>)}
                </ul>
              </>
            )}
            <h4 style={{ marginTop: 14, marginBottom: 6 }}>Used on</h4>
            <div className="table">
              <table>
                <thead><tr><th>Endpoint</th><th>Found by scan</th></tr></thead>
                <tbody>
                  {(selectedCert.associated_endpoints || []).map((ep) => (
                    <tr key={ep}>
                      <td><code>{ep}</code></td>
                      <td>
                        {[...(epScans.get(ep) || [])].sort((a, b) => scanTime(b).localeCompare(scanTime(a))).map((id) =>
                          scansById.get(id) ? (
                            <button key={id} type="button" className="cbom-scan-link" style={{ marginRight: 8 }} onClick={() => { setSelectedCert(null); inspectScan?.(id); }}>{id}</button>
                          ) : (
                            <span key={id} className="cbom-scan-id-gone" style={{ marginRight: 8 }}>{id}</span>
                          )
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

// ============================================================================
// Cryptographic Keys: key exchange, certificate and host keys per endpoint, and keys shared by
// several endpoints. Everything follows the selected scan.
// ============================================================================
const KEY_WEAK_RE = /broken|weak|deprecated|insecure/i;

function keyUse(i) {
  if (/Host Identity/.test(i.protection_state || '')) return 'SSH host key';
  if (/Certificate/.test(i.protection_state || '')) return 'Certificate key';
  if (i.purpose === 'Public-Key Encryption') return 'RSA key transport';
  if (i.purpose === 'Key Establishment') return 'Key exchange';
  return i.purpose || '—';
}

export function CryptographicKeysView({ enterpriseData, loading, scans, inspectScan }) {
  const [scanFilter, setScanFilter] = useState('ALL');
  const spki = enterpriseData?.certificates?.spki_key_reuse || [];

  const scansById = useMemo(() => new Map((scans || []).map((s) => [s.id, s])), [scans]);
  const scanTime = (id) => String(scansById.get(id)?.completed_at || scansById.get(id)?.created_at || '');
  const svcScan = useMemo(() => new Map((enterpriseData?.services || []).map((s) => [s.id, s.scan_id])), [enterpriseData?.services]);
  const epScans = useMemo(() => {
    const m = new Map();
    for (const s of enterpriseData?.services || []) {
      if (!s.endpoint || !s.scan_id) continue;
      if (!m.has(s.endpoint)) m.set(s.endpoint, new Set());
      m.get(s.endpoint).add(s.scan_id);
    }
    return m;
  }, [enterpriseData?.services]);

  // One row per key on each endpoint and scan: the register has a row per cipher suite.
  // Certificate signature algorithms (sha256WithRSAEncryption, ecdsa-with-SHA256) describe a signature, not a key.
  const allKeys = useMemo(() => {
    const isKey = (i) =>
      i.purpose === 'Key Establishment' ||
      i.purpose === 'Public-Key Encryption' ||
      (/Certificate|Host Identity/.test(i.protection_state || '') && !/with|^ecdsa-sha|^rsa-sha/i.test(i.algorithm));
    const rows = new Map();
    for (const i of enterpriseData?.crypto_register?.implementations || []) {
      if (!isKey(i)) continue;
      const scanId = svcScan.get(i.service_id) || null;
      const k = `${scanId}|${i.asset_id}|${i.endpoint}|${i.algorithm}|${i.parameter_set}|${i.purpose}`;
      const row = rows.get(k) || { ...i, scan_id: scanId, use: keyUse(i), protocols: new Set() };
      if (i.protocol_version) row.protocols.add(i.protocol_version);
      rows.set(k, row);
    }
    const rank = (p) => (/^P1/.test(p) ? 0 : /^P2/.test(p) ? 1 : /^P3/.test(p) ? 2 : /^P4/.test(p) ? 3 : 4);
    return Array.from(rows.values())
      .map((r) => ({ ...r, protocols: Array.from(r.protocols).sort().join(', ') }))
      .sort(
        (a, b) =>
          rank(a.migration_priority) - rank(b.migration_priority) ||
          scanTime(b.scan_id).localeCompare(scanTime(a.scan_id)) ||
          String(a.endpoint).localeCompare(String(b.endpoint), undefined, { numeric: true })
      );
  }, [enterpriseData?.crypto_register?.implementations, svcScan, scansById]);

  const scanGroups = useMemo(() => {
    const eps = new Map();
    for (const r of allKeys) {
      const id = r.scan_id || 'NONE';
      if (!eps.has(id)) eps.set(id, new Set());
      eps.get(id).add(r.endpoint);
    }
    return groupByScanId(Array.from(eps.keys()).map((id) => ({ scanId: id })), scansById).map((g) => ({ ...g, count: eps.get(g.id).size }));
  }, [allKeys, scansById]);
  const selectedScan = scanFilter === 'ALL' ? null : scanGroups.find((g) => g.id === scanFilter) || null;

  const keys = scanFilter === 'ALL' ? allKeys : allKeys.filter((r) => (r.scan_id || 'NONE') === scanFilter);
  const inScope = (ep) => scanFilter === 'ALL' || (epScans.get(ep) || new Set()).has(scanFilter);

  // Certificate keys shared by more than one endpoint (seen in the selected scan).
  const reused = spki
    .filter((k) => k.reused && (k.endpoints || []).some(inScope))
    .map((k) => {
      const ids = [...new Set((k.endpoints || []).flatMap((ep) => [...(epScans.get(ep) || [])]))].sort((a, b) => scanTime(b).localeCompare(scanTime(a)));
      return { ...k, scanIds: ids };
    });

  const endpoints = new Set(keys.map((r) => r.endpoint)).size;
  const epWith = (pred) => new Set(keys.filter(pred).map((r) => r.endpoint)).size;
  const weakKeys = keys.filter((r) => KEY_WEAK_RE.test(r.classical_security || ''));
  const weakEps = epWith((r) => KEY_WEAK_RE.test(r.classical_security || ''));
  const pqcEps = epWith((r) => /hybrid|pqc|resistant/i.test(r.quantum_classification || '') && !/shor/i.test(r.quantum_classification || ''));
  const plural = (n, w) => `${n} ${w}${n === 1 ? '' : 's'}`;

  const ScanLinks = ({ ids }) => (
    <div className="cbom-scan-cell">
      {ids.length ? ids.slice(0, 2).map((id) =>
        scansById.get(id) ? (
          <button key={id} type="button" className="cbom-scan-link" onClick={(e) => { e.stopPropagation(); inspectScan?.(id); }}>{id}</button>
        ) : (
          <span key={id} className="cbom-scan-id-gone" title="This scan was deleted">{id}</span>
        )
      ) : <span className="muted">—</span>}
      {ids.length > 2 && <small>+{ids.length - 2} more</small>}
    </div>
  );

  return (
    <div className="eng-shell">
      <section className="eng-hero">
        <div className="eng-hero-grid" aria-hidden="true" />
        <div className="eng-hero-top">
          <div className="eng-hero-copy">
            <span className="eng-kicker">
              <span className="eng-kicker-dot" />
              03 CRYPTOGRAPHIC INVENTORY · CRYPTOGRAPHIC KEYS
            </span>
            <h2>Cryptographic Keys</h2>
          </div>
          <div className="diw-hero-actions">
            <div className="diw-hero-meta">
              <span className="diw-hero-pill">{plural(keys.length, 'Key')}</span>
              {weakKeys.length > 0 && <span className="diw-hero-pill cbom-pill-warn">{weakKeys.length} Weak</span>}
              <span className="diw-hero-pill">{plural(reused.length, 'Reused Key')}</span>
            </div>
          </div>
        </div>
      </section>

      <ScanPicker groups={scanGroups} value={scanFilter} onChange={setScanFilter} unit="endpoint" inspectScan={inspectScan} />

      <section className="ov-kpi-grid" style={{ gridTemplateColumns: 'repeat(4, minmax(0, 1fr))' }}>
        <div className="ov-kpi-card ov-kpi-blue">
          <div className="ov-kpi-top"><span className="ov-kpi-label">Keys</span><span className="ov-kpi-tag">Observed</span></div>
          <strong className="ov-kpi-val">{keys.length}</strong>
          <small className="ov-kpi-sub">On {plural(endpoints, 'endpoint')}</small>
        </div>
        <div className="ov-kpi-card ov-kpi-critical">
          <div className="ov-kpi-top"><span className="ov-kpi-label">Weak Keys</span><span className="ov-kpi-tag">Replace</span></div>
          <strong className="ov-kpi-val">{weakKeys.length}</strong>
          <small className="ov-kpi-sub">{weakKeys.length ? `On ${plural(weakEps, 'endpoint')} (RSA/DH below 2048, weak curves)` : 'No weak key sizes or curves'}</small>
        </div>
        <div className="ov-kpi-card cbom-kpi-emerald">
          <div className="ov-kpi-top"><span className="ov-kpi-label">Quantum-Safe Key Exchange</span><span className="ov-kpi-tag">ML-KEM</span></div>
          <strong className="ov-kpi-val">{pqcEps}</strong>
          <small className="ov-kpi-sub">of {plural(endpoints, 'endpoint')}; all other keys are Shor-vulnerable</small>
        </div>
        <div className="ov-kpi-card ov-kpi-high">
          <div className="ov-kpi-top"><span className="ov-kpi-label">Reused Keys</span><span className="ov-kpi-tag">Certificates</span></div>
          <strong className="ov-kpi-val">{reused.length}</strong>
          <small className="ov-kpi-sub">One certificate key on several endpoints</small>
        </div>
      </section>

      <section className="eng-panel">
        <EnterpriseDataTable
            hideKeys={scanFilter === 'ALL' ? [] : ['scan_id', 'scanIds']}
          tableId="key-material"
          title="Keys per endpoint"
          subtitle="Key exchange, certificate and SSH host keys, most urgent first."
          rows={keys}
          columns={[
            { key: 'endpoint', label: 'Endpoint', render: (r) => <code>{r.endpoint}</code> },
            { key: 'scan_id', label: 'Found By Scan', render: (r) => <ScanLinks ids={r.scan_id ? [r.scan_id] : []} /> },
            {
              key: 'algorithm',
              label: 'Key',
              render: (r) => (
                <>
                  <strong>{r.algorithm}</strong>
                  {r.parameter_set && r.parameter_set !== r.algorithm && <div className="muted" style={{ fontSize: 11 }}>{r.parameter_set}</div>}
                </>
              ),
            },
            { key: 'use', label: 'Used For' },
            { key: 'protocols', label: 'Protocols', defaultHidden: true },
            { key: 'classical_security', label: 'Classical', render: (r) => <SemanticBadge status={r.classical_security}>{r.classical_security}</SemanticBadge> },
            { key: 'quantum_classification', label: 'Quantum', render: (r) => <SemanticBadge status={r.quantum_classification}>{r.quantum_classification}</SemanticBadge> },
            { key: 'migration_priority', label: 'Priority', render: (r) => <SemanticBadge status={r.migration_priority}>{r.migration_priority}</SemanticBadge> },
          ]}
          loading={loading}
          filters={[{ key: 'use', label: 'Used For' }, { key: 'classical_security', label: 'Classical' }, { key: 'migration_priority', label: 'Priority' }]}
          exportFilename="zeno-keys.csv"
        />
      </section>

      {reused.length > 0 && (
        <section className="eng-panel">
          <EnterpriseDataTable
            hideKeys={scanFilter === 'ALL' ? [] : ['scan_id', 'scanIds']}
            tableId="reused-keys"
            title="Reused certificate keys"
            subtitle="The same public key on several endpoints: if it leaks, all of them are exposed. Give each service its own key."
            rows={reused}
            columns={[
              { key: 'pk_algorithm', label: 'Key', render: (r) => <strong>{r.pk_algorithm}{r.pk_bits ? `-${r.pk_bits}` : ''}</strong> },
              { key: 'endpoint_count', label: 'Endpoints' },
              { key: 'endpoints', label: 'Used On', render: (r) => (r.endpoints || []).map((ep) => <div key={ep}><code>{ep}</code></div>) },
              { key: 'scanIds', label: 'Found By Scan', render: (r) => <ScanLinks ids={r.scanIds} /> },
              { key: 'spki_sha256', label: 'Key Fingerprint', render: (r) => <code title={r.spki_sha256}>{String(r.spki_sha256 || '').slice(0, 16)}…</code> },
            ]}
            loading={loading}
            exportFilename="zeno-reused-keys.csv"
          />
        </section>
      )}
    </div>
  );
}

// ============================================================================
// SECTION 14: Interactive Dependency Graph & Migration Impact Analysis
// ============================================================================
const LAYER_X = {
  application: 90,
  environment: 230,
  asset: 390,
  service: 560,
  protocol: 740,
  certificate: 740,
  public_key: 920,
  pki_ca: 920,
  library: 920,
  software: 920,
  algorithm: 1100,
};

const NODE_COLORS = {
  application: '#2563eb',
  environment: '#0891b2',
  asset: '#4f46e5',
  service: '#0d9488',
  protocol: '#6366f1',
  certificate: '#d97706',
  public_key: '#9333ea',
  pki_ca: '#be185d',
  library: '#475569',
  software: '#475569',
  algorithm: '#dc2626',
};

export function DependencyGraphView({ enterpriseData, scans, inspectScan }) {
  const fullGraph = enterpriseData?.dependency_graph || { nodes: [], edges: [] };
  const [scanFilter, setScanFilter] = useState('ALL');
  const scansById = useMemo(() => new Map((scans || []).map((s) => [s.id, s])), [scans]);
  const services = enterpriseData?.services || [];

  const scanGroups = useMemo(() => {
    const eps = new Map();
    for (const sv of services) {
      const id = sv.scan_id || 'NONE';
      if (!eps.has(id)) eps.set(id, new Set());
      eps.get(id).add(sv.endpoint);
    }
    return groupByScanId(Array.from(eps.keys()).map((id) => ({ scanId: id })), scansById).map((g) => ({ ...g, count: eps.get(g.id).size }));
  }, [services, scansById]);
  const selectedScan = scanFilter === 'ALL' ? null : scanGroups.find((g) => g.id === scanFilter) || null;

  // The part of the graph a scan found: its services and everything they lead to (protocols, algorithms,
  // certificates, keys), the issuing CAs, the hosts, and the applications and environments of those hosts.
  const graph = useMemo(() => {
    if (scanFilter === 'ALL') return fullGraph;
    const keep = new Set();
    for (const sv of services) {
      if ((sv.scan_id || 'NONE') !== scanFilter) continue;
      keep.add(`svc:${sv.id}`);
      if (sv.asset_id) keep.add(`asset:${sv.asset_id}`);
    }
    const edges = fullGraph.edges || [];
    const out = new Map();
    for (const e of edges) {
      if (!out.has(e.source)) out.set(e.source, []);
      out.get(e.source).push(e.target);
    }
    const queue = [...keep].filter((id) => id.startsWith('svc:'));
    while (queue.length) {
      const id = queue.shift();
      for (const t of out.get(id) || []) if (!keep.has(t)) { keep.add(t); queue.push(t); }
    }
    const types = new Map((fullGraph.nodes || []).map((n) => [n.id, n.type]));
    for (const e of edges) {
      if (types.get(e.source) === 'pki_ca' && keep.has(e.target)) keep.add(e.source);
      if (types.get(e.source) === 'application' && types.get(e.target) === 'asset' && keep.has(e.target)) keep.add(e.source);
    }
    for (const e of edges) if (e.relationship === 'deployed_in' && keep.has(e.source)) keep.add(e.target);
    return {
      nodes: (fullGraph.nodes || []).filter((n) => keep.has(n.id)),
      edges: edges.filter((e) => keep.has(e.source) && keep.has(e.target)),
    };
  }, [fullGraph, services, scanFilter]);
  const [search, setSearch] = useState('');
  const [relFilter, setRelFilter] = useState('ALL');
  const [confFilter, setConfFilter] = useState('ALL');
  const [zoom, setZoom] = useState(1);
  const [pan, setPan] = useState({ x: 0, y: 0 });
  const [selectedNodeId, setSelectedNodeId] = useState('');
  const [impact, setImpact] = useState(null);

  useEffect(() => {
    if (!selectedNodeId) {
      setImpact(null);
      return;
    }
    apiFetch(`/api/enterprise/dependency-graph?impact_node=${encodeURIComponent(selectedNodeId)}`)
      .then((res) => setImpact(res.impact || null))
      .catch(() => setImpact(null));
  }, [selectedNodeId]);

  const filteredGraph = useMemo(() => {
    const q = search.trim().toLowerCase();
    const validEdges = (graph.edges || []).filter((e) => {
      if (relFilter !== 'ALL' && e.relationship !== relFilter) return false;
      if (confFilter !== 'ALL' && e.confidence_type !== confFilter) return false;
      return true;
    });
    const activeIds = new Set();
    validEdges.forEach((e) => {
      activeIds.add(e.source);
      activeIds.add(e.target);
    });
    const nodes = (graph.nodes || []).filter((n) => {
      if (validEdges.length > 0 && !activeIds.has(n.id) && relFilter !== 'ALL') return false;
      if (!q) return true;
      return n.label.toLowerCase().includes(q) || n.type.toLowerCase().includes(q);
    });
    const nodeSet = new Set(nodes.map((n) => n.id));

    // Compute layered coordinates
    const byCol = new Map();
    for (const n of nodes) {
      const x = LAYER_X[n.type] || 600;
      if (!byCol.has(x)) byCol.set(x, []);
      byCol.get(x).push(n);
    }
    const positioned = new Map();
    let hidden = 0;
    for (const [x, list] of byCol.entries()) {
      hidden += Math.max(0, list.length - 28);
      list.slice(0, 28).forEach((n, idx) => {
        positioned.set(n.id, { ...n, x, y: 45 + idx * 44 });
      });
    }

    return {
      nodes: Array.from(positioned.values()),
      posMap: positioned,
      hidden,
      edges: validEdges.filter((e) => positioned.has(e.source) && positioned.has(e.target) && nodeSet.has(e.source)),
    };
  }, [graph, search, relFilter, confFilter]);

  const impactedSet = useMemo(
    () => new Set([selectedNodeId, ...((impact?.impacted_nodes || []).map((n) => n.id))].filter(Boolean)),
    [selectedNodeId, impact]
  );

  const relTypes = Array.from(new Set((graph.edges || []).map((e) => e.relationship))).sort();

  const confirmedEdgesCount = (graph.edges || []).filter((e) => e.confidence_type === 'confirmed').length;
  const inferredEdgesCount = (graph.edges || []).filter((e) => e.confidence_type !== 'confirmed').length;

  return (
    <div className="eng-shell">
      <section className="eng-hero">
        <div className="eng-hero-grid" aria-hidden="true" />
        <div className="eng-hero-top">
          <div className="eng-hero-copy">
            <span className="eng-kicker">
              <span className="eng-kicker-dot" />
              03 CRYPTOGRAPHIC INVENTORY · DEPENDENCIES &amp; BLAST RADIUS
            </span>
            <h2>Cryptographic Dependency Graph &amp; Migration Impact</h2>
          </div>
          <div className="diw-hero-actions">
            <div className="diw-hero-meta">
              <span className="diw-hero-pill">{(graph.nodes || []).length} Graph Nodes</span>
              <span className="diw-hero-pill">{confirmedEdgesCount} Confirmed Edges</span>
              <span className="diw-hero-pill">{inferredEdgesCount} Inferred Edges</span>
            </div>
          </div>
        </div>
      </section>

      <ScanPicker
        groups={scanGroups}
        value={scanFilter}
        onChange={(id) => { setScanFilter(id); setSelectedNodeId(''); }}
        unit="endpoint"
        inspectScan={inspectScan}
      />

      <section className="eng-panel">
        <div className="eng-panel-head">
          <span className="eng-badge-num">01</span>
          <div className="ov-panel-title-wrap">
            <h3>Interactive Dependency Topology</h3>
            <p>
              Solid lines denote <strong>confirmed</strong> evidence; dashed lines denote <strong>inferred</strong> relationships. Click any node to run Migration Impact / Blast Radius analysis.
            </p>
          </div>
        </div>

        <div className="ent-table-toolbar">
          <div className="ent-table-filters">
            <input className="ent-search-input" placeholder="Search graph nodes (e.g. RSA, TLS 1.3, host)..." value={search} onChange={(e) => setSearch(e.target.value)} />
            <select className="ent-filter-select" value={relFilter} onChange={(e) => setRelFilter(e.target.value)}>
              <option value="ALL">Relationship: All</option>
              {relTypes.map((r) => <option key={r} value={r}>{r}</option>)}
            </select>
            <select className="ent-filter-select" value={confFilter} onChange={(e) => setConfFilter(e.target.value)}>
              <option value="ALL">Confidence: Confirmed + Inferred</option>
              <option value="confirmed">Confirmed Only (Solid)</option>
              <option value="inferred">Inferred Only (Dashed)</option>
            </select>
          </div>
          <div style={{ display: 'flex', gap: 6 }}>
            <button type="button" className="button" onClick={() => setZoom((z) => Math.min(2, +(z + 0.2).toFixed(1)))}>Zoom +</button>
            <button type="button" className="button" onClick={() => setZoom((z) => Math.max(0.5, +(z - 0.2).toFixed(1)))}>Zoom −</button>
            <button type="button" className="button" onClick={() => setPan((p) => ({ ...p, y: p.y - 80 }))}>Pan ↓</button>
            <button type="button" className="button" onClick={() => setPan((p) => ({ ...p, y: p.y + 80 }))}>Pan ↑</button>
            <button type="button" className="button" onClick={() => { setZoom(1); setPan({ x: 0, y: 0 }); setSelectedNodeId(''); }}>Reset</button>
          </div>
        </div>

        {filteredGraph.hidden > 0 && (
          <p className="muted" style={{ fontSize: 12, margin: '4px 0 8px' }}>
            {filteredGraph.hidden} node{filteredGraph.hidden === 1 ? '' : 's'} not drawn (each column shows up to 28). Pick a scan or search to narrow the graph.
          </p>
        )}
        {filteredGraph.nodes.length === 0 ? (
          <div className="ov-empty-state">
            <strong>No dependency graph nodes match current filters</strong>
            <p>Run a discovery scan or import a CycloneDX 1.7 CBOM to populate topology.</p>
          </div>
        ) : (
          <div className="ent-graph-canvas-wrap">
            <svg width="100%" height="100%" viewBox="0 0 1240 620">
              <g transform={`translate(${pan.x}, ${pan.y}) scale(${zoom})`}>
                {filteredGraph.edges.map((e) => {
                  const s = filteredGraph.posMap.get(e.source);
                  const t = filteredGraph.posMap.get(e.target);
                  if (!s || !t) return null;
                  const dimmed = selectedNodeId && (!impactedSet.has(e.source) || !impactedSet.has(e.target));
                  return (
                    <line
                      key={e.id}
                      x1={s.x}
                      y1={s.y}
                      x2={t.x}
                      y2={t.y}
                      stroke={e.confidence_type === 'confirmed' ? '#3b82f6' : '#f59e0b'}
                      strokeWidth={selectedNodeId && !dimmed ? 2.4 : 1.3}
                      strokeDasharray={e.confidence_type === 'inferred' ? '6 4' : undefined}
                      opacity={dimmed ? 0.16 : 0.78}
                    >
                      <title>{`${e.relationship} (${e.confidence_type}) — ${e.evidence}`}</title>
                    </line>
                  );
                })}
                {filteredGraph.nodes.map((n) => {
                  const isSelected = n.id === selectedNodeId;
                  const dimmed = selectedNodeId && !impactedSet.has(n.id);
                  return (
                    <g
                      key={n.id}
                      transform={`translate(${n.x}, ${n.y})`}
                      style={{ cursor: 'pointer', opacity: dimmed ? 0.22 : 1 }}
                      onClick={() => setSelectedNodeId(isSelected ? '' : n.id)}
                    >
                      <circle r={isSelected ? 11 : 8} fill={NODE_COLORS[n.type] || '#64748b'} stroke="#fff" strokeWidth={2} />
                      <text x={13} y={4} fontSize="11" fill="currentColor" fontWeight={isSelected ? '700' : '500'}>
                        {n.label.length > 26 ? `${n.label.slice(0, 25)}…` : n.label}
                      </text>
                      <title>{`${n.type.toUpperCase()}: ${n.label} (Click for Migration Impact Analysis)`}</title>
                    </g>
                  );
                })}
              </g>
            </svg>
          </div>
        )}

        {impact && impact.target && (
          <div className="eng-infra-card" style={{ marginTop: 14, marginBottom: 0 }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <strong>Migration Impact / Blast Radius for {impact.target.type.toUpperCase()}: {impact.target.label}</strong>
              <button type="button" className="button" onClick={() => setSelectedNodeId('')}>Clear Selection</button>
            </div>
            <p style={{ fontSize: 13, margin: '6px 0 0' }}>
              Total Upstream Dependent Nodes: <strong>{impact.impacted_count}</strong> ({impact.confirmed_impacted_count} confirmed, {impact.inferred_impacted_count} inferred) — Breakdown:{' '}
              {Object.entries(impact.by_type || {}).map(([k, v]) => `${v} ${k}(s)`).join(', ') || 'None'}
            </p>
          </div>
        )}
      </section>
    </div>
  );
}

// ============================================================================
// SECTION 15: CycloneDX 1.7 CBOM Lifecycle, Validation, Consolidation & Diff
// ============================================================================
export function CbomLifecycleView({ enterpriseData }) {
  const [level, setLevel] = useState('organization');
  const [scopeRef, setScopeRef] = useState('');
  const [specVer, setSpecVer] = useState('1.7');
  const [consolidated, setConsolidated] = useState(null);
  const [snapshots, setSnapshots] = useState([]);
  const [ingestOpen, setIngestOpen] = useState(false);
  const [ingestJson, setIngestJson] = useState('');
  const [ingestLabel, setIngestLabel] = useState('');
  const [ingestResult, setIngestResult] = useState(null);
  const [ingestError, setIngestError] = useState('');
  const [diffLeft, setDiffLeft] = useState('');
  const [diffRight, setDiffRight] = useState('');
  const [diffOut, setDiffOut] = useState(null);

  const loadCbomData = async () => {
    try {
      const [cons, snaps] = await Promise.all([
        apiFetch(`/api/cbom/consolidate?level=${level}&ref=${encodeURIComponent(scopeRef)}&version=${specVer}`),
        apiFetch('/api/cbom/snapshots'),
      ]);
      setConsolidated(cons);
      setSnapshots(snaps);
    } catch {
      // ignore
    }
  };

  useEffect(() => {
    loadCbomData();
  }, [level, scopeRef, specVer, enterpriseData]);

  const handleIngest = async (e) => {
    e.preventDefault();
    setIngestError('');
    setIngestResult(null);
    try {
      const parsed = JSON.parse(ingestJson);
      const res = await apiFetch('/api/cbom/ingest', {
        method: 'POST',
        body: JSON.stringify({
          cbom: parsed,
          scope_level: level,
          scope_ref: scopeRef || 'imported',
          label: ingestLabel.trim() || 'Imported CycloneDX CBOM',
        }),
      });
      setIngestResult(res);
      await loadCbomData();
    } catch (err) {
      setIngestError(err.message);
    }
  };

  const handleCompareSnapshots = async () => {
    if (!diffLeft || !diffRight) return;
    const res = await apiFetch(`/api/cbom/compare?left=${encodeURIComponent(diffLeft)}&right=${encodeURIComponent(diffRight)}`);
    setDiffOut(res);
  };

  const downloadConsolidatedJson = () => {
    if (!consolidated?.cbom) return;
    const blob = new Blob([JSON.stringify(consolidated.cbom, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `zeno-cbom-${specVer}-${level}.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  const components = consolidated?.cbom?.components || [];
  const val = consolidated?.validation || {};

  return (
    <div className="ent-page">
      <div className="ent-page-head">
        <div>
          <h1>CycloneDX 1.7 CBOM Lifecycle, Schema Validation & Consolidation</h1>
          <p>
            Official CycloneDX 1.7 / 1.6 ingestion & export, reference/dependency integrity verification, document-local <code>bom-ref</code> reconciliation, multi-level consolidation, and snapshot comparison. Schema validity is strictly separated from completeness.
          </p>
        </div>
        <div style={{ display: 'flex', gap: 8 }}>
          <button type="button" className="ent-btn-secondary" onClick={() => setIngestOpen((v) => !v)}>
            {ingestOpen ? 'Close Import' : '↑ Ingest CycloneDX CBOM'}
          </button>
          <button type="button" className="ent-btn-primary" onClick={downloadConsolidatedJson}>
            ↓ Export CycloneDX {specVer} JSON
          </button>
        </div>
      </div>

      {ingestOpen && (
        <form onSubmit={handleIngest} className="ent-table-card">
          <h3>Ingest & Reconcile External CycloneDX 1.7 / 1.6 CBOM</h3>
          <p className="ent-table-subtitle" style={{ marginBottom: 10 }}>
            Validates against official CycloneDX 1.7 JSON schema + semantic reference checks, reconciles document-local <code>bom-ref</code>s into canonical deduplicated Zeno IDs, and preserves endpoint occurrences.
          </p>
          <div className="ent-field" style={{ maxWidth: 420, marginBottom: 10 }}>
            <label>Snapshot Label</label>
            <input value={ingestLabel} onChange={(e) => setIngestLabel(e.target.value)} placeholder="e.g. Payment Gateway Container CBOM v1.7" />
          </div>
          <div className="ent-field">
            <label>Paste CycloneDX JSON Document</label>
            <textarea rows={6} value={ingestJson} onChange={(e) => setIngestJson(e.target.value)} placeholder='{"bomFormat":"CycloneDX","specVersion":"1.7","version":1,"components":[...]}' />
          </div>
          <button type="submit" className="ent-btn-primary" style={{ marginTop: 10 }}>Validate, Reconcile & Store Snapshot</button>
          {ingestError && <div className="ent-state-box ent-state-error" style={{ marginTop: 10 }}>{ingestError}</div>}
          {ingestResult && (
            <div style={{ marginTop: 12, fontSize: 13 }}>
              <SemanticBadge status={ingestResult.reconciled_validation.schema_valid ? 'valid' : 'critical'}>
                Schema Valid: {String(ingestResult.reconciled_validation.schema_valid)}
              </SemanticBadge>{' '}
              <SemanticBadge status={ingestResult.reconciled_validation.semantic_valid ? 'valid' : 'warning'}>
                Semantic Integrity: {String(ingestResult.reconciled_validation.semantic_valid)}
              </SemanticBadge>{' '}
              <SemanticBadge status="info">Completeness: {ingestResult.reconciled_validation.completeness_pct}%</SemanticBadge> — Reconciled {ingestResult.reconciled_ref_count} refs into {ingestResult.deduplicated_component_count} canonical components.
            </div>
          )}
        </form>
      )}

      <div className="ent-table-card">
        <div style={{ display: 'flex', gap: 10, alignItems: 'center', flexWrap: 'wrap', marginBottom: 12 }}>
          <select className="ent-filter-select" value={level} onChange={(e) => setLevel(e.target.value)}>
            <option value="organization">Consolidation: Organization</option>
            <option value="application">Consolidation: Application</option>
            <option value="environment">Consolidation: Environment</option>
          </select>
          {level !== 'organization' && (
            <input className="ent-search-input" placeholder={`Enter ${level} name...`} value={scopeRef} onChange={(e) => setScopeRef(e.target.value)} />
          )}
          <select className="ent-filter-select" value={specVer} onChange={(e) => setSpecVer(e.target.value)}>
            <option value="1.7">CycloneDX 1.7</option>
            <option value="1.6">CycloneDX 1.6</option>
          </select>

          <SemanticBadge status={val.schema_valid ? 'valid' : 'critical'}>
            Official Schema Valid: {val.schema_valid ? 'Yes' : 'No'}
          </SemanticBadge>
          <SemanticBadge status={val.semantic_valid ? 'valid' : 'warning'}>
            Ref/Dependency Integrity: {val.semantic_valid ? 'Verified' : 'Issues'}
          </SemanticBadge>
          <SemanticBadge status={val.completeness_pct >= 80 ? 'info' : 'warning'}>
            Evidence Completeness: {val.completeness_pct ?? 0}% (Separate from Schema Validity)
          </SemanticBadge>
        </div>

        {(val.completeness_notes || []).length > 0 && (
          <div style={{ fontSize: 12, color: 'var(--text-muted)', marginBottom: 8 }}>
            Completeness Notes: {(val.completeness_notes || []).join(' • ')}
          </div>
        )}
      </div>

      <EnterpriseDataTable
        tableId="cbom-components-table"
        title={`Consolidated CycloneDX ${specVer} Cryptographic Components (${components.length})`}
        subtitle="Includes deduplicated Algorithms, Protocols (with cipherSuites), Certificates, and Related Cryptographic Material."
        rows={components.map((c) => ({
          id: c['bom-ref'],
          bom_ref: c['bom-ref'],
          name: c.name,
          asset_type: c.cryptoProperties?.assetType || c.type,
          primitive_or_format:
            c.cryptoProperties?.algorithmProperties?.primitive ||
            c.cryptoProperties?.protocolProperties?.version ||
            c.cryptoProperties?.certificateProperties?.certificateFormat ||
            c.cryptoProperties?.relatedCryptoMaterialProperties?.type ||
            '—',
          occurrences: (c.evidence?.occurrences || []).map((o) => o.location).join(', ') || '—',
        }))}
        columns={[
          { key: 'bom_ref', label: 'Canonical bom-ref', render: (r) => <code>{r.bom_ref}</code> },
          { key: 'name', label: 'Component Name', render: (r) => <strong>{r.name}</strong> },
          { key: 'asset_type', label: 'CycloneDX cryptoProperties.assetType', render: (r) => <SemanticBadge status="info">{r.asset_type}</SemanticBadge> },
          { key: 'primitive_or_format', label: 'Primitive / Version / Format' },
          { key: 'occurrences', label: 'Observed Service Endpoints' },
        ]}
        filters={[{ key: 'asset_type', label: 'Asset Type' }]}
        exportFilename="zeno-cbom-components.csv"
      />

      <div className="ent-table-card">
        <h3>Historical CBOM Snapshots & Diff Comparison ({snapshots.length})</h3>
        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginTop: 8, marginBottom: 12 }}>
          <select className="ent-filter-select" value={diffLeft} onChange={(e) => setDiffLeft(e.target.value)}>
            <option value="">Baseline Snapshot…</option>
            {snapshots.map((s) => <option key={s.id} value={s.id}>{s.label} ({s.component_count} comps)</option>)}
          </select>
          <select className="ent-filter-select" value={diffRight} onChange={(e) => setDiffRight(e.target.value)}>
            <option value="">Target Snapshot…</option>
            {snapshots.map((s) => <option key={s.id} value={s.id}>{s.label} ({s.component_count} comps)</option>)}
          </select>
          <button type="button" className="ent-btn-secondary" disabled={!diffLeft || !diffRight} onClick={handleCompareSnapshots}>
            Compare Snapshots
          </button>
        </div>
        {diffOut && (
          <div style={{ fontSize: 13 }}>
            Added: <strong>{diffOut.diff.added_count}</strong> • Removed: <strong>{diffOut.diff.removed_count}</strong> • Unchanged: <strong>{diffOut.diff.unchanged_count}</strong>
          </div>
        )}
      </div>
    </div>
  );
}
