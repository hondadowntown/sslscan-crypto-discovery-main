import React, { useEffect, useState } from 'react';
import { apiFetch } from '../api.js';
import EnterpriseDataTable, { SemanticBadge } from '../components/EnterpriseDataTable.jsx';

const ASSET_360_TABS = [
  ['evidence', '1. Evidence'],
  ['interfaces', '2. Interfaces'],
  ['applications', '3. App Associations'],
  ['services', '4. Services'],
  ['crypto', '5. Crypto'],
  ['certificates', '6. Certificates'],
  ['pqc', '7. PQC'],
  ['dependencies', '8. Dependencies'],
  ['coverage', '9. Coverage'],
  ['warnings', '10. Warnings'],
  ['history', '11. History'],
];

function Asset360Drawer({ assetId, onClose, onVerifySaved }) {
  const [detail, setDetail] = useState(null);
  const [activeTab, setActiveTab] = useState('evidence');
  const [loading, setLoading] = useState(true);
  const [verifyOpen, setVerifyOpen] = useState(false);
  const [form, setForm] = useState({});
  const [saving, setSaving] = useState(false);

  const load360 = async () => {
    setLoading(true);
    try {
      const d = await apiFetch(`/api/enterprise/assets/${encodeURIComponent(assetId)}/360`);
      setDetail(d);
      setForm({
        display_name: d.asset.display_name || '',
        asset_type: d.asset.asset_type || 'Server',
        manufacturer: d.asset.manufacturer === 'Unverified' ? '' : d.asset.manufacturer,
        product_model: d.asset.product_model === 'Unverified' ? '' : d.asset.product_model,
        os_firmware: d.asset.os_firmware === 'Unverified' ? '' : d.asset.os_firmware,
        confidentiality_lifetime: d.asset.confidentiality_lifetime_raw || 'Unknown',
        app_names_csv: (d.asset.application_associations || []).map((a) => a.app_name).join(', ') || d.asset.application || '',
      });
    } catch {
      setDetail(null);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (assetId) load360();
  }, [assetId]);

  const handleSaveVerification = async (e) => {
    e.preventDefault();
    setSaving(true);
    try {
      const appNames = form.app_names_csv.split(',').map((s) => s.trim()).filter(Boolean);
      await apiFetch(`/api/enterprise/assets/${encodeURIComponent(assetId)}/verify`, {
        method: 'POST',
        body: JSON.stringify({
          display_name: form.display_name,
          asset_type: form.asset_type,
          manufacturer: form.manufacturer || 'Unverified',
          product_model: form.product_model || 'Unverified',
          os_firmware: form.os_firmware || 'Unverified',
          confidentiality_lifetime: form.confidentiality_lifetime,
          application_associations: appNames.map((name) => ({
            app_name: name,
            env_name: detail?.asset?.environment || 'Production',
            relationship_type: appNames.length > 1 ? 'shared' : 'verified_owner',
          })),
        }),
      });
      setVerifyOpen(false);
      await load360();
      if (onVerifySaved) onVerifySaved();
    } finally {
      setSaving(false);
    }
  };

  if (!assetId) return null;

  return (
    <div className="ent-drawer-backdrop" onClick={onClose}>
      <div className="ent-drawer-panel" onClick={(e) => e.stopPropagation()} role="dialog" aria-label="Asset 360 Drill-Down">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: 14 }}>
          <div>
            <h2 style={{ margin: 0 }}>{detail?.asset?.display_name || assetId}</h2>
            <div style={{ fontSize: 12.5, color: 'var(--text-muted)', marginTop: 4 }}>
              Host: <code>{detail?.asset?.host}</code> • Confidence: <strong>{detail?.asset?.identification_confidence}</strong> • Exposure:{' '}
              <SemanticBadge status={detail?.asset?.quantum_exposure}>{detail?.asset?.quantum_exposure}</SemanticBadge>
            </div>
          </div>
          <div style={{ display: 'flex', gap: 8 }}>
            <button type="button" className="ent-btn-primary" onClick={() => setVerifyOpen((v) => !v)}>
              {verifyOpen ? 'Cancel Edit' : 'Verify Classification & Ownership'}
            </button>
            <button type="button" className="ent-btn-secondary" onClick={onClose}>
              Close ✕
            </button>
          </div>
        </div>

        {verifyOpen && (
          <form onSubmit={handleSaveVerification} className="ent-table-card" style={{ marginBottom: 16 }}>
            <h3>Manual Classification & Multi-Application Ownership Verification</h3>
            <p className="ent-table-subtitle" style={{ marginBottom: 12 }}>
              Manual overrides persist across future worker re-scans. Separate multiple application names with commas to mark a shared infrastructure asset.
            </p>
            <div className="ent-form-grid">
              <div className="ent-field"><label>Display Name</label><input value={form.display_name || ''} onChange={(e) => setForm({ ...form, display_name: e.target.value })} /></div>
              <div className="ent-field"><label>Asset Type</label><input value={form.asset_type || ''} onChange={(e) => setForm({ ...form, asset_type: e.target.value })} /></div>
              <div className="ent-field"><label>Manufacturer</label><input value={form.manufacturer || ''} onChange={(e) => setForm({ ...form, manufacturer: e.target.value })} placeholder="e.g. F5, Cisco, Palo Alto, Dell" /></div>
              <div className="ent-field"><label>Product / Model</label><input value={form.product_model || ''} onChange={(e) => setForm({ ...form, product_model: e.target.value })} placeholder="e.g. BIG-IP, nginx, OpenSSH" /></div>
              <div className="ent-field"><label>OS / Firmware</label><input value={form.os_firmware || ''} onChange={(e) => setForm({ ...form, os_firmware: e.target.value })} placeholder="e.g. Ubuntu 24.04 LTS / PAN-OS 11" /></div>
              <div className="ent-field"><label>Verified Serving Applications (comma-separated)</label><input value={form.app_names_csv || ''} onChange={(e) => setForm({ ...form, app_names_csv: e.target.value })} placeholder="e.g. Core Banking, Mobile API" /></div>
            </div>
            <div style={{ marginTop: 12 }}>
              <button type="submit" className="ent-btn-primary" disabled={saving}>
                {saving ? 'Saving Verification…' : 'Save Verified Classification'}
              </button>
            </div>
          </form>
        )}

        <div className="ent-pill-tabs">
          {ASSET_360_TABS.map(([k, lbl]) => (
            <button
              key={k}
              type="button"
              className={`ent-pill-tab ${activeTab === k ? 'ent-pill-tab-active' : ''}`}
              onClick={() => setActiveTab(k)}
            >
              {lbl}
            </button>
          ))}
        </div>

        {loading || !detail ? (
          <div className="ent-state-box">Loading Asset 360° telemetry...</div>
        ) : (
          <div className="ent-table-card">
            {activeTab === 'evidence' && (
              <div>
                <h3>Technical Identification & Crypto Evidence</h3>
                <p style={{ fontSize: 13 }}>
                  Latest Scan: <code>{detail.tabs.evidence.latest_scan_id || 'None'}</code> • Source: <strong>{detail.tabs.evidence.discovery_source}</strong> • Tool: <code>{detail.tabs.evidence.scanner_version}</code>
                </p>
                {detail.tabs.evidence.crypto_summary ? (
                  <div className="ent-form-grid" style={{ marginTop: 12, fontSize: 12.5 }}>
                    {Object.entries(detail.tabs.evidence.crypto_summary).map(([k, v]) => (
                      <div key={k} style={{ padding: '6px 8px', background: 'var(--bg-elevated)', borderRadius: 6 }}>
                        <strong>{k.replace(/_/g, ' ')}:</strong> {String(v)}
                      </div>
                    ))}
                  </div>
                ) : (
                  <p style={{ color: 'var(--text-muted)' }}>No TLS handshake summary recorded on this asset yet.</p>
                )}
              </div>
            )}

            {activeTab === 'interfaces' && (
              <div>
                <h3>Network Interfaces, Subnets & Open Ports</h3>
                {detail.tabs.interfaces.map((iface, i) => (
                  <div key={i} style={{ fontSize: 13, lineHeight: 1.7 }}>
                    <div><strong>Address:</strong> <code>{iface.address}</code> {iface.hostname ? `(${iface.hostname})` : ''}</div>
                    <div><strong>Subnet:</strong> {iface.subnet} • <strong>Hosting:</strong> {iface.hosting_model} ({iface.cloud_provider})</div>
                    <div><strong>Open TCP Ports:</strong> {(iface.open_ports || []).join(', ') || 'None'}</div>
                    <div><strong>Confirmed TLS Ports:</strong> {(iface.tls_ports || []).join(', ') || 'None'}</div>
                  </div>
                ))}
              </div>
            )}

            {activeTab === 'applications' && (
              <div>
                <h3>Application Associations & Ownership Status</h3>
                <p style={{ fontSize: 12.5, color: 'var(--text-muted)' }}>
                  Subnet discovery creates <code>candidate_subnet</code> links only and does not claim verified single-application ownership. Shared assets may serve multiple applications.
                </p>
                {(detail.tabs.applications || []).length === 0 ? (
                  <p>No application associations linked yet.</p>
                ) : (
                  detail.tabs.applications.map((a, idx) => (
                    <div key={idx} style={{ display: 'flex', justifyContent: 'space-between', padding: '8px 10px', borderBottom: '1px solid var(--border-subtle)', fontSize: 13 }}>
                      <span><strong>{a.app_name}</strong> ({a.env_name})</span>
                      <span>Source: {a.discovery_source}</span>
                      <SemanticBadge status={a.relationship_type}>{a.relationship_type}</SemanticBadge>
                    </div>
                  ))
                )}
              </div>
            )}

            {activeTab === 'services' && (
              <div>
                <h3>Separated Service Instances ({detail.tabs.services.length})</h3>
                {detail.tabs.services.map((s) => (
                  <div key={s.id} style={{ padding: '8px 0', borderBottom: '1px solid var(--border-subtle)', fontSize: 13 }}>
                    <strong><code>{s.endpoint}/{s.transport}</code></strong> — {s.detected_protocol}{' '}
                    <SemanticBadge status={s.crypto_status}>{s.crypto_status}</SemanticBadge>{' '}
                    {s.limitations && <div style={{ fontSize: 12, color: 'var(--text-muted)', marginTop: 3 }}>{s.limitations}</div>}
                  </div>
                ))}
              </div>
            )}

            {activeTab === 'crypto' && (
              <div>
                <h3>Observed Cryptographic Implementations ({detail.tabs.crypto.length})</h3>
                {detail.tabs.crypto.slice(0, 30).map((c) => (
                  <div key={c.implementation_id} style={{ padding: '6px 0', borderBottom: '1px solid var(--border-subtle)', fontSize: 12.5 }}>
                    <strong>{c.algorithm}</strong> ({c.parameter_set}) — {c.purpose} @ <code>{c.protocol_version}</code>{' '}
                    <SemanticBadge status={c.quantum_classification}>{c.quantum_classification}</SemanticBadge>
                  </div>
                ))}
              </div>
            )}

            {activeTab === 'certificates' && (
              <div>
                <h3>Presented X.509 Certificates ({detail.tabs.certificates.length})</h3>
                {detail.tabs.certificates.length === 0 ? <p>No X.509 certificates observed.</p> : detail.tabs.certificates.map((cert) => (
                  <div key={cert.id} style={{ padding: '8px 0', borderBottom: '1px solid var(--border-subtle)', fontSize: 12.5 }}>
                    <div><strong>{cert.subject}</strong> <SemanticBadge status={cert.validity_status}>{cert.validity_status}</SemanticBadge></div>
                    <div>Issuer: {cert.issuer} • Key: {cert.pk_algorithm}-{cert.pk_bits || '?'} • Sig: {cert.signature_algorithm}</div>
                    <div>{cert.fingerprint_verified ? <>Verified DER SHA-256: <code>{cert.der_sha256}</code></> : <>Provisional ID: <code>{cert.provisional_metadata_id}</code></>}</div>
                  </div>
                ))}
              </div>
            )}

            {activeTab === 'pqc' && (
              <div>
                <h3>Post-Quantum & Hybrid Evidence ({detail.tabs.pqc.length})</h3>
                {detail.tabs.pqc.length === 0 ? <p>No PQC or hybrid mechanisms observed on this asset.</p> : detail.tabs.pqc.map((p) => (
                  <div key={p.id} style={{ padding: '8px 0', borderBottom: '1px solid var(--border-subtle)', fontSize: 12.5 }}>
                    <strong>{p.algorithm}</strong> ({p.claim_type}) — <SemanticBadge status={p.verification_status}>{p.verification_status}</SemanticBadge>
                    <div style={{ color: 'var(--text-muted)' }}>{p.evidence}</div>
                  </div>
                ))}
              </div>
            )}

            {activeTab === 'dependencies' && (
              <div>
                <h3>Graph Dependency Edges ({detail.tabs.dependencies.length})</h3>
                {detail.tabs.dependencies.map((e) => (
                  <div key={e.id} style={{ padding: '5px 0', fontSize: 12.5 }}>
                    <code>{e.source}</code> → <strong>{e.relationship}</strong> → <code>{e.target}</code>{' '}
                    <SemanticBadge status={e.confidence_type === 'confirmed' ? 'verified_owner' : 'candidate_subnet'}>{e.confidence_type}</SemanticBadge>
                  </div>
                ))}
              </div>
            )}

            {activeTab === 'coverage' && (
              <div style={{ fontSize: 13 }}>
                <h3>Assessment Coverage Summary</h3>
                <p>Confirmed Crypto Services: <strong>{detail.tabs.coverage.confirmed_crypto_services}</strong> / {detail.tabs.coverage.total_services}</p>
                {(detail.tabs.coverage.unverified_or_unsupported_services || []).map((u) => (
                  <div key={u.id} style={{ padding: '5px 0' }}>
                    <code>{u.endpoint}</code>: <SemanticBadge status={u.crypto_status}>{u.crypto_status}</SemanticBadge> — {u.limitations}
                  </div>
                ))}
              </div>
            )}

            {activeTab === 'warnings' && (
              <div>
                <h3>Operational Warnings ({(detail.tabs.warnings || []).length})</h3>
                {(detail.tabs.warnings || []).length === 0 ? <p>Zero operational warnings recorded.</p> : detail.tabs.warnings.map((w, i) => (
                  <div key={i} style={{ padding: '6px 0', fontSize: 12.5 }}>
                    <SemanticBadge status="warning">{w.code}</SemanticBadge> {w.message}
                  </div>
                ))}
              </div>
            )}

            {activeTab === 'history' && (
              <div>
                <h3>Historical Scan Executions ({(detail.tabs.history || []).length})</h3>
                {(detail.tabs.history || []).map((h) => (
                  <div key={h.id} style={{ padding: '6px 0', borderBottom: '1px solid var(--border-subtle)', fontSize: 12.5 }}>
                    Scan <code>{h.id}</code> — <strong>{h.status}</strong> • Worker: {h.worker_id || '—'} • Completed: {h.completed_at ? new Date(h.completed_at).toLocaleString() : 'Pending'}
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}

export function InfrastructureInventoryView({ enterpriseData, loading, onRefresh, onNavigate }) {
  const [selectedAssetId, setSelectedAssetId] = useState(null);
  const assets = enterpriseData?.assets || [];

  const columns = [
    { key: 'display_name', label: 'Display Name', render: (r) => <strong>{r.display_name}</strong> },
    { key: 'host', label: 'IP / FQDN', render: (r) => <code>{r.host}</code> },
    { key: 'asset_type', label: 'Asset Type' },
    { key: 'manufacturer', label: 'Manufacturer', defaultHidden: true },
    { key: 'product_model', label: 'Product / Model', defaultHidden: true },
    { key: 'os_firmware', label: 'OS / Firmware', defaultHidden: true },
    {
      key: 'application',
      label: 'Application / Env',
      render: (r) => (
        <div>
          <div>{r.application} ({r.environment})</div>
          {r.is_shared_asset && <SemanticBadge status="shared">Shared Multi-App</SemanticBadge>}
          {!r.ownership_verified && r.application !== 'Unassigned' && <SemanticBadge status="candidate_subnet">Candidate (Subnet)</SemanticBadge>}
        </div>
      ),
    },
    { key: 'hosting_model', label: 'Hosting / Network', render: (r) => `${r.hosting_model} • ${r.subnet}` },
    { key: 'discovery_source', label: 'Discovery Source' },
    { key: 'reachability', label: 'Reachability', render: (r) => <SemanticBadge status={r.reachability === 'Reachable' ? 'info' : 'unknown'}>{r.reachability}</SemanticBadge> },
    { key: 'identification_confidence', label: 'ID Confidence', render: (r) => <SemanticBadge status={r.identification_confidence}>{r.identification_confidence}</SemanticBadge> },
    { key: 'assessment_status', label: 'Assessment Status', render: (r) => <SemanticBadge status={r.is_assessed ? 'info' : 'unknown'}>{r.assessment_status}</SemanticBadge> },
    { key: 'service_count', label: 'Services / Impls', render: (r) => `${r.service_count} svcs / ${r.implementation_count} impls` },
    { key: 'quantum_exposure', label: 'Quantum Exposure', render: (r) => <SemanticBadge status={r.quantum_exposure}>{r.quantum_exposure}</SemanticBadge> },
    {
      key: 'last_observed',
      label: 'Last Observed / Assessed',
      render: (r) => (r.last_observed ? new Date(r.last_observed).toLocaleString() : '—'),
    },
  ];

  return (
    <div className="ent-page">
      <div className="ent-page-head">
        <div>
          <h1>Enterprise Infrastructure Inventory</h1>
          <p>Click any asset row to open the 11-tab Asset 360° Drill-Down Drawer or manually verify inferred classifications and shared application associations.</p>
        </div>
        <button type="button" className="ent-btn-primary" onClick={() => onNavigate('create_assessment')}>
          + Discover Infrastructure
        </button>
      </div>

      <EnterpriseDataTable
        tableId="infra-inventory-15col"
        title="Discovered & Registered Infrastructure Assets"
        subtitle="Separates candidate subnet discoveries from verified application ownership and preserves manual classification verifications across re-scans."
        rows={assets}
        columns={columns}
        loading={loading}
        filters={[
          { key: 'asset_type', label: 'Type' },
          { key: 'application', label: 'Application' },
          { key: 'environment', label: 'Environment' },
          { key: 'quantum_exposure', label: 'Quantum Exposure' },
        ]}
        onRowClick={(row) => setSelectedAssetId(row.id)}
        exportFilename="zeno-infrastructure-inventory.csv"
      />

      {selectedAssetId && (
        <Asset360Drawer
          assetId={selectedAssetId}
          onClose={() => setSelectedAssetId(null)}
          onVerifySaved={onRefresh}
        />
      )}
    </div>
  );
}

export function ServicesProtocolsView({ enterpriseData, loading }) {
  const services = enterpriseData?.services || [];

  const columns = [
    { key: 'endpoint', label: 'Endpoint', render: (r) => <code>{r.endpoint}</code> },
    { key: 'port', label: 'Port' },
    { key: 'transport', label: 'Transport', render: (r) => String(r.transport || 'tcp').toUpperCase() },
    { key: 'detected_protocol', label: 'Detected Protocol' },
    { key: 'product_name', label: 'Product / Version', render: (r) => (r.product_name ? `${r.product_name}${r.product_version ? ` ${r.product_version}` : ''}` : 'Unverified') },
    { key: 'verification_status', label: 'Verification Basis', render: (r) => <SemanticBadge status={r.verification_status}>{r.verification_status}</SemanticBadge> },
    { key: 'crypto_status', label: 'Crypto Assessment State', render: (r) => <SemanticBadge status={r.crypto_status}>{r.crypto_status}</SemanticBadge> },
    { key: 'tls_ssh_versions', label: 'TLS / SSH Versions', render: (r) => (r.tls_ssh_versions || []).join(', ') || '—' },
    { key: 'algorithms', label: 'Observed Algorithms', render: (r) => (r.algorithms || []).slice(0, 5).join(', ') || '—' },
    { key: 'pqc_status', label: 'PQC Capability', render: (r) => <SemanticBadge status={r.pqc_status}>{r.pqc_status}</SemanticBadge> },
    { key: 'application_name', label: 'Application / Env', render: (r) => `${r.application_name || 'Unassigned'} (${r.environment || '—'})` },
    { key: 'limitations', label: 'Evidence & Limitations', render: (r) => <span style={{ fontSize: 12, color: 'var(--text-muted)' }}>{r.limitations || 'Full handshake telemetry collected.'}</span> },
  ];

  return (
    <div className="ent-page">
      <div className="ent-page-head">
        <div>
          <h1>First-Class Service Instances & Protocol Telemetry</h1>
          <p>Strictly separates service instances from host assets and distinguishes confirmed TLS, confirmed SSH, plaintext, unsupported wire protocols, failed handshakes, open ports, and unassessed targets.</p>
        </div>
      </div>

      <EnterpriseDataTable
        tableId="services-protocols-12col"
        title="Service Instances Catalog"
        subtitle="Non-TLS open ports (e.g. MySQL 3306, SMB 445, HTTP 80, SSH 22) are never mislabelled as TLS services."
        rows={services}
        columns={columns}
        loading={loading}
        filters={[
          { key: 'crypto_status', label: 'Crypto State' },
          { key: 'detected_protocol', label: 'Protocol' },
          { key: 'pqc_status', label: 'PQC State' },
        ]}
        exportFilename="zeno-service-instances.csv"
      />
    </div>
  );
}

export function ApplicationsCatalogView({ enterpriseData, onNavigate }) {
  const [apps, setApps] = useState([]);
  useEffect(() => {
    apiFetch('/api/enterprise/applications').then(setApps).catch(() => {});
  }, [enterpriseData]);

  const rows = apps.length > 0 ? apps : (enterpriseData?.readiness?.application_comparison || []).map((a) => ({
    id: a.application,
    name: a.application,
    criticality: a.criticality,
    confidentiality_lifetime: a.confidentiality_lifetime,
    deployment_model: 'Hybrid',
    providers: [],
    environments_list: [],
    linked_assets: Array(a.asset_count).fill({}),
  }));

  const cols = [
    { key: 'name', label: 'Application Name', render: (r) => <strong>{r.name}</strong> },
    { key: 'identifier', label: 'Identifier', render: (r) => r.identifier || '—' },
    { key: 'owners', label: 'Owners', render: (r) => r.owners || '—' },
    { key: 'criticality', label: 'Criticality', render: (r) => <SemanticBadge status={r.criticality}>{r.criticality || 'Unknown'}</SemanticBadge> },
    { key: 'data_classification', label: 'Classification', render: (r) => r.data_classification || 'Unknown' },
    { key: 'confidentiality_lifetime', label: 'Confidentiality Lifetime' },
    { key: 'deployment_model', label: 'Deployment Model' },
    { key: 'providers', label: 'Cloud Providers', render: (r) => (r.providers || []).join(', ') || 'On-premises / Default' },
    { key: 'linked_assets', label: 'Associated Assets', render: (r) => (r.linked_assets || []).length },
  ];

  return (
    <div className="ent-page">
      <div className="ent-page-head">
        <div>
          <h1>Applications Portfolio</h1>
          <p>Enterprise applications with multi-environment hosting, business criticality, and HNDL confidentiality lifetime parameters.</p>
        </div>
        <button type="button" className="ent-btn-primary" onClick={() => onNavigate('create_assessment')}>+ Register Application / Scope</button>
      </div>
      <EnterpriseDataTable tableId="apps-catalog" rows={rows} columns={cols} exportFilename="zeno-applications.csv" />
    </div>
  );
}

export function EnvironmentsCatalogView({ enterpriseData }) {
  const assets = enterpriseData?.assets || [];
  const envMap = new Map();
  for (const a of assets) {
    const key = `${a.application}|${a.environment}`;
    if (!envMap.has(key)) {
      envMap.set(key, { id: key, application: a.application, environment: a.environment, hosting_model: a.hosting_model, provider: a.cloud_provider, asset_count: 0, assessed_count: 0 });
    }
    const e = envMap.get(key);
    e.asset_count += 1;
    if (a.is_assessed) e.assessed_count += 1;
  }
  const cols = [
    { key: 'environment', label: 'Environment', render: (r) => <strong>{r.environment}</strong> },
    { key: 'application', label: 'Application' },
    { key: 'hosting_model', label: 'Deployment Topology' },
    { key: 'provider', label: 'Cloud / Hosting Provider' },
    { key: 'asset_count', label: 'Discovered Assets' },
    { key: 'assessed_count', label: 'Assessed Assets' },
  ];
  return (
    <div className="ent-page">
      <div className="ent-page-head"><div><h1>Application Environments</h1><p>Production, DR, UAT, Staging, Development, Shared, and Custom environments across applications.</p></div></div>
      <EnterpriseDataTable tableId="envs-catalog" rows={Array.from(envMap.values())} columns={cols} exportFilename="zeno-environments.csv" />
    </div>
  );
}

export function CloudResourcesView({ enterpriseData }) {
  const rows = (enterpriseData?.assets || []).filter((a) => a.hosting_model !== 'On-premises' || (a.cloud_provider && a.cloud_provider !== 'On-premises'));
  const cols = [
    { key: 'display_name', label: 'Resource / Endpoint' },
    { key: 'host', label: 'Address', render: (r) => <code>{r.host}</code> },
    { key: 'hosting_model', label: 'Hosting Model' },
    { key: 'cloud_provider', label: 'Cloud Provider' },
    { key: 'application', label: 'Application' },
    { key: 'environment', label: 'Environment' },
    { key: 'quantum_exposure', label: 'Quantum Exposure', render: (r) => <SemanticBadge status={r.quantum_exposure}>{r.quantum_exposure}</SemanticBadge> },
  ];
  return (
    <div className="ent-page">
      <div className="ent-page-head"><div><h1>Cloud & Hybrid Resources</h1><p>Resources across AWS, Azure, GCP, OCI, Alibaba, Local KSA, Private, and Custom Cloud providers.</p></div></div>
      <EnterpriseDataTable tableId="cloud-resources" rows={rows} columns={cols} emptyTitle="No cloud-tagged assets yet" emptyDescription="Select Cloud, Multi-Cloud, or Hybrid in Step 2 of Create Assessment to catalog cloud resources." exportFilename="zeno-cloud-resources.csv" />
    </div>
  );
}

export function SoftwareInventoryView({ enterpriseData }) {
  const services = (enterpriseData?.services || []).filter((s) => s.product_name);
  const nodes = (enterpriseData?.dependency_graph?.nodes || []).filter((n) => n.type === 'library' || n.type === 'software');
  const rows = services.length > 0
    ? services.map((s) => ({ id: s.id, name: s.product_name, version: s.product_version || 'Unspecified', source: 'Service Banner', endpoint: s.endpoint, pqc_status: s.pqc_status }))
    : nodes.map((n) => ({ id: n.id, name: n.label, version: 'Observed', source: 'CBOM / Graph', endpoint: 'Host/Container', pqc_status: 'unknown' }));
  const cols = [
    { key: 'name', label: 'Software / Cryptographic Library', render: (r) => <strong>{r.name}</strong> },
    { key: 'version', label: 'Version' },
    { key: 'endpoint', label: 'Observed On' },
    { key: 'source', label: 'Evidence Source' },
    { key: 'pqc_status', label: 'PQC Capability', render: (r) => <SemanticBadge status={r.pqc_status}>{r.pqc_status}</SemanticBadge> },
  ];
  return (
    <div className="ent-page">
      <div className="ent-page-head"><div><h1>Software & Cryptographic Library Inventory</h1><p>Server software products and CBOM-Lens cryptographic libraries observed across endpoints.</p></div></div>
      <EnterpriseDataTable tableId="software-inv" rows={rows} columns={cols} emptyTitle="No software versions fingerprinted yet" emptyDescription="Software banners (e.g. OpenSSH, nginx) and CBOM-Lens libraries populate here automatically." exportFilename="zeno-software-inventory.csv" />
    </div>
  );
}

export function ScanComparisonView({ scans = [] }) {
  const completed = scans.filter((s) => s.status === 'Completed' || s.status === 'Completed with Warnings');
  const [leftId, setLeftId] = useState(completed[1]?.id || completed[0]?.id || '');
  const [rightId, setRightId] = useState(completed[0]?.id || '');
  const [diffResult, setDiffResult] = useState(null);
  const [err, setErr] = useState('');

  const runCompare = async () => {
    if (!leftId || !rightId) return;
    setErr('');
    try {
      const res = await apiFetch(`/api/scans/compare/${encodeURIComponent(leftId)}/${encodeURIComponent(rightId)}`);
      setDiffResult(res);
    } catch (e) {
      setErr(e.message);
    }
  };

  return (
    <div className="ent-page">
      <div className="ent-page-head">
        <div>
          <h1>Scan & Cryptographic Drift Comparison</h1>
          <p>Compare two historical scan executions via canonical CycloneDX 1.7 component deduplication to identify newly introduced or remediated cryptographic primitives.</p>
        </div>
      </div>

      <div className="ent-table-card">
        <div style={{ display: 'flex', gap: 10, alignItems: 'flex-end', flexWrap: 'wrap' }}>
          <div className="ent-field" style={{ minWidth: 280 }}>
            <label>Baseline Scan (Left)</label>
            <select value={leftId} onChange={(e) => setLeftId(e.target.value)}>
              <option value="">Select baseline scan…</option>
              {completed.map((s) => (
                <option key={s.id} value={s.id}>{s.id} — {s.host}:{s.port} ({new Date(s.created_at).toLocaleString()})</option>
              ))}
            </select>
          </div>
          <div className="ent-field" style={{ minWidth: 280 }}>
            <label>Target Scan (Right)</label>
            <select value={rightId} onChange={(e) => setRightId(e.target.value)}>
              <option value="">Select target scan…</option>
              {completed.map((s) => (
                <option key={s.id} value={s.id}>{s.id} — {s.host}:{s.port} ({new Date(s.created_at).toLocaleString()})</option>
              ))}
            </select>
          </div>
          <button type="button" className="ent-btn-primary" disabled={!leftId || !rightId} onClick={runCompare}>
            Compare Scans
          </button>
        </div>

        {err && <div className="ent-state-box ent-state-error" style={{ marginTop: 12 }}>{err}</div>}

        {diffResult && (
          <div style={{ marginTop: 16 }}>
            <div className="ent-kpi-grid">
              <div className="ent-kpi-card"><div className="ent-kpi-label">Added Components</div><div className="ent-kpi-val">{diffResult.diff.added_count}</div></div>
              <div className="ent-kpi-card"><div className="ent-kpi-label">Removed Components</div><div className="ent-kpi-val">{diffResult.diff.removed_count}</div></div>
              <div className="ent-kpi-card"><div className="ent-kpi-label">Unchanged Components</div><div className="ent-kpi-val">{diffResult.diff.unchanged_count}</div></div>
            </div>
            {diffResult.diff.added.map((c) => (
              <div key={c.ref} style={{ padding: '5px 0', fontSize: 13 }}><SemanticBadge status="warning">+ Added</SemanticBadge> <strong>{c.name}</strong> (<code>{c.ref}</code>)</div>
            ))}
            {diffResult.diff.removed.map((c) => (
              <div key={c.ref} style={{ padding: '5px 0', fontSize: 13 }}><SemanticBadge status="info">− Removed</SemanticBadge> <strong>{c.name}</strong> (<code>{c.ref}</code>)</div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
