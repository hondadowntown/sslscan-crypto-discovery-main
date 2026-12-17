import React, { useMemo } from 'react';
import {
  ASSET_TYPES,
  CLOUD_HOSTING_PLATFORMS,
  createEmptyScope,
  defaultScopesForModel,
  DEPLOYMENT_MODELS,
  DISCOVERY_METHODS,
  EMPTY_INFRA_ASSET,
  ENVIRONMENTS,
  hostingOptionsForModel,
} from '../utils/uiHelpers.js';

const DEPLOYMENT_META = {
  'On-premises': {
    desc: 'Private data centers & local networks',
    icon: (
      <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
        <rect x="2" y="3" width="20" height="7" rx="2" />
        <rect x="2" y="14" width="20" height="7" rx="2" />
        <line x1="6" y1="6.5" x2="6.01" y2="6.5" />
        <line x1="6" y1="17.5" x2="6.01" y2="17.5" />
      </svg>
    ),
  },
  Cloud: {
    desc: 'AWS, Azure, GCP & managed cloud',
    icon: (
      <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
        <path d="M17.5 19H9a7 7 0 1 1 6.71-9h1.79a4.5 4.5 0 1 1 0 9Z" />
      </svg>
    ),
  },
  Hybrid: {
    desc: 'Spanning cloud & on-prem zones',
    icon: (
      <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
        <circle cx="6" cy="6" r="3" />
        <circle cx="18" cy="6" r="3" />
        <circle cx="12" cy="18" r="3" />
        <path d="M8.5 7.5 11 15" />
        <path d="M15.5 7.5 13 15" />
        <path d="M9 6h6" />
      </svg>
    ),
  },
};

const DISCOVERY_ENGINES = [
  { id: 'tls_handshake', label: '01/02 — Infrastructure & Network TLS/SSL/SSH Discovery', requiresAuth: false },
  { id: 'x509_certificates', label: '02 — X.509 Certificate, Chain & DER/SPKI Fingerprint Extraction', requiresAuth: false },
  { id: 'pqc_groups', label: '03 — Post-Quantum & Hybrid KEM Named-Group Probing (ML-KEM / Kyber)', requiresAuth: false },
  { id: 'service_banners', label: '01 — Non-Intrusive Service & Protocol Identification', requiresAuth: false },
  { id: 'authenticated', label: '04 — Authenticated Discovery Engine (Host, DB, Network, Storage, Backup, K8s)', requiresAuth: true },
  { id: 'cloud', label: '05 — Cloud Cryptographic Discovery Engine (AWS, Azure, GCP, OCI, Alibaba, Local KSA, Private, Custom)', requiresAuth: true },
  { id: 'software', label: '06 — Software Cryptographic Discovery Engine (Source, Libraries, Packages, Containers, CBOM-Lens)', requiresAuth: true },
  { id: 'key_management', label: '07 — Key Management Discovery Engine (PKI, CA, KMS, HSM Metadata)', requiresAuth: true },
];

const AUTH_DOMAINS = [
  { id: 'linux', label: 'Linux Host (RO)' },
  { id: 'windows', label: 'Windows Host (RO)' },
  { id: 'databases', label: 'Databases (TDE)' },
  { id: 'network_devices', label: 'Network Devices' },
  { id: 'storage', label: 'Storage / SAN / NAS' },
  { id: 'backups', label: 'Backup Systems' },
  { id: 'virtualization', label: 'Virtualization' },
  { id: 'kubernetes', label: 'Kubernetes' },
];

const SOFTWARE_ARTIFACT_TYPES = [
  { id: 'source', label: 'Source Code / Repo Directory' },
  { id: 'dependency', label: 'Dependency Manifests (package.json, requirements.txt)' },
  { id: 'library', label: 'Cryptographic Libraries (OpenSSL, BouncyCastle, etc.)' },
  { id: 'configuration', label: 'TLS / App Configuration Files' },
  { id: 'certificate_file', label: 'Public Certificate Files (.pem / .crt)' },
  { id: 'container_image', label: 'Container Image / Runtime' },
  { id: 'sbom', label: 'SBOM (CycloneDX / SPDX)' },
  { id: 'cbom', label: 'Existing CBOM JSON' },
];

const KMS_PROVIDERS = [
  'Enterprise PKI / X.509 CA Hierarchy',
  'ADCS (Microsoft CA)',
  'EJBCA',
  'AWS KMS',
  'Azure Key Vault',
  'GCP Cloud KMS',
  'HashiCorp Vault',
  'Thales Luna HSM',
  'PKCS#11 / Local HSM',
  'Custom KMS / HSM',
];

function countCidrs(raw) {
  return String(raw || '')
    .split(/[\n,]+/)
    .map((t) => t.trim())
    .filter(Boolean).length;
}

export default function NewScanPage({
  scopeForm,
  setScopeForm,
  scopes,
  setScopes,
  savedScopes = [],
  editingScopeId = '',
  onEditScope,
  onCancelEdit,
  onDeleteScope,
  handleStartScan,
}) {
  const hostingOptions = hostingOptionsForModel(scopeForm.deployment_model);
  const selectedEngines = Array.isArray(scopeForm.discovery_engines)
    ? scopeForm.discovery_engines
    : ['tls_handshake', 'x509_certificates', 'pqc_groups', 'service_banners'];
  const engineConfigs = scopeForm.engine_configs || {};
  const authCfg = engineConfigs.authenticated || { separately_authorized: false, domains: ['linux'], username: '', credential_ref: '', target_override: '' };
  const cloudCfg = engineConfigs.cloud || { separately_authorized: false, provider_id: 'aws', account_id: '', regions_text: '', credential_ref: '' };
  const swCfg = engineConfigs.software || { separately_authorized: false, artifact_type: 'source', paths_text: '' };
  const kmsCfg = engineConfigs.key_management || { separately_authorized: false, provider: 'Enterprise PKI / X.509 CA Hierarchy', endpoint: '', credential_ref: '' };

  const updateEngineCfg = (key, patch) => {
    setScopeForm({
      ...scopeForm,
      engine_configs: {
        ...engineConfigs,
        [key]: { ...(engineConfigs[key] || {}), ...patch },
      },
    });
  };

  const toggleEngine = (engId) => {
    const nextOn = !selectedEngines.includes(engId);
    const nextEngines = nextOn
      ? [...selectedEngines, engId]
      : selectedEngines.filter((x) => x !== engId);
    const nextConfigs = { ...engineConfigs };
    if (nextOn && ['authenticated', 'cloud', 'software', 'key_management'].includes(engId)) {
      nextConfigs[engId] = { ...(nextConfigs[engId] || {}), separately_authorized: true };
    }
    setScopeForm({
      ...scopeForm,
      discovery_engines: nextEngines,
      engine_configs: nextConfigs,
    });
  };

  const handleModelChange = (model) => {
    setScopeForm({ ...scopeForm, deployment_model: model });
    setScopes(defaultScopesForModel(model));
  };

  const updateScope = (scopeIdx, patch) => {
    setScopes(scopes.map((s, i) => (i === scopeIdx ? { ...s, ...patch } : s)));
  };

  const addScope = () => {
    const defaultPlatform =
      scopeForm.deployment_model === 'Cloud'
        ? CLOUD_HOSTING_PLATFORMS[0]
        : scopeForm.deployment_model === 'On-premises'
          ? 'On-premises'
          : CLOUD_HOSTING_PLATFORMS[0];
    setScopes([...scopes, createEmptyScope(defaultPlatform)]);
  };

  const removeScope = (scopeIdx) => {
    if (scopes.length <= 1) return;
    setScopes(scopes.filter((_, i) => i !== scopeIdx));
  };

  const updateAsset = (scopeIdx, assetIdx, patch) => {
    setScopes(
      scopes.map((s, i) =>
        i === scopeIdx
          ? { ...s, assets: s.assets.map((a, j) => (j === assetIdx ? { ...a, ...patch } : a)) }
          : s
      )
    );
  };

  const addAsset = (scopeIdx) => {
    setScopes(
      scopes.map((s, i) =>
        i === scopeIdx ? { ...s, assets: [...s.assets, { ...EMPTY_INFRA_ASSET }] } : s
      )
    );
  };

  const removeAsset = (scopeIdx, assetIdx) => {
    setScopes(
      scopes.map((s, i) =>
        i === scopeIdx && s.assets.length > 1
          ? { ...s, assets: s.assets.filter((_, j) => j !== assetIdx) }
          : s
      )
    );
  };

  const liveStats = useMemo(() => {
    let subnets = 0;
    let assets = 0;
    const perScope = scopes.map((sc, idx) => {
      const useSub = sc.discovery_method === 'subnet' || sc.discovery_method === 'both';
      const useInd = sc.discovery_method === 'individual' || sc.discovery_method === 'both';
      const subN = useSub ? countCidrs(sc.subnet_cidr) : 0;
      const indN = useInd ? sc.assets.filter((a) => (a.ip_address || a.asset_name || '').trim()).length : 0;
      subnets += subN;
      assets += indN;
      return {
        index: idx + 1,
        platform: hostingOptions.includes(sc.hosting_platform) ? sc.hosting_platform : hostingOptions[0],
        location: sc.location?.trim() || 'Unspecified zone',
        method: sc.discovery_method,
        subN,
        indN,
      };
    });
    return {
      scopeCount: scopes.length,
      subnets,
      assets,
      totalTargets: subnets + assets,
      perScope,
      hasAppName: Boolean(scopeForm.application_name?.trim()),
    };
  }, [scopes, scopeForm.application_name, hostingOptions]);

  return (
    <div className="eng-shell">
      {/* Executive Hero Banner */}
      <section className="eng-hero">
        <div className="eng-hero-grid" aria-hidden="true" />
        <div className="eng-hero-top">
          <div className="eng-hero-copy">
            <span className="eng-kicker">
              <span className="eng-kicker-dot" />
              STAGE 01 · DEFINE ENGAGEMENT &amp; SCOPE
            </span>
            <h2>Cryptographic Asset Discovery</h2>

          </div>
          <div className="eng-step-ribbon" aria-label="Engagement workflow">
            <div className="eng-step-item active">
              <span className="eng-step-num">01</span>
              <div>
                <strong>Engagement &amp; Scope</strong>
                <small>Targets &amp; zones</small>
              </div>
            </div>
            <span className="eng-step-arrow" aria-hidden="true">&rarr;</span>
            <div className="eng-step-item">
              <span className="eng-step-num">02</span>
              <div>
                <strong>Business Priorities</strong>
                <small>Risk &amp; sign-off</small>
              </div>
            </div>
            <span className="eng-step-arrow" aria-hidden="true">&rarr;</span>
            <div className="eng-step-item">
              <span className="eng-step-num">03</span>
              <div>
                <strong>Run Discovery</strong>
                <small>Execute &amp; CBOM</small>
              </div>
            </div>
          </div>
        </div>
      </section>

      <form onSubmit={handleStartScan} className="eng-layout">
        {/* Left Main Configuration Column */}
        <div className="eng-main">
          {/* Card 01: Application Information */}
          <section className="eng-panel">
            <div className="eng-panel-head">
              <div className="eng-panel-title">
                <span className="eng-badge-num">01</span>
                <div>
                  <h3>Application Information</h3>
                  <p>Identify the business system and deployment architecture under assessment.</p>
                </div>
              </div>
              <span className="eng-tag">Required</span>
            </div>

            <div className="eng-grid-2">
              <label className="eng-field">
                <span className="eng-label">Application / System Name <em>*</em></span>
                <input
                  type="text"
                  required
                  placeholder="e.g. Core Banking Payments Gateway"
                  value={scopeForm.application_name}
                  onChange={(e) => setScopeForm({ ...scopeForm, application_name: e.target.value })}
                />
              </label>

              <label className="eng-field">
                <span className="eng-label">Application Environment <em>*</em></span>
                <select
                  value={scopeForm.environment}
                  onChange={(e) => setScopeForm({ ...scopeForm, environment: e.target.value })}
                >
                  {ENVIRONMENTS.map((opt) => (
                    <option key={opt} value={opt}>{opt}</option>
                  ))}
                </select>
              </label>
            </div>

            <div className="eng-field" style={{ marginTop: 18 }}>
              <span className="eng-label">Infrastructure Deployment Model <em>*</em></span>
              <div className="eng-model-grid">
                {DEPLOYMENT_MODELS.map((model) => {
                  const meta = DEPLOYMENT_META[model] || { desc: '', icon: null };
                  const active = scopeForm.deployment_model === model;
                  return (
                    <button
                      key={model}
                      type="button"
                      className={`eng-model-tile ${active ? 'active' : ''}`}
                      onClick={() => handleModelChange(model)}
                      aria-pressed={active}
                    >
                      <span className="eng-model-icon">{meta.icon}</span>
                      <span className="eng-model-text">
                        <strong>{model}</strong>
                        <small>{meta.desc}</small>
                      </span>
                      <span className="eng-model-check" aria-hidden="true">
                        {active ? '✓' : ''}
                      </span>
                    </button>
                  );
                })}
              </div>
            </div>
          </section>

          {/* Card 02: Infrastructure & Scan Scope */}
          <section className="eng-panel">
            <div className="eng-panel-head">
              <div className="eng-panel-title">
                <span className="eng-badge-num">02</span>
                <div>
                  <h3>Infrastructure &amp; Scan Scope</h3>
                  <p>Configure one or more hosting zones, CIDR ranges, or explicit endpoints.</p>
                </div>
              </div>
              <span className="eng-count-pill">{scopes.length} Scope{scopes.length === 1 ? '' : 's'}</span>
            </div>

            <div className="eng-scopes-stack">
              {scopes.map((scope, scopeIdx) => {
                const cidrCount = countCidrs(scope.subnet_cidr);
                return (
                  <div className="eng-infra-card" key={scopeIdx}>
                    <div className="eng-infra-head">
                      <div className="eng-infra-title">
                        <span className="eng-infra-dot" />
                        <span>Infrastructure Scope {String(scopeIdx + 1).padStart(2, '0')}</span>
                      </div>
                      {scopes.length > 1 && (
                        <button
                          type="button"
                          className="eng-remove-btn"
                          onClick={() => removeScope(scopeIdx)}
                          title="Remove scope"
                        >
                          Remove Scope
                        </button>
                      )}
                    </div>

                    <div className="eng-grid-2">
                      <label className="eng-field">
                        <span className="eng-label">Hosting Platform <em>*</em></span>
                        <select
                          value={hostingOptions.includes(scope.hosting_platform) ? scope.hosting_platform : hostingOptions[0]}
                          onChange={(e) => updateScope(scopeIdx, { hosting_platform: e.target.value })}
                        >
                          {hostingOptions.map((opt) => (
                            <option key={opt} value={opt}>{opt}</option>
                          ))}
                        </select>
                      </label>

                      <label className="eng-field">
                        <span className="eng-label">Data Center / Region <span className="eng-opt">(optional)</span></span>
                        <input
                          type="text"
                          placeholder="e.g. Riyadh DC-1 · me-central-1"
                          value={scope.location}
                          onChange={(e) => updateScope(scopeIdx, { location: e.target.value })}
                        />
                      </label>
                    </div>

                    <div className="eng-field" style={{ marginTop: 16 }}>
                      <span className="eng-label">Asset Discovery Method <em>*</em></span>
                      <div className="eng-method-grid">
                        {DISCOVERY_METHODS.map((m) => {
                          const active = scope.discovery_method === m.id;
                          return (
                            <button
                              key={m.id}
                              type="button"
                              className={`eng-method-tile ${active ? 'active' : ''}`}
                              onClick={() => updateScope(scopeIdx, { discovery_method: m.id })}
                              aria-pressed={active}
                            >
                              <div className="eng-method-top">
                                <span className="eng-radio-ring">
                                  {active && <span className="eng-radio-dot" />}
                                </span>
                                <strong>{m.label}</strong>
                              </div>
                              <small>{m.hint}</small>
                            </button>
                          );
                        })}
                      </div>
                    </div>

                    {(scope.discovery_method === 'subnet' || scope.discovery_method === 'both') && (
                      <div className="eng-subbox">
                        <div className="eng-subbox-head">
                          <span>Target Subnets (IPv4 CIDR)</span>
                          <span className="eng-mini-pill">{cidrCount} range{cidrCount === 1 ? '' : 's'}</span>
                        </div>
                        <textarea
                          className="eng-code-textarea"
                          rows={4}
                          placeholder={'10.10.10.0/24\n10.10.20.0/24\n192.168.100.0/24'}
                          value={scope.subnet_cidr}
                          onChange={(e) => updateScope(scopeIdx, { subnet_cidr: e.target.value })}
                        />
                        <p className="eng-hint">
                          Enter one authorized IPv4 CIDR block per line. Live hosts and TLS ports are auto-discovered.
                        </p>
                      </div>
                    )}

                    {(scope.discovery_method === 'individual' || scope.discovery_method === 'both') && (
                      <div className="eng-subbox">
                        <div className="eng-subbox-head">
                          <span>Individual Infrastructure Assets</span>
                          <span className="eng-mini-pill">{scope.assets.length} entr{scope.assets.length === 1 ? 'y' : 'ies'}</span>
                        </div>

                        <div className="eng-asset-list">
                          {scope.assets.map((asset, assetIdx) => (
                            <div className="eng-asset-row" key={assetIdx}>
                              <div className="eng-asset-row-head">
                                <span className="eng-asset-index">Asset #{assetIdx + 1}</span>
                                {scope.assets.length > 1 && (
                                  <button
                                    type="button"
                                    className="eng-remove-link"
                                    onClick={() => removeAsset(scopeIdx, assetIdx)}
                                  >
                                    Remove
                                  </button>
                                )}
                              </div>
                              <div className="eng-asset-fields">
                                <label className="eng-field">
                                  <span className="eng-label">IP Address / FQDN <em>*</em></span>
                                  <input
                                    type="text"
                                    required
                                    placeholder="10.10.10.20 or erp.company.com"
                                    value={asset.ip_address}
                                    onChange={(e) => updateAsset(scopeIdx, assetIdx, { ip_address: e.target.value })}
                                  />
                                </label>
                                <label className="eng-field">
                                  <span className="eng-label">Asset Name <span className="eng-opt">(optional)</span></span>
                                  <input
                                    type="text"
                                    placeholder="ERP-DB-01"
                                    value={asset.asset_name}
                                    onChange={(e) => updateAsset(scopeIdx, assetIdx, { asset_name: e.target.value })}
                                  />
                                </label>
                                <label className="eng-field">
                                  <span className="eng-label">Asset Type <span className="eng-opt">(optional)</span></span>
                                  <select
                                    value={asset.asset_type}
                                    onChange={(e) => updateAsset(scopeIdx, assetIdx, { asset_type: e.target.value })}
                                  >
                                    {ASSET_TYPES.map((opt) => (
                                      <option key={opt} value={opt}>{opt}</option>
                                    ))}
                                  </select>
                                </label>
                              </div>
                            </div>
                          ))}
                        </div>

                        <button
                          type="button"
                          className="eng-dashed-btn"
                          onClick={() => addAsset(scopeIdx)}
                        >
                          + Add Individual Asset
                        </button>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>

            <button
              type="button"
              className="eng-dashed-btn eng-dashed-btn-lg"
              onClick={addScope}
            >
              + Add Another Infrastructure Scope
            </button>
          </section>

          {/* Card 03: Cryptographic Discovery Engines (01 -> 07) */}
          <section className="eng-panel">
            <div className="eng-panel-head">
              <div className="eng-panel-title">
                <span className="eng-badge-num">03</span>
                <div>
                  <h3>Cryptographic Discovery Engines (01 → 07)</h3>
                  <p>
                    Engines 01–03 run unauthenticated over the network. Engines 04–07 require separate authorization and read-only configuration below; credential references (<code>env:</code> / <code>file:</code>) are resolved locally on your Scanner Worker.
                  </p>
                </div>
              </div>
              <span className="eng-count-pill">{selectedEngines.length} Enabled</span>
            </div>

            <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
              {DISCOVERY_ENGINES.map((eng) => {
                const checked = selectedEngines.includes(eng.id);
                return (
                  <div
                    key={eng.id}
                    className="eng-infra-card"
                    style={{
                      padding: '12px 14px',
                      marginBottom: 0,
                      borderColor: checked && eng.requiresAuth ? 'var(--accent, #2563eb)' : undefined,
                    }}
                  >
                    <label style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10, cursor: 'pointer' }}>
                      <span style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={() => toggleEngine(eng.id)}
                        />
                        <strong style={{ fontSize: 13.5 }}>{eng.label}</strong>
                      </span>
                      <span className={eng.requiresAuth ? 'badge status-warn' : 'badge status-completed'}>
                        {eng.requiresAuth ? 'Requires Separate Auth' : 'Standard Network'}
                      </span>
                    </label>

                    {checked && eng.id === 'authenticated' && (
                      <div style={{ marginTop: 12, paddingTop: 12, borderTop: '1px solid rgba(148,163,184,0.22)' }}>
                        <label style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 10, fontSize: 13, cursor: 'pointer' }}>
                          <input
                            type="checkbox"
                            checked={Boolean(authCfg.separately_authorized)}
                            onChange={(e) => updateEngineCfg('authenticated', { separately_authorized: e.target.checked })}
                          />
                          <strong>Explicitly authorize read-only Engine 04 collection</strong>
                        </label>
                        <div style={{ marginBottom: 12 }}>
                          <span className="eng-label" style={{ display: 'block', marginBottom: 6 }}>Target Domains (Read-Only)</span>
                          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                            {AUTH_DOMAINS.map((d) => {
                              const active = (authCfg.domains || ['linux']).includes(d.id);
                              return (
                                <button
                                  key={d.id}
                                  type="button"
                                  className={`button ${active ? 'primary' : ''}`}
                                  style={{ padding: '4px 10px', fontSize: 12 }}
                                  onClick={() => {
                                    const cur = authCfg.domains || ['linux'];
                                    const next = active
                                      ? (cur.length > 1 ? cur.filter((x) => x !== d.id) : cur)
                                      : [...cur, d.id];
                                    updateEngineCfg('authenticated', { domains: next });
                                  }}
                                >
                                  {d.label}
                                </button>
                              );
                            })}
                          </div>
                        </div>
                        <div className="eng-grid-2">
                          <label className="eng-field">
                            <span className="eng-label">Read-Only Username / Role <span className="eng-opt">(optional)</span></span>
                            <input
                              type="text"
                              value={authCfg.username || ''}
                              onChange={(e) => updateEngineCfg('authenticated', { username: e.target.value })}
                              placeholder="e.g. zeno-audit-ro"
                            />
                          </label>
                          <label className="eng-field">
                            <span className="eng-label">Local Worker Credential Ref (env: or file:)</span>
                            <input
                              type="text"
                              value={authCfg.credential_ref || ''}
                              onChange={(e) => updateEngineCfg('authenticated', { credential_ref: e.target.value })}
                              placeholder="e.g. env:SSH_RO_KEY or file:/secrets/ro.key"
                            />
                          </label>
                          <label className="eng-field">
                            <span className="eng-label">Host / DB Target Override <span className="eng-opt">(optional)</span></span>
                            <input
                              type="text"
                              value={authCfg.target_override || ''}
                              onChange={(e) => updateEngineCfg('authenticated', { target_override: e.target.value })}
                              placeholder="Leave blank to use Infrastructure Scope targets"
                            />
                          </label>
                        </div>
                      </div>
                    )}

                    {checked && eng.id === 'cloud' && (
                      <div style={{ marginTop: 12, paddingTop: 12, borderTop: '1px solid rgba(148,163,184,0.22)' }}>
                        <label style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 10, fontSize: 13, cursor: 'pointer' }}>
                          <input
                            type="checkbox"
                            checked={Boolean(cloudCfg.separately_authorized)}
                            onChange={(e) => updateEngineCfg('cloud', { separately_authorized: e.target.checked })}
                          />
                          <strong>Explicitly authorize read-only Engine 05 cloud metadata collection</strong>
                        </label>
                        <div className="eng-grid-2">
                          <label className="eng-field">
                            <span className="eng-label">Primary Cloud Provider</span>
                            <select
                              value={cloudCfg.provider_id || 'aws'}
                              onChange={(e) => updateEngineCfg('cloud', { provider_id: e.target.value })}
                            >
                              <option value="aws">Amazon Web Services (AWS)</option>
                              <option value="azure">Microsoft Azure</option>
                              <option value="gcp">Google Cloud Platform (GCP)</option>
                              <option value="oci">Oracle Cloud Infrastructure (OCI)</option>
                              <option value="alibaba">Alibaba Cloud</option>
                              <option value="local_ksa">Local KSA Sovereign Cloud</option>
                              <option value="private_cloud">Private Cloud (OpenStack / VMware / Nutanix)</option>
                              <option value="custom">Custom Cloud Provider</option>
                            </select>
                          </label>
                          <label className="eng-field">
                            <span className="eng-label">Account / Subscription / Project / Tenancy ID</span>
                            <input
                              type="text"
                              value={cloudCfg.account_id || ''}
                              onChange={(e) => updateEngineCfg('cloud', { account_id: e.target.value })}
                              placeholder="e.g. 123456789012 or sub-prod-01"
                            />
                          </label>
                          <label className="eng-field">
                            <span className="eng-label">Regions (Comma-separated)</span>
                            <input
                              type="text"
                              value={cloudCfg.regions_text || ''}
                              onChange={(e) => updateEngineCfg('cloud', { regions_text: e.target.value })}
                              placeholder="e.g. me-central-1, eu-central-1"
                            />
                          </label>
                          <label className="eng-field">
                            <span className="eng-label">Local Worker Cloud Credential Ref (env: or file:)</span>
                            <input
                              type="text"
                              value={cloudCfg.credential_ref || ''}
                              onChange={(e) => updateEngineCfg('cloud', { credential_ref: e.target.value })}
                              placeholder="e.g. env:AWS_PROFILE or file:/secrets/gcp-ro.json"
                            />
                          </label>
                        </div>
                      </div>
                    )}

                    {checked && eng.id === 'software' && (
                      <div style={{ marginTop: 12, paddingTop: 12, borderTop: '1px solid rgba(148,163,184,0.22)' }}>
                        <label style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 10, fontSize: 13, cursor: 'pointer' }}>
                          <input
                            type="checkbox"
                            checked={Boolean(swCfg.separately_authorized)}
                            onChange={(e) => updateEngineCfg('software', { separately_authorized: e.target.checked })}
                          />
                          <strong>Explicitly authorize read-only Engine 06 software &amp; artifact inspection</strong>
                        </label>
                        <div className="eng-grid-2">
                          <label className="eng-field">
                            <span className="eng-label">Primary Artifact Category</span>
                            <select
                              value={swCfg.artifact_type || 'source'}
                              onChange={(e) => updateEngineCfg('software', { artifact_type: e.target.value })}
                            >
                              {SOFTWARE_ARTIFACT_TYPES.map((t) => (
                                <option key={t.id} value={t.id}>{t.label}</option>
                              ))}
                            </select>
                          </label>
                          <label className="eng-field">
                            <span className="eng-label">Worker Local Paths / Container Images</span>
                            <input
                              type="text"
                              value={swCfg.paths_text || ''}
                              onChange={(e) => updateEngineCfg('software', { paths_text: e.target.value })}
                              placeholder="e.g. /srv/myapp, /opt/erp/package.json (path on the scanner machine)"
                            />
                          </label>
                        </div>
                      </div>
                    )}

                    {checked && eng.id === 'key_management' && (
                      <div style={{ marginTop: 12, paddingTop: 12, borderTop: '1px solid rgba(148,163,184,0.22)' }}>
                        <label style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 10, fontSize: 13, cursor: 'pointer' }}>
                          <input
                            type="checkbox"
                            checked={Boolean(kmsCfg.separately_authorized)}
                            onChange={(e) => updateEngineCfg('key_management', { separately_authorized: e.target.checked })}
                          />
                          <strong>Explicitly authorize read-only Engine 07 PKI / KMS / HSM metadata collection</strong>
                        </label>
                        <div className="eng-grid-2">
                          <label className="eng-field">
                            <span className="eng-label">PKI / KMS / HSM Provider</span>
                            <select
                              value={kmsCfg.provider || 'Enterprise PKI / X.509 CA Hierarchy'}
                              onChange={(e) => updateEngineCfg('key_management', { provider: e.target.value })}
                            >
                              {KMS_PROVIDERS.map((p) => (
                                <option key={p} value={p}>{p}</option>
                              ))}
                            </select>
                          </label>
                          <label className="eng-field">
                            <span className="eng-label">Read-Only Endpoint / CA / Slot <span className="eng-opt">(optional)</span></span>
                            <input
                              type="text"
                              value={kmsCfg.endpoint || ''}
                              onChange={(e) => updateEngineCfg('key_management', { endpoint: e.target.value })}
                              placeholder="e.g. https://vault.internal:8200 or discovered-certs"
                            />
                          </label>
                          <label className="eng-field">
                            <span className="eng-label">Local Worker Credential Ref <span className="eng-opt">(optional)</span></span>
                            <input
                              type="text"
                              value={kmsCfg.credential_ref || ''}
                              onChange={(e) => updateEngineCfg('key_management', { credential_ref: e.target.value })}
                              placeholder="e.g. env:VAULT_RO_TOKEN"
                            />
                          </label>
                        </div>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          </section>
        </div>

        {/* Right Sticky Live Blueprint Sidebar */}
        <aside className="eng-rail">
          <div className="eng-rail-card">
            <div className="eng-rail-head">
              <span className="eng-rail-kicker">LIVE SCOPE BLUEPRINT</span>
              <h4>{scopeForm.application_name?.trim() || 'Untitled Engagement'}</h4>
              <div className="eng-rail-chips">
                <span className="eng-chip eng-chip-env">{scopeForm.environment}</span>
                <span className="eng-chip eng-chip-model">{scopeForm.deployment_model}</span>
              </div>
            </div>

            <div className="eng-rail-metrics">
              <div className="eng-metric-box">
                <span>Infra Scopes</span>
                <strong>{liveStats.scopeCount}</strong>
              </div>
              <div className="eng-metric-box">
                <span>Subnets</span>
                <strong>{liveStats.subnets}</strong>
              </div>
              <div className="eng-metric-box">
                <span>Assets</span>
                <strong>{liveStats.assets}</strong>
              </div>
            </div>

            <div className="eng-rail-section">
              <span className="eng-rail-subtitle">Scope Topology</span>
              <div className="eng-topo-list">
                {liveStats.perScope.map((sc) => (
                  <div className="eng-topo-item" key={sc.index}>
                    <div className="eng-topo-line">
                      <strong>Scope {String(sc.index).padStart(2, '0')} · {sc.platform}</strong>
                      <span className="eng-topo-count">
                        {sc.subN + sc.indN} target{sc.subN + sc.indN === 1 ? '' : 's'}
                      </span>
                    </div>
                    <small>{sc.location} · {sc.method}</small>
                  </div>
                ))}
              </div>
            </div>

            <div className="eng-rail-section">
              <span className="eng-rail-subtitle">Pre-Save Readiness</span>
              <ul className="eng-checklist">
                <li className={liveStats.hasAppName ? 'ok' : ''}>
                  <span className="eng-check-dot">{liveStats.hasAppName ? '✓' : '○'}</span>
                  Application name defined
                </li>
                <li className={liveStats.totalTargets > 0 ? 'ok' : ''}>
                  <span className="eng-check-dot">{liveStats.totalTargets > 0 ? '✓' : '○'}</span>
                  At least 1 target or subnet entered ({liveStats.totalTargets})
                </li>
                <li className="ok">
                  <span className="eng-check-dot">✓</span>
                  Discovery engines selected ({selectedEngines.length})
                </li>
                <li className="ok">
                  <span className="eng-check-dot">✓</span>
                  Next: Quantum Risk Context &amp; Authorization
                </li>
              </ul>
            </div>

            <button type="submit" className="eng-submit-btn">
              <span>{editingScopeId ? 'Update Scope' : 'Save Scope & Continue'}</span>
              <span aria-hidden="true">&rarr;</span>
            </button>
            {editingScopeId && (
              <button
                type="button"
                className="eng-dashed-btn"
                style={{ width: '100%', marginTop: 8 }}
                onClick={onCancelEdit}
              >
                Cancel Edit / Create New Scope
              </button>
            )}
          </div>

          {/* Saved / Old Scopes List */}
          <div className="eng-rail-card" style={{ marginTop: 16 }}>
            <div className="eng-rail-head" style={{ marginBottom: 12 }}>
              <span className="eng-rail-kicker">SAVED SCOPES ({savedScopes.length})</span>
              <h4 style={{ fontSize: 15, marginTop: 2 }}>Existing Assessment Scopes</h4>
            </div>

            {savedScopes.length === 0 ? (
              <p className="eng-hint" style={{ margin: 0 }}>
                No saved scopes yet. Save your first scope to see it listed here for quick editing.
              </p>
            ) : (
              <div className="eng-topo-list" style={{ maxHeight: 360, overflowY: 'auto' }}>
                {savedScopes.map((sc) => {
                  const isEditingThis = editingScopeId === sc.id;
                  return (
                    <div
                      className="eng-topo-item"
                      key={sc.id}
                      style={{
                        borderColor: isEditingThis ? 'var(--accent, #2563eb)' : undefined,
                        background: isEditingThis ? 'rgba(37,99,235,0.06)' : undefined,
                      }}
                    >
                      <div className="eng-topo-line">
                        <strong style={{ fontSize: 13 }}>{sc.application_name || 'Untitled Scope'}</strong>
                        <span className="eng-topo-count">{sc.target_count ?? (sc.items?.length || 0)} target(s)</span>
                      </div>
                      <small style={{ display: 'block', marginBottom: 8 }}>
                        {sc.environment || 'Production'} · {sc.deployment_model || 'Hybrid'} · {sc.status || 'Saved'}
                      </small>
                      <div style={{ display: 'flex', gap: 6 }}>
                        <button
                          type="button"
                          className={`button ${isEditingThis ? 'primary' : ''}`}
                          style={{ padding: '4px 10px', fontSize: 12 }}
                          onClick={() => onEditScope && onEditScope(sc)}
                        >
                          {isEditingThis ? 'Editing…' : 'Edit'}
                        </button>
                        {onDeleteScope && (
                          <button
                            type="button"
                            className="eng-remove-link"
                            style={{ fontSize: 12 }}
                            onClick={() => {
                              if (isEditingThis && onCancelEdit) onCancelEdit();
                              onDeleteScope(sc.id);
                            }}
                          >
                            Delete
                          </button>
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </aside>
      </form>
    </div>
  );
}
