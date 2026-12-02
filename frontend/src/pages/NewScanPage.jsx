import React from 'react';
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

export default function NewScanPage({ scopeForm, setScopeForm, scopes, setScopes, handleStartScan }) {
  const hostingOptions = hostingOptionsForModel(scopeForm.deployment_model);

  const handleModelChange = (model) => {
    setScopeForm({ ...scopeForm, deployment_model: model });
    setScopes(defaultScopesForModel(model));
  };

  const updateScope = (scopeIdx, patch) => {
    setScopes(scopes.map((s, i) => (i === scopeIdx ? { ...s, ...patch } : s)));
  };

  const addScope = () => {
    const defaultPlatform = scopeForm.deployment_model === 'Cloud'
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

  return (
    <section className="scope-card">
      <div className="scope-header">
        <div className="scope-title-wrap">
          <div className="scope-icon" aria-hidden="true">&#128737;</div>
          <div>
            <h2 style={{ marginBottom: 2 }}>Cryptographic Asset Discovery</h2>
            <p className="muted" style={{ marginBottom: 0 }}>Scan Scope Configuration</p>
          </div>
        </div>
        <span className="scope-pill">New scope</span>
      </div>

      <form onSubmit={handleStartScan}>
        <div className="scope-section-head">
          <span>01 — Application information</span>
        </div>

        <label className="scope-field">
          Application / System Name *
          <input
            type="text"
            required
            placeholder="e.g. Enterprise ERP"
            value={scopeForm.application_name}
            onChange={(e) => setScopeForm({ ...scopeForm, application_name: e.target.value })}
          />
        </label>

        <label className="scope-field">
          Application Environment *
          <select
            value={scopeForm.environment}
            onChange={(e) => setScopeForm({ ...scopeForm, environment: e.target.value })}
          >
            {ENVIRONMENTS.map((opt) => <option key={opt} value={opt}>{opt}</option>)}
          </select>
        </label>

        <div className="scope-field">
          <span>Infrastructure Deployment Model *</span>
          <div className="radio-row">
            {DEPLOYMENT_MODELS.map((model) => (
              <label key={model}>
                <input
                  type="radio"
                  name="deployment_model"
                  checked={scopeForm.deployment_model === model}
                  onChange={() => handleModelChange(model)}
                />
                {model}
              </label>
            ))}
          </div>
        </div>

        <div className="scope-section-head" style={{ marginTop: 14 }}>
          <span>02 — Infrastructure and scan scope</span>
          <span className="muted" style={{ fontWeight: 500 }}>{scopes.length} scope(s)</span>
        </div>

        {scopes.map((scope, scopeIdx) => (
          <div className="infra-card" key={scopeIdx} style={{ marginTop: 10 }}>
            <div className="infra-card-head">
              <span>Infrastructure Scope {scopeIdx + 1}</span>
              {scopes.length > 1 && (
                <button
                  type="button"
                  className="danger-btn"
                  onClick={() => removeScope(scopeIdx)}
                  title="Remove scope"
                >
                  Remove
                </button>
              )}
            </div>

            <label className="scope-field">
              Hosting Platform *
              <select
                value={hostingOptions.includes(scope.hosting_platform) ? scope.hosting_platform : hostingOptions[0]}
                onChange={(e) => updateScope(scopeIdx, { hosting_platform: e.target.value })}
              >
                {hostingOptions.map((opt) => <option key={opt} value={opt}>{opt}</option>)}
              </select>
            </label>

            <label className="scope-field">
              Data Center / Location (optional)
              <input
                type="text"
                placeholder="e.g. Riyadh, Saudi Arabia"
                value={scope.location}
                onChange={(e) => updateScope(scopeIdx, { location: e.target.value })}
              />
            </label>

            <div className="scope-field">
              <span>Asset Discovery Method *</span>
              <div className="radio-stack">
                {DISCOVERY_METHODS.map((m) => (
                  <label key={m.id}>
                    <input
                      type="radio"
                      name={`discovery_method_${scopeIdx}`}
                      checked={scope.discovery_method === m.id}
                      onChange={() => updateScope(scopeIdx, { discovery_method: m.id })}
                    />
                    <span>{m.label}</span>
                    <span className="radio-hint">{m.hint}</span>
                  </label>
                ))}
              </div>
            </div>

            {scope.discovery_method === 'cbom-lens' && (
              <div className="infra-card" style={{ background: '#fff' }}>
                <div className="infra-card-head">
                  <span>CBOM-Lens Deep Scan Targets</span>
                </div>
                <label className="scope-field">
                  Filesystem Paths (comma-separated, optional)
                  <input
                    type="text"
                    placeholder="e.g. /etc/ssl, /app/certs"
                    value={scope.fs_paths}
                    onChange={(e) => updateScope(scopeIdx, { fs_paths: e.target.value })}
                  />
                </label>
                <label className="scope-field">
                  Container Images (comma-separated, optional)
                  <input
                    type="text"
                    placeholder="e.g. nginx:latest, alpine:latest"
                    value={scope.container_images}
                    onChange={(e) => updateScope(scopeIdx, { container_images: e.target.value })}
                  />
                </label>
                <label className="scope-field">
                  CycloneDX CBOM Spec Version
                  <select
                    value={scope.cbom_version}
                    onChange={(e) => updateScope(scopeIdx, { cbom_version: e.target.value })}
                  >
                    <option value="1.7">CycloneDX 1.7 (PQC + Registry Fields)</option>
                    <option value="1.6">CycloneDX 1.6</option>
                  </select>
                </label>
              </div>
            )}

            {(scope.discovery_method === 'subnet' || scope.discovery_method === 'both') && (
              <label className="scope-field">
                Subnet / Target Range(s) *
                <input
                  type="text"
                  placeholder="e.g. example.com, 192.168.1.10"
                  value={scope.subnet_cidr}
                  onChange={(e) => updateScope(scopeIdx, { subnet_cidr: e.target.value })}
                />
              </label>
            )}

            {(scope.discovery_method === 'individual' || scope.discovery_method === 'both') && (
              <>
                <div className="scope-section-head">
                  <span>Individual infrastructure assets</span>
                  <span className="muted" style={{ fontWeight: 500 }}>{scope.assets.length} entries</span>
                </div>

                {scope.assets.map((asset, assetIdx) => (
                  <div className="infra-card" key={assetIdx} style={{ background: '#fff' }}>
                    <div className="infra-card-head">
                      <span>Asset {assetIdx + 1}</span>
                      {scope.assets.length > 1 && (
                        <button
                          type="button"
                          className="danger-btn"
                          onClick={() => removeAsset(scopeIdx, assetIdx)}
                        >
                          Remove
                        </button>
                      )}
                    </div>

                    <label className="scope-field">
                      IP Address / FQDN *
                      <input
                        type="text"
                        required
                        placeholder="10.10.10.20 or erp.company.com"
                        value={asset.ip_address}
                        onChange={(e) => updateAsset(scopeIdx, assetIdx, { ip_address: e.target.value })}
                      />
                    </label>

                    <label className="scope-field">
                      Asset Name (optional)
                      <input
                        type="text"
                        placeholder="ERP-DB-01"
                        value={asset.asset_name}
                        onChange={(e) => updateAsset(scopeIdx, assetIdx, { asset_name: e.target.value })}
                      />
                    </label>

                    <div className="scope-grid-2">
                      <label className="scope-field">
                        Asset Type (optional)
                        <select
                          value={asset.asset_type}
                          onChange={(e) => updateAsset(scopeIdx, assetIdx, { asset_type: e.target.value })}
                        >
                          {ASSET_TYPES.map((opt) => <option key={opt} value={opt}>{opt}</option>)}
                        </select>
                      </label>
                      <label className="scope-field">
                        Service Ports (optional)
                        <input
                          type="text"
                          placeholder="443"
                          value={asset.service_ports}
                          onChange={(e) => updateAsset(scopeIdx, assetIdx, { service_ports: e.target.value })}
                        />
                      </label>
                    </div>
                  </div>
                ))}
              </>
            )}
          </div>
        ))}

        <button
          type="button"
          className="add-infra-btn"
          style={{ marginTop: 10, marginBottom: 12 }}
          onClick={addScope}
        >
          + Add Infrastructure Scope
        </button>

        <div className="inline">
          <button type="submit" className="primary">Save Scope &amp; Start Scan</button>
        </div>
      </form>
    </section>
  );
}
