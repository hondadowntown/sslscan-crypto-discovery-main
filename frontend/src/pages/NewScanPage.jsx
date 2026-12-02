import React from 'react';
import {
  ASSET_TYPES,
  DEPLOYMENT_MODELS,
  DISCOVERY_METHODS,
  EMPTY_INFRA_ASSET,
  ENVIRONMENTS,
  HOSTING_PLATFORMS,
} from '../utils/uiHelpers.js';

export default function NewScanPage({ scopeForm, setScopeForm, infraAssets, setInfraAssets, handleStartScan }) {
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
                  onChange={() => setScopeForm({ ...scopeForm, deployment_model: model })}
                />
                {model}
              </label>
            ))}
          </div>
        </div>

        <div className="infra-card" style={{ marginTop: 10 }}>
          <div className="infra-card-head">
            <span>Infrastructure Scope 1</span>
          </div>

          <label className="scope-field">
            Hosting Platform *
            <select
              value={scopeForm.hosting_platform}
              onChange={(e) => setScopeForm({ ...scopeForm, hosting_platform: e.target.value })}
            >
              {HOSTING_PLATFORMS.map((opt) => <option key={opt} value={opt}>{opt}</option>)}
            </select>
          </label>

          <label className="scope-field">
            Data Center / Location (optional)
            <input
              type="text"
              placeholder="e.g. Riyadh, Saudi Arabia"
              value={scopeForm.location}
              onChange={(e) => setScopeForm({ ...scopeForm, location: e.target.value })}
            />
          </label>

          <div className="scope-field">
            <span>Asset Discovery Method *</span>
            <div className="radio-stack">
              {DISCOVERY_METHODS.map((m) => (
                <label key={m.id}>
                  <input
                    type="radio"
                    name="discovery_method"
                    checked={scopeForm.discovery_method === m.id}
                    onChange={() => setScopeForm({ ...scopeForm, discovery_method: m.id })}
                  />
                  <span>{m.label}</span>
                  <span className="radio-hint">{m.hint}</span>
                </label>
              ))}
            </div>
          </div>

          {scopeForm.discovery_method === 'cbom-lens' && (
            <div className="infra-card" style={{ background: '#fff' }}>
              <div className="infra-card-head">
                <span>CBOM-Lens Deep Scan Targets</span>
              </div>
              <label className="scope-field">
                Filesystem Paths (comma-separated, optional)
                <input
                  type="text"
                  placeholder="e.g. /etc/ssl, /app/certs"
                  value={scopeForm.fs_paths}
                  onChange={(e) => setScopeForm({ ...scopeForm, fs_paths: e.target.value })}
                />
              </label>
              <label className="scope-field">
                Container Images (comma-separated, optional)
                <input
                  type="text"
                  placeholder="e.g. nginx:latest, alpine:latest"
                  value={scopeForm.container_images}
                  onChange={(e) => setScopeForm({ ...scopeForm, container_images: e.target.value })}
                />
              </label>
              <label className="scope-field">
                CycloneDX CBOM Spec Version
                <select
                  value={scopeForm.cbom_version}
                  onChange={(e) => setScopeForm({ ...scopeForm, cbom_version: e.target.value })}
                >
                  <option value="1.7">CycloneDX 1.7 (PQC + Registry Fields)</option>
                  <option value="1.6">CycloneDX 1.6</option>
                </select>
              </label>
            </div>
          )}

          {(scopeForm.discovery_method === 'subnet' || scopeForm.discovery_method === 'both') && (
            <label className="scope-field">
              Subnet / Target Range(s) *
              <input
                type="text"
                placeholder="e.g. example.com, 192.168.1.10"
                value={scopeForm.subnet_cidr}
                onChange={(e) => setScopeForm({ ...scopeForm, subnet_cidr: e.target.value })}
              />
            </label>
          )}

          {(scopeForm.discovery_method === 'individual' || scopeForm.discovery_method === 'both') && (
            <>
              <div className="scope-section-head">
                <span>Individual infrastructure assets</span>
                <span className="muted" style={{ fontWeight: 500 }}>{infraAssets.length} entries</span>
              </div>

              {infraAssets.map((asset, idx) => (
                <div className="infra-card" key={idx} style={{ background: '#fff' }}>
                  <div className="infra-card-head">
                    <span>Asset {idx + 1}</span>
                    {infraAssets.length > 1 && (
                      <button
                        type="button"
                        className="danger-btn"
                        onClick={() => setInfraAssets(infraAssets.filter((_, i) => i !== idx))}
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
                      onChange={(e) => {
                        const next = [...infraAssets];
                        next[idx] = { ...next[idx], ip_address: e.target.value };
                        setInfraAssets(next);
                      }}
                    />
                  </label>

                  <label className="scope-field">
                    Asset Name (optional)
                    <input
                      type="text"
                      placeholder="ERP-DB-01"
                      value={asset.asset_name}
                      onChange={(e) => {
                        const next = [...infraAssets];
                        next[idx] = { ...next[idx], asset_name: e.target.value };
                        setInfraAssets(next);
                      }}
                    />
                  </label>

                  <div className="scope-grid-2">
                    <label className="scope-field">
                      Asset Type (optional)
                      <select
                        value={asset.asset_type}
                        onChange={(e) => {
                          const next = [...infraAssets];
                          next[idx] = { ...next[idx], asset_type: e.target.value };
                          setInfraAssets(next);
                        }}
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
                        onChange={(e) => {
                          const next = [...infraAssets];
                          next[idx] = { ...next[idx], service_ports: e.target.value };
                          setInfraAssets(next);
                        }}
                      />
                    </label>
                  </div>
                </div>
              ))}

              <button
                type="button"
                className="add-infra-btn"
                onClick={() => setInfraAssets([...infraAssets, { ...EMPTY_INFRA_ASSET }])}
              >
                + Add Individual Asset
              </button>
            </>
          )}
        </div>

        <div className="inline">
          <button type="submit" className="primary">Save Scope &amp; Start Scan</button>
        </div>
      </form>
    </section>
  );
}
