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

function countCidrs(raw) {
  return String(raw || '')
    .split(/[\n,]+/)
    .map((t) => t.trim())
    .filter(Boolean).length;
}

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
            <p>
              Define your application boundary, infrastructure zones, and authorized discovery targets.
              Every target is validated before a single probe is sent.
            </p>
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
                  Next: Quantum Risk Context &amp; Authorization
                </li>
              </ul>
            </div>

            <button type="submit" className="eng-submit-btn">
              <span>Save Scope &amp; Continue</span>
              <span aria-hidden="true">&rarr;</span>
            </button>
          </div>
        </aside>
      </form>
    </div>
  );
}
