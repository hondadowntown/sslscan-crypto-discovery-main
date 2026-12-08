import React, { useState } from 'react';
import { apiFetch } from '../api.js';
import { SemanticBadge } from '../components/EnterpriseDataTable.jsx';

const WIZARD_STEPS = [
  '1. Application & Environment',
  '2. Infrastructure & Cloud',
  '3. Discovery Method & Targets',
  '4. Discovery Engines',
  '5. Scanner Assignment',
  '6. Advanced Settings',
  '7. Business Context (Optional)',
  '8. Scope Review & Authorization',
  '9. Create Job',
];

const STANDARD_ENVS = ['Production', 'DR', 'UAT', 'Development', 'Testing', 'Staging', 'Shared'];
const STANDARD_PROVIDERS = ['AWS', 'Azure', 'GCP', 'OCI', 'Alibaba', 'Local KSA', 'Private', 'Custom Cloud'];
const DISCOVERY_ENGINES = [
  { id: 'tls_handshake', step: '01/02', label: '01/02 — Infrastructure & Network TLS/SSL/SSH Discovery', defaultOn: true, requiresAuth: false },
  { id: 'x509_certificates', step: '02', label: '02 — X.509 Certificate, Chain & DER/SPKI Fingerprint Extraction', defaultOn: true, requiresAuth: false },
  { id: 'pqc_groups', step: '03', label: '03 — Post-Quantum & Hybrid KEM Named-Group Probing (ML-KEM / Kyber)', defaultOn: true, requiresAuth: false },
  { id: 'service_banners', step: '01', label: '01 — Non-Intrusive Service & Protocol Identification', defaultOn: true, requiresAuth: false },
  { id: 'authenticated', step: '04', label: '04 — Authenticated Discovery Engine (Host, DB, Network, Storage, Backup, K8s)', defaultOn: false, requiresAuth: true },
  { id: 'cloud', step: '05', label: '05 — Cloud Cryptographic Discovery Engine (AWS, Azure, GCP, OCI, Alibaba, Local KSA, Private, Custom)', defaultOn: false, requiresAuth: true },
  { id: 'software', step: '06', label: '06 — Software Cryptographic Discovery Engine (Source, Libraries, Packages, Containers, CBOM-Lens)', defaultOn: false, requiresAuth: true },
  { id: 'key_management', step: '07', label: '07 — Key Management Discovery Engine (PKI, CA, KMS, HSM Metadata)', defaultOn: false, requiresAuth: true },
];

const AUTH_DOMAINS = [
  { id: 'linux', label: 'Linux Host (Read-Only)' },
  { id: 'windows', label: 'Windows Host (Read-Only)' },
  { id: 'databases', label: 'Databases (TDE / Catalog)' },
  { id: 'network_devices', label: 'Network Devices' },
  { id: 'storage', label: 'Storage / SAN / NAS' },
  { id: 'backups', label: 'Backup Systems' },
  { id: 'virtualization', label: 'Virtualization / Hypervisor' },
  { id: 'kubernetes', label: 'Kubernetes / Clusters' },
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

export default function CreateAssessmentWizard({ workers = [], savedScopes = [], onCompleted, onNavigate }) {
  const [step, setStep] = useState(0);
  const [submitting, setSubmitting] = useState(false);
  const [resultMsg, setResultMsg] = useState(null);
  const [errorMsg, setErrorMsg] = useState('');

  // Step 1: Application & Multi-Environment
  const [appName, setAppName] = useState('');
  const [appId, setAppId] = useState('');
  const [appUrl, setAppUrl] = useState('');
  const [appDesc, setAppDesc] = useState('');
  const [selectedEnvs, setSelectedEnvs] = useState(['Production']);
  const [customEnvInput, setCustomEnvInput] = useState('');

  // Step 2: Infrastructure & Cloud
  const [deploymentModel, setDeploymentModel] = useState('Hybrid');
  const [selectedProviders, setSelectedProviders] = useState([]);
  const [customProviderName, setCustomProviderName] = useState('');
  const [location, setLocation] = useState('');

  // Step 3: Discovery Method, Dynamic Targets, Bulk Import & Exclusions
  const [discoveryMethod, setDiscoveryMethod] = useState('combined'); // individual | subnet | combined
  const [targets, setTargets] = useState([{ host: '', port: '', env: 'Production', label: '' }]);
  const [bulkText, setBulkText] = useState('');
  const [exclusionsText, setExclusionsText] = useState('');

  // Step 4: Engines (01-07) & Engine 04-07 Configuration + Separate Authorization
  const [engines, setEngines] = useState(['tls_handshake', 'x509_certificates', 'pqc_groups', 'service_banners']);

  // Engine 04: Authenticated Discovery (Read-Only)
  const [authAuthorized, setAuthAuthorized] = useState(false);
  const [authDomains, setAuthDomains] = useState(['linux']);
  const [authUsername, setAuthUsername] = useState('');
  const [authCredentialRef, setAuthCredentialRef] = useState('');
  const [authTargetOverride, setAuthTargetOverride] = useState('');

  // Engine 05: Cloud Cryptographic Discovery
  const [cloudAuthorized, setCloudAuthorized] = useState(false);
  const [cloudProviderId, setCloudProviderId] = useState('aws');
  const [cloudAccountId, setCloudAccountId] = useState('');
  const [cloudRegions, setCloudRegions] = useState('');
  const [cloudCredentialRef, setCloudCredentialRef] = useState('');

  // Engine 06: Software Cryptographic Discovery
  const [softwareAuthorized, setSoftwareAuthorized] = useState(false);
  const [softwareArtifactType, setSoftwareArtifactType] = useState('source');
  const [softwarePathsText, setSoftwarePathsText] = useState('/app');

  // Engine 07: Key Management (PKI / KMS / HSM)
  const [kmsAuthorized, setKmsAuthorized] = useState(false);
  const [kmsProvider, setKmsProvider] = useState('Enterprise PKI / X.509 CA Hierarchy');
  const [kmsEndpoint, setKmsEndpoint] = useState('');
  const [kmsCredentialRef, setKmsCredentialRef] = useState('');

  // Step 5: Scanner
  const [scannerId, setScannerId] = useState('auto');

  // Step 6: Advanced Settings
  const [timeoutSec, setTimeoutSec] = useState(10);
  const [collectCerts, setCollectCerts] = useState(true);
  const [collectGroups, setCollectGroups] = useState(true);
  const [collectSigs, setCollectSigs] = useState(true);

  // Step 7: Optional Business Context
  const [businessOwner, setBusinessOwner] = useState('');
  const [technicalOwner, setTechnicalOwner] = useState('');
  const [criticality, setCriticality] = useState('Unknown');
  const [classification, setClassification] = useState('Unknown');
  const [confLifetime, setConfLifetime] = useState('Unknown');

  // Step 8: Authorization
  const [authorized, setAuthorized] = useState(false);
  const [startImmediately, setStartImmediately] = useState(true);

  const toggleEnv = (env) => {
    setSelectedEnvs((prev) => (prev.includes(env) ? (prev.length > 1 ? prev.filter((e) => e !== env) : prev) : [...prev, env]));
  };

  const addCustomEnv = () => {
    const clean = customEnvInput.trim();
    if (clean && !selectedEnvs.includes(clean)) {
      setSelectedEnvs((prev) => [...prev, clean]);
      setCustomEnvInput('');
    }
  };

  const toggleProvider = (prov) => {
    setSelectedProviders((prev) => (prev.includes(prov) ? prev.filter((p) => p !== prov) : [...prev, prov]));
  };

  const handleBulkImport = () => {
    const lines = bulkText
      .split(/[\r\n,;]+/)
      .map((l) => l.trim())
      .filter(Boolean);
    if (!lines.length) return;
    const imported = lines.map((raw) => {
      if (raw.includes(':') && !raw.includes('://') && !raw.startsWith('[')) {
        const [h, p] = raw.split(':');
        return { host: h.trim(), port: p.trim(), env: selectedEnvs[0] || 'Production', label: '' };
      }
      return { host: raw, port: '', env: selectedEnvs[0] || 'Production', label: '' };
    });
    setTargets((prev) => [...prev.filter((t) => t.host.trim()), ...imported]);
    setBulkText('');
  };

  const exclusionsList = exclusionsText
    .split(/[\r\n,;]+/)
    .map((x) => x.trim())
    .filter(Boolean);

  const effectiveTargets = targets
    .map((t) => ({ ...t, host: t.host.trim() }))
    .filter((t) => t.host && !exclusionsList.includes(t.host));

  const effectiveProviders = selectedProviders.map((p) =>
    p === 'Custom Cloud' && customProviderName.trim() ? `Custom: ${customProviderName.trim()}` : p
  );

  const canProceed = () => {
    if (step === 0) return Boolean(appName.trim()) && selectedEnvs.length > 0;
    if (step === 2) return effectiveTargets.length > 0;
    if (step === 7) return authorized;
    return true;
  };

  const submitAssessment = async () => {
    setErrorMsg('');
    if (!appName.trim()) {
      setErrorMsg('Application name is required (Step 1).');
      return;
    }
    if (effectiveTargets.length === 0) {
      setErrorMsg('At least one non-excluded target host or subnet is required (Step 3).');
      return;
    }
    if (!authorized) {
      setErrorMsg('Please confirm target scan authorization in Step 8.');
      return;
    }

    setSubmitting(true);
    try {
      // 1. Save Application & Multi-Environment catalog entry
      await apiFetch('/api/enterprise/applications', {
        method: 'POST',
        body: JSON.stringify({
          name: appName.trim(),
          identifier: appId.trim() || null,
          owners: [businessOwner.trim(), technicalOwner.trim()].filter(Boolean).join(' / ') || null,
          criticality,
          data_classification: classification,
          confidentiality_lifetime: confLifetime,
          description: appDesc.trim() || null,
          url: appUrl.trim() || null,
          deployment_model: deploymentModel,
          providers: effectiveProviders,
          environments: selectedEnvs.map((envName) => ({
            name: envName,
            env_type: envName,
            hosting_type: deploymentModel,
            provider_name: effectiveProviders.join(', ') || null,
            location: location.trim() || null,
            exclusions: exclusionsList,
            assigned_scanner_id: scannerId === 'auto' ? null : scannerId,
          })),
        }),
      });

      const authorizedEngines = [
        'infrastructure',
        'network_cryptography',
        'post_quantum',
        ...(engines.includes('authenticated') && authAuthorized ? ['authenticated'] : []),
        ...(engines.includes('cloud') && cloudAuthorized ? ['cloud'] : []),
        ...(engines.includes('software') && softwareAuthorized ? ['software'] : []),
        ...(engines.includes('key_management') && kmsAuthorized ? ['key_management'] : []),
      ];

      const engineConfigs = {
        authenticated: engines.includes('authenticated')
          ? {
              enabled: true,
              separately_authorized: authAuthorized,
              domains: authDomains,
              username: authUsername.trim() || null,
              credential_ref: authCredentialRef.trim() || null,
              target_override: authTargetOverride.trim() || null,
            }
          : null,
        cloud: engines.includes('cloud')
          ? {
              enabled: true,
              separately_authorized: cloudAuthorized,
              providers: effectiveProviders.length ? effectiveProviders : [cloudProviderId],
              provider_id: cloudProviderId,
              account_id: cloudAccountId.trim() || null,
              regions: cloudRegions
                .split(/[\r\n,;]+/)
                .map((x) => x.trim())
                .filter(Boolean),
              credential_ref: cloudCredentialRef.trim() || null,
            }
          : null,
        software: engines.includes('software')
          ? {
              enabled: true,
              separately_authorized: softwareAuthorized,
              artifact_type: softwareArtifactType,
              paths: softwarePathsText
                .split(/[\r\n,;]+/)
                .map((x) => x.trim())
                .filter(Boolean),
            }
          : null,
        key_management: engines.includes('key_management')
          ? {
              enabled: true,
              separately_authorized: kmsAuthorized,
              provider: kmsProvider,
              endpoint: kmsEndpoint.trim() || null,
              credential_ref: kmsCredentialRef.trim() || null,
            }
          : null,
      };

      // 2. Build Scope Items (Zero pre-scan cryptographic fields required!)
      const items = effectiveTargets.map((t) => ({
        application_name: appName.trim(),
        application_id: appId.trim(),
        business_owner: businessOwner.trim(),
        technical_owner: technicalOwner.trim(),
        description: appDesc.trim(),
        application_url: appUrl.trim(),
        environment: t.env || selectedEnvs[0] || 'Production',
        deployment_type: deploymentModel,
        hosting_type: deploymentModel,
        cloud_provider: effectiveProviders[0] || (deploymentModel === 'On-premises' ? 'On-premises' : ''),
        cloud_providers: effectiveProviders,
        location: location.trim(),
        asset_name: t.label || t.host,
        host: t.host,
        hostname: t.host,
        ip_address: t.host,
        port: t.port ? Number(t.port) : 0,
        discovery_method: discoveryMethod,
        application_criticality: criticality,
        data_classification: classification,
        confidentiality_period: confLifetime,
        assigned_scanner_id: scannerId === 'auto' ? null : scannerId,
        discovery_engines: engines,
        authorized_engines: authorizedEngines,
        engine_configs: engineConfigs,
        exclusions: exclusionsList,
        timeout: Number(timeoutSec) || 10,
        certificate: collectCerts,
        groups: collectGroups,
        signatures: collectSigs,
      }));

      const scopeRes = await apiFetch('/api/scopes', {
        method: 'POST',
        body: JSON.stringify({
          application_name: appName.trim(),
          environment: selectedEnvs.join(', '),
          deployment_model: deploymentModel,
          items,
          authorized: true,
        }),
      });

      let startRes = null;
      if (startImmediately && scopeRes?.id) {
        startRes = await apiFetch('/api/scopes/start', {
          method: 'POST',
          body: JSON.stringify({ scope_ids: [scopeRes.id] }),
        });
      }

      setResultMsg({
        scopeId: scopeRes.id,
        queuedCount: startRes?.queued_count ?? 0,
        savedOnly: !startImmediately,
      });
      if (onCompleted) onCompleted();
    } catch (err) {
      setErrorMsg(err.message);
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="ent-page">
      <div className="ent-page-head">
        <div>
          <h1>Create Cryptographic Discovery Assessment (9-Step Wizard)</h1>
          <p>
            Configure application environments, multi-cloud hosting, dynamic host/subnet scopes, exclusions, and independent scanner dispatch. Zero cryptographic details are required prior to discovery.
          </p>
        </div>
        <button type="button" className="ent-btn-secondary" onClick={() => onNavigate('scan_jobs')}>
          View Queued Scan Jobs ({savedScopes.length} scopes)
        </button>
      </div>

      <div className="ent-wizard-stepper" role="tablist" aria-label="Assessment Wizard Steps">
        {WIZARD_STEPS.map((label, idx) => (
          <button
            key={label}
            type="button"
            role="tab"
            aria-selected={step === idx}
            className={`ent-wizard-step ${step === idx ? 'ent-wizard-step-active' : idx < step ? 'ent-wizard-step-done' : ''}`}
            onClick={() => setStep(idx)}
          >
            {label}
          </button>
        ))}
      </div>

      {errorMsg && (
        <div className="ent-state-box ent-state-error" role="alert" style={{ marginBottom: 14 }}>
          {errorMsg}
        </div>
      )}

      <div className="ent-table-card">
        {step === 0 && (
          <div>
            <h2>Step 1: Application Identity & Environments</h2>
            <p className="ent-table-subtitle" style={{ marginBottom: 14 }}>
              Only the Application Name is required to begin; identifier, URL, and description are optional. Select one or multiple target environments.
            </p>
            <div className="ent-form-grid">
              <div className="ent-field">
                <label>Application / System Name *</label>
                <input value={appName} onChange={(e) => setAppName(e.target.value)} placeholder="e.g. Core Payment Gateway" />
              </div>
              <div className="ent-field">
                <label>Application Identifier / CMDB Code (Optional)</label>
                <input value={appId} onChange={(e) => setAppId(e.target.value)} placeholder="e.g. APP-FIN-042" />
              </div>
              <div className="ent-field">
                <label>Application URL (Optional)</label>
                <input value={appUrl} onChange={(e) => setAppUrl(e.target.value)} placeholder="https://payments.example.org" />
              </div>
              <div className="ent-field">
                <label>Description (Optional)</label>
                <input value={appDesc} onChange={(e) => setAppDesc(e.target.value)} placeholder="Customer-facing payment API and settlement cluster" />
              </div>
            </div>

            <div style={{ marginTop: 16 }}>
              <label style={{ fontSize: 12.5, fontWeight: 600, display: 'block', marginBottom: 8 }}>
                Target Environments (Multiple Allowed)
              </label>
              <div className="ent-pill-tabs">
                {[...new Set([...STANDARD_ENVS, ...selectedEnvs])].map((env) => (
                  <button
                    key={env}
                    type="button"
                    className={`ent-pill-tab ${selectedEnvs.includes(env) ? 'ent-pill-tab-active' : ''}`}
                    onClick={() => toggleEnv(env)}
                  >
                    {env}
                  </button>
                ))}
              </div>
              <div style={{ display: 'flex', gap: 8, maxWidth: 380 }}>
                <input
                  className="ent-search-input"
                  placeholder="Add custom environment (e.g. Pre-Prod, Sandbox)..."
                  value={customEnvInput}
                  onChange={(e) => setCustomEnvInput(e.target.value)}
                />
                <button type="button" className="ent-btn-secondary" onClick={addCustomEnv}>
                  + Add Custom
                </button>
              </div>
            </div>
          </div>
        )}

        {step === 1 && (
          <div>
            <h2>Step 2: Deployment Model & Cloud Providers</h2>
            <p className="ent-table-subtitle" style={{ marginBottom: 14 }}>
              Select deployment topology and any applicable cloud, sovereign KSA, private, or custom hosting providers.
            </p>
            <div className="ent-form-grid">
              <div className="ent-field">
                <label>Deployment Model</label>
                <select value={deploymentModel} onChange={(e) => setDeploymentModel(e.target.value)}>
                  <option value="On-premises">On-premises</option>
                  <option value="Cloud">Cloud</option>
                  <option value="Multi-Cloud">Multi-Cloud</option>
                  <option value="Hybrid">Hybrid</option>
                </select>
              </div>
              <div className="ent-field">
                <label>Region / Data Center Location (Optional)</label>
                <input value={location} onChange={(e) => setLocation(e.target.value)} placeholder="e.g. Riyadh DC-1 / me-central-1" />
              </div>
            </div>

            {deploymentModel !== 'On-premises' && (
              <div style={{ marginTop: 16 }}>
                <label style={{ fontSize: 12.5, fontWeight: 600, display: 'block', marginBottom: 8 }}>
                  Cloud / Hosting Providers (Select one or multiple)
                </label>
                <div className="ent-pill-tabs">
                  {STANDARD_PROVIDERS.map((prov) => (
                    <button
                      key={prov}
                      type="button"
                      className={`ent-pill-tab ${selectedProviders.includes(prov) ? 'ent-pill-tab-active' : ''}`}
                      onClick={() => toggleProvider(prov)}
                    >
                      {prov}
                    </button>
                  ))}
                </div>
                {selectedProviders.includes('Custom Cloud') && (
                  <div className="ent-field" style={{ maxWidth: 420, marginTop: 8 }}>
                    <label>Custom Cloud Provider Name *</label>
                    <input
                      value={customProviderName}
                      onChange={(e) => setCustomProviderName(e.target.value)}
                      placeholder="Enter Sovereign / Custom Cloud Provider Name"
                    />
                  </div>
                )}
              </div>
            )}
          </div>
        )}

        {step === 2 && (
          <div>
            <h2>Step 3: Discovery Method, Dynamic Targets, Bulk Import & Exclusions</h2>
            <p className="ent-table-subtitle" style={{ marginBottom: 14 }}>
              Enter individual FQDNs/IPs, multiple IPv4 CIDR subnets (/24–/32), or combined targets. Subnet discoveries create candidate links and never falsely assert verified ownership.
            </p>
            <div className="ent-pill-tabs">
              {[
                ['individual', 'Individual Assets (IP / FQDN)'],
                ['subnet', 'Multiple Subnets (CIDR)'],
                ['combined', 'Combined Host + Subnet Discovery'],
              ].map(([val, lbl]) => (
                <button
                  key={val}
                  type="button"
                  className={`ent-pill-tab ${discoveryMethod === val ? 'ent-pill-tab-active' : ''}`}
                  onClick={() => setDiscoveryMethod(val)}
                >
                  {lbl}
                </button>
              ))}
            </div>

            <div style={{ marginBottom: 16 }}>
              {targets.map((row, idx) => (
                <div key={idx} style={{ display: 'grid', gridTemplateColumns: '2fr 110px 160px 1.4fr auto', gap: 8, marginBottom: 8 }}>
                  <input
                    className="ent-search-input"
                    placeholder={discoveryMethod === 'subnet' ? 'e.g. 10.20.1.0/24' : 'FQDN, IP, or CIDR (e.g. api.corp.com or 10.20.1.0/24)'}
                    value={row.host}
                    onChange={(e) => {
                      const v = e.target.value;
                      setTargets((prev) => prev.map((r, i) => (i === idx ? { ...r, host: v } : r)));
                    }}
                  />
                  <input
                    className="ent-search-input"
                    style={{ minWidth: 0 }}
                    placeholder="Port (Auto)"
                    value={row.port}
                    onChange={(e) => {
                      const v = e.target.value;
                      setTargets((prev) => prev.map((r, i) => (i === idx ? { ...r, port: v } : r)));
                    }}
                  />
                  <select
                    className="ent-filter-select"
                    value={row.env}
                    onChange={(e) => {
                      const v = e.target.value;
                      setTargets((prev) => prev.map((r, i) => (i === idx ? { ...r, env: v } : r)));
                    }}
                  >
                    {selectedEnvs.map((env) => (
                      <option key={env} value={env}>{env}</option>
                    ))}
                  </select>
                  <input
                    className="ent-search-input"
                    style={{ minWidth: 0 }}
                    placeholder="Display Label (Optional)"
                    value={row.label}
                    onChange={(e) => {
                      const v = e.target.value;
                      setTargets((prev) => prev.map((r, i) => (i === idx ? { ...r, label: v } : r)));
                    }}
                  />
                  <button
                    type="button"
                    className="ent-btn-ghost"
                    onClick={() => setTargets((prev) => (prev.length > 1 ? prev.filter((_, i) => i !== idx) : prev))}
                  >
                    ✕
                  </button>
                </div>
              ))}
              <button
                type="button"
                className="ent-btn-secondary"
                onClick={() => setTargets((prev) => [...prev, { host: '', port: '', env: selectedEnvs[0] || 'Production', label: '' }])}
              >
                + Add Target Row
              </button>
            </div>

            <div className="ent-form-grid">
              <div className="ent-field">
                <label>Bulk Import Targets (Paste newline/CSV list of FQDNs, host:port, or CIDRs)</label>
                <textarea
                  rows={3}
                  value={bulkText}
                  onChange={(e) => setBulkText(e.target.value)}
                  placeholder={'gateway.example.com:443\n192.168.10.0/24'}
                />
                <button type="button" className="ent-btn-secondary" style={{ marginTop: 6 }} onClick={handleBulkImport}>
                  Import into Scope List
                </button>
              </div>
              <div className="ent-field">
                <label>Explicit Exclusions (IPs/FQDNs excluded from scanning)</label>
                <textarea
                  rows={3}
                  value={exclusionsText}
                  onChange={(e) => setExclusionsText(e.target.value)}
                  placeholder="e.g. 192.168.10.254, legacy-plc.internal"
                />
              </div>
            </div>
          </div>
        )}

        {step === 3 && (
          <div>
            <h2>Step 4: Cryptographic Discovery Engines (01 → 07)</h2>
            <p className="ent-table-subtitle" style={{ marginBottom: 14 }}>
              Engines 01–03 run unauthenticated over the network. Engines 04–07 require separate authorization and read-only configuration below; credential references (<code>env:</code> / <code>file:</code>) are resolved locally on your Scanner Worker and raw secrets are never stored in SaaS.
            </p>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
              {DISCOVERY_ENGINES.map((eng) => {
                const checked = engines.includes(eng.id);
                return (
                  <div
                    key={eng.id}
                    style={{
                      border: `1px solid ${checked && eng.requiresAuth ? 'var(--accent-primary)' : 'var(--border-subtle)'}`,
                      borderRadius: 10,
                      padding: '10px 12px',
                      background: checked && eng.requiresAuth ? 'var(--bg-elevated)' : 'transparent',
                    }}
                  >
                    <label style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10, cursor: 'pointer' }}>
                      <span style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={() => {
                            const nextOn = !checked;
                            setEngines((prev) => (nextOn ? [...prev, eng.id] : prev.filter((x) => x !== eng.id)));
                            if (nextOn) {
                              if (eng.id === 'authenticated') setAuthAuthorized(true);
                              if (eng.id === 'cloud') setCloudAuthorized(true);
                              if (eng.id === 'software') setSoftwareAuthorized(true);
                              if (eng.id === 'key_management') setKmsAuthorized(true);
                            }
                          }}
                        />
                        <strong>{eng.label}</strong>
                      </span>
                      <SemanticBadge
                        label={eng.requiresAuth ? 'Requires Separate Auth' : 'Standard Network'}
                        tone={eng.requiresAuth ? 'warning' : 'valid'}
                      />
                    </label>

                    {checked && eng.id === 'authenticated' && (
                      <div style={{ marginTop: 12, paddingTop: 12, borderTop: '1px solid var(--border-subtle)' }}>
                        <label style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 10, fontSize: 13 }}>
                          <input type="checkbox" checked={authAuthorized} onChange={(e) => setAuthAuthorized(e.target.checked)} />
                          <strong>Explicitly authorize read-only Engine 04 collection</strong>
                        </label>
                        <div style={{ marginBottom: 10 }}>
                          <span style={{ fontSize: 12, fontWeight: 600, display: 'block', marginBottom: 6 }}>Target Domains (Read-Only):</span>
                          <div className="ent-pill-tabs">
                            {AUTH_DOMAINS.map((d) => (
                              <button
                                key={d.id}
                                type="button"
                                className={`ent-pill-tab ${authDomains.includes(d.id) ? 'ent-pill-tab-active' : ''}`}
                                onClick={() =>
                                  setAuthDomains((prev) =>
                                    prev.includes(d.id) ? (prev.length > 1 ? prev.filter((x) => x !== d.id) : prev) : [...prev, d.id]
                                  )
                                }
                              >
                                {d.label}
                              </button>
                            ))}
                          </div>
                        </div>
                        <div className="ent-form-grid">
                          <div className="ent-field">
                            <label>Read-Only Username / Role (Optional)</label>
                            <input value={authUsername} onChange={(e) => setAuthUsername(e.target.value)} placeholder="e.g. zeno-audit-ro" />
                          </div>
                          <div className="ent-field">
                            <label>Local Worker Credential Ref (env: or file:)</label>
                            <input value={authCredentialRef} onChange={(e) => setAuthCredentialRef(e.target.value)} placeholder="e.g. env:SSH_RO_KEY or file:/secrets/ro.key" />
                          </div>
                          <div className="ent-field">
                            <label>Host / DB Target Override (Optional)</label>
                            <input value={authTargetOverride} onChange={(e) => setAuthTargetOverride(e.target.value)} placeholder="Leave blank to use Step 3 targets" />
                          </div>
                        </div>
                      </div>
                    )}

                    {checked && eng.id === 'cloud' && (
                      <div style={{ marginTop: 12, paddingTop: 12, borderTop: '1px solid var(--border-subtle)' }}>
                        <label style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 10, fontSize: 13 }}>
                          <input type="checkbox" checked={cloudAuthorized} onChange={(e) => setCloudAuthorized(e.target.checked)} />
                          <strong>Explicitly authorize read-only Engine 05 cloud metadata collection</strong>
                        </label>
                        <div className="ent-form-grid">
                          <div className="ent-field">
                            <label>Primary Cloud Provider</label>
                            <select value={cloudProviderId} onChange={(e) => setCloudProviderId(e.target.value)}>
                              <option value="aws">Amazon Web Services (AWS)</option>
                              <option value="azure">Microsoft Azure</option>
                              <option value="gcp">Google Cloud Platform (GCP)</option>
                              <option value="oci">Oracle Cloud Infrastructure (OCI)</option>
                              <option value="alibaba">Alibaba Cloud</option>
                              <option value="local_ksa">Local KSA Sovereign Cloud</option>
                              <option value="private_cloud">Private Cloud (OpenStack / VMware / Nutanix)</option>
                              <option value="custom">Custom Cloud Provider</option>
                            </select>
                          </div>
                          <div className="ent-field">
                            <label>Account / Subscription / Project / Tenancy ID</label>
                            <input value={cloudAccountId} onChange={(e) => setCloudAccountId(e.target.value)} placeholder="e.g. 123456789012 or sub-prod-01" />
                          </div>
                          <div className="ent-field">
                            <label>Regions (Comma-separated)</label>
                            <input value={cloudRegions} onChange={(e) => setCloudRegions(e.target.value)} placeholder="e.g. me-central-1, eu-central-1" />
                          </div>
                          <div className="ent-field">
                            <label>Local Worker Cloud Credential Ref (env: or file:)</label>
                            <input value={cloudCredentialRef} onChange={(e) => setCloudCredentialRef(e.target.value)} placeholder="e.g. env:AWS_PROFILE or file:/secrets/gcp-ro.json" />
                          </div>
                        </div>
                      </div>
                    )}

                    {checked && eng.id === 'software' && (
                      <div style={{ marginTop: 12, paddingTop: 12, borderTop: '1px solid var(--border-subtle)' }}>
                        <label style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 10, fontSize: 13 }}>
                          <input type="checkbox" checked={softwareAuthorized} onChange={(e) => setSoftwareAuthorized(e.target.checked)} />
                          <strong>Explicitly authorize read-only Engine 06 software & artifact inspection</strong>
                        </label>
                        <div className="ent-form-grid">
                          <div className="ent-field">
                            <label>Primary Artifact Category</label>
                            <select value={softwareArtifactType} onChange={(e) => setSoftwareArtifactType(e.target.value)}>
                              {SOFTWARE_ARTIFACT_TYPES.map((t) => (
                                <option key={t.id} value={t.id}>{t.label}</option>
                              ))}
                            </select>
                          </div>
                          <div className="ent-field">
                            <label>Worker Local Paths / Container Images (One per line or comma-separated)</label>
                            <input
                              value={softwarePathsText}
                              onChange={(e) => setSoftwarePathsText(e.target.value)}
                              placeholder="e.g. /app, /workspace/package.json"
                            />
                          </div>
                        </div>
                      </div>
                    )}

                    {checked && eng.id === 'key_management' && (
                      <div style={{ marginTop: 12, paddingTop: 12, borderTop: '1px solid var(--border-subtle)' }}>
                        <label style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 10, fontSize: 13 }}>
                          <input type="checkbox" checked={kmsAuthorized} onChange={(e) => setKmsAuthorized(e.target.checked)} />
                          <strong>Explicitly authorize read-only Engine 07 PKI / KMS / HSM metadata collection</strong>
                        </label>
                        <div className="ent-form-grid">
                          <div className="ent-field">
                            <label>PKI / KMS / HSM Provider</label>
                            <select value={kmsProvider} onChange={(e) => setKmsProvider(e.target.value)}>
                              {KMS_PROVIDERS.map((p) => (
                                <option key={p} value={p}>{p}</option>
                              ))}
                            </select>
                          </div>
                          <div className="ent-field">
                            <label>Read-Only Endpoint / CA / Slot Identifier (Optional)</label>
                            <input value={kmsEndpoint} onChange={(e) => setKmsEndpoint(e.target.value)} placeholder="e.g. https://vault.internal:8200 or discovered-certs" />
                          </div>
                          <div className="ent-field">
                            <label>Local Worker Credential Ref (env: or file:, Optional)</label>
                            <input value={kmsCredentialRef} onChange={(e) => setKmsCredentialRef(e.target.value)} placeholder="e.g. env:VAULT_RO_TOKEN" />
                          </div>
                        </div>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          </div>
        )}

        {step === 4 && (
          <div>
            <h2>Step 5: Independent Scanner Fleet Assignment</h2>
            <p className="ent-table-subtitle" style={{ marginBottom: 14 }}>
              Assign this scope to a specific network-zone Scanner Worker or allow any online authenticated worker to pull jobs via outbound HTTPS.
            </p>
            <div className="ent-field" style={{ maxWidth: 480 }}>
              <label>Assigned Scanner Worker</label>
              <select value={scannerId} onChange={(e) => setScannerId(e.target.value)}>
                <option value="auto">Auto-Assign (Any Online Authenticated Worker)</option>
                {workers.map((w) => (
                  <option key={w.id} value={w.id}>
                    {w.id} — {w.hostname} ({w.connected ? 'Online' : 'Offline'})
                  </option>
                ))}
              </select>
            </div>
          </div>
        )}

        {step === 5 && (
          <div>
            <h2>Step 6: Advanced Telemetry Settings</h2>
            <div className="ent-form-grid">
              <div className="ent-field">
                <label>Per-Endpoint Handshake Timeout (Seconds)</label>
                <input type="number" min={2} max={60} value={timeoutSec} onChange={(e) => setTimeoutSec(e.target.value)} />
              </div>
              <div className="ent-field">
                <label>Collection Flags</label>
                <div style={{ display: 'flex', flexDirection: 'column', gap: 6, marginTop: 6 }}>
                  <label><input type="checkbox" checked={collectCerts} onChange={(e) => setCollectCerts(e.target.checked)} /> Extract full X.509 PEM for verified DER & SPKI SHA-256</label>
                  <label><input type="checkbox" checked={collectGroups} onChange={(e) => setCollectGroups(e.target.checked)} /> Enumerate all ECDHE, FFDHE & Hybrid ML-KEM named groups</label>
                  <label><input type="checkbox" checked={collectSigs} onChange={(e) => setCollectSigs(e.target.checked)} /> Enumerate connection signature algorithms</label>
                </div>
              </div>
            </div>
          </div>
        )}

        {step === 6 && (
          <div>
            <h2>Step 7: Optional Business & HNDL Context</h2>
            <p className="ent-table-subtitle" style={{ marginBottom: 14 }}>
              Optional prior to scanning. Providing Data Confidentiality Lifetime enables Mosca HNDL (X + Y &gt; Z) exposure scoring once cryptographic evidence arrives.
            </p>
            <div className="ent-form-grid">
              <div className="ent-field">
                <label>Business Owner (Optional)</label>
                <input value={businessOwner} onChange={(e) => setBusinessOwner(e.target.value)} placeholder="e.g. VP Digital Banking" />
              </div>
              <div className="ent-field">
                <label>Technical Owner (Optional)</label>
                <input value={technicalOwner} onChange={(e) => setTechnicalOwner(e.target.value)} placeholder="e.g. Platform Security Team" />
              </div>
              <div className="ent-field">
                <label>Business Criticality</label>
                <select value={criticality} onChange={(e) => setCriticality(e.target.value)}>
                  <option value="Unknown">Unknown / Assess Later</option>
                  <option value="Critical">Critical</option>
                  <option value="High">High</option>
                  <option value="Medium">Medium</option>
                  <option value="Low">Low</option>
                </select>
              </div>
              <div className="ent-field">
                <label>Data Classification</label>
                <select value={classification} onChange={(e) => setClassification(e.target.value)}>
                  <option value="Unknown">Unknown / Assess Later</option>
                  <option value="Highly Confidential / Regulated">Highly Confidential / Regulated</option>
                  <option value="Confidential">Confidential</option>
                  <option value="Internal">Internal</option>
                  <option value="Public">Public</option>
                </select>
              </div>
              <div className="ent-field">
                <label>Confidentiality Lifetime (X Years for HNDL)</label>
                <select value={confLifetime} onChange={(e) => setConfLifetime(e.target.value)}>
                  <option value="Unknown">Unknown (HNDL Score Suppressed Until Set)</option>
                  <option value="< 1 year">&lt; 1 year (Ephemeral)</option>
                  <option value="1–5 years">1–5 years</option>
                  <option value="5–10 years">5–10 years</option>
                  <option value="10–20 years">10–20 years</option>
                  <option value="More than 20 years">More than 20 years</option>
                </select>
              </div>
            </div>
          </div>
        )}

        {step === 7 && (
          <div>
            <h2>Step 8: Scope Review & Explicit Scan Authorization</h2>
            <div className="ent-form-grid" style={{ marginBottom: 16 }}>
              <div><strong>Application:</strong> {appName || '—'} {appId ? `(${appId})` : ''}</div>
              <div><strong>Environments:</strong> {selectedEnvs.join(', ')}</div>
              <div><strong>Deployment & Cloud:</strong> {deploymentModel} {effectiveProviders.length ? `(${effectiveProviders.join(', ')})` : ''}</div>
              <div><strong>Active Targets:</strong> {effectiveTargets.length} ({exclusionsList.length} excluded)</div>
              <div><strong>Assigned Scanner:</strong> {scannerId}</div>
              <div><strong>Selected Engines:</strong> {engines.join(', ')}</div>
              <div><strong>Confidentiality Lifetime:</strong> {confLifetime}</div>
            </div>

            <label style={{ display: 'flex', alignItems: 'flex-start', gap: 10, padding: 12, background: 'var(--bg-elevated)', borderRadius: 8, border: '1px solid var(--border-strong)' }}>
              <input type="checkbox" checked={authorized} onChange={(e) => setAuthorized(e.target.checked)} style={{ marginTop: 3 }} />
              <span>
                <strong>Authorization Confirmation:</strong> I confirm that our organization owns or has explicit written authorization to perform non-destructive cryptographic discovery against the {effectiveTargets.length} listed scope target(s).
              </span>
            </label>
          </div>
        )}

        {step === 8 && (
          <div>
            <h2>Step 9: Create Assessment Scope & Dispatch Scan Jobs</h2>
            <p className="ent-table-subtitle" style={{ marginBottom: 14 }}>
              Choose whether to queue jobs immediately for your independent Scanner Worker or save the scope for scheduled execution.
            </p>
            <label style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 16 }}>
              <input type="checkbox" checked={startImmediately} onChange={(e) => setStartImmediately(e.target.checked)} />
              <span>Dispatch queued discovery jobs to Scanner Fleet immediately after saving scope</span>
            </label>

            {resultMsg ? (
              <div className="ent-table-card" style={{ background: 'var(--sem-green-bg)', borderColor: 'var(--sem-green-bd)' }}>
                <strong>Assessment Scope Created (ID: {resultMsg.scopeId})</strong>
                <p style={{ margin: '6px 0 10px' }}>
                  {resultMsg.savedOnly
                    ? 'Scope saved. You can launch it anytime from Scan Jobs.'
                    : `Queued ${resultMsg.queuedCount} discovery job(s) for independent worker execution.`}
                </p>
                <div style={{ display: 'flex', gap: 8 }}>
                  <button type="button" className="ent-btn-primary" onClick={() => onNavigate('scan_history')}>
                    Monitor Scan History
                  </button>
                  <button type="button" className="ent-btn-secondary" onClick={() => onNavigate('infrastructure_inventory')}>
                    Open Infrastructure Inventory
                  </button>
                </div>
              </div>
            ) : (
              <button type="button" className="ent-btn-primary" disabled={submitting || !authorized} onClick={submitAssessment}>
                {submitting ? 'Creating Scope & Dispatching Jobs…' : startImmediately ? 'Save Scope & Launch Discovery Jobs' : 'Save Scope Without Starting'}
              </button>
            )}
          </div>
        )}

        <div style={{ display: 'flex', justifyContent: 'space-between', marginTop: 20, paddingTop: 14, borderTop: '1px solid var(--border-subtle)' }}>
          <button type="button" className="ent-btn-secondary" disabled={step === 0} onClick={() => setStep((s) => Math.max(0, s - 1))}>
            ← Previous Step
          </button>
          {step < 8 && (
            <button type="button" className="ent-btn-primary" disabled={!canProceed()} onClick={() => setStep((s) => Math.min(8, s + 1))}>
              Next Step →
            </button>
          )}
        </div>
      </div>
    </div>
  );
}
