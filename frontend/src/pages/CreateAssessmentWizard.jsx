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
  { id: 'tls_handshake', label: 'TLS / SSL Handshake & Cipher Suite Enumeration', defaultOn: true },
  { id: 'x509_certificates', label: 'X.509 Certificate, Chain & DER/SPKI Fingerprint Extraction', defaultOn: true },
  { id: 'pqc_groups', label: 'Post-Quantum & Hybrid KEM Named-Group Probing (ML-KEM / Kyber)', defaultOn: true },
  { id: 'service_banners', label: 'Non-Intrusive Service & SSH Protocol Identification', defaultOn: true },
  { id: 'cbom_lens', label: 'CBOM-Lens Filesystem / Container Image Inspection (Worker Local)', defaultOn: false },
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

  // Step 4: Engines
  const [engines, setEngines] = useState(['tls_handshake', 'x509_certificates', 'pqc_groups', 'service_banners']);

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
            <h2>Step 4: Cryptographic Discovery Engines</h2>
            <p className="ent-table-subtitle" style={{ marginBottom: 14 }}>
              All technical probes execute exclusively inside the independent customer-deployed Scanner Worker — never from the SaaS control plane.
            </p>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
              {DISCOVERY_ENGINES.map((eng) => (
                <label key={eng.id} style={{ display: 'flex', alignItems: 'center', gap: 10, padding: '10px 12px', border: '1px solid var(--border-subtle)', borderRadius: 8 }}>
                  <input
                    type="checkbox"
                    checked={engines.includes(eng.id)}
                    onChange={() =>
                      setEngines((prev) => (prev.includes(eng.id) ? prev.filter((x) => x !== eng.id) : [...prev, eng.id]))
                    }
                  />
                  <strong>{eng.label}</strong>
                </label>
              ))}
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
