import React, { useEffect, useState } from 'react';
import { apiDownload, apiFetch, getAdminToken, setAdminToken } from './api.js';
import QuantumReadinessView from './QuantumReadinessView.jsx';
import {
  defaultScopesForModel,
  INITIAL_SCOPE_FORM,
  sevBadge,
} from './utils/uiHelpers.js';
import OverviewPage from './pages/OverviewPage.jsx';
import NewScanPage from './pages/NewScanPage.jsx';
import BusinessPrioritiesPage from './pages/BusinessPrioritiesPage.jsx';
import ArchitectureDiwsPage from './pages/ArchitectureDiwsPage.jsx';
import StartScansPage from './pages/StartScansPage.jsx';
import ScanHistoryPage from './pages/ScanHistoryPage.jsx';
import AssetsPage from './pages/AssetsPage.jsx';
import AnalyticsPage from './pages/AnalyticsPage.jsx';
import ScannerSetupPage from './pages/ScannerSetupPage.jsx';
import AuditLogsPage from './pages/AuditLogsPage.jsx';
import RiskRegisterPage from './pages/RiskRegisterPage.jsx';
import QuantumReadinessPage from './pages/QuantumReadinessPage.jsx';
import Sidebar from './components/Sidebar.jsx';

const NAV_DEFINE = [
  { id: 'new', label: 'Engagement & Scope' },
  { id: 'priorities', label: 'Business Priorities' },
  { id: 'architecture', label: 'Architecture & DIWs' },
];

const NAV_DISCOVER = [
  { id: 'setup', label: 'Collection Setup' },
  { id: 'start', label: 'Run Scan / Start' },
  { id: 'history', label: 'Scan History' },
  { id: 'assets', label: 'Cryptographic Inventory' },
  { id: 'analytics', label: 'Coverage & Evidence' },
];

const NAV_DIAGNOSE = [
  { id: 'readiness', label: 'PQC Readiness' },
  { id: 'register', label: 'Quantum Risk Register' },
];

const NAV_DESIGN = [
  { id: 'treatment', label: 'Migration & Treatment' },
];

const NAV_DRIVE = [
  { id: 'logs', label: 'Audit Logs' },
];

const STAGES = [
  { id: 'define', label: 'Define', defaultTab: 'new' },
  { id: 'discover', label: 'Discover', defaultTab: 'assets' },
  { id: 'diagnose', label: 'Diagnose', defaultTab: 'readiness' },
  { id: 'design', label: 'Design', defaultTab: 'treatment' },
  { id: 'drive', label: 'Drive', defaultTab: 'logs' },
];

const ALL_TABS = [
  { id: 'overview', label: 'Overview', group: 'Overview', stage: 'discover' },
  ...NAV_DEFINE.map((t) => ({ ...t, group: '01 Define', stage: 'define' })),
  ...NAV_DISCOVER.map((t) => ({ ...t, group: '02 Discover', stage: 'discover' })),
  ...NAV_DIAGNOSE.map((t) => ({ ...t, group: '03 Diagnose', stage: 'diagnose' })),
  ...NAV_DESIGN.map((t) => ({ ...t, group: '04 Design', stage: 'design' })),
  ...NAV_DRIVE.map((t) => ({ ...t, group: '05 Drive', stage: 'drive' })),
];

function getTabFromHash() {
  const hash = window.location.hash.replace(/^#\/?/, '').trim();
  return ALL_TABS.some((t) => t.id === hash) ? hash : 'overview';
}

function buildCryptoRows(result) {
  if (!result) return [];
  const cs = result.crypto_summary;
  if (cs) {
    return [
      ['1. Encryption Enabled', cs.encryption_enabled],
      ['2. Encryption Type', cs.encryption_type],
      ['3. Cryptographic Algorithm', cs.cryptographic_algorithm],
      ['4. Key Length', cs.key_length],
      ['5. Hashing Algorithm', cs.hashing_algorithm],
      ['6. Encryption at Rest', cs.encryption_at_rest],
      ['7. Encryption in Transit', cs.encryption_in_transit],
      ['8. TLS Version', cs.tls_version],
      ['9. SSL Version', cs.ssl_version],
      ['10. SSH Version', cs.ssh_version],
      ['11. Cipher Suites', cs.cipher_suites],
      ['12. Key Exchange Algorithm', cs.key_exchange_algorithm],
      ['13. Digital Signature Algorithm', cs.digital_signature_algorithm],
      ['14. Certificate Installed', cs.certificate_installed],
      ['15. Certificate Issuer', cs.certificate_issuer],
      ['16. Certificate Expiry Date', cs.certificate_expiry_date],
      ['17. Certificate Signature Algorithm', cs.certificate_signature_algorithm],
      ['18. Certificate Key Length', cs.certificate_key_length],
      ['19. Weak Algorithms Detected', cs.weak_algorithms_detected],
      ['20. Self-Signed Certificate', cs.self_signed_certificate],
    ];
  }
  const protos = result.protocols || [];
  const tls = protos.filter((p) => p.enabled && p.type === 'tls').map((p) => `TLS ${p.version}`);
  const ssl = protos.filter((p) => p.enabled && p.type === 'ssl').map((p) => `SSL ${p.version}`);
  const ciphers = (result.ciphers || []).filter((c) => c.status === 'accepted' || c.status === 'preferred');
  const cert = (result.certificates || [])[0] || {};
  const enc = tls.length > 0 || ssl.length > 0 || ciphers.length > 0;
  return [
    ['1. Encryption Enabled', enc ? 'Yes' : 'No'],
    ['2. Encryption Type', enc ? 'Symmetric / Asymmetric / Hashing' : 'None'],
    ['3. Cryptographic Algorithm', cert.public_key_algorithm || 'AES / RSA'],
    ['4. Key Length', cert.public_key_bits ? String(cert.public_key_bits) : 'N/A'],
    ['5. Hashing Algorithm', 'SHA-256 / SHA-384'],
    ['6. Encryption at Rest', 'N/A (Network TLS Scan)'],
    ['7. Encryption in Transit', enc ? 'Enabled' : 'Disabled'],
    ['8. TLS Version', tls.join(', ') || 'Disabled'],
    ['9. SSL Version', ssl.join(', ') || 'Disabled'],
    ['10. SSH Version', 'N/A (TLS/SSL Port)'],
    ['11. Cipher Suites', ciphers.map((c) => c.cipher).slice(0, 10).join(', ') || 'None'],
    ['12. Key Exchange Algorithm', (result.groups || []).map((g) => g.name).filter(Boolean).slice(0, 8).join(', ') || 'N/A'],
    ['13. Digital Signature Algorithm', (result.signature_algorithms || []).map((s) => s.name).filter(Boolean).slice(0, 6).join(', ') || cert.signature_algorithm || 'N/A'],
    ['14. Certificate Installed', (result.certificates || []).length ? 'Yes' : 'No'],
    ['15. Certificate Issuer', cert.issuer || 'N/A'],
    ['16. Certificate Expiry Date', cert.not_valid_after || 'N/A'],
    ['17. Certificate Signature Algorithm', cert.signature_algorithm || 'N/A'],
    ['18. Certificate Key Length', cert.public_key_bits ? `${cert.public_key_bits} bits` : 'N/A'],
    ['19. Weak Algorithms Detected', (result.findings || []).map((f) => f.message).join('; ') || 'None'],
    ['20. Self-Signed Certificate', cert.self_signed ? 'Yes' : ((result.certificates || []).length ? 'No' : 'N/A')],
  ];
}

export default function App() {
  const [tab, setTab] = useState(getTabFromHash);
  const [activeMenuKey, setActiveMenuKey] = useState('');
  const navigate = (nextTab, menuKey = '') => {
    setTab(nextTab);
    setActiveMenuKey(menuKey);
    window.location.hash = `#/${nextTab}`;
  };
  const [assetFilter, setAssetFilter] = useState('');
  const [sevMode, setSevMode] = useState('effective');
  const [message, setMessage] = useState(null);
  const [showAccountDrawer, setShowAccountDrawer] = useState(false);
  const [adminTokenInput, setAdminTokenInput] = useState(getAdminToken());
  const [isAuthenticated, setIsAuthenticated] = useState(Boolean(getAdminToken()));
  const [loginForm, setLoginForm] = useState({ username: 'admin', password: '' });
  const [loginError, setLoginError] = useState('');

  const [overview, setOverview] = useState(null);
  const [scans, setScans] = useState([]);
  const [selectedScan, setSelectedScan] = useState(null);
  const [drawerTab, setDrawerTab] = useState('crypto');
  const [historySearch, setHistorySearch] = useState('');
  const [historyStatusFilter, setHistoryStatusFilter] = useState('ALL');
  const [historyPage, setHistoryPage] = useState(1);
  const [historyPageSize, setHistoryPageSize] = useState(10);
  const [rescanningId, setRescanningId] = useState('');
  const [deletingId, setDeletingId] = useState('');
  const [assets, setAssets] = useState([]);
  const [risks, setRisks] = useState([]);
  const [workers, setWorkers] = useState([]);
  const [analytics, setAnalytics] = useState(null);
  const [audit, setAudit] = useState([]);

  const [scopeForm, setScopeForm] = useState(INITIAL_SCOPE_FORM);
  const [scopes, setScopes] = useState(() => defaultScopesForModel(INITIAL_SCOPE_FORM.deployment_model));
  const [savedScopes, setSavedScopes] = useState([]);
  const [activeScopeId, setActiveScopeId] = useState('');
  const [startingScopes, setStartingScopes] = useState(false);

  async function loadAll() {
    try {
      const qAsset = assetFilter ? `asset_id=${encodeURIComponent(assetFilter)}` : '';
      const ovQuery = [qAsset, `mode=${sevMode}`].filter(Boolean).join('&');
      const [ov, sc, as, rk, wk, an, au, sp] = await Promise.all([
        apiFetch(`/api/risk/overview?${ovQuery}`).catch(() => null),
        apiFetch('/api/scans').catch(() => []),
        apiFetch('/api/assets').catch(() => []),
        apiFetch(`/api/risk/register${qAsset ? `?${qAsset}` : ''}`).catch(() => []),
        apiFetch('/api/workers').catch(() => []),
        apiFetch('/api/analytics/overview').catch(() => null),
        apiFetch('/api/audit').catch(() => []),
        apiFetch('/api/scopes').catch(() => []),
      ]);
      setOverview(ov);
      setScans(sc);
      setAssets(as);
      setRisks(rk);
      setWorkers(wk);
      setAnalytics(an);
      setAudit(au);
      setSavedScopes(sp);
    } catch (err) {
      setMessage({ type: 'error', text: err.message });
    }
  }

  useEffect(() => {
    const onUnauth = () => {
      setAdminToken('');
      setAdminTokenInput('');
      setIsAuthenticated(false);
    };
    const onHash = () => setTab(getTabFromHash());
    window.addEventListener('zeno:unauthorized', onUnauth);
    window.addEventListener('hashchange', onHash);
    return () => {
      window.removeEventListener('zeno:unauthorized', onUnauth);
      window.removeEventListener('hashchange', onHash);
    };
  }, []);

  useEffect(() => {
    if (!isAuthenticated) return;
    loadAll();
    const timer = setInterval(loadAll, 5000);
    return () => clearInterval(timer);
  }, [assetFilter, sevMode, isAuthenticated]);

  async function handleLogin(e) {
    e.preventDefault();
    setLoginError('');
    try {
      const res = await apiFetch('/api/auth/login', {
        method: 'POST',
        body: JSON.stringify(loginForm),
      });
      setAdminToken(res.token);
      setAdminTokenInput(res.token);
      setIsAuthenticated(true);
      setLoginForm({ username: res.actor || 'admin', password: '' });
    } catch (err) {
      setLoginError(err.message);
    }
  }

  async function handleLogout() {
    try {
      await apiFetch('/api/auth/logout', { method: 'POST' });
    } catch {
      // Ignore logout network errors; still clear local session
    }
    setAdminToken('');
    setAdminTokenInput('');
    setIsAuthenticated(false);
    setShowAccountDrawer(false);
  }

  async function handleStartScan(e) {
    e.preventDefault();
    setMessage(null);
    try {
      const items = [];

      for (let sIdx = 0; sIdx < scopes.length; sIdx++) {
        const scope = scopes[sIdx];
        const useIndividual = scope.discovery_method === 'individual' || scope.discovery_method === 'both';
        const useSubnet = scope.discovery_method === 'subnet' || scope.discovery_method === 'both';
        const useCbomLens = scope.discovery_method === 'cbom-lens';

        if (useCbomLens) {
          const fsPaths = String(scope.fs_paths || '').split(',').map((s) => s.trim()).filter(Boolean);
          const images = String(scope.container_images || '').split(',').map((s) => s.trim()).filter(Boolean);
          if (fsPaths.length === 0 && images.length === 0) {
            throw new Error(`Scope ${sIdx + 1}: Enter at least one Filesystem Path or Container Image for CBOM-Lens scan.`);
          }
          const label = fsPaths[0] || images[0];
          items.push({
            scan_mode: 'cbom-lens',
            cbom_version: scope.cbom_version || '1.7',
            fs_paths: fsPaths,
            container_images: images,
            application_name: scopeForm.application_name,
            environment: scopeForm.environment,
            hosting_type: scope.hosting_platform,
            deployment_type: scopeForm.deployment_model,
            location: scope.location,
            asset_name: `${scopeForm.application_name} (${label})`,
            ip_address: label,
            hostname: label,
            asset_type: images.length ? 'Container' : 'Filesystem',
            service_ports: '0',
            port: 0,
          });
        }

        if (useIndividual) {
          for (const asset of scope.assets) {
            const target = (asset.ip_address || asset.asset_name || '').trim();
            if (!target) {
              throw new Error(`Scope ${sIdx + 1}: Each individual asset requires an IP Address / FQDN.`);
            }
            const ports = String(asset.service_ports || '')
              .split(',')
              .map((p) => Number(p.trim()))
              .filter((p) => Number.isInteger(p) && p >= 1 && p <= 65535);
            const portList = ports.length ? ports : [0];

            for (const port of portList) {
              items.push({
                application_name: scopeForm.application_name,
                environment: scopeForm.environment,
                application_criticality: scopeForm.application_criticality,
                data_classification: scopeForm.data_classification,
                confidentiality_period: scopeForm.confidentiality_period,
                hosting_type: scope.hosting_platform,
                deployment_type: scopeForm.deployment_model,
                location: scope.location,
                asset_name: asset.asset_name || scopeForm.application_name,
                ip_address: target,
                hostname: target,
                asset_type: asset.asset_type,
                service_ports: port > 0 ? String(port) : 'auto',
                port,
                timeout: scopeForm.timeout,
                certificate: scopeForm.certificate,
                groups: scopeForm.groups,
                signatures: scopeForm.signatures,
              });
            }
          }
        }

        if (useSubnet) {
          const rawTargets = String(scope.subnet_cidr || '')
            .split(/[\n,]+/)
            .map((t) => t.trim())
            .filter(Boolean);
          if (rawTargets.length === 0) {
            throw new Error(`Scope ${sIdx + 1}: Enter at least one Subnet / IP / Host target for subnet discovery.`);
          }
          for (const t of rawTargets) {
            items.push({
              application_name: scopeForm.application_name,
              environment: scopeForm.environment,
              application_criticality: scopeForm.application_criticality,
              data_classification: scopeForm.data_classification,
              confidentiality_period: scopeForm.confidentiality_period,
              hosting_type: scope.hosting_platform,
              deployment_type: scopeForm.deployment_model,
              location: scope.location,
              asset_name: `${scopeForm.application_name} (${t})`,
              ip_address: t,
              hostname: t,
              asset_type: 'Auto-detect',
              service_ports: 'auto',
              port: 0,
              timeout: scopeForm.timeout,
              certificate: scopeForm.certificate,
              groups: scopeForm.groups,
              signatures: scopeForm.signatures,
            });
          }
        }
      }

      const res = await apiFetch('/api/scopes', {
        method: 'POST',
        body: JSON.stringify({
          application_name: scopeForm.application_name,
          environment: scopeForm.environment,
          deployment_model: scopeForm.deployment_model,
          items,
          authorized: scopeForm.authorized,
        }),
      });
      setMessage({
        type: 'ok',
        text: `Scope saved for "${scopeForm.application_name}" (${res.target_count} target(s)). Complete Business Priorities next.`,
      });
      setActiveScopeId(res.id);
      setScopeForm({ ...INITIAL_SCOPE_FORM });
      setScopes(defaultScopesForModel(INITIAL_SCOPE_FORM.deployment_model));
      await loadAll();
      navigate('priorities', 'define-priorities');
    } catch (err) {
      setMessage({ type: 'error', text: err.message });
    }
  }

  async function handleSavePriorities(scopeId, data) {
    setMessage(null);
    try {
      await apiFetch(`/api/scopes/${scopeId}/priorities`, {
        method: 'PUT',
        body: JSON.stringify(data),
      });
      setMessage({
        type: 'ok',
        text: 'Business priorities & authorization saved. Ready to run scan.',
      });
      await loadAll();
      navigate('start', 'disc-run');
    } catch (err) {
      setMessage({ type: 'error', text: err.message });
    }
  }

  async function handleStartSavedScopes(scopeIds) {
    setMessage(null);
    setStartingScopes(true);
    try {
      const res = await apiFetch('/api/scopes/start', {
        method: 'POST',
        body: JSON.stringify({ scope_ids: scopeIds }),
      });
      setMessage({
        type: res.error_count ? 'warn' : 'ok',
        text: `Started ${res.queued_count} scan(s)${res.error_count ? ` (${res.error_count} skipped)` : ''}.`,
      });
      await loadAll();
      navigate('history');
    } catch (err) {
      setMessage({ type: 'error', text: err.message });
    } finally {
      setStartingScopes(false);
    }
  }

  async function handleDeleteScope(id) {
    if (!window.confirm(`Delete saved scope ${id}?`)) return;
    setMessage(null);
    try {
      await apiFetch(`/api/scopes/${id}`, { method: 'DELETE' });
      setMessage({ type: 'ok', text: `Deleted saved scope ${id}.` });
      await loadAll();
    } catch (err) {
      setMessage({ type: 'error', text: err.message });
    }
  }

  async function inspectScan(id) {
    try {
      const detail = await apiFetch(`/api/scans/${id}`);
      setDrawerTab('quantum');
      setSelectedScan(detail);
    } catch (err) {
      setMessage({ type: 'error', text: err.message });
    }
  }

  async function handleRescan(id) {
    setMessage(null);
    setRescanningId(id);
    try {
      const created = await apiFetch(`/api/scans/${id}/rescan`, {
        method: 'POST',
        body: '{}',
      });
      setMessage({
        type: 'ok',
        text: `Request Created (${created.id}) from scan ${id} for ${created.host}:${created.port}.`,
      });
      await loadAll();
    } catch (err) {
      setMessage({ type: 'error', text: err.message });
    } finally {
      setRescanningId('');
    }
  }

  function loadScanIntoForm(scan) {
    const meta = scan.asset_metadata || scan.request?.asset_metadata || {};
    const opts = scan.request_options || scan.request || {};
    const depModel = meta.deployment_type || 'Hybrid';
    setScopeForm({
      ...INITIAL_SCOPE_FORM,
      application_name: meta.application_name || meta.asset_name || '',
      environment: meta.environment || 'Production',
      deployment_model: depModel,
      timeout: Number(opts.timeout || 10),
      certificate: opts.certificate !== undefined ? Boolean(opts.certificate) : true,
      groups: opts.groups !== undefined ? Boolean(opts.groups) : true,
      signatures: opts.signatures !== undefined ? Boolean(opts.signatures) : true,
      authorized: true,
    });
    setScopes([{
      hosting_platform: meta.hosting_type || 'On-premises',
      location: meta.location || '',
      discovery_method: 'individual',
      subnet_cidr: '',
      fs_paths: '',
      container_images: '',
      cbom_version: '1.7',
      assets: [{
        ip_address: meta.ip_address || meta.hostname || scan.host || '',
        asset_name: meta.asset_name || '',
        asset_type: meta.asset_type || 'Auto-detect',
        service_ports: scan.port > 0 ? String(scan.port) : '',
      }],
    }]);
    setSelectedScan(null);
    navigate('new');
    setMessage({ type: 'ok', text: `Loaded fields from scan ${scan.id} into Scan Scope Configuration.` });
  }

  async function handleDeleteScan(id) {
    if (!window.confirm(`Delete scan ${id}?`)) return;
    setMessage(null);
    setDeletingId(id);
    try {
      await apiFetch(`/api/scans/${id}`, { method: 'DELETE' });
      if (selectedScan?.id === id) setSelectedScan(null);
      setMessage({ type: 'ok', text: `Scan ${id} deleted.` });
      await loadAll();
    } catch (err) {
      setMessage({ type: 'error', text: err.message });
    } finally {
      setDeletingId('');
    }
  }

  async function updateTreatment(riskId, state) {
    try {
      await apiFetch('/api/risk/treatment', {
        method: 'POST',
        body: JSON.stringify({ risk_id: riskId, state }),
      });
      setMessage({ type: 'ok', text: `Updated risk ${riskId} state to ${state}.` });
      await loadAll();
    } catch (err) {
      setMessage({ type: 'error', text: err.message });
    }
  }

  const currentTab = ALL_TABS.find((t) => t.id === tab) || ALL_TABS[0];
  const maxExposure = Math.max(
    1,
    ...Object.values(overview?.exposure || {}).flatMap((v) => [v.classical || 0, v.quantum || 0])
  );

  if (!isAuthenticated) {
    return (
      <div className="login-shell">
        <div className="login-card">
          <img src="/zeno-logo.png" alt="ZENO Quantum Clarity" className="login-logo" />
          <h1 style={{ fontSize: 22, textAlign: 'center', marginBottom: 4 }}>Sign in</h1>
          <p className="muted" style={{ textAlign: 'center', marginBottom: 16 }}>
            Enter your administrator credentials to manage scans and risks.
          </p>
          {loginError && (
            <div id="message" className="error">{loginError}</div>
          )}
          <form className="form" onSubmit={handleLogin}>
            <label className="wide">
              Username
              <input
                type="text"
                required
                value={loginForm.username}
                onChange={(e) => setLoginForm({ ...loginForm, username: e.target.value })}
              />
            </label>
            <label className="wide">
              Password
              <input
                type="password"
                required
                placeholder="Enter password"
                value={loginForm.password}
                onChange={(e) => setLoginForm({ ...loginForm, password: e.target.value })}
              />
            </label>
            <div className="wide" style={{ marginTop: 6 }}>
              <button type="submit" className="primary" style={{ width: '100%' }}>Sign in</button>
            </div>
          </form>
        </div>
      </div>
    );
  }

  return (
    <div className="shell">
      <Sidebar
        tab={tab}
        activeKey={activeMenuKey}
        onSelect={(nextTab, menuKey) => navigate(nextTab, menuKey)}
        onOpenAdmin={() => setShowAccountDrawer(true)}
      />

      <main>
        <div className="top">
          <p className="eyebrow">{currentTab.group} / {currentTab.label}</p>
          <div className="org-badge">
            <span aria-hidden="true">&#127970;</span>
            <div>
              <strong>Zeno Quantum Clarity</strong>
              <small>Post-Quantum Crypto Discovery</small>
            </div>
          </div>
          <div className="top-actions">
            <button
              type="button"
              onClick={() => apiDownload('/api/reports/export', 'sslscan-risk-report.json').catch((err) => setMessage({ type: 'error', text: err.message }))}
            >
              Export Report
            </button>
            <button
              type="button"
              className="user-pill"
              onClick={() => setShowAccountDrawer(true)}
              title="Account & Settings"
            >
              {(loginForm.username || 'AD').slice(0, 2).toUpperCase()}
            </button>
            <button onClick={handleLogout}>Sign out</button>
          </div>
        </div>

        <header>
          <div>
            <h1>{currentTab.label}</h1>
            {tab === 'overview' && (
              <p className="muted">
                Scan activity, cryptographic exposure and priority actions.
              </p>
            )}
            {tab === 'assets' && (
              <p className="muted">
                One inventory. Every source. Evidence you can trace.
              </p>
            )}
          </div>
          {tab === 'overview' && (
            <div className="inline">
              <button className="primary" onClick={() => navigate('new')}>New scan</button>
              <button
                type="button"
                className="button"
                onClick={() => apiDownload('/api/reports/export', 'sslscan-risk-report.json').catch((err) => setMessage({ type: 'error', text: err.message }))}
              >
                Export report
              </button>
            </div>
          )}
        </header>

        <div className="stage-stepper" role="navigation" aria-label="Zeno stages">
          {STAGES.map((st) => (
            <button
              key={st.id}
              type="button"
              className={`stage-step ${currentTab.stage === st.id ? 'active' : ''}`}
              onClick={() => navigate(st.defaultTab)}
            >
              {st.label}
            </button>
          ))}
        </div>

        {message && (
          <div id="message" className={message.type === 'error' ? 'error' : ''}>
            {message.text}
          </div>
        )}

        {tab === 'overview' && (
          <section className="toolbar" aria-label="Assessment scope">
            <label htmlFor="asset-select">Asset</label>
            <select
              id="asset-select"
              value={assetFilter}
              onChange={(e) => setAssetFilter(e.target.value)}
            >
              <option value="">All assets</option>
              {assets.map((a) => (
                <option key={a.id} value={a.id}>{a.id}</option>
              ))}
            </select>
            <button onClick={loadAll}>Refresh</button>
            <span id="assessment-status">
              {overview?.assessed_assets
                ? `${overview.assessed_assets} asset(s) assessed · ${overview.scans?.total_scans || 0} total scan(s)`
                : 'No completed assessment · No assets scanned'}
            </span>
          </section>
        )}

        {tab === 'overview' && (
          <OverviewPage
            overview={overview}
            sevMode={sevMode}
            setSevMode={setSevMode}
            maxExposure={maxExposure}
            navigate={navigate}
          />
        )}

        {tab === 'new' && (
          <NewScanPage
            scopeForm={scopeForm}
            setScopeForm={setScopeForm}
            scopes={scopes}
            setScopes={setScopes}
            handleStartScan={handleStartScan}
          />
        )}

        {tab === 'priorities' && (
          <BusinessPrioritiesPage
            savedScopes={savedScopes}
            activeScopeId={activeScopeId}
            setActiveScopeId={setActiveScopeId}
            onSavePriorities={handleSavePriorities}
            navigate={navigate}
          />
        )}

        {tab === 'architecture' && (
          <ArchitectureDiwsPage
            savedScopes={savedScopes}
            assets={assets}
            workers={workers}
            activeScopeId={activeScopeId}
            setActiveScopeId={setActiveScopeId}
            inspectScan={inspectScan}
            navigate={navigate}
          />
        )}

        {tab === 'start' && (
          <StartScansPage
            savedScopes={savedScopes}
            startingScopes={startingScopes}
            onStartScopes={handleStartSavedScopes}
            onDeleteScope={handleDeleteScope}
            navigate={navigate}
          />
        )}

        {tab === 'history' && (
          <ScanHistoryPage
            scans={scans}
            historySearch={historySearch}
            setHistorySearch={setHistorySearch}
            historyStatusFilter={historyStatusFilter}
            setHistoryStatusFilter={setHistoryStatusFilter}
            historyPage={historyPage}
            setHistoryPage={setHistoryPage}
            historyPageSize={historyPageSize}
            setHistoryPageSize={setHistoryPageSize}
            rescanningId={rescanningId}
            deletingId={deletingId}
            inspectScan={inspectScan}
            handleRescan={handleRescan}
            loadScanIntoForm={loadScanIntoForm}
            handleDeleteScan={handleDeleteScan}
          />
        )}

        {tab === 'assets' && <AssetsPage assets={assets} setMessage={setMessage} inspectScan={inspectScan} />}

        {tab === 'analytics' && <AnalyticsPage analytics={analytics} />}

        {tab === 'setup' && <ScannerSetupPage workers={workers} />}

        {tab === 'logs' && <AuditLogsPage audit={audit} />}

        {(tab === 'register' || tab === 'treatment') && (
          <RiskRegisterPage risks={risks} updateTreatment={updateTreatment} />
        )}

        {tab === 'readiness' && (
          <QuantumReadinessPage assets={assets} assetFilter={assetFilter} />
        )}
      </main>

      {selectedScan && (() => {
        const meta = selectedScan.request?.asset_metadata || {};
        const res = selectedScan.result;
        return (
          <div className="drawer-backdrop" onClick={() => setSelectedScan(null)}>
            <div className="drawer drawer-wide" onClick={(e) => e.stopPropagation()}>
              <div className="dialog-top">
                <div>
                  <span className={sevBadge(selectedScan.status)}>{selectedScan.status}</span>
                  <h2 style={{ marginTop: 6 }}>{meta.asset_name || (selectedScan.port > 0 ? `${selectedScan.host}:${selectedScan.port}` : selectedScan.host)}</h2>
                  <p className="muted" style={{ marginBottom: 0 }}>
                    <code>{selectedScan.id}</code> · {selectedScan.port > 0 ? `${selectedScan.host}:${selectedScan.port}` : selectedScan.host}
                    {selectedScan.worker_id ? ` · Worker: ${selectedScan.worker_id}` : ''}
                    {selectedScan.duration_seconds != null ? ` · ${selectedScan.duration_seconds}s` : ''}
                  </p>
                </div>
                <div className="inline">
                  <button
                    type="button"
                    className="primary"
                    disabled={rescanningId === selectedScan.id}
                    onClick={() => handleRescan(selectedScan.id)}
                  >
                    {rescanningId === selectedScan.id ? 'Sending…' : 'Re-send Scan'}
                  </button>
                  <button type="button" onClick={() => loadScanIntoForm(selectedScan)}>
                    Edit &amp; Re-send
                  </button>
                  <button
                    type="button"
                    className="danger-btn"
                    disabled={deletingId === selectedScan.id}
                    onClick={() => handleDeleteScan(selectedScan.id)}
                  >
                    {deletingId === selectedScan.id ? 'Deleting…' : 'Delete'}
                  </button>
                  <button type="button" onClick={() => setSelectedScan(null)}>Close</button>
                </div>
              </div>

              <div className="drawer-tabs">
                <button
                  type="button"
                  className={drawerTab === 'quantum' ? 'active' : ''}
                  onClick={() => setDrawerTab('quantum')}
                >
                  Quantum Assessment
                </button>
                <button
                  type="button"
                  className={drawerTab === 'crypto' ? 'active' : ''}
                  onClick={() => setDrawerTab('crypto')}
                >
                  Cryptographic Config (20)
                </button>
                <button
                  type="button"
                  className={drawerTab === 'asset' ? 'active' : ''}
                  onClick={() => setDrawerTab('asset')}
                >
                  Asset Metadata
                </button>
                <button
                  type="button"
                  className={drawerTab === 'raw' ? 'active' : ''}
                  onClick={() => setDrawerTab('raw')}
                >
                  Protocols &amp; Ciphers
                </button>
                <button
                  type="button"
                  className="secondary"
                  style={{ marginLeft: 'auto', padding: '6px 10px', fontSize: 12 }}
                  onClick={() => apiDownload(`/api/scans/${selectedScan.id}/cbom?version=1.7&download=1`, `cbom-${selectedScan.id}-1.7.json`).catch((err) => setMessage({ type: 'error', text: err.message }))}
                >
                  CBOM 1.7 JSON
                </button>
                <button
                  type="button"
                  className="secondary"
                  style={{ padding: '6px 10px', fontSize: 12 }}
                  onClick={() => apiDownload(`/api/scans/${selectedScan.id}/cbom?version=1.6&download=1`, `cbom-${selectedScan.id}-1.6.json`).catch((err) => setMessage({ type: 'error', text: err.message }))}
                >
                  CBOM 1.6 JSON
                </button>
              </div>

              {drawerTab === 'quantum' && (
                <QuantumReadinessView
                  records={[selectedScan]}
                  appName={meta.application_name || meta.asset_name || selectedScan.host}
                  environment={meta.environment || 'Production'}
                  reference={`PQC-${String(selectedScan.id || '').toUpperCase()}`}
                />
              )}

              {drawerTab === 'crypto' && (
                res ? (
                  <div className="table">
                    <table>
                      <thead>
                        <tr>
                          <th>Cryptographic Configuration Field</th>
                          <th>Detected Value</th>
                        </tr>
                      </thead>
                      <tbody>
                        {buildCryptoRows(res).map(([label, value]) => (
                          <tr key={label}>
                            <td><strong>{label}</strong></td>
                            <td>{value}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                ) : (
                  <p className="muted">{selectedScan.message || 'No scan result available yet.'}</p>
                )
              )}

              {drawerTab === 'asset' && (
                <>
                  <div className="kv-grid">
                    {[
                      ['Application Name', meta.application_name],
                      ['Environment', meta.environment],
                      ['Application Criticality', meta.application_criticality],
                      ['Data Classification', meta.data_classification],
                      ['Confidentiality Period', meta.confidentiality_period],
                      ['Deployment Model', meta.deployment_type],
                      ['Hosting Platform', meta.hosting_type],
                      ['Location', meta.location],
                      ['Asset Name', res?.actual_asset_name || meta.asset_name],
                      ['IP Address / FQDN', meta.ip_address || meta.hostname || selectedScan.host],
                      ['Asset Type', res?.detected_asset_type || meta.asset_type],
                      ['Discovered Open Ports', res?.discovered_open_ports?.join(', ') || (selectedScan.port > 0 ? String(selectedScan.port) : 'Auto-detect')],
                      ...(res?.subnet ? [['Live Hosts in Subnet', String(res.live_hosts_count ?? (res.discovered_hosts || []).length)]] : []),
                    ].map(([k, v]) => (
                      <div className="kv-item" key={k}>
                        <span>{k}</span>
                        <strong>{v || '-'}</strong>
                      </div>
                    ))}
                  </div>

                  {(() => {
                    const hostList = Array.isArray(res?.discovered_hosts) && res.discovered_hosts.length > 0
                      ? res.discovered_hosts
                      : res
                        ? [{
                            host: selectedScan.host,
                            actual_name: res.actual_asset_name || meta.asset_name || selectedScan.host,
                            asset_type: res.detected_asset_type || meta.asset_type || 'Server',
                            open_ports: res.discovered_open_ports || (selectedScan.port > 0 ? [selectedScan.port] : []),
                            tls_ports: res.tls_ports || (selectedScan.port > 0 ? [selectedScan.port] : []),
                            hybrid_groups: res.hybrid_groups || [],
                            certificates_count: (res.certificates || []).length,
                          }]
                        : [];

                    return (
                      <div style={{ marginTop: 16 }}>
                        <h3 style={{ marginBottom: 8 }}>
                          Discovered Assets ({hostList.length})
                        </h3>
                        {hostList.length === 0 ? (
                          <p className="muted">No discovered assets recorded for this scan yet.</p>
                        ) : (
                          <div className="table">
                            <table>
                              <thead>
                                <tr>
                                  <th>#</th>
                                  <th>Asset Name</th>
                                  <th>Asset Type</th>
                                  <th>IP Address / Host</th>
                                  <th>Open Ports</th>
                                  <th>TLS Ports</th>
                                  <th>Hybrid / PQC</th>
                                  <th>Certificates</th>
                                </tr>
                              </thead>
                              <tbody>
                                {hostList.map((h, i) => (
                                  <tr key={`${h.host}-${i}`}>
                                    <td>{i + 1}</td>
                                    <td><strong>{h.actual_name || h.host}</strong></td>
                                    <td>{h.asset_type || 'Server'}</td>
                                    <td><code>{h.host}</code></td>
                                    <td>{(h.open_ports || []).join(', ') || '-'}</td>
                                    <td>{(h.tls_ports || []).join(', ') || 'None'}</td>
                                    <td>{(h.hybrid_groups || []).join(', ') || 'None'}</td>
                                    <td>{h.certificates_count ?? (h.certificates || []).length ?? 0}</td>
                                  </tr>
                                ))}
                              </tbody>
                            </table>
                          </div>
                        )}
                      </div>
                    );
                  })()}
                </>
              )}

              {drawerTab === 'raw' && (
                res ? (
                  <>
                    {Array.isArray(res.discovered_hosts) && res.discovered_hosts.length > 0 && (
                      <div style={{ marginBottom: 14 }}>
                        <h3 style={{ marginBottom: 6 }}>
                          Discovered Hosts in Subnet ({res.subnet || selectedScan.host}) — {res.discovered_hosts.length} Live
                        </h3>
                        <div className="table">
                          <table>
                            <thead>
                              <tr>
                                <th>Actual Asset Name</th>
                                <th>Asset Type</th>
                                <th>Host IP</th>
                                <th>Open Ports</th>
                                <th>TLS Ports</th>
                                <th>Hybrid / PQC</th>
                                <th>Certificates</th>
                              </tr>
                            </thead>
                            <tbody>
                              {res.discovered_hosts.map((h) => (
                                <tr key={h.host}>
                                  <td><strong>{h.actual_name || h.host}</strong></td>
                                  <td>{h.asset_type || 'Server'}</td>
                                  <td><code>{h.host}</code></td>
                                  <td>{(h.open_ports || []).join(', ') || '-'}</td>
                                  <td>{(h.tls_ports || []).join(', ') || 'None'}</td>
                                  <td>{(h.hybrid_groups || []).join(', ') || 'None'}</td>
                                  <td>{h.certificates_count ?? 0}</td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </div>
                      </div>
                    )}
                    <p><strong>Hybrid / PQC groups:</strong> {res.hybrid_groups?.join(', ') || 'None'}</p>
                    <p><strong>Protocols:</strong> {(res.protocols || []).filter((p) => p.enabled).map((p) => `${p.type} ${p.version}`).join(', ') || 'None'}</p>
                    <div className="table" style={{ marginTop: 10 }}>
                      <table>
                        <thead>
                          <tr>
                            <th>Status</th>
                            <th>TLS</th>
                            <th>Cipher Suite</th>
                            <th>Bits</th>
                            <th>Strength</th>
                          </tr>
                        </thead>
                        <tbody>
                          {(res.ciphers || []).slice(0, 60).map((c, idx) => (
                            <tr key={idx}>
                              <td>{c.status}</td>
                              <td>{c.sslversion}</td>
                              <td><code>{c.cipher}</code></td>
                              <td>{c.bits || '-'}</td>
                              <td>{c.strength || '-'}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </>
                ) : (
                  <p className="muted">No protocol/cipher evidence available.</p>
                )
              )}
            </div>
          </div>
        );
      })()}

      {showAccountDrawer && (
        <div className="drawer-backdrop" onClick={() => setShowAccountDrawer(false)}>
          <div className="drawer" onClick={(e) => e.stopPropagation()}>
            <div className="dialog-top">
              <h2>Risk Account & Settings</h2>
              <button onClick={() => setShowAccountDrawer(false)}>Close</button>
            </div>
            <p className="muted">
              Enter the Admin Bearer token configured in <code>backend/.env</code> (<code>ADMIN_TOKEN</code>) to authorize risk treatments and overrides.
            </p>
            <div className="form">
              <label className="wide">
                Admin Bearer Token
                <input
                  type="password"
                  value={adminTokenInput}
                  onChange={(e) => setAdminTokenInput(e.target.value)}
                />
              </label>
              <div className="inline wide">
                <button
                  className="primary"
                  onClick={async () => {
                    const token = adminTokenInput.trim();
                    setAdminToken(token);
                    try {
                      await apiFetch('/api/auth/verify', { method: 'POST', body: '{}' });
                      setShowAccountDrawer(false);
                      setMessage({ type: 'ok', text: 'Signed in: Bearer token verified.' });
                    } catch (err) {
                      setMessage({ type: 'error', text: err.message });
                    }
                  }}
                >
                  Sign in / Save
                </button>
                <button
                  onClick={() => {
                    setAdminToken('');
                    setAdminTokenInput('');
                    setShowAccountDrawer(false);
                  }}
                >
                  Sign out
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
