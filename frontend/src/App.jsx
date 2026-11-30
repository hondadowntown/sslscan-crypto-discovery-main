import React, { useEffect, useState } from 'react';
import * as XLSX from 'xlsx';
import { apiFetch, apiUrl, getAdminToken, setAdminToken } from './api.js';
import QuantumReadinessView from './QuantumReadinessView.jsx';

const ASSET_TYPES = ['Auto-detect', 'Server', 'Network', 'Database', 'Storage', 'Endpoint', 'CCTV', 'Firewall', 'Switch', 'Load Balancer', 'Other'];
const DEPLOYMENT_MODELS = ['On-premises', 'Cloud', 'Hybrid'];
const HOSTING_PLATFORMS = ['On-premises', 'AWS', 'Azure', 'GCP', 'Private Cloud', 'SaaS', 'Hybrid'];
const DISCOVERY_METHODS = [
  { id: 'individual', label: 'Add Individual Assets', hint: 'Manually specify known infrastructure targets.' },
  { id: 'subnet', label: 'Automatic Subnet Discovery', hint: 'Discover live assets within authorized network ranges.' },
  { id: 'both', label: 'Both — Individual Assets and Subnets', hint: 'Combine known targets with automatic discovery.' },
];
const ENVIRONMENTS = ['Production', 'Disaster Recovery', 'UAT', 'Development', 'Testing', 'Shared'];

const EXCEL_HEADERS = [
  'Application / System Name',
  'Application Environment',
  'Infrastructure Deployment Model',
  'Hosting Platform',
  'Data Center / Location',
  'IP Address / FQDN',
  'Asset Name',
  'Asset Type',
  'Service Ports',
];

const EMPTY_INFRA_ASSET = {
  ip_address: '',
  asset_name: '',
  asset_type: 'Auto-detect',
  service_ports: '443',
};

const INITIAL_SCOPE_FORM = {
  application_name: '',
  environment: 'Production',
  deployment_model: 'Hybrid',
  hosting_platform: 'On-premises',
  location: '',
  discovery_method: 'individual',
  subnet_cidr: '',
  timeout: 10,
  certificate: true,
  groups: true,
  signatures: true,
  authorized: true,
};

const NAV_DISCOVERY = [
  { id: 'new', label: 'New Scan' },
  { id: 'history', label: 'Scan History' },
  { id: 'assets', label: 'Cryptographic Inventory' },
  { id: 'analytics', label: 'Scan Analytics' },
  { id: 'setup', label: 'Scanner Setup' },
  { id: 'logs', label: 'Audit Logs' },
];

const NAV_RISK = [
  { id: 'register', label: 'Risk Register' },
  { id: 'readiness', label: 'Quantum Readiness' },
  { id: 'treatment', label: 'Risk Treatment' },
];

const ALL_TABS = [{ id: 'overview', label: 'Overview', group: 'Dashboard' },
  ...NAV_DISCOVERY.map((t) => ({ ...t, group: 'Discovery' })),
  ...NAV_RISK.map((t) => ({ ...t, group: 'Risk Management' })),
];

function bandForCell(impact, likelihood) {
  const score = impact * likelihood;
  if (score >= 16) return 'critical';
  if (score >= 10) return 'high';
  if (score >= 5) return 'medium';
  return 'low';
}

const DEFAULT_HEATMAP = [5, 4, 3, 2, 1].map((impact) => ({
  impact,
  cells: [1, 2, 3, 4, 5].map((likelihood) => ({
    likelihood,
    count: 0,
    band: bandForCell(impact, likelihood),
  })),
}));

function sevBadge(sev = 'Unknown') {
  const s = sev.toLowerCase();
  if (s === 'critical' || s === 'failed') return 'badge critical';
  if (s === 'high' || s === 'request sent' || s.includes('warning') || s === 'running' || s === 'assessing') return 'badge high';
  if (s === 'medium') return 'badge medium';
  if (s === 'low' || s === 'completed') return 'badge low';
  return 'badge unknown';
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
  const [tab, setTab] = useState('overview');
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
  const [infraAssets, setInfraAssets] = useState([{ ...EMPTY_INFRA_ASSET }]);
  const [excelRows, setExcelRows] = useState([]);
  const [excelFileName, setExcelFileName] = useState('');
  const [bulkAuthorized, setBulkAuthorized] = useState(true);

  async function loadAll() {
    try {
      const qAsset = assetFilter ? `asset_id=${encodeURIComponent(assetFilter)}` : '';
      const ovQuery = [qAsset, `mode=${sevMode}`].filter(Boolean).join('&');
      const [ov, sc, as, rk, wk, an, au] = await Promise.all([
        apiFetch(`/api/risk/overview?${ovQuery}`).catch(() => null),
        apiFetch('/api/scans').catch(() => []),
        apiFetch('/api/assets').catch(() => []),
        apiFetch(`/api/risk/register${qAsset ? `?${qAsset}` : ''}`).catch(() => []),
        apiFetch('/api/workers').catch(() => []),
        apiFetch('/api/analytics/overview').catch(() => null),
        apiFetch('/api/audit').catch(() => []),
      ]);
      setOverview(ov);
      setScans(sc);
      setAssets(as);
      setRisks(rk);
      setWorkers(wk);
      setAnalytics(an);
      setAudit(au);
    } catch (err) {
      setMessage({ type: 'error', text: err.message });
    }
  }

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
      setMessage({ type: 'ok', text: `Signed in as ${res.actor || 'admin'}.` });
    } catch (err) {
      setLoginError(err.message);
    }
  }

  function handleLogout() {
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
      const useIndividual = scopeForm.discovery_method === 'individual' || scopeForm.discovery_method === 'both';
      const useSubnet = scopeForm.discovery_method === 'subnet' || scopeForm.discovery_method === 'both';

      if (useIndividual) {
        for (const asset of infraAssets) {
          const target = (asset.ip_address || asset.asset_name || '').trim();
          if (!target) {
            throw new Error('Each individual asset requires an IP Address / FQDN.');
          }
          const ports = String(asset.service_ports || '443')
            .split(',')
            .map((p) => Number(p.trim()))
            .filter((p) => Number.isInteger(p) && p >= 1 && p <= 65535);
          const portList = ports.length ? ports : [443];

          for (const port of portList) {
            items.push({
              application_name: scopeForm.application_name,
              environment: scopeForm.environment,
              hosting_type: scopeForm.hosting_platform,
              deployment_type: scopeForm.deployment_model,
              location: scopeForm.location,
              asset_name: asset.asset_name || scopeForm.application_name,
              ip_address: target,
              hostname: target,
              asset_type: asset.asset_type,
              service_ports: String(port),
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
        const rawTargets = String(scopeForm.subnet_cidr || '')
          .split(',')
          .map((t) => t.trim())
          .filter(Boolean);
        if (rawTargets.length === 0) {
          throw new Error('Enter at least one Subnet / IP / Host target for subnet discovery.');
        }
        for (const t of rawTargets) {
          items.push({
            application_name: scopeForm.application_name,
            environment: scopeForm.environment,
            hosting_type: scopeForm.hosting_platform,
            deployment_type: scopeForm.deployment_model,
            location: scopeForm.location,
            asset_name: `${scopeForm.application_name} (${t})`,
            ip_address: t,
            hostname: t,
            asset_type: 'Auto-detect',
            service_ports: '443',
            port: 443,
            timeout: scopeForm.timeout,
            certificate: scopeForm.certificate,
            groups: scopeForm.groups,
            signatures: scopeForm.signatures,
          });
        }
      }

      const res = await apiFetch('/api/scans/bulk', {
        method: 'POST',
        body: JSON.stringify({ items, authorized: scopeForm.authorized }),
      });
      setMessage({
        type: 'ok',
        text: `Request Created for ${res.queued_count} endpoint(s) under "${scopeForm.application_name}".`,
      });
      setScopeForm({ ...INITIAL_SCOPE_FORM });
      setInfraAssets([{ ...EMPTY_INFRA_ASSET }]);
      await loadAll();
      setTab('history');
    } catch (err) {
      setMessage({ type: 'error', text: err.message });
    }
  }

  function downloadExcelTemplate() {
    const sample = [{
      'Application / System Name': 'Enterprise ERP',
      'Application Environment': 'Production',
      'Infrastructure Deployment Model': 'Hybrid',
      'Hosting Platform': 'On-premises',
      'Data Center / Location': 'Riyadh, Saudi Arabia',
      'IP Address / FQDN': 'example.com',
      'Asset Name': 'ERP-DB-01',
      'Asset Type': 'Auto-detect',
      'Service Ports': '443',
    }];
    const ws = XLSX.utils.json_to_sheet(sample, { header: EXCEL_HEADERS });
    const wb = XLSX.utils.book_new();
    XLSX.utils.book_append_sheet(wb, ws, 'ScanScope');
    XLSX.writeFile(wb, 'sslscan-scope-template.xlsx');
  }

  function handleExcelUpload(e) {
    const file = e.target.files?.[0];
    if (!file) return;
    setExcelFileName(file.name);
    const reader = new FileReader();
    reader.onload = (evt) => {
      try {
        const wb = XLSX.read(evt.target.result, { type: 'array' });
        const sheet = wb.Sheets[wb.SheetNames[0]];
        const raw = XLSX.utils.sheet_to_json(sheet, { defval: '' });
        const mapped = raw.map((row) => {
          const get = (...keys) => {
            for (const k of keys) {
              const found = Object.keys(row).find((rk) => rk.trim().toLowerCase() === k.toLowerCase());
              if (found && String(row[found]).trim() !== '') return String(row[found]).trim();
            }
            return '';
          };
          const portsRaw = get('Service Ports', 'Port', 'port') || '443';
          const firstPort = Number(portsRaw.split(',')[0].trim()) || 443;
          const ipOrFqdn = get('IP Address / FQDN', 'IP Address', 'Hostname', 'ip_address', 'hostname');
          return {
            _selected: true,
            application_name: get('Application / System Name', 'Application Name', 'Asset Name'),
            environment: get('Application Environment', 'Environment', 'environment') || 'Production',
            deployment_type: get('Infrastructure Deployment Model', 'Deployment Type', 'deployment_type') || 'Hybrid',
            hosting_type: get('Hosting Platform', 'Hosting Type', 'hosting_type') || 'On-premises',
            location: get('Data Center / Location', 'Location', 'location'),
            ip_address: ipOrFqdn,
            hostname: ipOrFqdn,
            asset_name: get('Asset Name', 'Asset Name / Hostname', 'asset_name'),
            asset_type: get('Asset Type', 'asset_type') || 'Auto-detect',
            service_ports: portsRaw,
            port: firstPort,
          };
        });
        setExcelRows(mapped);
        setMessage({ type: 'ok', text: `Loaded ${mapped.length} row(s) from ${file.name}. Review below and click Import & Queue.` });
      } catch (err) {
        setMessage({ type: 'error', text: `Could not parse Excel file: ${err.message}` });
      }
    };
    reader.readAsArrayBuffer(file);
  }

  async function handleBulkScan() {
    setMessage(null);
    const selectedRows = excelRows.filter((r) => r._selected);
    if (selectedRows.length === 0) {
      setMessage({ type: 'error', text: 'Select at least one row to import and scan.' });
      return;
    }
    const expandedItems = [];
    for (const row of selectedRows) {
      const ports = String(row.service_ports || row.port || '443')
        .split(',')
        .map((p) => Number(p.trim()))
        .filter((p) => Number.isInteger(p) && p >= 1 && p <= 65535);
      const portList = ports.length ? ports : [443];
      for (const port of portList) {
        expandedItems.push({ ...row, port, service_ports: String(port) });
      }
    }
    try {
      const res = await apiFetch('/api/scans/bulk', {
        method: 'POST',
        body: JSON.stringify({ items: expandedItems, authorized: true }),
      });
      setMessage({
        type: 'ok',
        text: `Queued ${res.queued_count} scan(s)${res.error_count ? ` (${res.error_count} skipped)` : ''}.`,
      });
      setExcelRows([]);
      setExcelFileName('');
      setBulkAuthorized(true);
      await loadAll();
      setTab('history');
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
    setScopeForm({
      ...INITIAL_SCOPE_FORM,
      application_name: meta.application_name || meta.asset_name || '',
      environment: meta.environment || 'Production',
      deployment_model: meta.deployment_type || 'Hybrid',
      hosting_platform: meta.hosting_type || 'On-premises',
      location: meta.location || '',
      discovery_method: 'individual',
      timeout: Number(opts.timeout || 10),
      certificate: opts.certificate !== undefined ? Boolean(opts.certificate) : true,
      groups: opts.groups !== undefined ? Boolean(opts.groups) : true,
      signatures: opts.signatures !== undefined ? Boolean(opts.signatures) : true,
      authorized: true,
    });
    setInfraAssets([{
      ip_address: meta.ip_address || meta.hostname || scan.host || '',
      asset_name: meta.asset_name || '',
      asset_type: meta.asset_type || 'Auto-detect',
      service_ports: String(scan.port || opts.port || 443),
    }]);
    setSelectedScan(null);
    setTab('new');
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
      <aside className="sidebar">
        <div className="brand" onClick={() => setTab('overview')}>
          <img src="/zeno-logo.png" alt="ZENO Quantum Clarity" className="brand-logo" />
        </div>

        <nav aria-label="Dashboard">
          <button
            aria-current={tab === 'overview' ? 'page' : undefined}
            onClick={() => setTab('overview')}
          >
            Overview
          </button>
        </nav>

        <p className="nav-label">Discovery</p>
        <nav aria-label="Discovery">
          {NAV_DISCOVERY.map((item) => (
            <button
              key={item.id}
              aria-current={tab === item.id ? 'page' : undefined}
              onClick={() => setTab(item.id)}
            >
              {item.label}
            </button>
          ))}
        </nav>

        <p className="nav-label">Risk Management</p>
        <nav aria-label="Risk management">
          {NAV_RISK.map((item) => (
            <button
              key={item.id}
              aria-current={tab === item.id ? 'page' : undefined}
              onClick={() => setTab(item.id)}
            >
              {item.label}
            </button>
          ))}
        </nav>
      </aside>

      <main>
        <div className="top">
          <p className="eyebrow">{currentTab.group}</p>
          <div className="top-actions">
            <button onClick={() => setShowAccountDrawer(true)}>Risk settings</button>
            <button onClick={() => setShowAccountDrawer(true)}>Risk account</button>
            <button onClick={handleLogout}>Sign out</button>
          </div>
        </div>

        <header>
          <div>
            <h1>{currentTab.label}</h1>
            <p className="muted">
              {tab === 'overview'
                ? 'Scan activity, cryptographic exposure and priority actions.'
                : 'Managed by Node.js + MySQL API and Remote Python Workers.'}
            </p>
          </div>
          {tab === 'overview' && (
            <div className="inline">
              <button className="primary" onClick={() => setTab('new')}>New scan</button>
              <a className="button" href={apiUrl('/api/reports/export')}>Export report</a>
            </div>
          )}
        </header>

        {message && (
          <div id="message" className={message.type === 'error' ? 'error' : ''}>
            {message.text}
          </div>
        )}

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

        {tab === 'overview' && (
          <>
            <div className="cards">
              <div className="metric">
                <span>Assessed assets</span>
                <strong>{overview?.assessed_assets ?? 0}</strong>
              </div>
              <div className="metric">
                <span>Critical findings</span>
                <strong>{overview?.critical_findings ?? 0}</strong>
              </div>
              <div className="metric">
                <span>High findings</span>
                <strong>{overview?.high_findings ?? 0}</strong>
              </div>
              <div className="metric">
                <span>Quantum-vulnerable assets</span>
                <strong>{overview?.quantum_vulnerable_assets ?? 0}</strong>
              </div>
              <div className="metric">
                <span>Quantum readiness</span>
                <strong>{overview?.quantum_readiness ?? 'Unavailable'}</strong>
              </div>
            </div>

            <div className="toolbar" style={{ marginTop: 0 }}>
              <label htmlFor="sev-mode">Severity shown in counts</label>
              <select
                id="sev-mode"
                value={sevMode}
                onChange={(e) => setSevMode(e.target.value)}
              >
                <option value="effective">Effective severity</option>
                <option value="automated">Automated severity</option>
              </select>
              <span className="muted">
                {overview?.total_findings ?? 0} findings · {overview?.open_classical_findings ?? 0} open classical findings · {overview?.active_overrides ?? 0} active overrides
              </span>
            </div>

            <div className="grid">
              <section className="card">
                <h2>Risk heatmap</h2>
                <p className="muted">Open findings by calculated impact and residual likelihood.</p>
                <table className="heat">
                  <thead>
                    <tr>
                      <th>Impact</th>
                      <th>1</th>
                      <th>2</th>
                      <th>3</th>
                      <th>4</th>
                      <th>5</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(overview?.heatmap || DEFAULT_HEATMAP).map((row) => (
                      <tr key={row.impact}>
                        <th>{row.impact}</th>
                        {row.cells.map((cell) => (
                          <td key={cell.likelihood}>
                            <button
                              className={cell.band}
                              onClick={() => setTab('register')}
                              title={`Impact ${row.impact}, Likelihood ${cell.likelihood}: ${cell.count} finding(s)`}
                            >
                              {cell.count}
                            </button>
                          </td>
                        ))}
                      </tr>
                    ))}
                  </tbody>
                </table>
                <details style={{ marginTop: 8 }}>
                  <summary>Complete scoring matrix</summary>
                  <p className="muted">
                    Risk score = Impact × Residual Likelihood (1–4 Low, 5–9 Medium, 10–15 High, 16–25 Critical).
                  </p>
                </details>
              </section>

              <section className="card">
                <h2>Classical and quantum exposure</h2>
                <table className="exposure">
                  <thead>
                    <tr>
                      <th>Severity</th>
                      <th>Classical</th>
                      <th>Quantum</th>
                    </tr>
                  </thead>
                  <tbody>
                    {['Critical', 'High', 'Medium', 'Low', 'Unknown'].map((sev) => {
                      const row = overview?.exposure?.[sev] || { classical: 0, quantum: 0 };
                      return (
                        <tr key={sev}>
                          <td><span className={sevBadge(sev)}>{sev}</span></td>
                          <td className="classical">
                            <div className="bar-wrap">
                              <meter min={0} max={maxExposure} value={row.classical} />
                              <b>{row.classical}</b>
                            </div>
                          </td>
                          <td className="quantum">
                            <div className="bar-wrap">
                              <meter min={0} max={maxExposure} value={row.quantum} />
                              <b>{row.quantum}</b>
                            </div>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
                <details style={{ marginTop: 8 }}>
                  <summary>Severity totals</summary>
                  <p className="muted">
                    Total open findings: {overview?.total_findings ?? 0} ({overview?.open_classical_findings ?? 0} classical, {(overview?.total_findings ?? 0) - (overview?.open_classical_findings ?? 0)} quantum).
                  </p>
                </details>
              </section>
            </div>

            <section className="card">
              <h2>Priority findings</h2>
              {(overview?.priority_findings || []).length === 0 ? (
                <p className="muted">Successful scans populate this view.</p>
              ) : (
                <div className="table priority-table">
                  <table>
                    <thead>
                      <tr>
                        <th>Asset</th>
                        <th>Rule</th>
                        <th>Component</th>
                        <th>Channel</th>
                        <th>Severity</th>
                      </tr>
                    </thead>
                    <tbody>
                      {overview.priority_findings.map((f) => (
                        <tr key={f.id}>
                          <td>{f.asset_id}</td>
                          <td>{f.rule_id}</td>
                          <td>{f.component}</td>
                          <td>{f.channel}</td>
                          <td><span className={sevBadge(f.severity)}>{f.severity}</span></td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </section>

            <section className="card">
              <h2>Supporting assessment information</h2>
              <details>
                <summary>Trends, HNDL and treatment progress</summary>
                <p className="muted">
                  Remote Python workers evaluate TLS handshakes via <code>risk_engine.py</code> and store time-series assessments in MySQL.
                </p>
              </details>
            </section>

            <section className="card">
              <div className="section-head">
                <h2>Recent scans</h2>
                <button className="button" onClick={() => setTab('history')}>View all</button>
              </div>
              <div className="table">
                <table>
                  <thead>
                    <tr>
                      <th>ID</th>
                      <th>Target</th>
                      <th>Status</th>
                      <th>Worker</th>
                      <th>Duration</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(overview?.recent_scans || []).map((s) => (
                      <tr key={s.id}>
                        <td><code>{s.id}</code></td>
                        <td>{s.host}:{s.port}</td>
                        <td><span className={sevBadge(s.status)}>{s.status}</span></td>
                        <td>{s.worker_id || '-'}</td>
                        <td>{s.duration_seconds != null ? `${s.duration_seconds}s` : '-'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          </>
        )}

        {tab === 'new' && (
          <>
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

            <section className="card">
              <div className="section-head" style={{ marginBottom: 12 }}>
                <div>
                  <h2>Bulk Excel Upload (.xlsx / .xls / .csv)</h2>
                  <p className="muted">Download the Excel template, fill in your assets, and select which rows to queue.</p>
                </div>
                <button type="button" className="button" onClick={downloadExcelTemplate}>
                  Download Template (.xlsx)
                </button>
              </div>
              <div className="upload-box">
                <input
                  type="file"
                  accept=".xlsx,.xls,.csv"
                  onChange={handleExcelUpload}
                />
                {excelFileName ? (
                  <span className="badge unknown">Loaded: {excelFileName} ({excelRows.length} rows)</span>
                ) : (
                  <span className="muted">Choose an .xlsx, .xls, or .csv file to preview rows</span>
                )}
              </div>

              {excelRows.length > 0 && (() => {
                const selectedCount = excelRows.filter((r) => r._selected).length;
                const allSelected = selectedCount === excelRows.length;
                return (
                  <>
                    <div className="inline" style={{ marginBottom: 8 }}>
                      <button
                        type="button"
                        onClick={() => setExcelRows(excelRows.map((r) => ({ ...r, _selected: true })))}
                      >
                        Select All ({excelRows.length})
                      </button>
                      <button
                        type="button"
                        onClick={() => setExcelRows(excelRows.map((r) => ({ ...r, _selected: false })))}
                      >
                        Deselect All
                      </button>
                      <span className="muted">{selectedCount} of {excelRows.length} selected</span>
                    </div>
                    <div className="table" style={{ maxHeight: 280, marginBottom: 12 }}>
                      <table>
                        <thead>
                          <tr>
                            <th style={{ width: 36 }}>
                              <input
                                type="checkbox"
                                aria-label="Select all uploaded rows"
                                checked={allSelected}
                                onChange={(e) => setExcelRows(excelRows.map((r) => ({ ...r, _selected: e.target.checked })))}
                              />
                            </th>
                            <th>Application / System</th>
                            <th>Environment</th>
                            <th>Hosting</th>
                            <th>Asset Name</th>
                            <th>IP / FQDN</th>
                            <th>Asset Type</th>
                            <th>Deployment</th>
                            <th>OS / Platform</th>
                            <th>Service Ports</th>
                          </tr>
                        </thead>
                        <tbody>
                          {excelRows.map((r, idx) => (
                            <tr key={idx}>
                              <td>
                                <input
                                  type="checkbox"
                                  aria-label={`Select row ${idx + 1}`}
                                  checked={Boolean(r._selected)}
                                  onChange={(e) => {
                                    const next = [...excelRows];
                                    next[idx] = { ...next[idx], _selected: e.target.checked };
                                    setExcelRows(next);
                                  }}
                                />
                              </td>
                              <td>{r.application_name || '-'}</td>
                              <td>{r.environment}</td>
                              <td>{r.hosting_type}</td>
                              <td>{r.asset_name || '-'}</td>
                              <td>{r.ip_address || '-'}</td>
                              <td>{r.asset_type}</td>
                              <td>{r.deployment_type}</td>
                              <td>{r.operating_system}</td>
                              <td>{r.service_ports || r.port}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                    <button
                      type="button"
                      className="primary"
                      disabled={selectedCount === 0}
                      onClick={handleBulkScan}
                    >
                      Import &amp; Queue {selectedCount} Selected Scan(s)
                    </button>
                  </>
                );
              })()}
            </section>
          </>
        )}

        {tab === 'history' && (() => {
          const totalCount = scans.length;
          const completedCount = scans.filter((s) => s.status === 'Completed' || s.status === 'Completed with Warnings').length;
          const activeCount = scans.filter((s) => ['Request Created', 'Request Sent', 'Queued', 'Running', 'Assessing'].includes(s.status)).length;
          const failedCount = scans.filter((s) => s.status === 'Failed').length;

          const q = historySearch.trim().toLowerCase();
          const filteredScans = scans.filter((s) => {
            if (historyStatusFilter === 'ACTIVE' && !['Request Created', 'Request Sent', 'Queued', 'Running', 'Assessing'].includes(s.status)) return false;
            if (historyStatusFilter === 'COMPLETED' && !['Completed', 'Completed with Warnings'].includes(s.status)) return false;
            if (historyStatusFilter === 'FAILED' && s.status !== 'Failed') return false;
            if (!q) return true;
            const meta = s.asset_metadata || {};
            return [s.id, s.host, String(s.port), s.status, s.worker_id, meta.asset_id, meta.asset_name]
              .filter(Boolean)
              .some((v) => String(v).toLowerCase().includes(q));
          });

          const totalFiltered = filteredScans.length;
          const totalPages = Math.max(1, Math.ceil(totalFiltered / historyPageSize));
          const safePage = Math.min(historyPage, totalPages);
          const startIdx = (safePage - 1) * historyPageSize;
          const pagedScans = filteredScans.slice(startIdx, startIdx + historyPageSize);

          return (
            <>
              <div className="history-stats">
                <button
                  type="button"
                  className={`history-stat ${historyStatusFilter === 'ALL' ? 'active' : ''}`}
                  onClick={() => { setHistoryStatusFilter('ALL'); setHistoryPage(1); }}
                >
                  <span>Total Scans</span>
                  <strong>{totalCount}</strong>
                </button>
                <button
                  type="button"
                  className={`history-stat ${historyStatusFilter === 'COMPLETED' ? 'active' : ''}`}
                  onClick={() => { setHistoryStatusFilter('COMPLETED'); setHistoryPage(1); }}
                >
                  <span>Completed</span>
                  <strong className="low">{completedCount}</strong>
                </button>
                <button
                  type="button"
                  className={`history-stat ${historyStatusFilter === 'ACTIVE' ? 'active' : ''}`}
                  onClick={() => { setHistoryStatusFilter('ACTIVE'); setHistoryPage(1); }}
                >
                  <span>In Progress (Created / Sent)</span>
                  <strong className="high">{activeCount}</strong>
                </button>
                <button
                  type="button"
                  className={`history-stat ${historyStatusFilter === 'FAILED' ? 'active' : ''}`}
                  onClick={() => { setHistoryStatusFilter('FAILED'); setHistoryPage(1); }}
                >
                  <span>Failed</span>
                  <strong className="critical">{failedCount}</strong>
                </button>
              </div>

              <section className="card">
                <div className="history-toolbar">
                  <input
                    type="search"
                    className="history-search"
                    placeholder="Search by Scan ID, Host, IP, Asset Name, or Worker..."
                    value={historySearch}
                    onChange={(e) => { setHistorySearch(e.target.value); setHistoryPage(1); }}
                  />
                  <div className="pill-group">
                    {[
                      ['ALL', 'All'],
                      ['ACTIVE', 'In Progress'],
                      ['COMPLETED', 'Completed'],
                      ['FAILED', 'Failed'],
                    ].map(([val, label]) => (
                      <button
                        key={val}
                        type="button"
                        className={`pill-btn ${historyStatusFilter === val ? 'active' : ''}`}
                        onClick={() => { setHistoryStatusFilter(val); setHistoryPage(1); }}
                      >
                        {label}
                      </button>
                    ))}
                  </div>
                </div>

                <div className="table">
                  <table>
                    <thead>
                      <tr>
                        <th>Scan ID &amp; Time</th>
                        <th>Asset / Target</th>
                        <th>Status</th>
                        <th>Worker</th>
                        <th>Duration</th>
                        <th>Details</th>
                        <th>Actions</th>
                      </tr>
                    </thead>
                    <tbody>
                      {pagedScans.length === 0 ? (
                        <tr>
                          <td colSpan={7} className="muted" style={{ textAlign: 'center', padding: 18 }}>
                            No scans match your current filter.
                          </td>
                        </tr>
                      ) : (
                        pagedScans.map((s) => {
                          const meta = s.asset_metadata || {};
                          return (
                            <tr key={s.id}>
                              <td>
                                <code>{s.id}</code>
                                <small style={{ display: 'block' }}>
                                  {s.created_at ? new Date(s.created_at).toLocaleString() : '-'}
                                </small>
                              </td>
                              <td className="target-cell">
                                <strong>{meta.asset_name || `${s.host}:${s.port}`}</strong>
                                <small>
                                  {s.host}:{s.port}
                                  {meta.asset_id ? ` · ${meta.asset_id}` : ''}
                                  {meta.environment ? ` · ${meta.environment}` : ''}
                                </small>
                              </td>
                              <td><span className={sevBadge(s.status)}>{s.status}</span></td>
                              <td>{s.worker_id || '-'}</td>
                              <td>{s.duration_seconds != null ? `${s.duration_seconds}s` : '-'}</td>
                              <td style={{ maxWidth: 260 }}>{s.message}</td>
                              <td>
                                <div className="inline">
                                  <button type="button" onClick={() => inspectScan(s.id)}>Inspect</button>
                                  <button
                                    type="button"
                                    className="primary"
                                    disabled={rescanningId === s.id}
                                    onClick={() => handleRescan(s.id)}
                                    title="Queue this exact scan & asset metadata again"
                                  >
                                    {rescanningId === s.id ? 'Sending…' : 'Re-send'}
                                  </button>
                                  <button
                                    type="button"
                                    onClick={() => loadScanIntoForm(s)}
                                    title="Open fields in New Scan form to edit before sending"
                                  >
                                    Edit
                                  </button>
                                  <button
                                    type="button"
                                    className="danger-btn"
                                    disabled={deletingId === s.id}
                                    onClick={() => handleDeleteScan(s.id)}
                                  >
                                    {deletingId === s.id ? 'Deleting…' : 'Delete'}
                                  </button>
                                </div>
                              </td>
                            </tr>
                          );
                        })
                      )}
                    </tbody>
                  </table>
                </div>

                <div className="pagination-bar">
                  <div className="inline">
                    <span className="muted">
                      Showing {totalFiltered === 0 ? 0 : startIdx + 1}–{Math.min(startIdx + historyPageSize, totalFiltered)} of {totalFiltered}
                    </span>
                    <select
                      aria-label="Rows per page"
                      value={historyPageSize}
                      onChange={(e) => { setHistoryPageSize(Number(e.target.value)); setHistoryPage(1); }}
                    >
                      <option value={10}>10 / page</option>
                      <option value={25}>25 / page</option>
                      <option value={50}>50 / page</option>
                    </select>
                  </div>
                  <div className="pagination-controls">
                    <button
                      type="button"
                      disabled={safePage <= 1}
                      onClick={() => setHistoryPage(safePage - 1)}
                    >
                      Previous
                    </button>
                    {Array.from({ length: totalPages }, (_, i) => i + 1).map((p) => (
                      <button
                        key={p}
                        type="button"
                        className={p === safePage ? 'active' : ''}
                        onClick={() => setHistoryPage(p)}
                      >
                        {p}
                      </button>
                    ))}
                    <button
                      type="button"
                      disabled={safePage >= totalPages}
                      onClick={() => setHistoryPage(safePage + 1)}
                    >
                      Next
                    </button>
                  </div>
                </div>
              </section>
            </>
          );
        })()}

        {tab === 'assets' && (
          <section className="card">
            <div className="table">
              <table>
                <thead>
                  <tr>
                    <th>Asset ID</th>
                    <th>Asset Name</th>
                    <th>Type</th>
                    <th>Target</th>
                    <th>OS / Version</th>
                    <th>Environment</th>
                    <th>Location</th>
                    <th>Owner</th>
                    <th>Criticality</th>
                    <th>Latest Scan</th>
                  </tr>
                </thead>
                <tbody>
                  {assets.map((a) => {
                    const ctx = a.context || {};
                    return (
                      <tr key={a.id}>
                        <td>{ctx.asset_id || '-'}</td>
                        <td>{ctx.asset_name || '-'}</td>
                        <td>{ctx.asset_type || '-'}</td>
                        <td>{a.id}</td>
                        <td>{[ctx.operating_system, ctx.os_version].filter(Boolean).join(' ') || '-'}</td>
                        <td>{ctx.environment || '-'}</td>
                        <td>{ctx.location || '-'}</td>
                        <td>{ctx.asset_owner || '-'}</td>
                        <td>{ctx.criticality ? <span className={sevBadge(ctx.criticality)}>{ctx.criticality}</span> : '-'}</td>
                        <td><code>{a.latest_scan_id || '-'}</code></td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </section>
        )}

        {tab === 'analytics' && (
          <section className="card">
            <h2>Protocol & PQC Adoption</h2>
            <p><strong>Total assets:</strong> {analytics?.total_assets ?? 0} · <strong>Hybrid/PQC ready:</strong> {analytics?.hybrid_ready_assets ?? 0}</p>
            <div className="table">
              <table>
                <thead>
                  <tr><th>Protocol</th><th>Enabled Assets</th></tr>
                </thead>
                <tbody>
                  {Object.entries(analytics?.protocol_counts || {}).map(([proto, count]) => (
                    <tr key={proto}><td>{proto}</td><td>{count}</td></tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        )}

        {tab === 'setup' && (
          <section className="card">
            <h2>Remote Python Workers</h2>
            <p className="muted">Run <code>python worker/worker.py --api-url http://&lt;NODE_IP&gt;:8000 --token &lt;WORKER_TOKEN&gt;</code> on remote scanner machines.</p>
            <div className="table">
              <table>
                <thead>
                  <tr>
                    <th>Worker ID</th>
                    <th>Hostname</th>
                    <th>Docker</th>
                    <th>SSLScan Version</th>
                    <th>Last Seen</th>
                  </tr>
                </thead>
                <tbody>
                  {workers.map((w) => (
                    <tr key={w.id}>
                      <td><code>{w.id}</code></td>
                      <td>{w.hostname}</td>
                      <td>{w.docker_available ? 'Available' : 'Unavailable'}</td>
                      <td>{w.scanner_version || '-'}</td>
                      <td>{w.last_seen}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        )}

        {tab === 'logs' && (
          <section className="card">
            <div className="table">
              <table>
                <thead>
                  <tr>
                    <th>Time</th>
                    <th>Actor</th>
                    <th>Action</th>
                    <th>Subject</th>
                    <th>Details</th>
                  </tr>
                </thead>
                <tbody>
                  {audit.map((a) => (
                    <tr key={a.id}>
                      <td>{a.created_at}</td>
                      <td>{a.actor}</td>
                      <td>{a.action}</td>
                      <td><code>{a.subject}</code></td>
                      <td>{a.details}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        )}

        {(tab === 'register' || tab === 'treatment') && (
          <section className="card">
            <div className="table register-table">
              <table>
                <thead>
                  <tr>
                    <th>Asset</th>
                    <th>Rule</th>
                    <th>Component</th>
                    <th>Automated</th>
                    <th>Effective</th>
                    <th>State</th>
                    <th>Treatment</th>
                  </tr>
                </thead>
                <tbody>
                  {risks.map((r) => (
                    <tr key={r.id}>
                      <td>{r.asset_id}</td>
                      <td>{r.rule_id}</td>
                      <td>{r.component}</td>
                      <td><span className={sevBadge(r.automated_severity)}>{r.automated_severity}</span></td>
                      <td><span className={sevBadge(r.effective_severity)}>{r.effective_severity}</span></td>
                      <td>{r.state}</td>
                      <td className="inline">
                        <button onClick={() => updateTreatment(r.id, 'In Progress')}>In Progress</button>
                        <button onClick={() => updateTreatment(r.id, 'Resolved')}>Resolve</button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        )}

        {tab === 'readiness' && (() => {
          const readinessRecords = assets
            .filter((a) => !assetFilter || a.id === assetFilter)
            .map((a) => ({
              id: a.latest_scan_id || a.id,
              host: a.host,
              port: a.port,
              asset_metadata: a.context || {},
              result: a.latest,
            }));
          const firstMeta = readinessRecords[0]?.asset_metadata || {};
          return (
            <QuantumReadinessView
              records={readinessRecords}
              appName={assetFilter ? (firstMeta.application_name || firstMeta.asset_name || assetFilter) : 'All Scanned Applications'}
              environment={assetFilter ? (firstMeta.environment || 'Production') : 'All Environments'}
              reference="PQC-ASMT-001"
            />
          );
        })()}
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
                  <h2 style={{ marginTop: 6 }}>{meta.asset_name || `${selectedScan.host}:${selectedScan.port}`}</h2>
                  <p className="muted" style={{ marginBottom: 0 }}>
                    <code>{selectedScan.id}</code> · {selectedScan.host}:{selectedScan.port}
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
                <div className="kv-grid">
                  {[
                    ['Asset ID', meta.asset_id],
                    ['Asset Name', meta.asset_name],
                    ['Asset Type', meta.asset_type],
                    ['Manufacturer', meta.manufacturer],
                    ['Model', meta.model],
                    ['IP Address', meta.ip_address],
                    ['Hostname', meta.hostname || selectedScan.host],
                    ['Operating System', meta.operating_system],
                    ['OS/Firmware Version', meta.os_version],
                    ['Environment', meta.environment],
                    ['Location', meta.location],
                    ['Asset Owner', meta.asset_owner],
                    ['Criticality', meta.criticality],
                  ].map(([k, v]) => (
                    <div className="kv-item" key={k}>
                      <span>{k}</span>
                      <strong>{v || '-'}</strong>
                    </div>
                  ))}
                </div>
              )}

              {drawerTab === 'raw' && (
                res ? (
                  <>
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
