import React, { useCallback, useEffect, useRef, useState } from 'react';
import { Toaster, toast } from 'sonner';
import { apiDownload, apiFetch, getAdminToken, setAdminToken } from './api.js';
import QuantumReadinessView from './QuantumReadinessView.jsx';
import {
  defaultScopesForModel,
  INITIAL_SCOPE_FORM,
  sevBadge,
} from './utils/uiHelpers.js';
import OverviewPage from './pages/OverviewPage.jsx';
import ExecutiveDashboardNewView from './pages/ExecutiveDashboardNewView.jsx';
import {
  AssessmentCoverageDashboardView,
  QuantumReadinessDashboardView,
} from './pages/EnterpriseOverviewDashboards.jsx';
import UserGuideView from './pages/UserGuideView.jsx';
import NewScanPage from './pages/NewScanPage.jsx';
import BusinessPrioritiesPage from './pages/BusinessPrioritiesPage.jsx';
import ArchitectureDiwsPage from './pages/ArchitectureDiwsPage.jsx';
import StartScansPage from './pages/StartScansPage.jsx';
import ScanHistoryPage from './pages/ScanHistoryPage.jsx';
import AssetsPage from './pages/AssetsPage.jsx';
import CryptoInventoryPage from './pages/CryptoInventoryPage.jsx';
import AnalyticsPage from './pages/AnalyticsPage.jsx';
import ScannerSetupPage from './pages/ScannerSetupPage.jsx';
import RiskRegisterPage from './pages/RiskRegisterPage.jsx';
import QuantumReadinessPage from './pages/QuantumReadinessPage.jsx';
import TargetRequirementsPage from './pages/TargetRequirementsPage.jsx';
import MigrationRoadmapPage from './pages/MigrationRoadmapPage.jsx';
import ValidationPlanPage from './pages/ValidationPlanPage.jsx';
import ActionsMilestonesPage from './pages/ActionsMilestonesPage.jsx';
import InventoryRefreshPage from './pages/InventoryRefreshPage.jsx';
import ProgressReportingPage from './pages/ProgressReportingPage.jsx';
import UsersAdminPage from './pages/UsersAdminPage.jsx';
import RolesPermissionsPage from './pages/RolesPermissionsPage.jsx';
import SettingsPage from './pages/SettingsPage.jsx';
import {
  AlgorithmInventoryView,
  CertificateInventoryView,
  CryptographicKeysView,
  CryptoRegisterView,
  DependencyGraphView,
} from './pages/CryptographicInventoryViews.jsx';
import Sidebar from './components/Sidebar.jsx';
import ScanDetailPage from './pages/ScanDetailPage.jsx';

const NAV_DEFINE = [
  { id: 'new', label: 'Engagement & Scope' },
  { id: 'priorities', label: 'Business Priorities' },
  { id: 'architecture', label: 'Architecture & DIWs' },
];

const NAV_DISCOVER = [
  { id: 'setup', label: 'Collection Setup' },
  { id: 'start', label: 'Run Scan / Start' },
  { id: 'history', label: 'Scan History' },
  { id: 'assets', label: 'CBOM Library' },
  { id: 'inventory', label: 'Cryptographic Inventory' },
  { id: 'analytics', label: 'Coverage & Evidence' },
];

const NAV_DIAGNOSE = [
  { id: 'readiness', label: 'PQC Readiness' },
  { id: 'register', label: 'Quantum Risk Register' },
];

const NAV_DESIGN = [
  { id: 'requirements', label: 'Target Requirements' },
  { id: 'roadmap', label: 'Migration Roadmap' },
  { id: 'validation', label: 'Validation Plan' },
];

const NAV_DRIVE = [
  { id: 'treatment', label: 'Actions & Milestones' },
  { id: 'refresh', label: 'Inventory Refresh' },
  { id: 'reporting', label: 'Progress & Reporting' },
];

const NAV_CRYPTO_INV = [
  { id: 'crypto_register', label: 'Cryptographic Asset Register' },
  { id: 'algorithm_inventory', label: 'Algorithm Inventory' },
  { id: 'certificate_inventory', label: 'Certificate Inventory' },
  { id: 'cryptographic_keys', label: 'Cryptographic Keys' },
  { id: 'dependencies', label: 'Dependencies' },
];

const NAV_ADMIN = [
  { id: 'users', label: 'Users' },
  { id: 'roles', label: 'Role / Permission' },
  { id: 'settings', label: 'Settings' },
];

const STAGES = [
  { id: 'define', label: 'Define', defaultTab: 'new' },
  { id: 'discover', label: 'Discover', defaultTab: 'assets' },
  { id: 'diagnose', label: 'Diagnose', defaultTab: 'readiness' },
  { id: 'design', label: 'Design', defaultTab: 'requirements' },
  { id: 'drive', label: 'Drive', defaultTab: 'treatment' },
];

const NAV_OVERVIEW = [
  { id: 'overview', label: 'Executive Dashboard' },
  { id: 'ov_quantum_readiness', label: 'Quantum Readiness Dashboard' },
  { id: 'ov_assessment_coverage', label: 'Assessment Coverage Dashboard' },
  { id: 'user_guide', label: 'User Guide' },
];

const ALL_TABS = [
  ...NAV_OVERVIEW.map((t) => ({ ...t, group: 'Overview', stage: 'discover' })),
  ...NAV_DEFINE.map((t) => ({ ...t, group: '01 Define', stage: 'define' })),
  ...NAV_DISCOVER.map((t) => ({ ...t, group: '02 Discover', stage: 'discover' })),
  ...NAV_CRYPTO_INV.map((t) => ({ ...t, group: '02 Discover / Cryptographic Inventory', stage: 'discover' })),
  ...NAV_DIAGNOSE.map((t) => ({ ...t, group: '03 Diagnose', stage: 'diagnose' })),
  ...NAV_DESIGN.map((t) => ({ ...t, group: '04 Design', stage: 'design' })),
  ...NAV_DRIVE.map((t) => ({ ...t, group: '05 Drive', stage: 'drive' })),
  ...NAV_ADMIN.map((t) => ({ ...t, group: '06 Administration', stage: 'admin' })),
];

const LIGHT_POLL_MS = 5000;
const ENTERPRISE_POLL_MS = 30000;
const TERMINAL_SCAN_STATUSES = ['Completed', 'Completed with Warnings', 'Partially Completed', 'Failed', 'Cancelled'];

// Map of scan id -> terminal status, used to detect scans that finished since the last poll.
function terminalScanMap(scanList) {
  const m = new Map();
  for (const s of scanList || []) {
    if (TERMINAL_SCAN_STATUSES.includes(s.status)) m.set(s.id, s.status);
  }
  return m;
}

const SCAN_HASH_RE = /^scan\/(.+)$/;

function getScanIdFromHash() {
  const m = window.location.hash.replace(/^#\/?/, '').trim().match(SCAN_HASH_RE);
  return m ? decodeURIComponent(m[1]) : '';
}

function getTabFromHash() {
  const hash = window.location.hash.replace(/^#\/?/, '').trim();
  if (SCAN_HASH_RE.test(hash)) return 'scan_detail';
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
  const [theme, setTheme] = useState(() => {
    try {
      return localStorage.getItem('zeno_ui_theme') === 'dark' ? 'dark' : 'light';
    } catch {
      return 'light';
    }
  });
  const [activeMenuKey, setActiveMenuKey] = useState('');
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const navigate = (nextTab, menuKey = '') => {
    const ROUTE_ALIASES = {
      executive_dashboard: ['overview', 'ov-exec'],
      quantum_readiness: ['ov_quantum_readiness', 'ov-qreadiness'],
      assessment_coverage: ['ov_assessment_coverage', 'ov-coverage'],
      user_guide: ['user_guide', 'ov-guide'],
      create_assessment: ['new', 'define-scope'],
      collection_setup: ['setup', 'disc-setup'],
      scan_jobs: ['start', 'disc-run'],
      scanner_fleet: ['setup', 'disc-setup'],
      scan_history: ['history', 'disc-history'],
      cbom: ['assets', 'disc-cbom'],
      infrastructure_inventory: ['inventory', 'disc-inv'],
      services_protocols: ['inventory', 'disc-inv'],
      quantum_vulnerabilities: ['register', 'diag-risk'],
      pqc_discovery: ['readiness', 'diag-pqc'],
      hndl_assessment: ['priorities', 'define-priorities'],
      readiness_assessment: ['readiness', 'diag-pqc'],
      compliance: ['requirements', 'des-req'],
      risk_register: ['register', 'diag-risk'],
      migration_roadmap: ['roadmap', 'des-road'],
      remediation: ['treatment', 'drv-act'],
      reports_exports: ['reporting', 'drv-prog'],
      roles_permissions: ['roles', 'admin-roles'],
      crypto_register: ['crypto_register', 'ci-register'],
      algorithm_inventory: ['algorithm_inventory', 'ci-algorithms'],
      certificate_inventory: ['certificate_inventory', 'ci-certs'],
      cryptographic_keys: ['cryptographic_keys', 'ci-keys'],
      dependencies: ['dependencies', 'ci-deps'],
      applications: ['new', 'define-scope'],
      environments: ['architecture', 'define-arch'],
      cloud_resources: ['architecture', 'define-arch'],
      settings: ['settings', 'admin-settings'],
    };
    const mapped = ROUTE_ALIASES[nextTab];
    const resolvedTab = mapped ? mapped[0] : nextTab;
    const resolvedKey = menuKey || (mapped ? mapped[1] : '');
    setTab(resolvedTab);
    setActiveMenuKey(resolvedKey);
    window.location.hash = `#/${resolvedTab}`;
  };
  const [assetFilter, setAssetFilter] = useState('');
  const [sevMode, setSevMode] = useState('effective');
  // All app notifications go through sonner toasts. `setMessage(null)` is a no-op (toasts dismiss themselves).
  const setMessage = useCallback((m) => {
    if (!m || !m.text) return;
    const show = { error: toast.error, warn: toast.warning, ok: toast.success }[m.type] || toast;
    show(m.text);
  }, []);
  const [showAccountDrawer, setShowAccountDrawer] = useState(false);
  const [adminTokenInput, setAdminTokenInput] = useState(getAdminToken());
  const [isAuthenticated, setIsAuthenticated] = useState(Boolean(getAdminToken()));
  const [loginForm, setLoginForm] = useState({ username: 'admin', password: '' });
  const [loginError, setLoginError] = useState('');
  // 'pending' while asking the backend for an automatic session, 'on' if it gave one, 'off' if not.
  const [autoLogin, setAutoLogin] = useState(getAdminToken() ? 'off' : 'pending');

  const [overview, setOverview] = useState(null);
  const [scans, setScans] = useState([]);
  const [selectedScan, setSelectedScan] = useState(null);
  const [scanDetailId, setScanDetailId] = useState(getScanIdFromHash);
  const scanReturnHashRef = useRef('#/history');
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
  const [enterpriseDashboard, setEnterpriseDashboard] = useState(null);
  const [audit, setAudit] = useState([]);

  const [scopeForm, setScopeForm] = useState(INITIAL_SCOPE_FORM);
  const [scopes, setScopes] = useState(() => defaultScopesForModel(INITIAL_SCOPE_FORM.deployment_model));
  const [savedScopes, setSavedScopes] = useState([]);
  const [activeScopeId, setActiveScopeId] = useState('');
  const [editingScopeId, setEditingScopeId] = useState('');
  const [startingScopes, setStartingScopes] = useState(false);

  // `/enterprise/dashboard` is a full analytics rebuild (MBs of JSON), so it is refreshed on a slower
  // cadence than the light list endpoints. Explicit loadAll() calls after user actions still include it.
  async function loadEnterpriseDashboard() {
    const entDash = await apiFetch('/api/enterprise/dashboard').catch(() => null);
    if (entDash) setEnterpriseDashboard(entDash);
  }

  async function loadAll(opts) {
    const includeEnterprise = opts?.includeEnterprise !== false;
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
        includeEnterprise ? loadEnterpriseDashboard() : Promise.resolve(),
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
    document.documentElement.setAttribute('data-theme', theme);
    try {
      localStorage.setItem('zeno_ui_theme', theme);
    } catch {
      // ignore storage errors
    }
  }, [theme]);

  useEffect(() => {
    const onUnauth = () => {
      setAdminToken('');
      setAdminTokenInput('');
      setIsAuthenticated(false);
      setAutoLogin('pending'); // try an automatic session again before showing the login form
    };
    const onHash = () => {
      setTab(getTabFromHash());
      setScanDetailId(getScanIdFromHash());
    };
    window.addEventListener('zeno:unauthorized', onUnauth);
    window.addEventListener('hashchange', onHash);
    return () => {
      window.removeEventListener('zeno:unauthorized', onUnauth);
      window.removeEventListener('hashchange', onHash);
    };
  }, []);

  // When a scan finishes, refresh the heavy analytics immediately (instead of waiting for the
  // 30s cycle) so every dashboard shows the new results, and refresh an open Inspect drawer.
  const prevTerminalScansRef = useRef(null);
  useEffect(() => {
    const current = terminalScanMap(scans);
    const prev = prevTerminalScansRef.current;
    prevTerminalScansRef.current = current;
    if (prev === null) return; // first load: nothing "just finished"

    const finished = (scans || []).filter((s) => current.has(s.id) && prev.get(s.id) !== current.get(s.id));
    if (finished.length === 0) return;

    loadEnterpriseDashboard();
    const failedCount = finished.filter((s) => s.status === 'Failed' || s.status === 'Cancelled').length;
    const label = finished.length === 1
      ? `Scan ${finished[0].id} (${finished[0].host}${Number(finished[0].port) > 0 ? `:${finished[0].port}` : ''}) finished: ${finished[0].status}.`
      : `${finished.length} scans finished${failedCount ? ` (${failedCount} failed/cancelled)` : ''}.`;
    setMessage({ type: failedCount ? 'warn' : 'ok', text: label });

  }, [scans]);

  useEffect(() => {
    if (isAuthenticated || autoLogin !== 'pending') return undefined;
    let cancelled = false;
    apiFetch('/api/auth/auto-session', { method: 'POST' })
      .then((res) => {
        if (cancelled) return;
        setAdminToken(res.token);
        setAdminTokenInput(res.token);
        setLoginForm({ username: res.actor || 'admin', password: '' });
        setIsAuthenticated(true);
        setAutoLogin('on');
      })
      .catch(() => {
        if (!cancelled) setAutoLogin('off');
      });
    return () => {
      cancelled = true;
    };
  }, [isAuthenticated, autoLogin]);

  useEffect(() => {
    if (!isAuthenticated) return;
    loadAll();
    const isVisible = () => document.visibilityState === 'visible';
    const lightTimer = setInterval(() => {
      if (isVisible()) loadAll({ includeEnterprise: false });
    }, LIGHT_POLL_MS);
    const enterpriseTimer = setInterval(() => {
      if (isVisible()) loadEnterpriseDashboard();
    }, ENTERPRISE_POLL_MS);
    // Catch up immediately when the user returns to the tab.
    const onVisible = () => {
      if (isVisible()) loadAll();
    };
    document.addEventListener('visibilitychange', onVisible);
    return () => {
      clearInterval(lightTimer);
      clearInterval(enterpriseTimer);
      document.removeEventListener('visibilitychange', onVisible);
    };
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

  function handleEditScope(savedScope) {
    if (!savedScope) return;
    const rawItems = Array.isArray(savedScope.items)
      ? savedScope.items
      : (typeof savedScope.items_json === 'string' ? JSON.parse(savedScope.items_json || '[]') : []);
    const first = rawItems[0] || {};
    const ec = first.engine_configs && typeof first.engine_configs === 'object' ? first.engine_configs : {};
    const authC = ec.authenticated || {};
    const cloudC = ec.cloud || {};
    const swC = ec.software || {};
    const kmsC = ec.key_management || {};

    const nextForm = {
      ...INITIAL_SCOPE_FORM,
      application_name: savedScope.application_name || first.application_name || '',
      environment: savedScope.environment || first.environment || 'Production',
      deployment_model: savedScope.deployment_model || first.deployment_type || 'Hybrid',
      application_criticality: first.application_criticality || 'Unknown',
      data_classification: first.data_classification || 'Unknown',
      confidentiality_period: first.confidentiality_period || 'Unknown',
      timeout: first.timeout ?? 10,
      certificate: first.certificate !== undefined ? Boolean(first.certificate) : true,
      groups: first.groups !== undefined ? Boolean(first.groups) : true,
      signatures: first.signatures !== undefined ? Boolean(first.signatures) : true,
      authorized: true,
      discovery_engines: Array.isArray(first.discovery_engines) && first.discovery_engines.length
        ? first.discovery_engines
        : INITIAL_SCOPE_FORM.discovery_engines,
      engine_configs: {
        authenticated: {
          separately_authorized: Boolean(authC.separately_authorized),
          domains: Array.isArray(authC.domains) && authC.domains.length ? authC.domains : ['linux'],
          username: authC.username || '',
          credential_ref: authC.credential_ref || '',
          target_override: authC.target_override || '',
        },
        cloud: {
          separately_authorized: Boolean(cloudC.separately_authorized),
          provider_id: cloudC.provider_id || 'aws',
          account_id: cloudC.account_id || '',
          regions_text: Array.isArray(cloudC.regions) ? cloudC.regions.join(', ') : '',
          credential_ref: cloudC.credential_ref || '',
        },
        software: {
          separately_authorized: Boolean(swC.separately_authorized),
          artifact_type: swC.artifact_type || 'source',
          paths_text: Array.isArray(swC.paths) && swC.paths.length ? swC.paths.join(', ') : '',
        },
        key_management: {
          separately_authorized: Boolean(kmsC.separately_authorized),
          provider: kmsC.provider || 'Enterprise PKI / X.509 CA Hierarchy',
          endpoint: kmsC.endpoint || '',
          credential_ref: kmsC.credential_ref || '',
        },
      },
    };

    // Group items back into infrastructure scopes by hosting_platform + location
    const groupMap = new Map();
    for (const it of rawItems) {
      const platform = it.hosting_type || (nextForm.deployment_model === 'On-premises' ? 'On-premises' : 'Amazon Web Services (AWS)');
      const loc = it.location || '';
      const key = `${platform}||${loc}`;
      if (!groupMap.has(key)) {
        groupMap.set(key, {
          hosting_platform: platform,
          location: loc,
          subnets: [],
          assets: [],
        });
      }
      const g = groupMap.get(key);
      const target = String(it.ip_address || it.hostname || it.host || '').trim();
      const isSubnet = target.includes('/') || it.discovery_method === 'subnet';
      if (isSubnet && target) {
        if (!g.subnets.includes(target)) g.subnets.push(target);
      } else if (target) {
        g.assets.push({
          ip_address: target,
          asset_name: it.asset_name || '',
          asset_type: it.asset_type || 'Auto-detect',
          service_ports: it.port && Number(it.port) > 0 ? String(it.port) : '',
        });
      }
    }

    const rebuiltScopes = Array.from(groupMap.values()).map((g) => {
      const hasSub = g.subnets.length > 0;
      const hasInd = g.assets.length > 0;
      return {
        hosting_platform: g.hosting_platform,
        location: g.location,
        discovery_method: hasSub && hasInd ? 'both' : hasSub ? 'subnet' : 'individual',
        subnet_cidr: g.subnets.join('\n'),
        fs_paths: '',
        container_images: '',
        cbom_version: '1.7',
        assets: hasInd ? g.assets : [{ ip_address: '', asset_name: '', asset_type: 'Auto-detect', service_ports: '' }],
      };
    });

    setEditingScopeId(savedScope.id);
    setScopeForm(nextForm);
    setScopes(rebuiltScopes.length ? rebuiltScopes : defaultScopesForModel(nextForm.deployment_model));
    setMessage({ type: 'ok', text: `Loaded scope "${nextForm.application_name}" for editing.` });
    window.scrollTo({ top: 0, behavior: 'smooth' });
  }

  function handleCancelEditScope() {
    setEditingScopeId('');
    setScopeForm({ ...INITIAL_SCOPE_FORM });
    setScopes(defaultScopesForModel(INITIAL_SCOPE_FORM.deployment_model));
  }

  async function handleStartScan(e) {
    e.preventDefault();
    setMessage(null);
    try {
      const items = [];
      const selectedEngines = Array.isArray(scopeForm.discovery_engines) && scopeForm.discovery_engines.length
        ? scopeForm.discovery_engines
        : ['tls_handshake', 'x509_certificates', 'pqc_groups', 'service_banners'];
      const ec = scopeForm.engine_configs || {};
      const authCfg = ec.authenticated || {};
      const cloudCfg = ec.cloud || {};
      const swCfg = ec.software || {};
      const kmsCfg = ec.key_management || {};

      const authorizedEngines = [
        'infrastructure',
        'network_cryptography',
        'post_quantum',
        ...(selectedEngines.includes('authenticated') && authCfg.separately_authorized ? ['authenticated'] : []),
        ...(selectedEngines.includes('cloud') && cloudCfg.separately_authorized ? ['cloud'] : []),
        ...(selectedEngines.includes('software') && swCfg.separately_authorized ? ['software'] : []),
        ...(selectedEngines.includes('key_management') && kmsCfg.separately_authorized ? ['key_management'] : []),
      ];

      const engineConfigsPayload = {
        authenticated: selectedEngines.includes('authenticated')
          ? {
              enabled: true,
              separately_authorized: Boolean(authCfg.separately_authorized),
              domains: Array.isArray(authCfg.domains) && authCfg.domains.length ? authCfg.domains : ['linux'],
              username: String(authCfg.username || '').trim() || null,
              credential_ref: String(authCfg.credential_ref || '').trim() || null,
              target_override: String(authCfg.target_override || '').trim() || null,
            }
          : null,
        cloud: selectedEngines.includes('cloud')
          ? {
              enabled: true,
              separately_authorized: Boolean(cloudCfg.separately_authorized),
              provider_id: cloudCfg.provider_id || 'aws',
              providers: [cloudCfg.provider_id || 'aws'],
              account_id: String(cloudCfg.account_id || '').trim() || null,
              regions: String(cloudCfg.regions_text || '')
                .split(/[\r\n,;]+/)
                .map((x) => x.trim())
                .filter(Boolean),
              credential_ref: String(cloudCfg.credential_ref || '').trim() || null,
            }
          : null,
        software: selectedEngines.includes('software')
          ? {
              enabled: true,
              separately_authorized: Boolean(swCfg.separately_authorized),
              artifact_type: swCfg.artifact_type || 'source',
              paths: String(swCfg.paths_text || '')
                .split(/[\r\n,;]+/)
                .map((x) => x.trim())
                .filter(Boolean),
            }
          : null,
        key_management: selectedEngines.includes('key_management')
          ? {
              enabled: true,
              separately_authorized: Boolean(kmsCfg.separately_authorized),
              provider: kmsCfg.provider || 'Enterprise PKI / X.509 CA Hierarchy',
              endpoint: String(kmsCfg.endpoint || '').trim() || null,
              credential_ref: String(kmsCfg.credential_ref || '').trim() || null,
            }
          : null,
      };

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
            discovery_engines: selectedEngines,
            authorized_engines: authorizedEngines,
            engine_configs: engineConfigsPayload,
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
                discovery_method: scope.discovery_method,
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
                discovery_engines: selectedEngines,
                authorized_engines: authorizedEngines,
                engine_configs: engineConfigsPayload,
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
              discovery_method: scope.discovery_method,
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
              discovery_engines: selectedEngines,
              authorized_engines: authorizedEngines,
              engine_configs: engineConfigsPayload,
            });
          }
        }
      }

      const isEditing = Boolean(editingScopeId);
      const res = await apiFetch(isEditing ? `/api/scopes/${editingScopeId}` : '/api/scopes', {
        method: isEditing ? 'PUT' : 'POST',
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
        text: isEditing
          ? `Scope "${scopeForm.application_name}" updated (${res.target_count} target(s)).`
          : `Scope saved for "${scopeForm.application_name}" (${res.target_count} target(s)). Complete Business Priorities next.`,
      });
      setActiveScopeId(res.id || editingScopeId);
      setEditingScopeId('');
      setScopeForm({ ...INITIAL_SCOPE_FORM });
      setScopes(defaultScopesForModel(INITIAL_SCOPE_FORM.deployment_model));
      await loadAll();
      if (!isEditing) {
        navigate('priorities', 'define-priorities');
      }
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

  // Scan details open as their own page (#/scan/<id>); Back returns to the page it was opened from.
  function inspectScan(id) {
    if (!id) return;
    if (!SCAN_HASH_RE.test(window.location.hash.replace(/^#\/?/, ''))) {
      scanReturnHashRef.current = window.location.hash || '#/history';
    }
    window.location.hash = `#/scan/${encodeURIComponent(id)}`;
    window.scrollTo(0, 0);
  }

  function closeScanDetail() {
    window.location.hash = scanReturnHashRef.current || '#/history';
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
      if (scanDetailId === id) closeScanDetail();
      setMessage({ type: 'ok', text: `Scan ${id} deleted.` });
      await loadAll();
    } catch (err) {
      setMessage({ type: 'error', text: err.message });
    } finally {
      setDeletingId('');
    }
  }

  // riskId: one id, or every id behind one register row (a problem reported by more than one rule).
  async function updateTreatment(riskId, state) {
    const ids = Array.isArray(riskId) ? riskId : [riskId];
    try {
      for (const id of ids) {
        await apiFetch('/api/risk/treatment', {
          method: 'POST',
          body: JSON.stringify({ risk_id: id, state }),
        });
      }
      setMessage({ type: 'ok', text: `Risk marked ${state}.` });
      await loadAll();
    } catch (err) {
      setMessage({ type: 'error', text: err.message });
    }
  }

  const currentTab =
    tab === 'scan_detail'
      ? { id: 'scan_detail', label: 'Scan Details', group: '02 Discover' }
      : ALL_TABS.find((t) => t.id === tab) || ALL_TABS[0];
  const maxExposure = Math.max(
    1,
    ...Object.values(overview?.exposure || {}).flatMap((v) => [v.classical || 0, v.quantum || 0])
  );

  if (!isAuthenticated && autoLogin === 'pending') {
    return <div className="login-shell" aria-busy="true" />;
  }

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
    <>
    {/* Toaster must stay outside .shell: that is a 2-column grid and any extra child breaks the layout. */}
    <Toaster position="top-right" theme={theme} richColors closeButton duration={4000} />
    <div className={`shell ${mobileNavOpen ? 'mobile-nav-open' : ''}`}>
      <Sidebar
        tab={tab}
        activeKey={activeMenuKey}
        onSelect={(nextTab, menuKey) => {
          navigate(nextTab, menuKey);
          setMobileNavOpen(false);
        }}
        onOpenAdmin={() => setShowAccountDrawer(true)}
      />
      {mobileNavOpen && (
        <div className="mobile-nav-backdrop" onClick={() => setMobileNavOpen(false)} aria-hidden="true" />
      )}

      <main>
        <div className="app-topbar">
          <button
            type="button"
            className="mobile-nav-toggle"
            aria-label={mobileNavOpen ? 'Close menu' : 'Open menu'}
            aria-expanded={mobileNavOpen}
            onClick={() => setMobileNavOpen((v) => !v)}
          >
            <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" aria-hidden="true">
              <line x1="4" y1="6" x2="20" y2="6" />
              <line x1="4" y1="12" x2="20" y2="12" />
              <line x1="4" y1="18" x2="20" y2="18" />
            </svg>
          </button>
          <div className="app-topbar-left">
            <div className="app-breadcrumb">
              <span className="app-crumb-group">{currentTab.group}</span>
              <span className="app-crumb-sep" aria-hidden="true">/</span>
              <span className="app-crumb-page">{currentTab.label}</span>
            </div>
            <div className="app-title-row">
              <h1>{currentTab.label}</h1>
              {(() => {
                const onlineWorkers = workers.filter((w) =>
                  typeof w.connected === 'boolean'
                    ? w.connected
                    : String(w.status || '').toLowerCase() === 'online'
                ).length;
                return (
                  <span className={`app-worker-pill ${onlineWorkers > 0 ? 'online' : ''}`}>
                    <span className="app-worker-dot" />
                    {onlineWorkers > 0 ? `${onlineWorkers} Scanner Online` : 'No Scanner Online'}
                  </span>
                );
              })()}
            </div>


          </div>

          <div className="app-topbar-right">
            <div className="app-org-chip">
              <span className="app-org-mark" aria-hidden="true">ZQ</span>
              <div>
                <strong>Zeno Quantum Clarity</strong>
                <small>Post-Quantum Discovery</small>
              </div>
            </div>

            <button
              type="button"
              className="app-avatar-btn"
              onClick={() => setShowAccountDrawer(true)}
              title="Account & Settings"
            >
              {(loginForm.username || 'AD').slice(0, 2).toUpperCase()}
            </button>

            {autoLogin !== 'on' && (
            <button type="button" className="app-signout-btn" onClick={handleLogout} title="Sign out">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                <path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4" />
                <polyline points="16 17 21 12 16 7" />
                <line x1="21" y1="12" x2="9" y2="12" />
              </svg>
              Sign out
            </button>
            )}
          </div>
        </div>

        {tab === 'overview' && (
          <ExecutiveDashboardNewView
            enterpriseData={enterpriseDashboard}
            workers={workers}
            scans={scans}
            loading={!enterpriseDashboard}
            onNavigate={navigate}
            inspectScan={inspectScan}
          />
        )}

        {tab === 'ov_quantum_readiness' && (
          <QuantumReadinessDashboardView
            enterpriseData={enterpriseDashboard}
            workers={workers}
            scans={scans}
            loading={!enterpriseDashboard}
            onNavigate={navigate}
            inspectScan={inspectScan}
            mode="dashboard"
          />
        )}

        {tab === 'ov_assessment_coverage' && (
          <AssessmentCoverageDashboardView
            enterpriseData={enterpriseDashboard}
            workers={workers}
            scans={scans}
            loading={!enterpriseDashboard}
            onNavigate={navigate}
            inspectScan={inspectScan}
          />
        )}

        {tab === 'user_guide' && (
          <UserGuideView
            enterpriseData={enterpriseDashboard}
            workers={workers}
            onNavigate={navigate}
          />
        )}

        {tab === 'new' && (
          <NewScanPage
            scopeForm={scopeForm}
            setScopeForm={setScopeForm}
            scopes={scopes}
            setScopes={setScopes}
            savedScopes={savedScopes}
            editingScopeId={editingScopeId}
            onEditScope={handleEditScope}
            onCancelEdit={handleCancelEditScope}
            onDeleteScope={handleDeleteScope}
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

        {tab === 'assets' && <AssetsPage assets={assets} scans={scans} setMessage={setMessage} inspectScan={inspectScan} />}

        {tab === 'inventory' && <CryptoInventoryPage assets={assets} scans={scans} inspectScan={inspectScan} />}

        {tab === 'analytics' && (
          <AnalyticsPage
            enterpriseData={enterpriseDashboard}
            scans={scans}
            inspectScan={inspectScan}
          />
        )}

        {tab === 'setup' && (
          <ScannerSetupPage
            workers={workers}
            onRefresh={loadAll}
            setMessage={setMessage}
          />
        )}

        {tab === 'register' && (
          <RiskRegisterPage risks={risks} updateTreatment={updateTreatment} enterpriseData={enterpriseDashboard} assets={assets} scans={scans} inspectScan={inspectScan} />
        )}

        {tab === 'treatment' && (
          <ActionsMilestonesPage
            enterpriseData={enterpriseDashboard}
            assets={assets}
            risks={risks}
            scans={scans}
            updateTreatment={updateTreatment}
            inspectScan={inspectScan}
            navigate={navigate}
          />
        )}

        {tab === 'refresh' && (
          <InventoryRefreshPage
            enterpriseData={enterpriseDashboard}
            assets={assets}
            scans={scans}
            onRescan={handleRescan}
            rescanningId={rescanningId}
            onRefresh={loadAll}
            inspectScan={inspectScan}
            navigate={navigate}
          />
        )}

        {tab === 'reporting' && (
          <ProgressReportingPage
            enterpriseData={enterpriseDashboard}
            assets={assets}
            scans={scans}
            risks={risks}
            setMessage={setMessage}
            inspectScan={inspectScan}
          />
        )}

        {tab === 'readiness' && (
          <QuantumReadinessPage enterpriseData={enterpriseDashboard} loading={!enterpriseDashboard} scans={scans} inspectScan={inspectScan} assetFilter={assetFilter} />
        )}

        {tab === 'requirements' && (
          <TargetRequirementsPage enterpriseData={enterpriseDashboard} scans={scans} inspectScan={inspectScan} />
        )}

        {tab === 'roadmap' && (
          <MigrationRoadmapPage enterpriseData={enterpriseDashboard} scans={scans} inspectScan={inspectScan} />
        )}

        {tab === 'validation' && (
          <ValidationPlanPage enterpriseData={enterpriseDashboard} scans={scans} inspectScan={inspectScan} navigate={navigate} />
        )}

        {tab === 'users' && (
          <UsersAdminPage setMessage={setMessage} navigate={navigate} />
        )}

        {tab === 'roles' && (
          <RolesPermissionsPage navigate={navigate} />
        )}

        {tab === 'settings' && (
          <SettingsPage theme={theme} setTheme={setTheme} username={loginForm.username} />
        )}

        {tab === 'crypto_register' && (
          <CryptoRegisterView enterpriseData={enterpriseDashboard} loading={!enterpriseDashboard} scans={scans} inspectScan={inspectScan} />
        )}

        {tab === 'algorithm_inventory' && (
          <AlgorithmInventoryView enterpriseData={enterpriseDashboard} loading={!enterpriseDashboard} scans={scans} inspectScan={inspectScan} />
        )}

        {tab === 'certificate_inventory' && (
          <CertificateInventoryView enterpriseData={enterpriseDashboard} loading={!enterpriseDashboard} scans={scans} inspectScan={inspectScan} />
        )}

        {tab === 'cryptographic_keys' && (
          <CryptographicKeysView enterpriseData={enterpriseDashboard} loading={!enterpriseDashboard} scans={scans} inspectScan={inspectScan} />
        )}

        {tab === 'scan_detail' && (
          <ScanDetailPage
            scanId={scanDetailId}
            scans={scans}
            onBack={closeScanDetail}
            onRescan={handleRescan}
            onDelete={handleDeleteScan}
            deletingId={deletingId}
            rescanningId={rescanningId}
            apiDownload={apiDownload}
            setMessage={setMessage}
          />
        )}

        {tab === 'dependencies' && (
          <DependencyGraphView enterpriseData={enterpriseDashboard} scans={scans} inspectScan={inspectScan} />
        )}
      </main>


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
    </>
  );
}
