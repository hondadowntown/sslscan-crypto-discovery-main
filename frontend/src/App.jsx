import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Toaster, toast } from 'sonner';
import { isActiveScan } from './utils/scanStatus.js';
import { isScannerOnline } from './utils/uiHelpers.js';
import { treatmentBody } from './utils/riskRegisterView.js';
import { apiDownload, apiFetch, getAdminToken, setAdminToken } from './api.js';
import QuantumReadinessView from './QuantumReadinessView.jsx';
import {
  defaultScopesForModel,
  INITIAL_SCOPE_FORM,
  sevBadge,
  SSH_LOGIN_TYPES,
  NETWORK_DEVICE_TYPES,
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
import CloudScanResult from './components/CloudScanResult.jsx';
import CodeScanResult from './components/CodeScanResult.jsx';
import ScanHistoryPage from './pages/ScanHistoryPage.jsx';
import AssetsPage from './pages/AssetsPage.jsx';
import CryptoInventoryPage, { INVENTORY_DEFAULT_UI, InventorySubnav } from './pages/CryptoInventoryPage.jsx';
import AnalyticsPage from './pages/AnalyticsPage.jsx';
import ScannerSetupPage from './pages/ScannerSetupPage.jsx';
import RiskRegisterPage from './pages/RiskRegisterPage.jsx';
import CompatibilityPage from './pages/CompatibilityPage.jsx';
import QuantumReadinessPage from './pages/QuantumReadinessPage.jsx';
import TargetRequirementsPage from './pages/TargetRequirementsPage.jsx';
import MigrationRoadmapPage from './pages/MigrationRoadmapPage.jsx';
import ValidationPlanPage from './pages/ValidationPlanPage.jsx';
import ActionsMilestonesPage from './pages/ActionsMilestonesPage.jsx';
import { ACTIONS_UI_DEFAULT } from './utils/actionsView.js';
import InventoryRefreshPage from './pages/InventoryRefreshPage.jsx';
import ProgressReportingPage from './pages/ProgressReportingPage.jsx';
import AdminConsolePage, { ADMIN_SECTIONS } from './pages/AdminConsolePage.jsx';
import { getNotifyPrefs } from './utils/notifyPrefs.js';
import ScannerPicker from './components/ScannerPicker.jsx';
import {
  AlgorithmInventoryView,
  CertificateInventoryView,
  CryptographicKeysView,
  CryptoRegisterView,
  DependencyGraphView,
} from './pages/CryptographicInventoryViews.jsx';
import Sidebar from './components/Sidebar.jsx';
import { encryptForScanner } from './utils/scannerCrypto.js';
import ScanInspectDrawer from './components/ScanInspectDrawer.jsx';
import { DocumentationView, MethodologyView, SupportView } from './pages/HelpPages.jsx';
import { usesUxStandard } from './utils/uxStandard.js';
import { ScopeContextBar, ScopeContextProvider } from './components/ScopeContext.jsx';
import { isContextPage } from './utils/scopeContext.js';
import { nextStepFor } from './utils/nextStep.js';
import NextStep from './components/NextStep.jsx';
import AppChooser from './components/AppChooser.jsx';
import { goTo, routePath } from './utils/route.js';
import ProtocolInventoryView from './pages/ProtocolInventoryView.jsx';
import LandingPage, { SignInPage } from './pages/LandingPage.jsx';
import ChangePassword from './components/ChangePassword.jsx';
import { clearChoice, isLandingPath, readChoice, saveChoice } from './utils/appChoice.js';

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
  { id: 'compatibility', label: 'Compatibility Assessment' },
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
  { id: 'protocol_inventory', label: 'Protocol Inventory' },
  { id: 'certificate_inventory', label: 'Certificate Inventory' },
  { id: 'cryptographic_keys', label: 'Cryptographic Keys' },
  { id: 'dependencies', label: 'Dependencies' },
];

const NAV_ADMIN = [
  ...ADMIN_SECTIONS.map((s) => ({ id: s.id, label: s.label })),
  { id: 'roles', label: 'Users & Permissions' },
];

const NAV_HELP = [
  { id: 'user_guide', label: 'User Guide' },
  { id: 'methodology', label: 'Methodology' },
  { id: 'documentation', label: 'Documentation' },
  { id: 'support', label: 'Support' },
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
  ...NAV_HELP.map((t) => ({ ...t, group: 'Help & Support', stage: 'admin' })),
];

// Every 5 s only the scan list and scanner list are fetched (a few KB). The heavy data (assets,
// risks, dashboard: several MB) is fetched again only when a scan finishes, after a user action,
// or every 5 minutes as a safety net.
const LIGHT_POLL_MS = 5000;
const HEAVY_POLL_MS = 5 * 60 * 1000;
const SCAN_PAGE_SIZE = 100;
const TERMINAL_SCAN_STATUSES = ['Completed', 'Completed with Warnings', 'Partially Completed', 'Failed', 'Cancelled'];

// Map of scan id -> terminal status, used to detect scans that finished since the last poll.
// Changes only when a scan reaches a final state: the moment its results reach assets and risks.
function finishedScansSignature(scanList) {
  return (scanList || [])
    .filter((s) => TERMINAL_SCAN_STATUSES.includes(s.status))
    .map((s) => `${s.id}:${s.status}:${s.completed_at || ''}`)
    .join('|');
}

function terminalScanMap(scanList) {
  const m = new Map();
  for (const s of scanList || []) {
    if (TERMINAL_SCAN_STATUSES.includes(s.status)) m.set(s.id, s.status);
  }
  return m;
}

// Inspect page of one scan: /history/scan/<id>
function getInspectIdFromHash() {
  const parts = routePath().replace(/^\//, '').split('/');
  return parts[0] === 'history' && parts[1] === 'scan' && parts[2] ? decodeURIComponent(parts[2]) : '';
}

function getTabFromHash() {
  const hash = routePath().replace(/^\//, '').trim().split('/')[0];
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
      user_guide: ['user_guide', 'help-guide'],
      methodology: ['methodology', 'help-method'],
      documentation: ['documentation', 'help-docs'],
      support: ['support', 'help-support'],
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
      compatibility_assessment: ['compatibility', 'diag-compat'],
      migration_roadmap: ['roadmap', 'des-road'],
      remediation: ['treatment', 'drv-act'],
      reports_exports: ['reporting', 'drv-prog'],
      roles_permissions: ['roles', 'admin-roles'],
      crypto_register: ['crypto_register', 'disc-inv'],
      algorithm_inventory: ['algorithm_inventory', 'disc-inv'],
      protocol_inventory: ['protocol_inventory', 'disc-inv'],
      certificate_inventory: ['certificate_inventory', 'disc-inv'],
      cryptographic_keys: ['cryptographic_keys', 'disc-inv'],
      dependencies: ['dependencies', 'disc-inv'],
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
    goTo(`/${resolvedTab}`);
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
  const [isAuthenticated, setIsAuthenticated] = useState(Boolean(getAdminToken()));
  const [loginForm, setLoginForm] = useState({ username: '', password: '' });
  const [loginError, setLoginError] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [onLanding, setOnLanding] = useState(() => isLandingPath(routePath()));
  // Prompt 25: the application chosen after sign-in, for this browser tab ('main' opens this app).
  const [appChoice, setAppChoice] = useState(() => readChoice());
  // 'pending' while asking the backend for an automatic session, 'on' if it gave one, 'off' if not.
  const [autoLogin, setAutoLogin] = useState(getAdminToken() ? 'off' : 'pending');
  // Role the server returned at sign-in (login or auto-session); null after a page reload. A cue only: the server checks every request.
  const [sessionRole, setSessionRole] = useState(null);

  const [overview, setOverview] = useState(null);
  const [scans, setScans] = useState([]);
  const [selectedScan, setSelectedScan] = useState(null);
  const [drawerTab, setDrawerTab] = useState('crypto');
  const [historySearch, setHistorySearch] = useState('');
  const [historyStatusFilter, setHistoryStatusFilter] = useState('ALL');
  const [historyPage, setHistoryPage] = useState(1);
  const [historyPageSize, setHistoryPageSize] = useState(10);
  // Scan History context kept while Inspect is open: application filter, open runs, the scan inspected, scroll.
  const [historyUi, setHistoryUi] = useState({ app: '', open: [], lastScanId: '', scrollY: 0 });
  // Cryptographic Inventory: tab, filters and pages, kept while the user visits other pages.
  const [inventoryUi, setInventoryUi] = useState(INVENTORY_DEFAULT_UI);
  const [actionsUi, setActionsUi] = useState(ACTIONS_UI_DEFAULT); // Actions & Milestones filters survive leaving the page
  // GET /api/enterprise/dashboard (evidence register): 'loading' until the first answer, then 'ok' or 'error'.
  const [dashboardLoad, setDashboardLoad] = useState('loading');
  const [scansLoad, setScansLoad] = useState('loading');
  const [inspectId, setInspectId] = useState(getInspectIdFromHash);
  const [pageScan, setPageScan] = useState(null);
  const [stoppingKey, setStoppingKey] = useState('');
  const [schedules, setSchedules] = useState([]);
  const [olderScans, setOlderScans] = useState([]);
  const [hasOlderScans, setHasOlderScans] = useState(false);
  const [loadingOlder, setLoadingOlder] = useState(false);
  const finishedSigRef = useRef(null);
  const lastHeavyAtRef = useRef(0);
  const olderLoadedRef = useRef(false); // read inside timers, where state would be stale
  const loadFailuresRef = useRef(new Set());
  const loadFailuresShownRef = useRef('');
  const [assets, setAssets] = useState([]);
  const [assetsLoad, setAssetsLoad] = useState('loading');
  const [risks, setRisks] = useState([]);
  const [risksLoad, setRisksLoad] = useState('loading');
  const [workers, setWorkers] = useState([]);
  const [savedLogins, setSavedLogins] = useState([]); // named logins (ciphertext only), see /api/saved-logins
  const [enterpriseDashboard, setEnterpriseDashboard] = useState(null);

  const [scopeForm, setScopeForm] = useState(INITIAL_SCOPE_FORM);
  const [scopes, setScopes] = useState(() => defaultScopesForModel(INITIAL_SCOPE_FORM.deployment_model));
  const [savedScopes, setSavedScopes] = useState([]);
  // 'loading' until the first /api/scopes answer, then 'ok'; 'error' if that first request failed.
  const [scopesLoad, setScopesLoad] = useState('loading');
  // GET /api/workers: 'loading' until the first answer, then 'ok' or 'error' after each poll.
  const [workersLoad, setWorkersLoad] = useState('loading');
  const [activeScopeId, setActiveScopeId] = useState('');
  const [editingScopeId, setEditingScopeId] = useState('');
  const [startingScopes, setStartingScopes] = useState(false);

  // A failed request keeps the data already on screen and says so once, instead of
  // silently replacing it with an empty list ("no data").
  function noteLoadResult(names, failed) {
    const set = loadFailuresRef.current;
    for (const n of names) set.delete(n);
    for (const n of failed) set.add(n);
    const key = [...set].sort().join(', ');
    if (key === loadFailuresShownRef.current) return;
    const recovered = !key && loadFailuresShownRef.current;
    loadFailuresShownRef.current = key;
    if (key) setMessage({ type: 'warn', text: `Could not refresh: ${key}. Showing the last data received.` });
    else if (recovered) setMessage({ type: 'ok', text: 'Connection restored. Data is up to date.' });
  }

  async function fetchInto(name, path, setter, failed) {
    try {
      const data = await apiFetch(path);
      setter(data);
      return data;
    } catch {
      failed.push(name);
      return undefined;
    }
  }

  // `/enterprise/dashboard` is a full analytics rebuild (MBs of JSON): fetched with the heavy data only.
  async function loadEnterpriseDashboard() {
    const failed = [];
    await fetchInto('dashboard', '/api/enterprise/dashboard', (d) => { setEnterpriseDashboard(d); setDashboardLoad('ok'); }, failed);
    if (failed.includes('dashboard')) setDashboardLoad((v) => (v === 'loading' ? 'error' : v));
    noteLoadResult(['dashboard'], failed);
  }

  async function loadLight() {
    const failed = [];
    const [sc] = await Promise.all([
      fetchInto('scans', `/api/scans?limit=${SCAN_PAGE_SIZE}`, (d) => { setScans(d); setScansLoad('ok'); }, failed),
      fetchInto('scanners', '/api/workers', (d) => { setWorkers(d); setWorkersLoad('ok'); }, failed),
    ]);
    if (failed.includes('scanners')) setWorkersLoad('error');
    if (failed.includes('scans')) setScansLoad('error');
    noteLoadResult(['scans', 'scanners'], failed);
    if (Array.isArray(sc) && !olderLoadedRef.current) setHasOlderScans(sc.length >= SCAN_PAGE_SIZE);
    return sc;
  }

  async function loadHeavy({ includeEnterprise = true } = {}) {
    const failed = [];
    if (includeEnterprise) lastHeavyAtRef.current = Date.now();
    const qAsset = assetFilter ? `asset_id=${encodeURIComponent(assetFilter)}` : '';
    const ovQuery = [qAsset, `mode=${sevMode}`].filter(Boolean).join('&');
    const names = ['risk overview', 'assets', 'risk register', 'scopes', 'schedules'];
    await Promise.all([
      fetchInto('risk overview', `/api/risk/overview?${ovQuery}`, setOverview, failed),
      fetchInto('assets', '/api/assets', (d) => { setAssets(d); setAssetsLoad('ok'); }, failed),
      fetchInto('risk register', `/api/risk/register${qAsset ? `?${qAsset}` : ''}`, (d) => { setRisks(d); setRisksLoad('ok'); }, failed),
      fetchInto('scopes', '/api/scopes', (d) => { setSavedScopes(d); setScopesLoad('ok'); }, failed),
      fetchInto('schedules', '/api/enterprise/schedules', setSchedules, failed),
      includeEnterprise ? fetchInto('dashboard', '/api/enterprise/dashboard', (d) => { setEnterpriseDashboard(d); setDashboardLoad('ok'); }, failed) : null,
    ]);
    if (failed.includes('scopes')) setScopesLoad((v) => (v === 'loading' ? 'error' : v));
    if (failed.includes('assets')) setAssetsLoad((v) => (v === 'loading' ? 'error' : v));
    if (failed.includes('risk register')) setRisksLoad((v) => (v === 'loading' ? 'error' : v));
    if (failed.includes('dashboard')) setDashboardLoad((v) => (v === 'loading' ? 'error' : v));
    noteLoadResult(includeEnterprise ? [...names, 'dashboard'] : names, failed);
  }

  // Everything, now: used at start-up and after user actions.
  async function loadAll() {
    const sc = await loadLight();
    if (Array.isArray(sc)) finishedSigRef.current = finishedScansSignature(sc);
    await loadHeavy();
  }

  // Scan History: the next 100 older scans, before the oldest one loaded.
  async function loadOlderScans() {
    const loaded = [...scans, ...olderScans];
    const oldest = loaded.reduce((o, x) => (!o || String(x.created_at) < String(o.created_at) || (x.created_at === o.created_at && x.id < o.id) ? x : o), null);
    if (!oldest) return;
    setLoadingOlder(true);
    try {
      const page = await apiFetch(`/api/scans?limit=${SCAN_PAGE_SIZE}&before=${encodeURIComponent(oldest.created_at)}&before_id=${encodeURIComponent(oldest.id)}`);
      // Keep the current newest page too, so scans that later slide out of it do not disappear.
      setOlderScans((prev) => {
        const byId = new Map([...prev, ...scans, ...page].map((x) => [x.id, x]));
        return [...byId.values()];
      });
      olderLoadedRef.current = true;
      setHasOlderScans(page.length >= SCAN_PAGE_SIZE);
    } catch (err) {
      setMessage({ type: 'error', text: `Could not load older scans: ${err.message}` });
    } finally {
      setLoadingOlder(false);
    }
  }

  const historyScans = useMemo(() => {
    if (!olderScans.length) return scans;
    const fresh = new Set(scans.map((x) => x.id));
    return [...scans, ...olderScans.filter((x) => !fresh.has(x.id))];
  }, [scans, olderScans]);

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
      setIsAuthenticated(false);
      setSessionRole(null);
      setAutoLogin('pending'); // try an automatic session again before showing the login form
    };
    const onHash = () => { setTab(getTabFromHash()); setInspectId(getInspectIdFromHash()); setOnLanding(isLandingPath(routePath())); };
    window.addEventListener('zeno:unauthorized', onUnauth);
    window.addEventListener('popstate', onHash);
    return () => {
      window.removeEventListener('zeno:unauthorized', onUnauth);
      window.removeEventListener('popstate', onHash);
    };
  }, []);

  async function loadSavedLogins() {
    try {
      const data = await apiFetch('/api/saved-logins');
      setSavedLogins(Array.isArray(data?.logins) ? data.logins : []);
    } catch (err) {
      setSavedLogins([]);
      setMessage({ type: 'error', text: `Saved logins could not be loaded: ${err.message}` });
    }
  }
  useEffect(() => {
    if (isAuthenticated && tab === 'start') loadSavedLogins();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [isAuthenticated, tab]);

  useEffect(() => {
    if (!isAuthenticated || !inspectId) return undefined;
    let cancelled = false;
    apiFetch(`/api/scans/${encodeURIComponent(inspectId)}`)
      .then((detail) => { if (!cancelled) setPageScan(detail); })
      .catch((err) => { if (!cancelled) { setPageScan({ error: inspectId }); setMessage({ type: 'error', text: err.message }); } });
    return () => { cancelled = true; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [isAuthenticated, inspectId]);

  // When a scan finishes, refresh the heavy analytics immediately (instead of waiting for the
  // 30s cycle) so every dashboard shows the new results, and refresh an open Inspect drawer.
  const prevTerminalScansRef = useRef(null);
  useEffect(() => {
    const current = terminalScanMap(scans);
    const prev = prevTerminalScansRef.current;
    if (prev === null && !(scans || []).length) return; // scan list not loaded yet
    prevTerminalScansRef.current = current;
    if (prev === null) return; // first load: nothing "just finished"

    const finished = (scans || []).filter((s) => current.has(s.id) && prev.get(s.id) !== current.get(s.id));
    if (finished.length === 0) return;

    loadEnterpriseDashboard();
    const failedCount = finished.filter((s) => s.status === 'Failed' || s.status === 'Cancelled').length;
    const prefs = getNotifyPrefs();
    const wanted = failedCount ? prefs.scan_failed || (prefs.scan_completed && failedCount < finished.length) : prefs.scan_completed;
    const label = finished.length === 1
      ? `Scan ${finished[0].id} (${finished[0].host}${Number(finished[0].port) > 0 ? `:${finished[0].port}` : ''}) finished: ${finished[0].status}.`
      : `${finished.length} scans finished${failedCount ? ` (${failedCount} failed/cancelled)` : ''}.`;
    if (wanted) setMessage({ type: failedCount ? 'warn' : 'ok', text: label });

    if (selectedScan && finished.some((s) => s.id === selectedScan.id)) {
      apiFetch(`/api/scans/${selectedScan.id}`).then(setSelectedScan).catch(() => {});
    }
  }, [scans]);

  // Pop-up when a scanner disconnects or connects again (see Administration → Notifications).
  const prevOnlineWorkersRef = useRef(null);
  useEffect(() => {
    const online = new Set((workers || []).filter((w) => isScannerOnline(w)).map((w) => w.id));
    const prev = prevOnlineWorkersRef.current;
    if (prev === null && !(workers || []).length) return; // list not loaded yet
    prevOnlineWorkersRef.current = online;
    if (prev === null) return;
    const prefs = getNotifyPrefs();
    const lost = [...prev].filter((id) => !online.has(id));
    const back = [...online].filter((id) => !prev.has(id));
    if (lost.length && prefs.scanner_offline) setMessage({ type: 'warn', text: `Scanner ${lost.join(', ')} disconnected.` });
    if (back.length && prefs.scanner_online) setMessage({ type: 'ok', text: `Scanner ${back.join(', ')} connected.` });
  }, [workers]);

  useEffect(() => {
    // The landing page stays: it signs in only when "Log in" is clicked.
    if (isAuthenticated || autoLogin !== 'pending' || onLanding) return undefined;
    let cancelled = false;
    apiFetch('/api/auth/auto-session', { method: 'POST' })
      .then((res) => {
        if (cancelled) return;
        setAdminToken(res.token);
        setLoginForm({ username: res.actor || 'admin', password: '' });
        setSessionRole(res.role || null);
        setIsAuthenticated(true);
        setAutoLogin('on');
      })
      .catch(() => {
        if (!cancelled) setAutoLogin('off');
      });
    return () => {
      cancelled = true;
    };
  }, [isAuthenticated, autoLogin, onLanding]);

  useEffect(() => {
    if (!isAuthenticated) return;
    loadAll();
    const isVisible = () => document.visibilityState === 'visible';
    const lightTick = async () => {
      const sc = await loadLight();
      if (!Array.isArray(sc)) return;
      const sig = finishedScansSignature(sc);
      if (finishedSigRef.current !== null && sig !== finishedSigRef.current) {
        loadHeavy({ includeEnterprise: false }); // the dashboard is refreshed by the "scan finished" effect
      }
      finishedSigRef.current = sig;
    };
    const heavyDue = () => Date.now() - lastHeavyAtRef.current >= HEAVY_POLL_MS - 1000;
    const lightTimer = setInterval(() => {
      if (isVisible()) lightTick();
    }, LIGHT_POLL_MS);
    const heavyTimer = setInterval(() => {
      if (isVisible() && heavyDue()) loadHeavy();
    }, 30 * 1000);
    // Back on the tab: catch up the scan list now, and the heavy data only if it is old.
    const onVisible = () => {
      if (!isVisible()) return;
      lightTick();
      if (heavyDue()) loadHeavy();
    };
    document.addEventListener('visibilitychange', onVisible);
    return () => {
      clearInterval(lightTimer);
      clearInterval(heavyTimer);
      document.removeEventListener('visibilitychange', onVisible);
    };
  }, [assetFilter, sevMode, isAuthenticated]);

  // "Log in" on the landing page: no password when the server has AUTO_LOGIN=true, then "Choose an
  // application". A server with it switched off still asks for the password on /login.
  async function handleLandingLogin() {
    try {
      const res = await apiFetch('/api/auth/auto-session', { method: 'POST' });
      setAdminToken(res.token);
      clearChoice();
      setAppChoice(null);
      setLoginForm({ username: res.actor || 'admin', password: '' });
      setSessionRole(res.role || null);
      setIsAuthenticated(true);
      setAutoLogin('on');
      goTo('/overview');
    } catch {
      setAutoLogin('off');
      goTo('/login');
    }
  }

  async function handleLogin(e) {
    e.preventDefault();
    setLoginError('');
    try {
      const res = await apiFetch('/api/auth/login', {
        method: 'POST',
        body: JSON.stringify(loginForm),
      });
      setAdminToken(res.token);
      clearChoice();
      setAppChoice(null); // a new sign-in asks which application to open
      setShowPassword(false);
      setIsAuthenticated(true);
      setSessionRole(res.role || null);
      setLoginForm({ username: res.actor || 'admin', password: '' });
      if (routePath() === '/login') goTo('/overview', { replace: true });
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
    setIsAuthenticated(false);
    setSessionRole(null);
    setShowAccountDrawer(false);
    clearChoice();
    setAppChoice(null);
    setLoginForm({ username: '', password: '' });
    // Signing out returns to the landing page.
    goTo('/', { replace: true });
    setOnLanding(true);
  }

  // After a reload only the token is kept: ask the server whose session it is (for the account button).
  useEffect(() => {
    if (!isAuthenticated || loginForm.username) return undefined;
    let live = true;
    apiFetch('/api/auth/verify', { method: 'POST', body: '{}' })
      .then((r) => { if (live && r?.actor) { setLoginForm((x) => ({ ...x, username: r.actor })); if (r.role) setSessionRole(r.role); } })
      .catch(() => { /* a 401 signs out through zeno:unauthorized */ });
    return () => { live = false; };
  }, [isAuthenticated, loginForm.username]);

  function chooseApp(app) {
    if (app.id === 'main') { saveChoice('main'); setAppChoice('main'); return; }
    window.location.assign(app.url); // the second application is a separate site path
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
          exclusions: [],
          assets: [],
        });
      }
      const g = groupMap.get(key);
      const target = String(it.ip_address || it.hostname || it.host || '').trim();
      const isSubnet = target.includes('/') || it.discovery_method === 'subnet';
      if (isSubnet && target) {
        if (!g.subnets.includes(target)) g.subnets.push(target);
        for (const ex of Array.isArray(it.exclusions) ? it.exclusions : []) if (!g.exclusions.includes(ex)) g.exclusions.push(ex);
      } else if (target) {
        g.assets.push({
          ip_address: target,
          asset_name: it.asset_name || '',
          asset_type: it.asset_type || 'Auto-detect',
          service_ports: Array.isArray(it.probe_ports) && it.probe_ports.length
            ? it.probe_ports.join(', ')
            : it.port && Number(it.port) > 0 ? String(it.port) : '',
          type_params: it.type_params && typeof it.type_params === 'object' ? it.type_params : {},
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
        subnet_exclude: g.exclusions.join(', '),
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

  // The online scanner that can open logins typed in the scope form (it publishes a public key).
  function getLoginKey(scannerId = null) {
    const w = workers.find((x) => isScannerOnline(x)
      && x.metadata?.cred_public_key && x.metadata?.cred_key_id && (!scannerId || x.id === scannerId));
    return w ? { scanner: w.id, pem: w.metadata.cred_public_key, keyId: w.metadata.cred_key_id } : null;
  }

  // With more than one connected scanner, ask which one gets the scan.
  // Resolves to a scanner id, null (any scanner / only one connected) or false (cancelled).
  const [scannerPick, setScannerPick] = useState(null);
  function chooseScanner({ title, detail, requireKey = false } = {}) {
    const online = workers.filter((x) => isScannerOnline(x));
    if (online.length <= 1) return Promise.resolve(online.length === 1 && requireKey ? online[0].id : null);
    return new Promise((resolve) => setScannerPick({ title, detail, requireKey, scanners: online, resolve }));
  }

  async function handleStartScan(e) {
    e.preventDefault();
    setMessage(null);
    try {
      const items = [];
      // Network checks only; access-based checks are not available in the scanner yet.
      const selectedEngines = ['tls_handshake', 'x509_certificates', 'pqc_groups', 'service_banners'];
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
            // One scan per host: the scanner checks the listed ports (or its full list when empty).
            const ports = [...new Set(String(asset.service_ports || '')
              .split(/[\s,;]+/)
              .map((p) => Number(p.trim()))
              .filter((p) => Number.isInteger(p) && p >= 1 && p <= 65535))];
            const typeParams = Object.fromEntries(
              Object.entries(asset.type_params || {}).filter(([, v]) => String(v || '').trim() && v !== 'Any engine' && v !== 'Not set')
            );
            // SSH login for this host. A typed password / key is encrypted here, in the browser, for the scanner;
            // only the ciphertext and the username leave the page.
            const sl = asset.ssh_login;
            const clearLogin = () => { delete typeParams.ssh_login_enc; delete typeParams.ssh_login_user; delete typeParams.ssh_credential; };
            if (!SSH_LOGIN_TYPES.has(asset.asset_type) || sl?.remove) {
              clearLogin();
            } else if (sl?.method === 'scanner' && sl.name) {
              clearLogin();
              typeParams.ssh_credential = sl.name;
            } else if (sl && sl.method !== 'scanner' && String(sl.secret || '').trim()) {
              const username = String(sl.username || '').trim();
              if (!username) throw new Error(`${target}: enter the username for the SSH login.`);
              if (NETWORK_DEVICE_TYPES.has(asset.asset_type) && !typeParams.device_os) {
                throw new Error(`${target}: choose the Device OS so the scanner knows which read-only commands to run.`);
              }
              const key = getLoginKey();
              if (!key) throw new Error('No scanner is online to encrypt the SSH login for. Start the scanner and try again.');
              const secret = { username, port: Number(sl.port) || 22, ...(sl.method === 'key' ? { private_key: sl.secret } : { password: sl.secret }) };
              clearLogin();
              typeParams.ssh_login_enc = await encryptForScanner(key.pem, key.keyId, secret);
              typeParams.ssh_login_user = username;
            }

            // Read-only database login (MySQL / PostgreSQL), encrypted the same way.
            const dl = asset.db_login;
            const clearDbLogin = () => { delete typeParams.db_login_enc; delete typeParams.db_login_user; delete typeParams.db_credential; };
            if (asset.asset_type !== 'Database' || dl?.remove) {
              clearDbLogin();
              delete typeParams.db_port;
              delete typeParams.db_name;
            } else if (dl?.method === 'scanner' && dl.name) {
              clearDbLogin();
              typeParams.db_credential = dl.name;
            } else if (dl && dl.method !== 'scanner' && String(dl.secret || '').trim()) {
              const username = String(dl.username || '').trim();
              if (!username) throw new Error(`${target}: enter the username for the database login.`);
              if (typeParams.db_engine && !['PostgreSQL', 'MySQL / MariaDB'].includes(typeParams.db_engine)) {
                throw new Error(`${target}: the database login check works with PostgreSQL and MySQL / MariaDB only.`);
              }
              const key = getLoginKey();
              if (!key) throw new Error('No scanner is online to encrypt the database login for. Start the scanner and try again.');
              clearDbLogin();
              typeParams.db_login_enc = await encryptForScanner(key.pem, key.keyId, { username, password: dl.secret });
              typeParams.db_login_user = username;
            }

            {
              const port = 0;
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
                service_ports: ports.length ? ports.join(', ') : 'auto',
                probe_ports: ports,
                type_params: typeParams,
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
              exclusions: String(scope.subnet_exclude || '').split(/[\s,;]+/).map((x) => x.trim()).filter(Boolean),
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

  // Scopes from an uploaded CSV / JSON file (Engagement & Scope → Import file).
  async function handleImportScopes(payloads) {
    const made = [];
    const failed = [];
    for (const p of payloads) {
      try {
        const res = await apiFetch('/api/scopes', { method: 'POST', body: JSON.stringify(p) });
        made.push({ name: p.application_name, id: res.id, count: res.target_count });
      } catch (err) {
        failed.push(`${p.application_name}: ${err.message}`);
      }
    }
    await loadAll();
    if (made.length) {
      setActiveScopeId(made[0].id);
      setMessage({ type: 'ok', text: `Created ${made.length} scope${made.length === 1 ? '' : 's'}: ${made.map((m) => `${m.name} (${m.count})`).join(', ')}. Set Business Priorities next.` });
    }
    if (failed.length) setMessage({ type: 'error', text: `Not created: ${failed.join('; ')}` });
    return failed.length === 0;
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
        text: 'Business priorities & authorization saved. Review the architecture, then run the scan.',
      });
      await loadAll();
      navigate('architecture', 'define-arch');
      return { ok: true };
    } catch (err) {
      setMessage({ type: 'error', text: err.message });
      return { ok: false, error: err.message };
    }
  }

  // authorized: the user confirmed authorization in the Start review (needed for scopes that are not Ready).
  async function handleStartSavedScopes(scopeIds, { authorized = false } = {}) {
    setMessage(null);
    const scannerId = await chooseScanner({ title: `Which scanner should run ${scopeIds.length === 1 ? 'this scope' : `these ${scopeIds.length} scopes`}?` });
    if (scannerId === false) return;
    setStartingScopes(true);
    try {
      const res = await apiFetch('/api/scopes/start', {
        method: 'POST',
        body: JSON.stringify({ scope_ids: scopeIds, ...(scannerId ? { scanner_id: scannerId } : {}), ...(authorized ? { authorized: true } : {}) }),
      });
      setMessage({
        type: res.error_count ? 'warn' : 'ok',
        text: `Started ${res.queued_count} scan(s)${scannerId ? ` on ${scannerId}` : ''}${res.error_count ? ` (${res.error_count} skipped: ${res.errors[0]?.error || ''})` : ''}.`,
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

  // Scan History opens the results as a page of their own (/history/scan/<id>), so the page
  // can be bookmarked, opened in a new browser tab, and left with the browser's Back button.
  function openScanPage(id) {
    const s = (scans || []).find((x) => x.id === id);
    if (s && isActiveScan(s)) {
      setMessage({ type: 'info', text: `Scan ${id} is still ${String(s.status).toLowerCase()}. Results open when it finishes.` });
      return;
    }
    goTo(`/history/scan/${encodeURIComponent(id)}`);
  }

  async function inspectScan(id) {
    const running = (scans || []).find((s) => s.id === id);
    if (running && isActiveScan(running)) {
      setMessage({ type: 'info', text: `Scan ${id} is still ${String(running.status).toLowerCase()}. Results open when it finishes.` });
      return;
    }
    try {
      const detail = await apiFetch(`/api/scans/${id}`);
      setDrawerTab('quantum');
      setSelectedScan(detail);
    } catch (err) {
      setMessage({ type: 'error', text: err.message });
    }
  }

  // Stop one scan or the unfinished scans of a run. Queued scans stop at once; a running scan
  // stops when its scanner confirms (within about 15 seconds).
  async function handleStopScans(key, scanIds, label) {
    if (!scanIds.length) return;
    if (!window.confirm(`Stop ${label}? ${scanIds.length > 1 ? `${scanIds.length} unfinished targets will be stopped. ` : ''}Results found so far are not saved.`)) return;
    setStoppingKey(key);
    try {
      const results = await Promise.allSettled(scanIds.map((id) => apiFetch(`/api/scans/${id}/control`, {
        method: 'POST',
        body: JSON.stringify({ action: 'cancel' }),
      })));
      const failed = results.filter((r) => r.status === 'rejected');
      const waiting = results.filter((r) => r.status === 'fulfilled' && !r.value?.acknowledged).length;
      if (failed.length) setMessage({ type: 'error', text: `Could not stop ${failed.length} of ${scanIds.length}: ${failed[0].reason?.message || 'request failed'}` });
      else setMessage({ type: 'ok', text: waiting ? `Stop sent for ${label}. Waiting for the scanner to confirm.` : `${label} stopped.` });
      await loadAll();
    } finally {
      setStoppingKey('');
    }
  }

  async function handleStopSchedule(schedule, label) {
    if (!window.confirm(`Stop the ${schedule.frequency} schedule for ${label}? Runs already made are kept.`)) return;
    try {
      await apiFetch(`/api/enterprise/schedules/${schedule.id}`, { method: 'DELETE' });
      setSchedules((prev) => prev.map((x) => (x.id === schedule.id ? { ...x, is_active: false } : x)));
      setMessage({ type: 'ok', text: `Schedule for ${label} stopped.` });
    } catch (err) {
      setMessage({ type: 'error', text: err.message });
    }
  }

  // Scan discovered hosts again with one read-only login. A typed password / key is encrypted here,
  // in the browser, for the scanner; only the ciphertext and the username are sent (and saved, when
  // the user names the login). targets: [{ scanId, host, asset_type }].
  async function handleLoginScan(targets, f) {
    setMessage(null);
    try {
      const list = (targets || []).filter((t) => t.scanId && t.host);
      if (!list.length) throw new Error('Choose at least one host that has an earlier scan.');
      const typed = f.method === 'password' || f.method === 'key';
      const savedApp = f.method === 'saved' ? savedLogins.find((l) => l.id === f.savedLoginId) : null;
      if (f.method === 'saved' && !savedApp) throw new Error('Choose a saved login.');
      if (savedApp && !savedApp.usable) throw new Error(`Login "${savedApp.name}" cannot be used: scanner ${savedApp.scanner_id} has a new key or is unknown. Delete it and save it again.`);
      const hostLabel = list.length === 1 ? list[0].host : `${list.length} hosts`;
      let scannerId = savedApp ? savedApp.scanner_id : null;
      if (!savedApp) {
        scannerId = await chooseScanner({
          title: `Which scanner should log in to ${hostLabel}?`,
          detail: typed ? 'The login is encrypted for the scanner you pick; only that scanner can open it.' : `The login "${f.scannerLogin}" must be set up on the scanner you pick.`,
          requireKey: typed,
        });
        if (scannerId === false) return false;
      }
      const body = {
        targets: list.map((t) => ({ scan_id: t.scanId, host: t.host, asset_type: t.asset_type })),
        ...(scannerId ? { scanner_id: scannerId } : {}),
      };
      if (savedApp) {
        body.saved_login_id = savedApp.id;
      } else {
        body.system = f.system;
        if (f.system === 'device') body.device_os = f.deviceOs;
        if (f.method === 'scanner') {
          body.login = { ssh_credential: f.scannerLogin };
        } else {
          const key = getLoginKey(scannerId);
          if (!key) throw new Error(scannerId ? `Scanner ${scannerId} cannot take a typed login (it is offline or too old).` : 'No scanner is online to encrypt the login for. Start the scanner and try again.');
          const secret = { username: f.username, port: f.port || 22, ...(f.method === 'key' ? { private_key: f.secret } : { password: f.secret }) };
          const enc = await encryptForScanner(key.pem, key.keyId, secret);
          body.login = { ssh_login_enc: enc, ssh_login_user: f.username };
          if (f.saveAs) {
            await apiFetch('/api/saved-logins', {
              method: 'POST',
              body: JSON.stringify({ name: f.saveAs, scanner_id: key.scanner, system: f.system, device_os: f.system === 'device' ? f.deviceOs : undefined, ssh_login_enc: enc, ssh_login_user: f.username }),
            });
            await loadSavedLogins();
          }
        }
      }
      const res = await apiFetch('/api/scans/login-scan', { method: 'POST', body: JSON.stringify(body) });
      const skipped = res.failed?.length ? ` ${res.failed.length} skipped: ${res.failed.slice(0, 3).map((x) => `${x.host} (${x.error})`).join('; ')}` : '';
      setMessage({ type: res.failed?.length ? 'error' : 'ok', text: `${res.queued.length} host(s) queued with the login. Results appear here when the scans finish.${skipped}` });
      await loadAll();
      if (savedApp) loadSavedLogins();
      return true;
    } catch (err) {
      setMessage({ type: 'error', text: err.message });
      return false;
    }
  }

  // Correct the host type the scanner guessed ('' = back to the scanner's type).
  async function handleSetHostType(hosts, assetType) {
    setMessage(null);
    try {
      const res = await apiFetch('/api/assets/type', { method: 'PUT', body: JSON.stringify({ hosts, asset_type: assetType }) });
      const who = res.updated.length === 1 ? res.updated[0] : `${res.updated.length} hosts`;
      setMessage({ type: 'ok', text: assetType ? `${who}: type set to ${assetType}.` : `${who}: type back to what the scanner found.` });
      await fetchInto('assets', '/api/assets', setAssets, []);
      return true;
    } catch (err) {
      setMessage({ type: 'error', text: err.message });
      return false;
    }
  }

  async function handleDeleteSavedLogin(login) {
    if (!window.confirm(`Delete the saved login "${login.name}"? Scans that already ran keep their results.`)) return;
    try {
      await apiFetch(`/api/saved-logins/${encodeURIComponent(login.id)}`, { method: 'DELETE' });
      setMessage({ type: 'ok', text: `Saved login "${login.name}" deleted.` });
    } catch (err) {
      setMessage({ type: 'error', text: err.message });
    }
    await loadSavedLogins();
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
      subnet_exclude: '',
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

  // The endpoint replaces the whole treatment record: send back the owner, target date and notes
  // already stored, so a state change does not erase them. changes: fields the user edited.
  async function updateTreatment(riskId, state, changes = {}) {
    const prev = (risks.find((r) => r.id === riskId) || {}).treatment || {};
    try {
      await apiFetch('/api/risk/treatment', {
        method: 'POST',
        body: JSON.stringify(treatmentBody(riskId, state, prev, changes)),
      });
      setMessage({ type: 'ok', text: `Updated risk ${riskId} state to ${state}.` });
      await loadAll();
      return { ok: true };
    } catch (err) {
      setMessage({ type: 'error', text: err.message });
      return { ok: false, error: err.message };
    }
  }

  const currentTab = ALL_TABS.find((t) => t.id === tab) || ALL_TABS[0];
  const maxExposure = Math.max(
    1,
    ...Object.values(overview?.exposure || {}).flatMap((v) => [v.classical || 0, v.quantum || 0])
  );

  if (!isAuthenticated && autoLogin === 'pending' && !onLanding) {
    return <div className="login-shell" aria-busy="true" />;
  }

  if (!isAuthenticated && onLanding) {
    return <LandingPage onLogin={handleLandingLogin} />;
  }

  if (!isAuthenticated) {
    return (
      <SignInPage>
        <div className="login-card lp-login-card">
          <p className="lp-micro lp-login-kicker">ZENO / SIGN IN</p>
          <h1>Sign in</h1>
          <p className="lp-login-note">
            Sign in with your username and password, then choose an application.
          </p>
          {loginError && (
            <div id="message" className="error lp-login-error" role="alert">{loginError}</div>
          )}
          <form className="form lp-login-form" onSubmit={handleLogin}>
            <label className="wide">
              Username
              <input
                type="text"
                required
                autoComplete="username"
                autoCapitalize="none"
                spellCheck={false}
                maxLength={128}
                value={loginForm.username}
                onChange={(e) => setLoginForm({ ...loginForm, username: e.target.value })}
              />
            </label>
            <label className="wide">
              Password
              <span className="login-pass">
                <input
                  type={showPassword ? 'text' : 'password'}
                  required
                  autoComplete="current-password"
                  maxLength={256}
                  placeholder="Enter password"
                  value={loginForm.password}
                  onChange={(e) => setLoginForm({ ...loginForm, password: e.target.value })}
                />
                <button type="button" className="login-show" aria-pressed={showPassword} aria-label={showPassword ? 'Hide password' : 'Show password'} title={showPassword ? 'Hide password' : 'Show password'} onClick={() => setShowPassword((v) => !v)}>
                  {showPassword ? (
                    <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d="M10.6 5.1A10.4 10.4 0 0 1 12 5c6.4 0 10 7 10 7a17.6 17.6 0 0 1-3.2 4.2" /><path d="M6.6 6.6C3.8 8.4 2 12 2 12s3.6 7 10 7a9.7 9.7 0 0 0 5.4-1.6" /><path d="M9.9 9.9a3 3 0 0 0 4.2 4.2" /><path d="M2 2l20 20" /></svg>
                  ) : (
                    <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z" /><circle cx="12" cy="12" r="3" /></svg>
                  )}
                </button>
              </span>
            </label>
           
            <button type="submit" className="primary lp-button lp-button-primary lp-login-submit">Sign in <span aria-hidden="true">→</span></button>
          </form>
        </div>
      </SignInPage>
    );
  }

  if (appChoice !== 'main') {
    return <AppChooser actor={loginForm.username} onChoose={chooseApp} onSignOut={handleLogout} />;
  }

  return (
    <>
    {/* Toaster must stay outside .shell: that is a 2-column grid and any extra child breaks the layout. */}
    <Toaster position="top-right" theme={theme} richColors closeButton duration={4000} />
    <ScannerPicker request={scannerPick} onDone={(v) => { scannerPick?.resolve(v); setScannerPick(null); }} />
    <div className={`shell ${mobileNavOpen ? 'mobile-nav-open' : ''}`}>
      <Sidebar
        tab={tab}
        activeKey={activeMenuKey}
        onSelect={(nextTab, menuKey) => {
          navigate(nextTab, menuKey);
          setMobileNavOpen(false);
        }}
        onOpenAdmin={() => setShowAccountDrawer(true)}
        onChangePassword={() => { setMobileNavOpen(false); setShowAccountDrawer(true); setTimeout(() => document.getElementById('cpw-current')?.focus(), 50); }}
        onSignOut={() => { setMobileNavOpen(false); handleLogout(); }}
      />
      {mobileNavOpen && (
        <div className="mobile-nav-backdrop" onClick={() => setMobileNavOpen(false)} aria-hidden="true" />
      )}

      <ScopeContextProvider active={isContextPage(currentTab)}>
      <main className={usesUxStandard(currentTab) ? 'ux-std' : undefined}>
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
                const online = workers.filter((w) =>
                  isScannerOnline(w)
                );
                if (!online.length) return null;
                const names = online.map((w) => w.name || w.id || w.hostname).filter(Boolean).join(', ');
                return (
                  <span className="app-worker-pill online" title={names}>
                    <span className="app-worker-dot" />
                    Scanner online: <strong className="app-worker-name">{names}</strong>
                  </span>
                );
              })()}
            </div>


          </div>
          {/* Home: back to "Choose an application". Choosing ZENO then opens the Executive Dashboard (/overview). */}
          <a
            href="/overview"
            className="app-home-btn"
            aria-label="Home"
            title="Home"
            onClick={(e) => {
              if (e.button > 0 || e.ctrlKey || e.metaKey || e.shiftKey || e.altKey) return;
              e.preventDefault();
              navigate('overview', 'ov-exec');
              clearChoice();
              setAppChoice(null);
            }}
          >
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d="M3 11l9-8 9 8" /><path d="M5 10v10h5v-6h4v6h5V10" /></svg>
            <span>Home</span>
          </a>
          {/* Light / dark switch, always in reach (the same setting as in System Settings). */}
          <div className="app-theme-switch" role="group" aria-label="Colour theme">
            <button type="button" aria-pressed={theme === 'light'} onClick={() => setTheme('light')} aria-label="Light theme" title="Light theme">
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" aria-hidden="true"><circle cx="12" cy="12" r="4" /><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4" /></svg>
            </button>
            <button type="button" aria-pressed={theme === 'dark'} onClick={() => setTheme('dark')} aria-label="Dark theme" title="Dark theme">
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z" /></svg>
            </button>
          </div>

        </div>
        <ScopeContextBar />

        {tab === 'overview' && (
          <ExecutiveDashboardNewView
            enterpriseData={enterpriseDashboard}
            workers={workers}
            scans={scans}
            loading={!enterpriseDashboard}
            onNavigate={navigate}
          />
        )}

        {tab === 'ov_quantum_readiness' && (
          <QuantumReadinessDashboardView
            enterpriseData={enterpriseDashboard}
            workers={workers}
            scans={scans}
            loading={!enterpriseDashboard}
            onNavigate={navigate}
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
          />
        )}

        {tab === 'methodology' && <MethodologyView onNavigate={navigate} methodology={enterpriseDashboard?.methodology} dashboardLoad={dashboardLoad} />}
        {tab === 'documentation' && <DocumentationView />}
        {tab === 'support' && <SupportView workers={workers} scans={scans} onNavigate={navigate} />}

        {tab === 'user_guide' && (
          <UserGuideView
            enterpriseData={enterpriseDashboard}
            dashboardLoad={dashboardLoad}
            workers={workers}
            workersLoad={workersLoad}
            savedScopes={savedScopes}
            scopesLoad={scopesLoad}
            scans={scans}
            scansLoad={scansLoad}
            hasOlderScans={hasOlderScans}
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
            onImportScopes={handleImportScopes}
            loginKey={getLoginKey()}
            dbLogins={[...new Set(workers.flatMap((w) => (Array.isArray(w.metadata?.db_credentials) ? w.metadata.db_credentials : [])))]}
            sshLogins={[...new Set(workers
              .filter((w) => isScannerOnline(w))
              .flatMap((w) => (Array.isArray(w.metadata?.ssh_credentials) ? w.metadata.ssh_credentials : [])))]}
          />
        )}

        {tab === 'priorities' && (
          <BusinessPrioritiesPage
            savedScopes={savedScopes}
            scopesLoad={scopesLoad}
            activeScopeId={activeScopeId}
            setActiveScopeId={setActiveScopeId}
            onSavePriorities={handleSavePriorities}
            navigate={navigate}
            methodology={enterpriseDashboard?.methodology}
          />
        )}

        {tab === 'architecture' && (
          <ArchitectureDiwsPage
            savedScopes={savedScopes}
            assets={assets}
            scans={historyScans}
            hasOlderScans={hasOlderScans}
            scopesLoad={scopesLoad}
            activeScopeId={activeScopeId}
            setActiveScopeId={setActiveScopeId}
            inspectScan={inspectScan}
            navigate={navigate}
          />
        )}

        {tab === 'start' && (
          <StartScansPage
            onImported={loadAll}
            savedScopes={savedScopes}
            startingScopes={startingScopes}
            onStartScopes={handleStartSavedScopes}
            onDeleteScope={handleDeleteScope}
            onLoginScan={handleLoginScan}
            onSetHostType={handleSetHostType}
            savedLogins={savedLogins}
            onDeleteSavedLogin={handleDeleteSavedLogin}
            scans={historyScans}
            hasOlderScans={hasOlderScans}
            scopesLoad={scopesLoad}
            assets={assets}
            workers={workers}
            loginKey={getLoginKey()}
            inspectScan={inspectScan}
            navigate={navigate}
          />
        )}

        {tab === 'history' && inspectId && (
          pageScan?.id === inspectId && pageScan.request?.scan_mode === 'source_code' ? (
            <CodeScanResult scan={pageScan} />
          ) : pageScan?.id === inspectId && pageScan.request?.scan_mode === 'cloud' ? (
            <CloudScanResult scan={pageScan} />
          ) : pageScan?.id === inspectId ? (
            <ScanInspectDrawer
              asPage
              selectedScan={pageScan}
              onClose={() => { goTo('/history'); }}
              apiDownload={apiDownload}
              setMessage={setMessage}
            />
          ) : (
            <div className="isx-page-wait">{pageScan?.error === inspectId ? 'This scan could not be opened.' : 'Loading the scan…'} <a href="/history">Back to Scan History</a></div>
          )
        )}

        {tab === 'history' && !inspectId && (
          <ScanHistoryPage
            scans={historyScans}
            hasOlderScans={hasOlderScans}
            loadingOlder={loadingOlder}
            loadOlderScans={loadOlderScans}
            schedules={schedules}
            handleStopSchedule={handleStopSchedule}
            historySearch={historySearch}
            setHistorySearch={setHistorySearch}
            historyStatusFilter={historyStatusFilter}
            setHistoryStatusFilter={setHistoryStatusFilter}
            historyPage={historyPage}
            setHistoryPage={setHistoryPage}
            historyPageSize={historyPageSize}
            setHistoryPageSize={setHistoryPageSize}
            historyUi={historyUi}
            setHistoryUi={setHistoryUi}
            scansLoad={scansLoad}
            inspectScan={openScanPage}
            handleStopScans={handleStopScans}
            stoppingKey={stoppingKey}
            loadScanIntoForm={loadScanIntoForm}
          />
        )}

        {tab === 'assets' && <AssetsPage assets={assets} assetsLoad={assetsLoad} setMessage={setMessage} inspectScan={inspectScan} />}

        {tab === 'inventory' && (
          <CryptoInventoryPage assets={assets} assetsLoad={assetsLoad} inspectScan={inspectScan} navigate={navigate} ui={inventoryUi} setUi={setInventoryUi} />
        )}

        {['crypto_register', 'algorithm_inventory', 'protocol_inventory', 'certificate_inventory', 'cryptographic_keys', 'dependencies'].includes(tab) && (
          <InventorySubnav current={tab} navigate={navigate} />
        )}

        {tab === 'analytics' && (
          <AnalyticsPage
            enterpriseData={enterpriseDashboard}
            scans={scans}
            risks={risks}
            assets={assets}
            impactReady={risksLoad === 'ok' && assetsLoad === 'ok'}
            inspectScan={inspectScan}
            loading={!enterpriseDashboard && dashboardLoad === 'loading'}
            loadError={!enterpriseDashboard && dashboardLoad === 'error'}
            via={activeMenuKey === 'diag-gaps' ? 'gaps' : ''}
            onNavigate={navigate}
          />
        )}

        {tab === 'setup' && (
          <ScannerSetupPage
            workers={workers}
            workersLoad={workersLoad}
            onRefresh={loadAll}
            setMessage={setMessage}
          />
        )}

        {tab === 'compatibility' && (
          <CompatibilityPage
            enterpriseData={enterpriseDashboard}
            risks={risks}
            assets={assets}
            loading={(!enterpriseDashboard && dashboardLoad === 'loading') || risksLoad === 'loading'}
            loadError={(!enterpriseDashboard && dashboardLoad === 'error') || risksLoad === 'error'}
            onNavigate={navigate}
          />
        )}
        {tab === 'register' && (
          <RiskRegisterPage risks={risks} assets={assets} loading={risksLoad === 'loading'} loadError={risksLoad === 'error'} updateTreatment={updateTreatment} onNavigate={navigate} />
        )}

        {tab === 'treatment' && (
          <ActionsMilestonesPage
            risks={risks}
            loading={risksLoad === 'loading'}
            loadError={risksLoad === 'error'}
            updateTreatment={updateTreatment}
            navigate={navigate}
            ui={actionsUi}
            setUi={setActionsUi}
            assets={assets}
          />
        )}

        {tab === 'refresh' && (
          <InventoryRefreshPage
            assets={assets}
            assetsLoad={assetsLoad}
            savedScopes={savedScopes}
            scopesLoad={scopesLoad}
            scans={scans}
            scansLoad={scansLoad}
            workers={workers}
            startingScopes={startingScopes}
            handleStartSavedScopes={handleStartSavedScopes}
            onRefresh={loadAll}
            inspectScan={inspectScan}
            navigate={navigate}
          />
        )}

        {tab === 'reporting' && (
          <ProgressReportingPage
            assets={assets}
            assetsLoad={assetsLoad}
            savedScopes={savedScopes}
            scopesLoad={scopesLoad}
            scans={scans}
            scansLoad={scansLoad}
            risks={risks}
            risksLoad={risksLoad}
            workers={workers}
            setMessage={setMessage}
            inspectScan={inspectScan}
            navigate={navigate}
          />
        )}

        {tab === 'readiness' && (
          <QuantumReadinessPage enterpriseData={enterpriseDashboard} loading={!enterpriseDashboard && dashboardLoad === 'loading'} loadError={!enterpriseDashboard && dashboardLoad === 'error'} onNavigate={navigate} />
        )}

        {tab === 'requirements' && (
          <TargetRequirementsPage onNavigate={navigate} />
        )}

        {tab === 'roadmap' && (
          <MigrationRoadmapPage
            risks={risks}
            loading={risksLoad === 'loading'}
            loadError={risksLoad === 'error'}
            updateTreatment={updateTreatment}
            onNavigate={navigate}
            assets={assets}
          />
        )}

        {tab === 'validation' && (
          <ValidationPlanPage
            assets={assets}
            assetsLoad={assetsLoad}
            scans={scans}
            scansLoad={scansLoad}
            workers={workers}
            workersLoad={workersLoad}
            navigate={navigate}
            inspectScan={inspectScan}
          />
        )}

        {(ADMIN_SECTIONS.some((s) => s.id === tab) || tab === 'roles') && (
          <AdminConsolePage
            section={tab === 'roles' ? 'users' : tab}
            savedScopes={savedScopes}
            scopesLoad={scopesLoad}
            scans={scans}
            scansLoad={scansLoad}
            hasOlderScans={hasOlderScans}
            assets={assets}
            workers={workers}
            workersLoad={workersLoad}
            theme={theme}
            setTheme={setTheme}
            username={loginForm.username || 'admin'}
            sessionRole={sessionRole}
            setMessage={setMessage}
            navigate={navigate}
            enterpriseData={enterpriseDashboard}
            dashboardLoad={dashboardLoad}
            onRefresh={loadEnterpriseDashboard}
          />
        )}

        {tab === 'crypto_register' && (
          <CryptoRegisterView enterpriseData={enterpriseDashboard} loading={!enterpriseDashboard && dashboardLoad === 'loading'} loadError={!enterpriseDashboard && dashboardLoad === 'error'} />
        )}

        {tab === 'algorithm_inventory' && (
          <AlgorithmInventoryView enterpriseData={enterpriseDashboard} loading={!enterpriseDashboard && dashboardLoad === 'loading'} loadError={!enterpriseDashboard && dashboardLoad === 'error'} />
        )}

        {tab === 'protocol_inventory' && (
          <ProtocolInventoryView assets={assets} assetsLoad={assetsLoad} />
        )}

        {tab === 'certificate_inventory' && (
          <CertificateInventoryView enterpriseData={enterpriseDashboard} loading={!enterpriseDashboard && dashboardLoad === 'loading'} loadError={!enterpriseDashboard && dashboardLoad === 'error'} />
        )}

        {tab === 'cryptographic_keys' && (
          <CryptographicKeysView enterpriseData={enterpriseDashboard} loading={!enterpriseDashboard && dashboardLoad === 'loading'} loadError={!enterpriseDashboard && dashboardLoad === 'error'} />
        )}

        {tab === 'dependencies' && (
          <DependencyGraphView enterpriseData={enterpriseDashboard} loading={!enterpriseDashboard && dashboardLoad === 'loading'} loadError={!enterpriseDashboard && dashboardLoad === 'error'} />
        )}

        {/* The next activity in the 5D methodology (not on the page of one scan). */}
        {usesUxStandard(currentTab) && !(tab === 'history' && inspectId) && (() => {
          const step = nextStepFor(tab);
          const target = step && ALL_TABS.find((t) => t.id === step.to);
          return <NextStep step={step} targetLabel={target?.label} onNavigate={navigate} />;
        })()}
      </main>
      </ScopeContextProvider>

      {selectedScan && (
        <ScanInspectDrawer
          selectedScan={selectedScan}
          onClose={() => setSelectedScan(null)}
          apiDownload={apiDownload}
          setMessage={setMessage}
        />
      )}

      {showAccountDrawer && (
        <div className="drawer-backdrop" onClick={() => setShowAccountDrawer(false)}>
          <div className="drawer" onClick={(e) => e.stopPropagation()}>
            <div className="dialog-top">
              <h2>Account</h2>
              <button onClick={() => setShowAccountDrawer(false)}>Close</button>
            </div>
           
            <ChangePassword username={loginForm.username} setMessage={setMessage} />
          </div>
        </div>
      )}
    </div>
    </>
  );
}
