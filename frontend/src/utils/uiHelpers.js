export const ASSET_TYPES = [
  'Auto-detect',
  'Web / App Server',
  'Server',
  'VPN Gateway',
  'Load Balancer / Proxy',
  'API Gateway',
  'Firewall',
  'Router / Switch',
  'Database',
  'Mail Server',
  'Message Broker',
  'File Transfer (SFTP / FTPS)',
  'DNS Server',
  'VoIP / Unified Comms',
  'Directory / Identity',
  'PKI / HSM / KMS',
  'Container / Kubernetes',
  'Virtualization',
  'Storage / File Server',
  'Endpoint / Workstation',
  'IoT / Camera',
  'OT / ICS / SCADA',
  'Payment / POS / ATM',
  'Other',
];
export const DEPLOYMENT_MODELS = ['On-premises', 'Cloud', 'Hybrid'];
export const CLOUD_HOSTING_PLATFORMS = [
  'Oracle Cloud (OCI)',
  'Google Cloud (GCP)',
  'Alibaba Cloud',
  'Microsoft Azure',
  'Amazon Web Services (AWS)',
  'Local KSA Cloud',
  'Private Cloud',
  'Other Cloud Provider',
];
export const HOSTING_PLATFORMS = ['On-premises', ...CLOUD_HOSTING_PLATFORMS];
export const DISCOVERY_METHODS = [
  { id: 'individual', label: 'Add Individual Assets', hint: 'Manually specify known infrastructure targets.' },
  { id: 'subnet', label: 'Automatic Subnet Discovery', hint: 'Discover live assets within authorized network ranges.' },
  { id: 'both', label: 'Both — Individual Assets and Subnets', hint: 'Combine known targets with automatic discovery.' },
];
export const ENVIRONMENTS = ['Production', 'Disaster Recovery', 'UAT', 'Development', 'Testing', 'Shared'];
export const CRITICALITY_OPTIONS = ['Unknown', 'Critical', 'High', 'Medium', 'Low'];
export const DATA_CLASSIFICATION_OPTIONS = ['Unknown', 'Public', 'Internal', 'Confidential', 'Highly Confidential'];
export const CONFIDENTIALITY_PERIOD_OPTIONS = [
  'Unknown',
  'Less than 1 year',
  '1–5 years',
  '5–10 years',
  '10–20 years',
  'More than 20 years',
];

export const EMPTY_INFRA_ASSET = {
  ip_address: '',
  asset_name: '',
  asset_type: 'Auto-detect',
  service_ports: '',
  type_params: {},
};

// Ports to check and the one optional input each host type needs. Auto-detect / Other use the scanner's full list.
export const DB_ENGINE_PORTS = {
  PostgreSQL: [5432],
  'MySQL / MariaDB': [3306],
  'Microsoft SQL Server': [1433],
  Oracle: [1521, 2484],
  MongoDB: [27017],
  Redis: [6379, 6380],
};
// Host types that can take an optional read-only SSH login. Auto-detect is left out on purpose: a login
// is never sent to a host whose type (Linux, Windows, appliance...) is not known.
export const SSH_LOGIN_TYPES = new Set([
  'VPN Gateway', 'Firewall', 'Router / Switch', 'Web / App Server', 'Server', 'Load Balancer / Proxy', 'API Gateway', 'Database', 'Mail Server',
  'Message Broker', 'File Transfer (SFTP / FTPS)', 'DNS Server', 'Directory / Identity', 'PKI / HSM / KMS',
  'Container / Kubernetes', 'Storage / File Server', 'Endpoint / Workstation', 'Other',
]);

// Network devices: the OS decides which read-only commands the scanner runs after an SSH login.
export const DEVICE_OS_OPTIONS = [
  'Cisco IOS / IOS-XE', 'Cisco ASA', 'FortiGate (FortiOS)', 'Palo Alto (PAN-OS)', 'Juniper (Junos)', 'MikroTik (RouterOS)', 'Linux',
];
export const NETWORK_DEVICE_TYPES = new Set(['VPN Gateway', 'Firewall', 'Router / Switch']);
const DEVICE_OS_FIELD = { key: 'device_os', label: 'Device OS', options: ['Not set', ...DEVICE_OS_OPTIONS] };

export const ASSET_TYPE_PROFILES = {
  'Web / App Server': { ports: [443, 8443, 9443, 80, 8080] },
  Server: { ports: [22, 443] },
  'VPN Gateway': { ports: [443, 4433, 10443, 1194, 1723], field: DEVICE_OS_FIELD },
  'Load Balancer / Proxy': { ports: [443, 8443, 80] },
  'API Gateway': {
    ports: [443, 8443, 9443, 8000, 8080],
    field: { key: 'jwks_url', label: 'JWKS URL', placeholder: 'JWKS / OIDC URL (optional)' },
  },
  Firewall: { ports: [22, 443, 8443, 4443], field: DEVICE_OS_FIELD },
  'Router / Switch': { ports: [22, 443, 8443], field: DEVICE_OS_FIELD },
  Database: {
    ports: [5432, 3306, 1433, 1521, 2484, 27017, 6379],
    field: { key: 'db_engine', label: 'Engine', options: ['Any engine', ...Object.keys(DB_ENGINE_PORTS)] },
  },
  'Mail Server': { ports: [25, 465, 587, 993, 995, 143, 110] },
  'Message Broker': { ports: [9093, 9092, 5671, 5672, 8883, 1883] },
  'File Transfer (SFTP / FTPS)': { ports: [22, 990, 21] },
  'DNS Server': {
    ports: [53, 853],
    field: { key: 'dns_zone', label: 'DNS zone', placeholder: 'Zone, e.g. example.com' },
  },
  'VoIP / Unified Comms': { ports: [5061, 443] },
  'Directory / Identity': { ports: [636, 389, 3269, 3268, 443] },
  'PKI / HSM / KMS': { ports: [443, 5696, 8200, 8443] },
  'Container / Kubernetes': { ports: [6443, 443, 10250] },
  Virtualization: { ports: [443, 902, 5989] },
  'Storage / File Server': { ports: [443, 22, 445] },
  'Endpoint / Workstation': { ports: [3389, 22, 443] },
  'IoT / Camera': { ports: [443, 80, 554, 8443] },
  'OT / ICS / SCADA': { ports: [4840, 443] },
  'Payment / POS / ATM': { ports: [443, 8443] },
};

export function createEmptyScope(hostingPlatform = 'On-premises') {
  return {
    hosting_platform: hostingPlatform,
    location: '',
    discovery_method: 'individual',
    subnet_cidr: '',
    subnet_exclude: '',
    fs_paths: '',
    container_images: '',
    cbom_version: '1.7',
    assets: [{ ...EMPTY_INFRA_ASSET }],
  };
}

export function defaultScopesForModel(model) {
  if (model === 'On-premises') return [createEmptyScope('On-premises')];
  if (model === 'Cloud') return [createEmptyScope(CLOUD_HOSTING_PLATFORMS[0])];
  return [createEmptyScope('On-premises'), createEmptyScope(CLOUD_HOSTING_PLATFORMS[0])];
}

export function hostingOptionsForModel(model) {
  if (model === 'On-premises') return ['On-premises'];
  if (model === 'Cloud') return CLOUD_HOSTING_PLATFORMS;
  return HOSTING_PLATFORMS;
}

export const INITIAL_SCOPE_FORM = {
  application_name: '',
  environment: 'Production',
  deployment_model: 'Hybrid',
  application_criticality: 'Unknown',
  data_classification: 'Unknown',
  confidentiality_period: 'Unknown',
  timeout: 10,
  certificate: true,
  groups: true,
  signatures: true,
  authorized: true,
  discovery_engines: ['tls_handshake', 'x509_certificates', 'pqc_groups', 'service_banners'],
  engine_configs: {
    authenticated: {
      separately_authorized: false,
      domains: ['linux'],
      username: '',
      credential_ref: '',
      target_override: '',
    },
    cloud: {
      separately_authorized: false,
      provider_id: 'aws',
      account_id: '',
      regions_text: '',
      credential_ref: '',
    },
    software: {
      separately_authorized: false,
      artifact_type: 'source',
      paths_text: '',
    },
    key_management: {
      separately_authorized: false,
      provider: 'Enterprise PKI / X.509 CA Hierarchy',
      endpoint: '',
      credential_ref: '',
    },
  },
};

function bandForCell(impact, likelihood) {
  const score = impact * likelihood;
  if (score >= 16) return 'critical';
  if (score >= 10) return 'high';
  if (score >= 5) return 'medium';
  return 'low';
}

export const DEFAULT_HEATMAP = [5, 4, 3, 2, 1].map((impact) => ({
  impact,
  cells: [1, 2, 3, 4, 5].map((likelihood) => ({
    likelihood,
    count: 0,
    band: bandForCell(impact, likelihood),
  })),
}));

// A scanner counts as online when the server says connected (or, for older servers, status "online").
export const isScannerOnline = (w) =>
  typeof w?.connected === 'boolean' ? w.connected : String(w?.status || '').toLowerCase() === 'online';

// Seconds -> "45s", "3m 12s", "1h 4m".
export function fmtDuration(sec) {
  if (sec == null) return '—';
  const s = Math.round(Number(sec));
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  return m < 60 ? `${m}m ${s % 60}s` : `${Math.floor(m / 60)}h ${m % 60}m`;
}

export function sevBadge(sev) {
  const s = String(sev || 'unknown').toLowerCase();
  if (s === 'request created' || s === 'queued' || s === 'saved') return 'badge status-created';
  if (s === 'request sent' || s === 'running' || s === 'assessing') return 'badge status-sent';
  if (s === 'completed' || s === 'ready' || s === 'started') return 'badge status-completed';
  if (s === 'completed with warnings') return 'badge status-warn';
  if (s === 'failed') return 'badge status-failed';
  if (s === 'critical') return 'badge critical';
  if (s === 'high') return 'badge high';
  if (s === 'medium') return 'badge medium';
  if (s === 'low') return 'badge low';
  return 'badge unknown';
}

// ---------------------------------------------------------------------------
// Shared Overview dashboard helpers (Executive / Quantum Readiness / Coverage)
// ---------------------------------------------------------------------------
export const READINESS_TARGET = 80;

// Colour a readiness score against the policy target, not merely "a score exists".
export function scoreTone(score) {
  if (score == null) return { pill: 'zd-pill-warning', label: 'Suppressed' };
  if (score >= READINESS_TARGET) return { pill: 'zd-pill-success', label: 'On Target' };
  if (score >= 45) return { pill: 'zd-pill-warning', label: 'Below Target' };
  return { pill: 'zd-pill-error', label: 'Far Below Target' };
}

// Format an evidence timestamp as UTC. Returns null when there is no evidence,
// so callers never silently show the current time as the data age.
export function formatEvidenceUtc(isoStr) {
  if (!isoStr) return null;
  const d = new Date(isoStr);
  if (Number.isNaN(d.getTime())) return null;
  const pad = (n) => String(n).padStart(2, '0');
  return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())} ${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())} UTC`;
}

// Per-application effective crypto coverage is null (N/A) when the app has no crypto-capable service.
// N/A is not a coverage failure, so it never trips the coverage gate.
export function appCoverageBelowGate(app, gatePct) {
  return app?.coverage_pct != null && app.coverage_pct < gatePct;
}

export function formatAppCoverage(app) {
  return app?.coverage_pct != null ? `${app.coverage_pct}%` : 'N/A';
}
