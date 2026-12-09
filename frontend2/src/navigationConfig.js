/**
 * Canonical 7 Collapsible Role-Aware Navigation Groups & 41 Enterprise Views (Section 2)
 */

export const NAVIGATION_GROUPS = [
  {
    id: 'grp_overview',
    title: 'Overview',
    icon: 'home',
    roles: ['admin', 'executive', 'architect', 'analyst', 'auditor'],
    items: [
      { id: 'executive_dashboard', label: 'Executive Dashboard', icon: 'home' },
      { id: 'quantum_readiness', label: 'Quantum Readiness Dashboard', icon: 'shield-check' },
      { id: 'assessment_coverage', label: 'Assessment Coverage Dashboard', icon: 'bars' },
      { id: 'user_guide', label: 'User Guide', icon: 'file' },
    ],
  },
  {
    id: 'grp_assets',
    title: 'Asset Management',
    icon: 'layers',
    roles: ['admin', 'architect', 'analyst', 'auditor'],
    items: [
      { id: 'applications', label: 'Applications', icon: 'layers' },
      { id: 'environments', label: 'Environments', icon: 'network' },
      { id: 'infrastructure_inventory', label: 'Infrastructure Inventory', icon: 'database' },
      { id: 'services_protocols', label: 'Services and Protocols', icon: 'pulse' },
      { id: 'cloud_resources', label: 'Cloud Resources', icon: 'layers' },
      { id: 'software_inventory', label: 'Software Inventory', icon: 'file' },
    ],
  },
  {
    id: 'grp_discovery',
    title: 'Discovery Management',
    icon: 'search',
    roles: ['admin', 'architect', 'analyst'],
    items: [
      { id: 'create_assessment', label: 'Create Assessment', icon: 'target' },
      { id: 'scan_jobs', label: 'Scan Jobs', icon: 'upload' },
      { id: 'scanner_fleet', label: 'Scanner Fleet', icon: 'database' },
      { id: 'scan_history', label: 'Scan History', icon: 'clock' },
      { id: 'scan_comparison', label: 'Scan Comparison', icon: 'refresh' },
    ],
  },
  {
    id: 'grp_crypto',
    title: 'Cryptographic Inventory',
    icon: 'key',
    roles: ['admin', 'architect', 'analyst', 'auditor'],
    items: [
      { id: 'crypto_register', label: 'Cryptographic Asset Register', icon: 'key' },
      { id: 'algorithm_inventory', label: 'Algorithm Inventory', icon: 'flask' },
      { id: 'certificate_inventory', label: 'Certificate Inventory', icon: 'shield-check' },
      { id: 'cryptographic_keys', label: 'Cryptographic Keys', icon: 'key' },
      { id: 'dependencies', label: 'Dependencies', icon: 'network' },
      { id: 'cbom', label: 'CBOM', icon: 'layers' },
    ],
  },
  {
    id: 'grp_quantum',
    title: 'Quantum Readiness',
    icon: 'pulse',
    roles: ['admin', 'executive', 'architect', 'analyst', 'auditor'],
    items: [
      { id: 'quantum_vulnerabilities', label: 'Quantum Vulnerabilities', icon: 'alert' },
      { id: 'pqc_discovery', label: 'PQC Discovery', icon: 'shield-check' },
      { id: 'hndl_assessment', label: 'HNDL', icon: 'clock' },
      { id: 'crypto_agility', label: 'Crypto-Agility', icon: 'refresh' },
      { id: 'vendor_pqc_readiness', label: 'Vendor PQC Readiness', icon: 'check-circle' },
      { id: 'readiness_assessment', label: 'Readiness Assessment', icon: 'bars' },
    ],
  },
  {
    id: 'grp_governance',
    title: 'Governance and Migration',
    icon: 'map',
    roles: ['admin', 'executive', 'architect', 'analyst', 'auditor'],
    items: [
      { id: 'compliance', label: 'Regulatory Mapping', icon: 'check-circle' },
      { id: 'risk_register', label: 'Risk Register', icon: 'file' },
      { id: 'migration_roadmap', label: 'Migration Roadmap', icon: 'map' },
      { id: 'remediation', label: 'Remediation', icon: 'flag' },
      { id: 'reports_exports', label: 'Reports and Exports', icon: 'bars' },
    ],
  },
  {
    id: 'grp_admin',
    title: 'Administration',
    icon: 'gear',
    roles: ['admin', 'auditor'],
    items: [
      { id: 'organizations', label: 'Organizations', icon: 'layers' },
      { id: 'users', label: 'Users', icon: 'check-circle' },
      { id: 'roles_permissions', label: 'Roles / Permissions', icon: 'shield-check' },
      { id: 'baselines', label: 'Baselines', icon: 'target' },
      { id: 'rules', label: 'Rules', icon: 'flask' },
      { id: 'notifications', label: 'Notifications', icon: 'flag' },
      { id: 'api_integrations', label: 'API / Integrations', icon: 'network' },
      { id: 'subscription_usage', label: 'Subscription / Usage', icon: 'bars' },
      { id: 'audit_logs', label: 'Audit Logs', icon: 'file' },
      { id: 'settings', label: 'Settings', icon: 'gear' },
    ],
  },
];

export const LEGACY_VIEW_ALIASES = {
  overview: 'executive_dashboard',
  new: 'create_assessment',
  priorities: 'hndl_assessment',
  architecture: 'dependencies',
  setup: 'scanner_fleet',
  start: 'scan_jobs',
  history: 'scan_history',
  assets: 'cbom',
  inventory: 'crypto_register',
  analytics: 'assessment_coverage',
  readiness: 'quantum_readiness',
  register: 'risk_register',
  requirements: 'baselines',
  roadmap: 'migration_roadmap',
  validation: 'readiness_assessment',
  treatment: 'remediation',
  refresh: 'scan_comparison',
  reporting: 'reports_exports',
  guide: 'user_guide',
  help: 'user_guide',
};

export const ALL_NAV_ITEMS = NAVIGATION_GROUPS.flatMap((g) =>
  g.items.map((item) => ({ ...item, groupId: g.id, groupTitle: g.title }))
);

export function resolveViewId(rawId) {
  const clean = String(rawId || '').replace(/^#\/?/, '').trim();
  if (!clean) return 'executive_dashboard';
  if (LEGACY_VIEW_ALIASES[clean]) return LEGACY_VIEW_ALIASES[clean];
  if (ALL_NAV_ITEMS.some((i) => i.id === clean)) return clean;
  return 'executive_dashboard';
}

export function findNavItem(viewId) {
  const resolved = resolveViewId(viewId);
  return ALL_NAV_ITEMS.find((i) => i.id === resolved) || ALL_NAV_ITEMS[0];
}
