import React, { useMemo, useState } from 'react';
import {
  ASSET_TYPE_PROFILES,
  ASSET_TYPES,
  DB_ENGINE_PORTS,
  SSH_LOGIN_TYPES,
  CLOUD_HOSTING_PLATFORMS,
  createEmptyScope,
  defaultScopesForModel,
  DEPLOYMENT_MODELS,
  DISCOVERY_METHODS,
  EMPTY_INFRA_ASSET,
  ENVIRONMENTS,
  hostingOptionsForModel,
  NETWORK_DEVICE_TYPES,
} from '../utils/uiHelpers.js';
import EngagementSteps from '../components/EngagementSteps.jsx';
import ScopeImportDialog, { downloadScopeTemplate } from '../components/ScopeImportDialog.jsx';
import { reviewScope } from '../utils/scopeValidation.js';

const KIND_LABEL = { ipv4: 'IPv4', ipv6: 'IPv6', host: 'Host name', subnet: 'Subnet', invalid: 'Not valid' };

// The message next to a field does not repeat the zone and host it sits under.
const localMessage = (m) => {
  const s = m.replace(/^Zone \d+(?:, [^:]+)?: /, '');
  return s.charAt(0).toUpperCase() + s.slice(1);
};

function FieldError({ id, text }) {
  if (!text) return null;
  return <small id={`${id}-err`} className="esx-err">{text}</small>;
}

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

// What every scan covers. These run on each target; no login is needed.
// What the SSH login means for each host type (shown in the login panel).
const LOGIN_TYPE_HINT = {
  'VPN Gateway': 'Choose the Device OS; the scanner runs only that vendor\'s read-only show commands.',
  Firewall: 'Choose the Device OS; the scanner runs only that vendor\'s read-only show commands.',
  'Router / Switch': 'Choose the Device OS; the scanner runs only that vendor\'s read-only show commands.',
  Database: 'Log in to the server\'s Linux OS, not the database.',
  'Mail Server': 'Log in to the server\'s Linux OS, not the mail service.',
  'Message Broker': 'Log in to the server\'s Linux OS, not the broker.',
  'File Transfer (SFTP / FTPS)': 'Log in to the server\'s Linux OS.',
  'DNS Server': 'Log in to the server\'s Linux OS.',
  'Storage / File Server': 'Log in to the server\'s Linux OS.',
  'PKI / HSM / KMS': 'Log in to the server\'s Linux OS; HSM appliances get the network scan only.',
  'Container / Kubernetes': 'Log in to the node, not a container.',
  'Directory / Identity': 'Linux servers only; Windows AD gets the network scan only.',
};

const NETWORK_CHECKS = [
  { name: 'TLS / SSL / SSH', desc: 'Protocol versions, every cipher suite per version, key-exchange groups, SSH algorithms' },
  { name: 'Certificates', desc: 'Server certificate: key type and size, signature, expiry, self-signed' },
  { name: 'Certificate chain and revocation', desc: 'Whether the chain the server sends is trusted, and the OCSP / CRL status of its certificate' },
  { name: 'RDP (port 3389)', desc: 'Security layer the server picks (TLS, NLA or legacy RDP security), then TLS versions, ciphers and certificate' },
  { name: 'Post-quantum', desc: 'ML-KEM hybrid or pure key exchange (TLS, SSH), ML-DSA certificates' },
  { name: 'Known TLS weaknesses', desc: 'Heartbleed, insecure renegotiation, TLS compression' },
  { name: 'STARTTLS', desc: 'Mail, LDAP, FTP, XMPP, MySQL, PostgreSQL: whether TLS is offered and what it uses' },
  { name: 'Open services', desc: 'Which encrypted and plain-text services answer (for example HTTP)' },
];

// Extra steps when a scope has a subnet (for example 192.168.2.0/24, at most /24).
const SUBNET_CHECKS = [
  { name: 'Live hosts', desc: '30 common ports on every address, then 37 more on each host that answered' },
  { name: 'Host type', desc: 'Router / switch, firewall, VPN, server, database … You can correct it later in Start Scans' },
  { name: 'VPN and SNMP over UDP', desc: 'IPsec IKE on 500 / 4500 and SNMPv3 agents on 161' },
  { name: '"Do not scan" list', desc: 'Addresses and ranges you list under the subnet are skipped' },
];

// Checks that run only for a host of the given type.
const TYPE_CHECKS = [
  { name: 'IPsec VPN (IKE)', desc: 'VPN Gateway, Firewall, Router / Switch: IKE version, algorithms, weak options, ML-KEM' },
  { name: 'SQL Server encryption', desc: 'Database, or any host with port 1433 open: encryption off / required, TLS versions and certificate inside TDS' },
  { name: 'JWT signing keys', desc: 'API Gateway: keys from its JWKS URL, and whether they are post-quantum' },
  { name: 'DNSSEC keys', desc: 'DNS Server: signing keys of the DNS zone you enter' },
];

// Extra findings when a host has a read-only SSH login (Linux / Unix hosts).
const SSH_CHECKS = [
  { name: 'OpenSSL & crypto libraries', desc: 'Installed versions; whether ML-KEM (post-quantum) is supported' },
  { name: 'SSH server', desc: 'OpenSSH version, host keys and allowed algorithms' },
  { name: 'Certificates on the server', desc: 'Certificate files: key type and size, signature, expiry' },
  { name: 'Web server TLS settings', desc: 'nginx / Apache / HAProxy protocols and ciphers' },
  { name: 'System crypto policy', desc: 'OpenSSL config and crypto-policies (e.g. LEGACY)' },
  { name: 'Windows (via OpenSSH)', desc: 'SChannel protocols, cipher suites, certificate store, .NET and RDP TLS' },
  { name: 'Disk encryption', desc: 'Linux LUKS / dm-crypt for mounted disks, Windows BitLocker for fixed drives (inside the OS only)' },
  { name: 'Database server settings', desc: 'Oracle sqlnet.ora encryption, SQL Server Force Encryption and certificate' },
  { name: 'MySQL / PostgreSQL encryption', desc: 'With a database login: TLS required or not, old TLS versions, password hashing, MySQL table encryption' },
  { name: 'VPN, firewall & router config', desc: 'IKE / IPsec algorithms, IKE version, ML-KEM, SNMP, firmware' },
];

// Not built into the scanner yet. Each says how it can be added and what it would need.
const ACCESS_CHECKS = [
  { name: 'Data at rest (SQL Server TDE, Oracle TDE, encrypted columns)', how: 'The scanner signs in to the database and reads which databases and columns are encrypted, and with which key. MySQL / MariaDB tables are already checked with a database login.', needs: 'A read-only database user' },
  { name: 'Windows over WinRM', how: 'The same Windows checks as the OpenSSH login (SChannel, certificate store, .NET, RDP), read over WinRM on port 5985 / 5986.', needs: 'A read-only Windows login and WinRM turned on' },
  { name: 'Cloud services', how: 'The scanner calls the provider\'s read-only API (AWS, Azure, Google Cloud) and lists load balancer TLS policies, certificates and key settings.', needs: 'Cloud account ID, region and a read-only API key' },
  { name: 'Software & libraries', how: 'The scanner opens the code, build or container image and lists crypto libraries, their versions and certificates inside.', needs: 'Path to source code, build or container image' },
  { name: 'PKI / KMS / HSM', how: 'The scanner reads the CA or key vault: key types and sizes, signing algorithms and expiry dates.', needs: 'CA or key-vault endpoint and read-only access' },
];

function countCidrs(raw) {
  return String(raw || '')
    .split(/[\n,]+/)
    .map((t) => t.trim())
    .filter(Boolean).length;
}

export default function NewScanPage({
  onImportScopes,
  scopeForm,
  setScopeForm,
  scopes,
  setScopes,
  savedScopes = [],
  editingScopeId = '',
  onEditScope,
  onCancelEdit,
  onDeleteScope,
  handleStartScan,
  sshLogins = [],
  dbLogins = [],
  loginKey = null,
}) {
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

  // Picking a type fills in the ports that type usually serves; the user can still edit them.
  const changeAssetType = (scopeIdx, assetIdx, type) => {
    const asset = scopes[scopeIdx].assets[assetIdx];
    const profile = ASSET_TYPE_PROFILES[type];
    // A login stays with the host while the new type can use one; otherwise it is dropped.
    const tp = asset.type_params || {};
    const keep = SSH_LOGIN_TYPES.has(type)
      ? Object.fromEntries(['ssh_credential', 'ssh_login_enc', 'ssh_login_user', 'host_os'].filter((k) => tp[k]).map((k) => [k, tp[k]]))
      : {};
    updateAsset(scopeIdx, assetIdx, {
      asset_type: type,
      service_ports: profile ? profile.ports.join(', ') : '',
      type_params: keep,
      ...(SSH_LOGIN_TYPES.has(type) ? {} : { ssh_login: undefined }),
      ...(type === 'Database' ? {} : { db_login: undefined }),
    });
  };

  const changeTypeParam = (scopeIdx, assetIdx, asset, key, value) => {
    const patch = { type_params: { ...(asset.type_params || {}), [key]: value } };
    if (key === 'db_engine') {
      patch.service_ports = (DB_ENGINE_PORTS[value] || ASSET_TYPE_PROFILES.Database.ports).join(', ');
    }
    updateAsset(scopeIdx, assetIdx, patch);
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


  const METHOD_SHORT = { individual: 'Hosts', subnet: 'Subnets', both: 'Both' };
  const review = useMemo(() => reviewScope(scopeForm, scopes), [scopeForm, scopes]);
  const ready = review.ready;
  // Counts in the top bar come from the same review list that is saved.
  const fromSubnetBox = review.targets.filter((t) => t.fieldId.endsWith('-cidr')).length;
  const liveStats = { scopeCount: scopes.length, subnets: fromSubnetBox, assets: review.count - fromSubnetBox, totalTargets: review.count };
  const [importOpen, setImportOpen] = useState(false);
  // Empty required fields are flagged after the first save attempt; wrong values at once.
  const [showAll, setShowAll] = useState(false);
  const shownProblems = review.problems.filter((p) => showAll || !p.required);

  const fieldError = (id) => shownProblems.filter((p) => p.fieldId === id).map((p) => localMessage(p.message)).join(' ');
  const fieldProps = (id) => {
    const err = fieldError(id);
    return { id, 'aria-invalid': err ? true : undefined, 'aria-describedby': err ? `${id}-err` : undefined };
  };
  const focusField = (id) => {
    const el = id && document.getElementById(id);
    if (el) { el.scrollIntoView({ block: 'center' }); el.focus(); }
  };

  const blockedReason = !review.hasName
    ? 'Add an application name.'
    : review.problems.length
      ? `Fix ${review.problems.length} problem${review.problems.length === 1 ? '' : 's'} first.`
      : 'Add at least one target.';

  const onSubmit = (e) => {
    if (!ready) {
      e.preventDefault();
      setShowAll(true);
      const first = review.problems.find((p) => p.fieldId);
      if (first) setTimeout(() => focusField(first.fieldId), 0);
      return;
    }
    setShowAll(false);
    handleStartScan(e);
  };

  const zonesForReview = scopes.map((sc, zi) => ({
    zone: zi + 1,
    platform: hostingOptions.includes(sc.hosting_platform) ? sc.hosting_platform : hostingOptions[0],
    location: sc.location?.trim() || '',
    targets: review.targets.filter((t) => t.zone === zi + 1),
  }));

  return (
    <form onSubmit={onSubmit} className="esx esx-define" noValidate>
      {/* Step bar */}
      <div className="esx-bar">
        <EngagementSteps active={0} />
        <div className="esx-bar-right">
          <span className="esx-summary">
            {liveStats.scopeCount} zone{liveStats.scopeCount === 1 ? '' : 's'} · {liveStats.subnets} subnet{liveStats.subnets === 1 ? '' : 's'} · {liveStats.assets} host{liveStats.assets === 1 ? '' : 's'}
          </span>
          <span className="six-bar">
            <span className="six-bar-label">Template</span>
            <button type="button" className="arx-link" onClick={() => downloadScopeTemplate('csv')}>CSV</button>
            <button type="button" className="arx-link" onClick={() => downloadScopeTemplate('json')}>JSON</button>
          </span>
          {onImportScopes && !editingScopeId && (
            <button type="button" className="esx-btn-ghost" onClick={() => setImportOpen(true)}>⇪ Import file</button>
          )}
          {editingScopeId && (
            <button type="button" className="esx-btn-ghost" onClick={onCancelEdit}>Cancel edit</button>
          )}
          <span id="esx-save-reason" className={`esx-save-reason ${ready ? 'is-ok' : ''}`}>
            {ready ? `${review.count} target${review.count === 1 ? '' : 's'} ready to save` : blockedReason}
          </span>
          <button type="submit" className={`esx-btn-primary ${ready ? '' : 'is-blocked'}`} aria-disabled={ready ? undefined : true} aria-describedby="esx-save-reason">
            {editingScopeId ? 'Update scope' : 'Save scope & continue'} →
          </button>
        </div>
      </div>

      <div className="esx-grid">
        {/* Column 1: application + saved scopes */}
        <div className="esx-col">
          <section className="esx-card">
            <header className="esx-head"><span className="esx-num">1</span><h3>Application</h3></header>
            <div className="esx-body">
              <label className="esx-field">
                <span>Application / system name *</span>
                <input type="text" required {...fieldProps('esx-app-name')} placeholder="e.g. Core Banking Gateway" value={scopeForm.application_name} onChange={(e) => setScopeForm({ ...scopeForm, application_name: e.target.value })} />
                <FieldError id="esx-app-name" text={fieldError('esx-app-name')} />
              </label>
              <label className="esx-field">
                <span>Environment *</span>
                <select value={scopeForm.environment} onChange={(e) => setScopeForm({ ...scopeForm, environment: e.target.value })}>
                  {ENVIRONMENTS.map((opt) => (
                    <option key={opt} value={opt}>{opt}</option>
                  ))}
                </select>
              </label>
              <div className="esx-field">
                <span>Deployment model *</span>
                <div className="esx-models">
                  {DEPLOYMENT_MODELS.map((model) => {
                    const meta = DEPLOYMENT_META[model] || {};
                    const active = scopeForm.deployment_model === model;
                    return (
                      <button key={model} type="button" className={`esx-model ${active ? 'is-on' : ''}`} onClick={() => handleModelChange(model)} aria-pressed={active} title={meta.desc}>
                        {meta.icon}
                        <span>{model}</span>
                      </button>
                    );
                  })}
                </div>
              </div>
            </div>
          </section>

          <section className="esx-card esx-grow">
            <header className="esx-head">
              <h3>Saved scopes</h3>
              <span className="esx-pill">{savedScopes.length}</span>
            </header>
            <div className="esx-body esx-scroll">
              {savedScopes.length === 0 ? (
                <p className="esx-muted">No saved scopes yet.</p>
              ) : (
                <ul className="esx-saved">
                  {savedScopes.map((sc) => {
                    const editing = editingScopeId === sc.id;
                    const scanned = String(sc.status || '').toLowerCase() === 'started' || Boolean(sc.last_started_at);
                    return (
                      <li key={sc.id} className={editing ? 'is-editing' : ''}>
                        <div className="esx-saved-main">
                          <strong>{sc.application_name || 'Untitled scope'}</strong>
                          <small>{sc.environment || 'Production'} · {sc.deployment_model || 'Hybrid'} · {sc.target_count ?? (sc.items?.length || 0)} target(s){scanned ? '' : ' · saved, not scanned yet'}</small>
                        </div>
                        {scanned ? (
                          <span className="esx-pill esx-pill-muted" title="This scope has been scanned. Its targets are kept as evidence; use Scan again in Scan History.">Scanned</span>
                        ) : (
                          <button type="button" className="esx-link" onClick={() => onEditScope && onEditScope(sc)}>{editing ? 'Editing…' : 'Edit'}</button>
                        )}
                        {onDeleteScope && !scanned && (
                          <button
                            type="button"
                            className="esx-link esx-danger"
                            onClick={() => {
                              if (editing && onCancelEdit) onCancelEdit();
                              onDeleteScope(sc.id);
                            }}
                          >
                            Delete
                          </button>
                        )}
                      </li>
                    );
                  })}
                </ul>
              )}
            </div>
          </section>
        </div>

        {/* Column 2: targets */}
        <section className="esx-card">
          <header className="esx-head">
            <span className="esx-num">2</span>
            <h3>Zones &amp; targets</h3>
            <span className="esx-pill">{liveStats.totalTargets} target{liveStats.totalTargets === 1 ? '' : 's'}</span>
            <button type="button" className="esx-link esx-head-action" onClick={addScope}>+ Add zone</button>
          </header>
          <div className="esx-body esx-scroll">
            {scopes.map((scope, scopeIdx) => {
              const cidrCount = countCidrs(scope.subnet_cidr);
              const useSub = scope.discovery_method === 'subnet' || scope.discovery_method === 'both';
              const useInd = scope.discovery_method === 'individual' || scope.discovery_method === 'both';
              return (
                <div className="esx-zone" key={scopeIdx}>
                  <div className="esx-zone-row">
                    <span className="esx-zone-tag">Zone {scopeIdx + 1}</span>
                    <select aria-label="Hosting platform" value={hostingOptions.includes(scope.hosting_platform) ? scope.hosting_platform : hostingOptions[0]} onChange={(e) => updateScope(scopeIdx, { hosting_platform: e.target.value })}>
                      {hostingOptions.map((opt) => (
                        <option key={opt} value={opt}>{opt}</option>
                      ))}
                    </select>
                    <input type="text" aria-label="Data center / region" placeholder="Data center / region" value={scope.location} onChange={(e) => updateScope(scopeIdx, { location: e.target.value })} />
                    {scopes.length > 1 && (
                      <button type="button" className="esx-x" onClick={() => removeScope(scopeIdx)} title="Remove zone" aria-label="Remove zone">×</button>
                    )}
                  </div>
                  <div className="esx-method">
                    <span>Find targets by</span>
                      <div className="esx-seg" role="radiogroup" aria-label="Discovery method">
                        {DISCOVERY_METHODS.map((m) => (
                          <button key={m.id} type="button" role="radio" aria-checked={scope.discovery_method === m.id} className={scope.discovery_method === m.id ? 'is-on' : ''} onClick={() => updateScope(scopeIdx, { discovery_method: m.id })} title={m.hint}>
                            {METHOD_SHORT[m.id] || m.label}
                          </button>
                        ))}
                      </div>
                    </div>

                  {useSub && (
                    <div className="esx-sub">
                      <label className="esx-sub-label" htmlFor={`esx-z${scopeIdx}-cidr`}>Subnets (CIDR) · {cidrCount}</label>
                      <textarea className="esx-cidr" rows={2} placeholder={'10.10.10.0/24\n192.168.100.0/24'} value={scope.subnet_cidr} onChange={(e) => updateScope(scopeIdx, { subnet_cidr: e.target.value })}
                        {...fieldProps(`esx-z${scopeIdx}-cidr`)} aria-describedby={[`esx-z${scopeIdx}-cidr-hint`, fieldError(`esx-z${scopeIdx}-cidr`) && `esx-z${scopeIdx}-cidr-err`].filter(Boolean).join(' ')} />
                      <small id={`esx-z${scopeIdx}-cidr-hint`} className="esx-muted">One per line. IPv4 with a prefix of /24 to /32, for example 10.10.10.0/24.</small>
                      <FieldError id={`esx-z${scopeIdx}-cidr`} text={fieldError(`esx-z${scopeIdx}-cidr`)} />
                      <label className="esx-sub-label" htmlFor={`esx-z${scopeIdx}-excl`}>Do not scan (optional) · {String(scope.subnet_exclude || '').split(/[\s,;]+/).filter(Boolean).length}</label>
                      <textarea className="esx-cidr" rows={1} placeholder="192.168.100.1, 192.168.100.200/29" value={scope.subnet_exclude || ''} onChange={(e) => updateScope(scopeIdx, { subnet_exclude: e.target.value })}
                        {...fieldProps(`esx-z${scopeIdx}-excl`)} aria-describedby={[`esx-z${scopeIdx}-excl-hint`, fieldError(`esx-z${scopeIdx}-excl`) && `esx-z${scopeIdx}-excl-err`].filter(Boolean).join(' ')} />
                      <small id={`esx-z${scopeIdx}-excl-hint`} className="esx-muted">IPv4 addresses or ranges (/16 to /32) the scan must skip, for example fragile devices or hosts you are not allowed to scan.</small>
                      <FieldError id={`esx-z${scopeIdx}-excl`} text={fieldError(`esx-z${scopeIdx}-excl`)} />
                    </div>
                  )}

                  {useInd && (
                    <div className="esx-sub">
                      <span className="esx-sub-label">Hosts · {scope.assets.length}</span>
                      {scope.assets.map((asset, assetIdx) => {
                        const profile = ASSET_TYPE_PROFILES[asset.asset_type];
                        const field = profile?.field;
                        const fieldValue = (asset.type_params || {})[field?.key] || '';
                        const allowLogin = SSH_LOGIN_TYPES.has(asset.asset_type);
                        const login = asset.ssh_login || {};
                        const tp = asset.type_params || {};
                        const setLogin = (patch) => updateAsset(scopeIdx, assetIdx, { ssh_login: { ...login, ...patch } });
                        // What is saved for this host: a new login typed now, one encrypted earlier, or a scanner login name.
                        const pendingUser = String(login.secret || '').trim() && String(login.username || '').trim() ? login.username.trim() : '';
                        const savedLabel = login.remove ? '' : login.method === 'scanner' && login.name ? `${login.name} (on scanner)`
                          : pendingUser || tp.ssh_login_user || (tp.ssh_login_enc ? 'login' : '') || (tp.ssh_credential ? `${tp.ssh_credential} (on scanner)` : '');
                        const method = login.method || (loginKey ? 'password' : sshLogins.length ? 'scanner' : 'password');
                        return (
                        <div className="esx-host" key={assetIdx}>
                        <div className="esx-asset">
                          <input type="text" required aria-label={`Zone ${scopeIdx + 1}, host ${assetIdx + 1}: IP address or host name`} placeholder="IP or hostname" value={asset.ip_address} onChange={(e) => updateAsset(scopeIdx, assetIdx, { ip_address: e.target.value })} {...fieldProps(`esx-z${scopeIdx}-h${assetIdx}-target`)} />
                          <input type="text" aria-label="Asset name" placeholder="Name" value={asset.asset_name} onChange={(e) => updateAsset(scopeIdx, assetIdx, { asset_name: e.target.value })} />
                          <select aria-label="Asset type" value={asset.asset_type} onChange={(e) => changeAssetType(scopeIdx, assetIdx, e.target.value)}>
                            {ASSET_TYPES.map((opt) => (
                              <option key={opt} value={opt}>{opt}</option>
                            ))}
                          </select>
                          {scope.assets.length > 1 ? (
                            <button type="button" className="esx-x" onClick={() => removeAsset(scopeIdx, assetIdx)} title="Remove host" aria-label="Remove host">×</button>
                          ) : <span />}
                        </div>
                        <FieldError id={`esx-z${scopeIdx}-h${assetIdx}-target`} text={fieldError(`esx-z${scopeIdx}-h${assetIdx}-target`)} />
                        <div className={`esx-asset-extra ${field ? 'has-field' : ''}`}>
                          <label>
                            <span>Ports</span>
                            <input
                              type="text"
                              aria-label="Ports to check"
                              placeholder={profile ? '' : 'All common ports'}
                              value={asset.service_ports || ''}
                              onChange={(e) => updateAsset(scopeIdx, assetIdx, { service_ports: e.target.value })}
                              {...fieldProps(`esx-z${scopeIdx}-h${assetIdx}-ports`)}
                            />
                            <FieldError id={`esx-z${scopeIdx}-h${assetIdx}-ports`} text={fieldError(`esx-z${scopeIdx}-h${assetIdx}-ports`)} />
                          </label>
                          {field && (
                            <label>
                              <span>{field.label}</span>
                              {field.options ? (
                                <select value={fieldValue || field.options[0]} onChange={(e) => changeTypeParam(scopeIdx, assetIdx, asset, field.key, e.target.value)}>
                                  {field.options.map((o) => <option key={o} value={o}>{o}</option>)}
                                </select>
                              ) : (
                                <input type="text" placeholder={field.placeholder} value={fieldValue} onChange={(e) => changeTypeParam(scopeIdx, assetIdx, asset, field.key, e.target.value)} />
                              )}
                            </label>
                          )}
                          {allowLogin && !login.open && (
                            <div className="esx-login-row">
                              <span className={savedLabel ? 'esx-login-saved' : 'esx-muted'}>
                                {savedLabel ? <>🔒 SSH login: <b>{savedLabel}</b></> : 'No SSH login · network scan only'}
                              </span>
                              <button type="button" className="esx-link" onClick={() => setLogin({ open: true, remove: false, method })}>
                                {savedLabel ? 'Change' : '+ Add read-only SSH login'}
                              </button>
                              {savedLabel && (
                                <button type="button" className="esx-link esx-danger" onClick={() => setLogin({ remove: true, open: false, secret: '', username: '', name: '' })}>
                                  Remove
                                </button>
                              )}
                            </div>
                          )}
                          {asset.asset_type === 'Database' && (() => {
                            const db = asset.db_login || {};
                            const setDb = (patch) => updateAsset(scopeIdx, assetIdx, { db_login: { ...db, ...patch } });
                            const setTp = (key, value) => updateAsset(scopeIdx, assetIdx, { type_params: { ...tp, [key]: value } });
                            const typed = String(db.secret || '').trim() && String(db.username || '').trim() ? db.username.trim() : '';
                            const saved = db.remove ? '' : db.method === 'scanner' && db.name ? `${db.name} (on scanner)`
                              : typed || tp.db_login_user || (tp.db_login_enc ? 'login' : '') || (tp.db_credential ? `${tp.db_credential} (on scanner)` : '');
                            const how = db.method || (loginKey ? 'password' : dbLogins.length ? 'scanner' : 'password');
                            if (!db.open) return (
                              <div className="esx-login-row">
                                <span className={saved ? 'esx-login-saved' : 'esx-muted'}>
                                  {saved ? <>🔒 Database login: <b>{saved}</b></> : 'No database login · database settings are not checked'}
                                </span>
                                <button type="button" className="esx-link" onClick={() => setDb({ open: true, remove: false, method: how })}>
                                  {saved ? 'Change' : '+ Add read-only database login'}
                                </button>
                                {saved && (
                                  <button type="button" className="esx-link esx-danger" onClick={() => setDb({ remove: true, open: false, secret: '', username: '', name: '' })}>Remove</button>
                                )}
                              </div>
                            );
                            return (
                              <div className="esx-login-form">
                                <p className="esx-login-warn">
                                  ⚠ Use a <b>read-only</b> database user (MySQL / MariaDB or PostgreSQL). The scanner only reads settings, never table data.
                                  To see which tables are encrypted, MySQL needs <code>GRANT PROCESS ON *.*</code>.
                                </p>
                                <div className="esx-seg esx-seg-sm" role="radiogroup" aria-label="Database login type">
                                  {[['password', 'Password'], ...(dbLogins.length ? [['scanner', 'Saved on scanner']] : [])].map(([id, label]) => (
                                    <button key={id} type="button" role="radio" aria-checked={how === id} className={how === id ? 'is-on' : ''} onClick={() => setDb({ method: id })}>{label}</button>
                                  ))}
                                </div>
                                {how === 'scanner' ? (
                                  <select aria-label="Saved database login" value={db.name || ''} onChange={(e) => setDb({ name: e.target.value })}>
                                    <option value="">Choose a login…</option>
                                    {dbLogins.map((n) => <option key={n} value={n}>{n}</option>)}
                                  </select>
                                ) : !loginKey ? (
                                  <p className="esx-login-warn">No scanner is online, so the login cannot be encrypted now. Start the scanner and try again.</p>
                                ) : (
                                  <>
                                    <div className="esx-login-grid">
                                      <input type="text" aria-label="Database username" placeholder="Database username" autoComplete="off" value={db.username || ''} onChange={(e) => setDb({ username: e.target.value })} />
                                      <input type="text" inputMode="numeric" aria-label="Database port" placeholder="Port (default)" value={tp.db_port || ''} onChange={(e) => setTp('db_port', e.target.value.replace(/\D/g, '').slice(0, 5))} />
                                    </div>
                                    <input type="password" aria-label="Database password" placeholder="Password" autoComplete="new-password" value={db.secret || ''} onChange={(e) => setDb({ secret: e.target.value })} />
                                    {tp.db_engine === 'PostgreSQL' && (
                                      <input type="text" aria-label="Database name" placeholder="Database name (default: postgres)" value={tp.db_name || ''} onChange={(e) => setTp('db_name', e.target.value)} />
                                    )}
                                    <small className="esx-muted">🔒 Encrypted in your browser for scanner <b>{loginKey.scanner}</b>. The app and its database cannot read it.</small>
                                  </>
                                )}
                                <div className="esx-login-actions">
                                  <button type="button" className="esx-link" onClick={() => setDb({ open: false })}>Done</button>
                                  <button type="button" className="esx-link esx-danger" onClick={() => setDb({ open: false, secret: '', username: '', name: '', method: undefined })}>Cancel</button>
                                </div>
                              </div>
                            );
                          })()}
                          {allowLogin && login.open && (
                            <div className="esx-login-form">
                              <p className="esx-login-warn">
                                ⚠ Use a <b>read-only</b> account (no sudo / admin rights). The scanner only runs read-only commands
                                and never reads private keys or data.{' '}
                                {LOGIN_TYPE_HINT[asset.asset_type] || ''}{' '}
                                <a href={NETWORK_DEVICE_TYPES.has(asset.asset_type) && (asset.type_params || {}).device_os !== 'Linux' ? '/user_guide/device-read-only'
                                  : (asset.type_params || {}).host_os === 'windows' ? '/user_guide/windows-read-only' : '/user_guide/read-only-user'}>How to create it →</a>
                              </p>
                              {!NETWORK_DEVICE_TYPES.has(asset.asset_type) && (
                                <div className="esx-seg esx-seg-sm" role="radiogroup" aria-label="Host system">
                                  {[['linux', 'Linux'], ['windows', 'Windows']].map(([id, label]) => {
                                    const on = (tp.host_os || 'linux') === id;
                                    return <button key={id} type="button" role="radio" aria-checked={on} className={on ? 'is-on' : ''} onClick={() => changeTypeParam(scopeIdx, assetIdx, asset, 'host_os', id === 'linux' ? '' : id)}>{label}</button>;
                                  })}
                                </div>
                              )}
                              {tp.host_os === 'windows' && !NETWORK_DEVICE_TYPES.has(asset.asset_type) && (
                                <small className="esx-muted">Windows: the host needs OpenSSH Server. A normal (non-admin) user is enough.</small>
                              )}
                              <div className="esx-seg esx-seg-sm" role="radiogroup" aria-label="Login type">
                                {[['password', 'Password'], ['key', 'Private key'], ...(sshLogins.length ? [['scanner', 'Saved on scanner']] : [])].map(([id, label]) => (
                                  <button key={id} type="button" role="radio" aria-checked={method === id} className={method === id ? 'is-on' : ''} onClick={() => setLogin({ method: id })}>{label}</button>
                                ))}
                              </div>
                              {method === 'scanner' ? (
                                <select value={login.name || ''} onChange={(e) => setLogin({ name: e.target.value })}>
                                  <option value="">Choose a login…</option>
                                  {sshLogins.map((n) => <option key={n} value={n}>{n}</option>)}
                                </select>
                              ) : !loginKey ? (
                                <p className="esx-login-warn">No scanner is online, so the login cannot be encrypted now. Start the scanner and try again.</p>
                              ) : (
                                <>
                                  <div className="esx-login-grid">
                                    <input type="text" placeholder="Username" autoComplete="off" value={login.username || ''} onChange={(e) => setLogin({ username: e.target.value })} />
                                    <input type="text" inputMode="numeric" placeholder="Port 22" value={login.port || ''} onChange={(e) => setLogin({ port: e.target.value.replace(/\D/g, '').slice(0, 5) })} />
                                  </div>
                                  {method === 'key' && (
                                    <details className="esx-key-help">
                                      <summary>Where do I find the private key?</summary>
                                      <ul>
                                        <li>It is the <b>login key</b> you (or your admin) use to SSH into this host, not a key stored on the host.</li>
                                        <li>It is usually on your computer: <code>~/.ssh/id_ed25519</code> or <code>~/.ssh/id_rsa</code>
                                          (Windows: <code>C:\Users\&lt;you&gt;\.ssh\</code>). Open it in a text editor and paste all of it,
                                          from <code>-----BEGIN</code> to <code>-----END</code>. Not the <code>.pub</code> file.</li>
                                        <li>Better: make a key just for the scanner. Run <code>ssh-keygen -t ed25519 -N "" -f scanner_key</code>,
                                          add <code>scanner_key.pub</code> to <code>~/.ssh/authorized_keys</code> of the read-only user on the host,
                                          then paste <code>scanner_key</code> here.</li>
                                        <li>Keys protected with a passphrase are not supported.</li>
                                      </ul>
                                    </details>
                                  )}
                                  {method === 'key' ? (
                                    <textarea rows={3} className="esx-cidr" placeholder="-----BEGIN OPENSSH PRIVATE KEY-----" autoComplete="off" spellCheck={false} value={login.secret || ''} onChange={(e) => setLogin({ secret: e.target.value })} />
                                  ) : (
                                    <input type="password" placeholder="Password" autoComplete="new-password" value={login.secret || ''} onChange={(e) => setLogin({ secret: e.target.value })} />
                                  )}
                                  <small className="esx-muted">🔒 Encrypted in your browser for scanner <b>{loginKey.scanner}</b>. The app and its database cannot read it.</small>
                                </>
                              )}
                              <div className="esx-login-actions">
                                <button type="button" className="esx-link" onClick={() => setLogin({ open: false })}>Done</button>
                                <button type="button" className="esx-link esx-danger" onClick={() => setLogin({ open: false, secret: '', username: '', name: '', method: undefined })}>Cancel</button>
                              </div>
                            </div>
                          )}
                        </div>
                        </div>
                        );
                      })}
                      <button type="button" className="esx-link" onClick={() => addAsset(scopeIdx)}>+ Add host</button>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </section>

        {/* Column 3: review of exactly what is saved, then the save checklist */}
        <section className="esx-card esx-review" aria-labelledby="esx-review-title">
          <header className="esx-head">
            <span className="esx-num">3</span>
            <h3 id="esx-review-title">Review &amp; save</h3>
            <span className={`esx-pill ${editingScopeId ? '' : 'esx-pill-muted'}`}>{editingScopeId ? 'Editing a saved scope' : 'Draft, not saved'}</span>
          </header>
          <div className="esx-body esx-scroll">
            <p className="esx-review-lead">
              {review.count === 0
                ? 'No targets yet. Add hosts or subnets in step 2.'
                : review.problems.length
                  ? <><b>{review.count}</b> target{review.count === 1 ? '' : 's'} entered. Nothing is saved until the problems below are fixed.</>
                  : <>These <b>{review.count}</b> target{review.count === 1 ? '' : 's'} will be saved for <b>{scopeForm.application_name?.trim() || 'this application'}</b> ({scopeForm.environment}, {scopeForm.deployment_model}). Only these are scanned.</>}
            </p>

            {review.problems.length > 0 && (
              <div className="esx-problems" role={showAll ? 'alert' : undefined}>
                <strong>Fix before saving ({review.problems.length})</strong>
                <ul>
                  {review.problems.map((p, i) => (
                    <li key={i}>
                      {p.fieldId
                        ? <button type="button" className="esx-link" onClick={() => focusField(p.fieldId)}>{p.message}</button>
                        : p.message}
                    </li>
                  ))}
                </ul>
              </div>
            )}

            {(review.duplicates.length > 0 || review.overlaps.length > 0) && (
              <div className="esx-dupes">
                <strong>Listed more than once</strong>
                <ul>
                  {review.duplicates.map((d) => (
                    <li key={`d-${d.target}`}><code>{d.target}</code> is entered {d.count} times (zone {d.zones.join(', ')}). Each entry is saved and scanned separately; remove the extra rows to scan it once.</li>
                  ))}
                  {review.overlaps.map((o) => (
                    <li key={`o-${o.target}-${o.subnet}`}><code>{o.target}</code> (zone {o.zone}) is inside subnet <code>{o.subnet}</code> (zone {o.subnetZone}), so it is scanned by both.</li>
                  ))}
                </ul>
              </div>
            )}

            {zonesForReview.map((z) => (
              <div key={z.zone} className="esx-review-zone">
                <span className="esx-sub-label">Zone {z.zone} · {z.platform}{z.location ? ` · ${z.location}` : ''} · {z.targets.length}</span>
                {z.targets.length === 0 ? (
                  <p className="esx-muted">No targets in this zone.</p>
                ) : (
                  <ul className="esx-review-list">
                    {z.targets.map((t, i) => (
                      <li key={i} className={t.kind === 'invalid' ? 'is-bad' : ''}>
                        <code>{t.target}</code>
                        <span>
                          {KIND_LABEL[t.kind]}
                          {t.kind === 'subnet'
                            ? ` · ${t.size} addresses${t.exclusions ? ` · ${t.exclusions} skipped` : ''}`
                            : t.kind !== 'invalid' && ` · ${t.ports.length ? `ports ${t.ports.join(', ')}` : 'common ports'}${t.assetType && t.assetType !== 'Auto-detect' ? ` · ${t.assetType}` : ''}`}
                        </span>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            ))}

            <details className="esx-details">
              <summary>What the scan checks</summary>
              <span className="esx-sub-label">Every target, without a login</span>
              <ul className="esx-covers">
                {NETWORK_CHECKS.map((c) => (
                  <li key={c.name}>
                    <span className="esx-covers-tick" aria-hidden="true">✓</span>
                    <div><strong>{c.name}</strong><small>{c.desc}</small></div>
                  </li>
                ))}
              </ul>
              <p className="esx-muted esx-note">No login or agent is needed on the targets for these.</p>

              <span className="esx-sub-label">For a subnet, first</span>
              <ul className="esx-covers">
                {SUBNET_CHECKS.map((c) => (
                  <li key={c.name}>
                    <span className="esx-covers-tick" aria-hidden="true">✓</span>
                    <div><strong>{c.name}</strong><small>{c.desc}</small></div>
                  </li>
                ))}
              </ul>

              <span className="esx-sub-label">By host type</span>
              <ul className="esx-covers">
                {TYPE_CHECKS.map((c) => (
                  <li key={c.name}>
                    <span className="esx-covers-tick" aria-hidden="true">✓</span>
                    <div><strong>{c.name}</strong><small>{c.desc}</small></div>
                  </li>
                ))}
              </ul>

              <span className="esx-sub-label">Also with a read-only SSH login</span>
              <ul className="esx-covers is-login">
                {SSH_CHECKS.map((c) => (
                  <li key={c.name}>
                    <span className="esx-covers-tick" aria-hidden="true">🔑</span>
                    <div><strong>{c.name}</strong><small>{c.desc}</small></div>
                  </li>
                ))}
              </ul>
              <p className="esx-login-note">
                Optional: click <b>+ Add read-only SSH login</b> under a Linux host. Use a <b>read-only</b> account
                (no sudo / admin). The password or key is encrypted in your browser for the scanner; the app cannot read it.
                Logins can also be kept only on the scanner. You can skip this now: after the first scan, open
                <b> Start Scans</b>, tick the hosts it found (for example all Linux servers) and add one login to all of them.
                {' '}<a href="/user_guide/ssh-logins">How it works →</a>
              </p>
              <p className="esx-muted esx-note">
                Without a login these stay unknown: the scan only sees what the host shows on the network.
              </p>

              <span className="esx-sub-label">Not available yet: how each can be added</span>
              <ul className="esx-covers is-off">
                {ACCESS_CHECKS.map((c) => (
                  <li key={c.name}>
                    <span className="esx-covers-tick" aria-hidden="true">–</span>
                    <div><strong>{c.name}</strong><small><b>How:</b> {c.how}</small><small><b>Needs:</b> {c.needs}</small></div>
                  </li>
                ))}
              </ul>
            </details>
          </div>
          <footer className="esx-foot">
            <ul className="esx-ready">
              <li className={review.hasName ? 'ok' : ''}>{review.hasName ? '✓' : '○'} Application name</li>
              <li className={review.count > 0 ? 'ok' : ''}>{review.count > 0 ? '✓' : '○'} At least one target ({review.count})</li>
              <li className={review.problems.length === 0 ? 'ok' : ''}>{review.problems.length === 0 ? '✓' : '○'} No problems{review.problems.length ? ` (${review.problems.length} to fix)` : ''}</li>
            </ul>
          </footer>
        </section>
      </div>
      <ScopeImportDialog open={importOpen} onClose={() => setImportOpen(false)} savedScopes={savedScopes} onCreate={onImportScopes} />
    </form>
  );
}
