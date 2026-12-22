import React, { useEffect, useMemo, useState } from 'react';
import { DEVICE_OS_OPTIONS } from '../utils/uiHelpers.js';
import { POSTURE, buildScopeView, fmtDate } from '../utils/scopeView.js';

const SYSTEMS = [
  { id: 'linux', label: 'Linux' },
  { id: 'windows', label: 'Windows' },
  { id: 'device', label: 'Network device' },
];
const DEVICE_TYPES = ['Firewall', 'VPN Gateway', 'Router / Switch'];
const DEVICE_OS = (DEVICE_OS_OPTIONS || []).filter((o) => o && o !== 'Not set' && o !== 'Linux');

// What the read-only login lets the scanner read, per system (matches what the scanner collects).
const LOGIN_ADDS = {
  linux: [
    'OpenSSL / GnuTLS / NSS versions and the system crypto policy',
    'sshd_config algorithms and SSH host keys (type and size)',
    'nginx / Apache / HAProxy TLS settings',
    'Certificates on disk: algorithm, key size, expiry (never private keys)',
    'VPN config: strongSwan, Libreswan, OpenVPN',
    'Database encryption: Oracle sqlnet.ora, SQL Server mssql.conf',
  ],
  windows: [
    'Schannel: enabled TLS / SSL versions',
    'Cipher suites and curves (incl. ML-KEM)',
    'Certificates in LocalMachine\\My: algorithm, key size, expiry',
    'IIS bindings, .NET strong-crypto, RDP security layer',
    'SQL Server: Force Encryption, certificate, version',
    'Oracle Native Network Encryption settings',
  ],
  device: [
    'IKE / IPsec proposals: encryption, integrity, DH groups',
    'IKEv1 or aggressive mode still in use',
    'Post-quantum (ML-KEM) key exchange configured or not',
    'Firmware version',
    'SNMP version (v1/v2c community strings flagged)',
  ],
};

const NEEDS = {
  linux: {
    text: 'A normal user with no sudo or admin groups, and SSH (port 22) open from the scanner.',
    cmd: 'sudo useradd -m -s /bin/bash zeno-ro\nsudo passwd zeno-ro',
    guide: 'read-only-user',
  },
  windows: {
    text: 'OpenSSH Server on the Windows host and a local user that is not an administrator.',
    cmd: 'Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0\nStart-Service sshd; Set-Service sshd -StartupType Automatic\nNew-LocalUser zeno-ro',
    guide: 'windows-read-only',
  },
  device: {
    text: 'A read-only admin account on the device with SSH enabled, and the Device OS chosen below.',
    cmd: '',
    guide: 'device-read-only',
  },
};

const EMPTY_LOGIN = { system: 'linux', deviceType: 'Firewall', deviceOs: '', method: 'password', username: '', secret: '', port: 22, savedName: '' };

function guessSystem(type) {
  const t = String(type || '').toLowerCase();
  if (/vpn|firewall|router|network/.test(t)) return 'device';
  return 'linux';
}

export default function StartScansPage({
  savedScopes,
  scans,
  assets,
  workers,
  loginKey,
  startingScopes,
  onStartScopes,
  onDeleteScope,
  onRescanWithLogin,
  inspectScan,
  navigate,
}) {
  const [activeId, setActiveId] = useState('');
  const [selectedIds, setSelectedIds] = useState([]);
  const [target, setTarget] = useState(null); // host chosen for a login re-scan
  const [login, setLogin] = useState(EMPTY_LOGIN);
  const [sending, setSending] = useState(false);
  const [hostQuery, setHostQuery] = useState('');

  const views = useMemo(
    () => (savedScopes || []).map((s) => buildScopeView(s, scans, assets)),
    [savedScopes, scans, assets],
  );
  const view = views.find((v) => v.scope.id === activeId) || views[0] || null;
  const scanned = (v) => Boolean(v?.latestScan) || String(v?.scope.status || '').toLowerCase() === 'started';
  const startable = views.filter((v) => !scanned(v));

  useEffect(() => { setTarget(null); setHostQuery(''); }, [view?.scope.id]);

  const savedLogins = useMemo(() => {
    const names = new Set();
    for (const w of workers || []) for (const n of w.metadata?.ssh_credentials || []) names.add(n);
    return [...names];
  }, [workers]);

  const pending = (view?.scans || []).filter((s) => !/completed|failed|cancel/i.test(String(s.status || '')));

  // Hosts to offer a login for: what the scans found, or the targets when nothing was found.
  const hosts = useMemo(() => {
    if (!view) return [];
    if (view.hosts.length) return view.hosts;
    return view.zones.flatMap((z) => z.targets)
      .filter((t) => t.scan && !String(t.address).includes('/'))
      .map((t) => ({ host: t.address, name: t.name, type: t.type, ports: [], posture: 'notls', login: { state: 'none' }, scanId: t.scan.id }));
  }, [view]);
  const q = hostQuery.trim().toLowerCase();
  const shownHosts = hosts.filter((h) => !q || [h.host, h.name, h.type].some((v) => String(v).toLowerCase().includes(q)));
  const withLogin = hosts.filter((h) => h.login?.state === 'ok').length;

  const pickHost = (h) => {
    setTarget(h);
    setLogin({ ...EMPTY_LOGIN, system: guessSystem(h.type), savedName: savedLogins[0] || '' });
  };
  const set = (patch) => setLogin((l) => ({ ...l, ...patch }));

  // The scan the new one is based on: the host's own scan, or the scope scan that covered it.
  const baseScanId = (h) => {
    const own = (view?.scans || []).find((s) => s.id === h.scanId);
    if (own) return own.id;
    return view?.latestScan?.id;
  };

  const canSend = target && !sending && (
    login.method === 'scanner'
      ? Boolean(login.savedName.trim())
      : Boolean(login.username.trim() && login.secret.trim() && (login.method === 'key' || login.secret.length > 0))
  ) && (login.system !== 'device' || login.deviceOs);

  const send = async () => {
    if (!canSend) return;
    setSending(true);
    try {
      const ok = await onRescanWithLogin(baseScanId(target), {
        host: target.host,
        asset_type: login.system === 'device' ? login.deviceType : login.system === 'windows' ? 'Server' : (['Subnet', 'Auto-detect', 'Unknown', 'Network'].includes(target.type) ? 'Server' : target.type),
        system: login.system,
        deviceOs: login.deviceOs,
        method: login.method,
        username: login.username.trim(),
        secret: login.secret,
        port: Number(login.port) || 22,
        savedName: login.savedName.trim(),
      });
      if (ok) {
        setTarget(null);
        setLogin(EMPTY_LOGIN);
      }
    } finally {
      setSending(false);
    }
  };

  const startSelected = async () => {
    if (!selectedIds.length) return;
    await onStartScopes(selectedIds);
    setSelectedIds([]);
  };

  return (
    <div className="esx">
      <div className="esx-bar">
        <div className="csx-title">
          <span>Start a scan for a saved scope. After the first scan, add a read-only login to a host and scan it again to read its configuration too.</span>
        </div>
        <div className="esx-bar-right">
          <button type="button" className="esx-btn-ghost" onClick={() => navigate('new', 'define-scope')}>+ New scope</button>
          <button type="button" className="esx-btn-primary" disabled={!selectedIds.length || startingScopes} onClick={startSelected}>
            {startingScopes ? 'Starting…' : `Start selected (${selectedIds.length})`}
          </button>
        </div>
      </div>

      <div className="rsx-grid">
        {/* Scopes */}
        <section className="esx-card">
          <div className="esx-head">
            <h3>Scopes</h3>
            <span className="esx-num">{views.length}</span>
            {startable.length > 0 && (
              <button
                type="button"
                className="arx-link esx-head-action"
                onClick={() => setSelectedIds(selectedIds.length === startable.length ? [] : startable.map((v) => v.scope.id))}
              >
                {selectedIds.length === startable.length ? 'Clear' : `Select not scanned (${startable.length})`}
              </button>
            )}
          </div>
          {views.length === 0 ? (
            <div className="csx-body"><div className="csx-empty">No scopes yet. Create one in Engagement &amp; Scope.</div></div>
          ) : (
            <ul className="arx-scopes">
              {views.map((v) => {
                const done = scanned(v);
                return (
                  <li key={v.scope.id}>
                    <div
                      role="button"
                      tabIndex={0}
                      className={`arx-scope ${v.scope.id === view?.scope.id ? 'is-on' : ''}`}
                      onClick={() => setActiveId(v.scope.id)}
                      onKeyDown={(e) => { if (e.key === 'Enter') setActiveId(v.scope.id); }}
                    >
                      <div className="arx-scope-top">
                        <span className="rsx-scope-name">
                          {!done && (
                            <input
                              type="checkbox"
                              checked={selectedIds.includes(v.scope.id)}
                              onClick={(e) => e.stopPropagation()}
                              onChange={() => setSelectedIds((p) => (p.includes(v.scope.id) ? p.filter((x) => x !== v.scope.id) : [...p, v.scope.id]))}
                              aria-label={`Select ${v.scope.application_name}`}
                            />
                          )}
                          <strong>{v.scope.application_name}</strong>
                        </span>
                        <span className={done ? 'arx-tag arx-tag-ok' : 'arx-tag'}>{done ? 'Scanned' : 'Not scanned'}</span>
                      </div>
                      <div className="arx-scope-meta">
                        {v.scope.environment} · {v.items.length} target{v.items.length === 1 ? '' : 's'}
                        {v.latestScan ? ` · ${fmtDate(v.latestScan.created_at)}` : ''}
                      </div>
                      {done && (
                        <div className="arx-scope-nums">
                          <span>{v.hosts.length} host{v.hosts.length === 1 ? '' : 's'}</span>
                          <span>{v.scans.length} scan{v.scans.length === 1 ? '' : 's'}</span>
                          <span className={v.hosts.some((h) => h.login?.state === 'ok') ? 'arx-c-pqc' : ''}>
                            {v.hosts.filter((h) => h.login?.state === 'ok').length} with login
                          </span>
                        </div>
                      )}
                    </div>
                  </li>
                );
              })}
            </ul>
          )}
        </section>

        {/* Selected scope: targets, hosts, logins */}
        {view ? (
          <section className="esx-card">
            <div className="esx-head">
              <h3>{view.scope.application_name}</h3>
              <span className="arx-chip">{view.scope.environment}</span>
              <span className="arx-chip">{view.scope.deployment_model}</span>
              <div className="esx-head-action rsx-head-btns">
                {scanned(view) ? (
                  <button type="button" className="esx-btn-ghost" onClick={() => navigate('history', 'disc-history')}>Scan history →</button>
                ) : (
                  <>
                    {!view.scope.last_started_at && (
                      <button type="button" className="arx-link rsx-danger" onClick={() => onDeleteScope(view.scope.id)}>Delete</button>
                    )}
                    <button type="button" className="esx-btn-primary" disabled={startingScopes} onClick={() => onStartScopes([view.scope.id])}>
                      {startingScopes ? 'Starting…' : 'Start scan →'}
                    </button>
                  </>
                )}
              </div>
            </div>

            <div className="rsx-targets">
              <span className="csx-sub">Targets</span>
              {view.zones.flatMap((z) => z.targets).map((t, i) => (
                <span className="rsx-target" key={`${t.address}-${i}`}>
                  <code>{t.address}</code> {t.type}
                  <em className={t.scan ? 'arx-c-ok' : 'arx-c-muted'}>{t.scan ? t.scan.status : 'not scanned'}</em>
                </span>
              ))}
            </div>

            {pending.length > 0 && (
              <div className="rsx-pending">
                {pending.map((s) => (
                  <span key={s.id}>⏳ <button type="button" className="arx-link" onClick={() => inspectScan(s.id)}>{s.id}</button> {s.host} · {s.status}</span>
                ))}
              </div>
            )}

            {!scanned(view) ? (
              <div className="csx-body">
                <div className="rsx-steps">
                  <div><b>1</b><span><strong>First scan, no login.</strong> Finds hosts and open ports, and reads TLS, certificates, SSH algorithms and post-quantum key exchange from the network.</span></div>
                  <div><b>2</b><span><strong>Then add a login where you want more.</strong> Pick a host here after the scan, enter a read-only login and scan it again. The scanner then also reads the host&apos;s crypto configuration.</span></div>
                </div>
              </div>
            ) : (
              <>
                <div className="rsx-hosts-head">
                  <span className="csx-sub">Hosts found · {withLogin} of {hosts.length} scanned with a login</span>
                  <input className="arx-search" type="search" placeholder="Search host…" value={hostQuery} onChange={(e) => setHostQuery(e.target.value)} />
                </div>
                <div className="arx-table">
                  <table>
                    <thead>
                      <tr><th>Host</th><th>Type</th><th>Key exchange</th><th>Login</th><th /></tr>
                    </thead>
                    <tbody>
                      {shownHosts.length === 0 ? (
                        <tr><td colSpan={5} className="arx-empty">{hosts.length ? 'No host matches.' : 'The scan found no hosts.'}</td></tr>
                      ) : shownHosts.map((h) => (
                        <tr key={h.host} className={target?.host === h.host ? 'rsx-row-on' : ''}>
                          <td><button type="button" className="rsx-host" title="Open the scan results" onClick={() => inspectScan(h.scanId)}>{h.host}</button><small className="rsx-name">{[h.name, h.ports.length ? `ports ${h.ports.join(', ')}` : ''].filter(Boolean).join(' · ')}</small></td>
                          <td>{h.type}</td>
                          <td><span className={`arx-pill ${POSTURE[h.posture].cls}`}>{h.posture === 'pqc' ? h.groups[0] : POSTURE[h.posture].label}</span></td>
                          <td>
                            {h.login?.state === 'ok' && <span className="rsx-login ok" title={h.login.summary}>✓ Used</span>}
                            {h.login?.state === 'failed' && <span className="rsx-login bad" title={h.login.summary}>✕ Failed</span>}
                            {(!h.login || h.login.state === 'none') && <span className="rsx-login">No login</span>}
                          </td>
                          <td className="rsx-actions">
                            <button type="button" className="rsx-add" onClick={() => pickHost(h)}>
                              {h.login?.state === 'ok' ? 'Scan again' : h.login?.state === 'failed' ? 'Fix login' : '+ Add login'}
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </>
            )}
          </section>
        ) : <section className="esx-card" />}

        {/* Login panel */}
        <section className="esx-card">
          <div className="esx-head">
            <h3>{target ? 'Scan again with a login' : 'Read-only login'}</h3>
          </div>
          <div className="csx-body">
            {!target ? (
              <>
                <p className="rsx-p">
                  A scan without a login sees only what the network shows. A <strong>read-only</strong> login lets the
                  scanner also read the host&apos;s crypto settings. Pick a host and press <strong>+ Add login</strong>.
                </p>
                {SYSTEMS.map((s) => (
                  <div className="rsx-adds" key={s.id}>
                    <strong>{s.id === 'device' ? 'VPN, firewall or router' : s.label}: a login adds</strong>
                    <ul>{LOGIN_ADDS[s.id].map((x) => <li key={x}>{x}</li>)}</ul>
                  </div>
                ))}
              </>
            ) : (
              <>
                <div className="rsx-target-box">
                  <code>{target.host}</code>
                  <span>{target.type}{target.name ? ` · ${target.name}` : ''}</span>
                  <button type="button" className="arx-link" onClick={() => setTarget(null)}>Cancel</button>
                </div>

                <label className="rsx-label">System on this host</label>
                <div className="esx-seg esx-seg-sm">
                  {SYSTEMS.map((s) => (
                    <button key={s.id} type="button" className={login.system === s.id ? 'is-on' : ''} onClick={() => set({ system: s.id })}>{s.label}</button>
                  ))}
                </div>

                {login.system === 'device' && (
                  <div className="csx-fields">
                    <label><span>Device type</span>
                      <select value={login.deviceType} onChange={(e) => set({ deviceType: e.target.value })}>
                        {DEVICE_TYPES.map((d) => <option key={d}>{d}</option>)}
                      </select>
                    </label>
                    <label><span>Device OS *</span>
                      <select value={login.deviceOs} onChange={(e) => set({ deviceOs: e.target.value })}>
                        <option value="">Choose…</option>
                        {DEVICE_OS.map((d) => <option key={d}>{d}</option>)}
                      </select>
                    </label>
                  </div>
                )}

                <div className="rsx-need">
                  <strong>You need</strong>
                  <span>{NEEDS[login.system].text}</span>
                  {NEEDS[login.system].cmd && <pre>{NEEDS[login.system].cmd}</pre>}
                  <a className="arx-link" href={`#/user_guide/${NEEDS[login.system].guide}`}>Full steps in the User Guide →</a>
                </div>

                <label className="rsx-label">Login</label>
                <div className="esx-seg esx-seg-sm">
                  {[['password', 'Password'], ['key', 'Private key'], ['scanner', 'Saved on scanner']].map(([id, lb]) => (
                    <button key={id} type="button" className={login.method === id ? 'is-on' : ''} onClick={() => set({ method: id, secret: '' })}>{lb}</button>
                  ))}
                </div>

                {login.method === 'scanner' ? (
                  <div className="csx-fields">
                    <label className="csx-wide"><span>Login name on the scanner</span>
                      {savedLogins.length ? (
                        <select value={login.savedName} onChange={(e) => set({ savedName: e.target.value })}>
                          {savedLogins.map((n) => <option key={n}>{n}</option>)}
                        </select>
                      ) : (
                        <input value={login.savedName} onChange={(e) => set({ savedName: e.target.value })} placeholder="e.g. linux-ro" />
                      )}
                    </label>
                    <small className="rsx-hint csx-wide">
                      {savedLogins.length ? 'Logins set up in config/credentials.json on the scanner.' : 'No saved logins reported by the scanner. Add one to config/credentials.json on the scanner machine (see credentials.json.example).'}
                    </small>
                  </div>
                ) : (
                  <div className="csx-fields">
                    <label><span>Username</span>
                      <input value={login.username} onChange={(e) => set({ username: e.target.value })} placeholder="zeno-ro" autoComplete="off" />
                    </label>
                    <label><span>SSH port</span>
                      <input type="number" min="1" max="65535" value={login.port} onChange={(e) => set({ port: e.target.value })} />
                    </label>
                    <label className="csx-wide"><span>{login.method === 'key' ? 'Private key (OpenSSH or PEM, without passphrase)' : 'Password'}</span>
                      {login.method === 'key' ? (
                        <textarea rows={3} value={login.secret} onChange={(e) => set({ secret: e.target.value })} placeholder="-----BEGIN OPENSSH PRIVATE KEY-----" spellCheck={false} />
                      ) : (
                        <input type="password" value={login.secret} onChange={(e) => set({ secret: e.target.value })} autoComplete="new-password" />
                      )}
                    </label>
                    <small className="rsx-hint csx-wide">
                      {loginKey
                        ? `Encrypted here in the browser for scanner ${loginKey.scanner}; only that scanner can read it.`
                        : 'No scanner is online to encrypt the login for. Start the scanner first, or use a login saved on the scanner.'}
                    </small>
                  </div>
                )}

                <button type="button" className="esx-btn-primary rsx-send" disabled={!canSend || (login.method !== 'scanner' && !loginKey)} onClick={send}>
                  {sending ? 'Sending…' : `Scan ${target.host} again with this login →`}
                </button>
                <small className="rsx-hint">All network checks run again, plus the login checks. The earlier scan is kept.</small>
              </>
            )}
          </div>
        </section>
      </div>
    </div>
  );
}
