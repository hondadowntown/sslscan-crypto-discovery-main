import React, { useEffect, useMemo, useRef, useState } from 'react';
import { ASSET_TYPE_PROFILES, DEVICE_OS_OPTIONS, isScannerOnline } from '../utils/uiHelpers.js';
import { POSTURE, fmtDate } from '../utils/scopeView.js';
import { EVIDENCE, SCOPE_STATE, buildArchitectureView } from '../utils/architectureView.js';
import {
  baseScanFor, canStart, emptyHostsText, scanWarnings, scopeHeadline, scopeMatches, scopeStateCounts, scopeStateKey, startReview,
} from '../utils/runScanView.js';
import { scanStatusLabel } from '../utils/scanStatus.js';
import { handOff, takeFocus } from '../utils/focusHandoff.js';
import { decodeTargets, scopesForHosts } from '../utils/handover.js';
import ImportResultsPanel from '../components/ImportResultsPanel.jsx';
import CloudScanPanel from '../components/CloudScanPanel.jsx';
import CodeScanPanel from '../components/CodeScanPanel.jsx';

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

const EMPTY_LOGIN = {
  system: 'linux', deviceType: 'Firewall', deviceOs: '', method: 'password', username: '', secret: '', port: 22,
  save: false, saveAs: '', savedLoginId: '', scannerLogin: '',
};
const SYSTEM_LABEL = { linux: 'Linux', windows: 'Windows', device: 'Network device' };
const NO_TYPE = ['Subnet', 'Auto-detect', 'Unknown', 'Network', ''];

// Host type to send with the login scan: the login's system decides, the discovered type is kept where it fits.
function assetTypeFor(host, login) {
  if (login.system === 'device') return login.deviceType;
  if (login.system === 'windows') return 'Server';
  return NO_TYPE.includes(String(host.type || '')) ? 'Server' : host.type;
}

const HOST_TYPES = Object.keys(ASSET_TYPE_PROFILES);

function guessSystem(type) {
  const t = String(type || '').toLowerCase();
  if (/vpn|firewall|router|network/.test(t)) return 'device';
  return 'linux';
}

const plural = (n, w) => `${n} ${w}${n === 1 ? '' : 's'}`;

export default function StartScansPage({
  onImported,
  savedScopes,
  scans,
  assets,
  workers,
  hasOlderScans = false,
  scopesLoad = 'ok',
  loginKey,
  startingScopes,
  onStartScopes,
  onDeleteScope,
  onLoginScan,
  onSetHostType,
  savedLogins = [],
  onDeleteSavedLogin,
  inspectScan,
  navigate,
}) {
  const [activeId, setActiveId] = useState('');
  const [selectedIds, setSelectedIds] = useState([]);
  const [reviewOpen, setReviewOpen] = useState(false);
  const [ack, setAck] = useState(false);
  const [picked, setPicked] = useState([]); // hosts chosen for a login scan
  const [panelOpen, setPanelOpen] = useState(false);
  const [login, setLogin] = useState(EMPTY_LOGIN);
  const [sending, setSending] = useState(false);
  const [hostQuery, setHostQuery] = useState('');
  const [typeFilter, setTypeFilter] = useState('');
  const [typeSaving, setTypeSaving] = useState(false);
  const [scopeQuery, setScopeQuery] = useState('');
  const [scopeState, setScopeState] = useState('');
  const [detailHost, setDetailHost] = useState(''); // host shown in the details panel
  const detailRef = useRef(null);
  const detailFrom = useRef(null);
  const reviewRef = useRef(null);
  const panelRef = useRef(null);
  const bulkRef = useRef(null);
  const memory = useRef(new Map()); // per scope: host selection, search and type filter
  // Prompt 23: a validation scan handed over from a DRIVE activity: its hosts, never started from here.
  const [validate, setValidate] = useState(() => decodeTargets(takeFocus('validate') || 'null'));
  const validateApplied = useRef(false);

  const views = useMemo(
    () => (savedScopes || []).map((s) => buildArchitectureView(s, scans, assets, { scansTruncated: hasOlderScans })),
    [savedScopes, scans, assets, hasOlderScans],
  );
  const view = views.find((v) => v.scope.id === activeId) || views[0] || null;
  const [importOpen, setImportOpen] = useState(false);
  const [codeOpen, setCodeOpen] = useState(false);
  const [cloudOpen, setCloudOpen] = useState(false);
  const startable = views.filter(canStart);
  const listed = views.filter((v) => scopeMatches(v, scopeQuery, scopeState));
  const stateCounts = useMemo(() => scopeStateCounts(views), [views]);
  const head = scopeHeadline(view);
  const review = useMemo(() => startReview(views, selectedIds, workers, isScannerOnline), [views, selectedIds, workers]);
  const vMatch = useMemo(() => (validate ? scopesForHosts(views, validate.hosts, canStart) : null), [validate, views]);
  useEffect(() => {
    if (!vMatch || validateApplied.current || !views.length) return;
    validateApplied.current = true;
    if (vMatch.scopes.length) setActiveId(vMatch.scopes[0].id);
    const ids = vMatch.scopes.filter((x) => x.startable).map((x) => x.id);
    if (ids.length) setSelectedIds(ids); // selected only: Review & start still asks before anything is queued
  }, [vMatch, views.length]);

  // Switching scopes keeps each scope's own host selection, search and filter.
  const shownId = view?.scope.id || '';
  const lastId = useRef(shownId);
  useEffect(() => {
    if (lastId.current === shownId) return;
    memory.current.set(lastId.current, { picked, hostQuery, typeFilter });
    const m = memory.current.get(shownId) || { picked: [], hostQuery: '', typeFilter: '' };
    setPicked(m.picked); setHostQuery(m.hostQuery); setTypeFilter(m.typeFilter);
    setPanelOpen(false);
    setDetailHost('');
    lastId.current = shownId;
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [shownId]);

  useEffect(() => { if (reviewOpen) reviewRef.current?.focus(); }, [reviewOpen]);
  useEffect(() => { if (panelOpen) panelRef.current?.focus(); }, [panelOpen]);
  useEffect(() => { if (detailHost) detailRef.current?.focus(); }, [detailHost]);
  useEffect(() => { if (!review.scopes.length) setReviewOpen(false); setAck(false); }, [review.scopes.length, review.pending.length]);

  // Logins kept in config/credentials.json on a scanner (names only; the secret stays on the scanner).
  const scannerLogins = useMemo(() => {
    const names = new Set();
    for (const w of workers || []) for (const n of w.metadata?.ssh_credentials || []) names.add(n);
    return [...names];
  }, [workers]);
  const onlineScanners = (workers || []).filter((w) => isScannerOnline(w));

  const pending = (view?.scans || []).filter((s) => !/completed|failed|cancel/i.test(String(s.status || '')));

  // Hosts to offer a login for: what the scans found, or the targets when nothing was found.
  const hosts = useMemo(() => {
    if (!view) return [];
    if (view.hosts.length) return view.hosts;
    return view.zones.flatMap((z) => z.targets)
      .filter((t) => t.scan && !String(t.address).includes('/'))
      .map((t) => ({ host: t.address, name: t.name, type: t.type, ports: [], posture: 'notls', login: { state: 'none' }, scanId: t.scan.id, evidence: null }));
  }, [view]);
  const q = hostQuery.trim().toLowerCase();
  const hostTypes = useMemo(() => [...new Set(hosts.map((h) => h.type || 'Unknown'))].sort(), [hosts]);
  const shownHosts = hosts.filter((h) => (!typeFilter || (h.type || 'Unknown') === typeFilter)
    && (!q || [h.host, h.name, h.type].some((v) => String(v).toLowerCase().includes(q))));
  const withLogin = hosts.filter((h) => h.login?.state === 'ok').length;
  const targets = hosts.filter((h) => picked.includes(h.host));
  const allShownPicked = shownHosts.length > 0 && shownHosts.every((h) => picked.includes(h.host));
  const warn = scanWarnings(view?.latestScan);
  const notLatest = view ? view.hosts.length - view.evidenceCounts.latest : 0;

  // What the scan found, by host type: the summary above the host list.
  const typeSummary = useMemo(() => {
    const m = new Map();
    for (const h of hosts) {
      const t = h.type || 'Unknown';
      if (!m.has(t)) m.set(t, { type: t, total: 0, withLogin: 0, pqc: 0, manual: 0 });
      const g = m.get(t);
      g.total += 1;
      if (h.login?.state === 'ok') g.withLogin += 1;
      if (h.posture === 'pqc') g.pqc += 1;
      if (h.manualType) g.manual += 1;
    }
    return [...m.values()].sort((a, b) => b.total - a.total || a.type.localeCompare(b.type));
  }, [hosts]);

  const changeType = async (list, value) => {
    if (!onSetHostType || !list.length) return;
    setTypeSaving(true);
    try {
      await onSetHostType(list, value);
    } finally {
      setTypeSaving(false);
    }
  };

  const openPanel = (list) => {
    const first = list[0];
    setDetailHost('');
    setPicked(list.map((h) => h.host));
    setLogin((l) => ({ ...EMPTY_LOGIN, system: first ? guessSystem(first.type) : l.system, scannerLogin: scannerLogins[0] || '' }));
    setPanelOpen(true);
  };
  const togglePick = (h) => setPicked((p) => (p.includes(h.host) ? p.filter((x) => x !== h.host) : [...p, h.host]));
  const togglePickShown = () => setPicked((p) => (allShownPicked
    ? p.filter((x) => !shownHosts.some((h) => h.host === x))
    : [...new Set([...p, ...shownHosts.map((h) => h.host)])]));
  const closePanel = () => { setPanelOpen(false); setLogin(EMPTY_LOGIN); setTimeout(() => bulkRef.current?.focus(), 0); };
  // Host details: technical attributes and evidence of one host, beside the list (opens from the row).
  const openDetails = (h, from) => {
    if (panelOpen) { setPanelOpen(false); setLogin(EMPTY_LOGIN); }
    detailFrom.current = from || null;
    setDetailHost(h.host);
  };
  const closeDetails = () => { setDetailHost(''); const el = detailFrom.current; setTimeout(() => el?.focus?.(), 0); };
  const detail = detailHost ? hosts.find((h) => h.host === detailHost) || null : null;
  const set = (patch) => setLogin((l) => ({ ...l, ...patch }));
  const chosenSaved = savedLogins.find((l) => l.id === login.savedLoginId) || null;
  const pickSaved = (id) => {
    const sl = savedLogins.find((l) => l.id === id);
    set({ savedLoginId: id, ...(sl ? { system: sl.system, deviceOs: sl.device_os || '' } : {}) });
  };

  const saveNameOk = !login.save || /^[A-Za-z0-9._-]{2,64}$/.test(login.saveAs.trim());
  const canSend = panelOpen && targets.length > 0 && !sending && (
    login.method === 'saved'
      ? Boolean(chosenSaved?.usable)
      : login.method === 'scanner'
        ? Boolean(login.scannerLogin.trim())
        : Boolean(login.username.trim() && login.secret.trim() && saveNameOk)
  ) && (login.system !== 'device' || login.deviceOs);

  const send = async () => {
    if (!canSend) return;
    setSending(true);
    try {
      const ok = await onLoginScan(
        targets.map((h) => ({ scanId: baseScanFor(view, h), host: h.host, asset_type: assetTypeFor(h, login) })),
        {
          system: login.system,
          deviceOs: login.deviceOs,
          method: login.method,
          username: login.username.trim(),
          secret: login.secret,
          port: Number(login.port) || 22,
          saveAs: login.save ? login.saveAs.trim() : '',
          savedLoginId: login.savedLoginId,
          scannerLogin: login.scannerLogin.trim(),
        },
      );
      if (ok) {
        setPicked([]);
        closePanel();
      }
    } finally {
      setSending(false);
    }
  };

  // Start is two steps: review what will be queued, then confirm. Nothing is sent from the first click.
  const canConfirm = review.scopes.length > 0 && !startingScopes && (review.pending.length === 0 || ack);
  const confirmStart = async () => {
    if (!canConfirm) return;
    // The tick is sent so the server accepts scopes with no authorization recorded.
    await onStartScopes(review.scopes.map((s) => s.id), { authorized: review.pending.length > 0 && ack });
    setSelectedIds([]);
    setReviewOpen(false);
  };
  const toggleSelect = (id) => setSelectedIds((p) => (p.includes(id) ? p.filter((x) => x !== id) : [...p, id]));

  const startReason = startable.length === 0
    ? 'Every scope has been scanned. Re-scan from Scan History, or create a new scope.'
    : selectedIds.length === 0
      ? `Tick a scope marked Not scanned (${startable.length} available) to start it.`
      : `${plural(selectedIds.length, 'scope')} selected. Review before anything starts.`;

  const tag = (v) => SCOPE_STATE[scopeStateKey(v)];

  return (
    <div className="esx esx-define arx-page csx-page rsx-page" onKeyDown={(e) => { if (e.key === 'Escape') { if (panelOpen) closePanel(); else if (detail) closeDetails(); else if (reviewOpen) setReviewOpen(false); } }}>
      <div className="esx-bar">
        <div className="csx-title">
          <span>Start the first scan of a saved scope. After it, add a read-only login to hosts and scan them again to read their configuration too.</span>
        </div>
        <div className="esx-bar-right">
          <span id="rsx-start-reason" className="esx-save-reason is-ok">{startReason}</span>
          <button type="button" className="esx-btn-ghost" aria-expanded={importOpen} onClick={() => setImportOpen((v) => !v)}>Import results</button>
          <button type="button" className="esx-btn-ghost" aria-expanded={codeOpen} onClick={() => setCodeOpen((v) => !v)}>Scan source code</button>
          <button type="button" className="esx-btn-ghost" aria-expanded={cloudOpen} onClick={() => setCloudOpen((v) => !v)}>Scan AWS</button>
          <button type="button" className="esx-btn-ghost" onClick={() => navigate('new', 'define-scope')}>+ New scope</button>
          <button
            type="button"
            className="esx-btn-primary"
            aria-disabled={!selectedIds.length || startingScopes}
            aria-describedby="rsx-start-reason"
            aria-expanded={reviewOpen}
            aria-controls="rsx-review"
            onClick={() => { if (selectedIds.length && !startingScopes) setReviewOpen(true); }}
          >
            {startingScopes ? 'Starting…' : `Review & start (${selectedIds.length})`}
          </button>
        </div>
      </div>

      {importOpen && <ImportResultsPanel onImported={onImported} onClose={() => setImportOpen(false)} />}
      {codeOpen && <CodeScanPanel workers={workers} isOnline={isScannerOnline} onStarted={onImported} onClose={() => setCodeOpen(false)} />}
      {cloudOpen && <CloudScanPanel workers={workers} isOnline={isScannerOnline} onStarted={onImported} onClose={() => setCloudOpen(false)} />}

      {validate && vMatch && (
        <section className="esx-card rsx-validate" aria-labelledby="rsx-val-title">
          <div className="esx-head"><h3 id="rsx-val-title">Validation scan for {validate.label}</h3>
            <button type="button" className="arx-link esx-head-action" onClick={() => setValidate(null)}>Dismiss</button></div>
          <p className="cbx-hint">Handed over from DRIVE: {plural(validate.hosts.length, 'host')} to scan again so the fixes can be validated ({validate.hosts.join(', ') || 'no host recorded'}). Nothing is queued from here until you review and start it.</p>
          {vMatch.scopes.length > 0 && (
            <ul className="rsx-val-list">
              {vMatch.scopes.map((x) => (
                <li key={x.id}>
                  <button type="button" className="arx-link" onClick={() => setActiveId(x.id)}>{x.name}</button> covers {x.hosts.join(', ')}.{' '}
                  {x.startable ? <span>Selected: use Review &amp; start.</span> : <span>Already scanned: re-scan {x.hosts.length === 1 ? 'it' : 'them'} from Scan History{' '}{x.hosts.map((h, k) => <React.Fragment key={h}>{k ? ', ' : ''}<button type="button" className="arx-link" onClick={() => { handOff('history-host', h); navigate('history', 'disc-history'); }}>{h}</button></React.Fragment>)}.</span>}
                </li>
              ))}
            </ul>
          )}
          {vMatch.uncovered.length > 0 && <p className="cbx-hint">Not in any saved scope: {vMatch.uncovered.join(', ')}. <button type="button" className="arx-link" onClick={() => navigate('new', 'define-scope')}>Create a scope</button> to scan {vMatch.uncovered.length === 1 ? 'it' : 'them'}.</p>}
          {validate.activity && <p><button type="button" className="arx-link" onClick={() => { handOff('activity', validate.activity); navigate('treatment'); }}>Back to the activity in DRIVE</button></p>}
        </section>
      )}

      {reviewOpen && review.scopes.length > 0 && (
        <section id="rsx-review" className="esx-card rsx-review" aria-labelledby="rsx-review-title">
          <div className="esx-head">
            <h3 id="rsx-review-title" tabIndex={-1} ref={reviewRef}>Review before starting {plural(review.scopes.length, 'scan')}</h3>
            <button type="button" className="arx-link esx-head-action" onClick={() => setReviewOpen(false)}>Cancel</button>
          </div>
          <div className="csx-body">
            <ul className="rsx-review-list">
              {review.scopes.map((s) => (
                <li key={s.id}>
                  <div>
                    <strong>{s.name}</strong>
                    <span>{s.environment} · {plural(s.targets, 'target')}: {s.addresses.slice(0, 4).join(', ')}{s.addresses.length > 4 ? ` +${s.addresses.length - 4} more` : ''}</span>
                  </div>
                  <span className={`esx-pill bp-state bp-state-${s.auth.key}`}>{s.auth.label}</span>
                </li>
              ))}
            </ul>
            <p className={`rsx-scanner-line ${review.online.length ? '' : 'is-warn'}`}>{review.scannerText}</p>
            {review.pending.length > 0 && (
              <div className="rsx-ack">
                <p>
                  {review.pending.map((s) => s.name).join(', ')} {review.pending.length === 1 ? 'has' : 'have'} no authorization recorded.
                  Confirm it on <button type="button" className="arx-link" onClick={() => navigate('priorities', 'define-priorities')}>Business Priorities</button>, or confirm here.
                </p>
                <label className="esx-check">
                  <input type="checkbox" checked={ack} onChange={(e) => setAck(e.target.checked)} />
                  <span>I am authorized to scan the targets of {review.pending.map((s) => s.name).join(', ')}.</span>
                </label>
              </div>
            )}
            <div className="rsx-review-actions">
              <button type="button" className="esx-btn-ghost" onClick={() => setReviewOpen(false)}>Cancel</button>
              <button type="button" className="esx-btn-primary" aria-disabled={!canConfirm} onClick={confirmStart}>
                {startingScopes ? 'Starting…' : `Start ${plural(review.scopes.length, 'scan')} now`}
              </button>
            </div>
            {!canConfirm && review.pending.length > 0 && !ack && <small className="rsx-hint">Tick the authorization above to start.</small>}
          </div>
        </section>
      )}

      <div className="rsx-layout">
        {/* Selection rail */}
        <nav className="esx-card rsx-rail" aria-labelledby="rsx-scopes-title">
          <div className="esx-head">
            <h3 id="rsx-scopes-title">Scopes</h3>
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
          {views.length > 0 && (
            <div className="rsx-rail-tools">
              <label className="arx-sr" htmlFor="rsx-scope-search">Search scopes</label>
              <input id="rsx-scope-search" className="arx-search" type="search" placeholder="Search name, environment, address…" value={scopeQuery} onChange={(e) => setScopeQuery(e.target.value)} />
              <label className="arx-sr" htmlFor="rsx-scope-state">Filter scopes by status</label>
              <select id="rsx-scope-state" className="rsx-filter" value={scopeState} onChange={(e) => setScopeState(e.target.value)}>
                <option value="">All statuses ({views.length})</option>
                {stateCounts.map((c) => <option key={c.key} value={c.key}>{SCOPE_STATE[c.key].label} ({c.count})</option>)}
              </select>
              {(scopeQuery || scopeState) && (
                <small className="rsx-hint" role="status">{listed.length} of {plural(views.length, 'scope')} shown</small>
              )}
            </div>
          )}
          {views.length === 0 ? (
            <div className="csx-body">
              <div className="csx-empty" role={scopesLoad === 'error' ? 'alert' : 'status'}>
                {scopesLoad === 'loading' ? 'Loading scopes…'
                  : scopesLoad === 'error' ? 'Scopes could not be loaded. Reload the page to try again.'
                    : 'No scopes yet. Create one in Engagement & Scope.'}
              </div>
            </div>
          ) : (
            <ul className="arx-scopes rsx-scopes">
              {listed.length === 0 && <li className="csx-empty">No scope matches the search or status.</li>}
              {listed.map((v) => {
                const t = tag(v);
                const startOk = canStart(v);
                return (
                  <li key={v.scope.id} className="rsx-rail-item">
                    {startOk && (
                      <input
                        type="checkbox"
                        className="rsx-rail-check"
                        checked={selectedIds.includes(v.scope.id)}
                        onChange={() => toggleSelect(v.scope.id)}
                        aria-label={`Select ${v.scope.application_name} to start`}
                      />
                    )}
                    <button
                      type="button"
                      className={`arx-scope ${v.scope.id === view?.scope.id ? 'is-on' : ''}`}
                      aria-current={v.scope.id === view?.scope.id ? 'true' : undefined}
                      onClick={() => setActiveId(v.scope.id)}
                    >
                      <span className="arx-scope-top">
                        <strong>{v.scope.application_name}</strong>
                        <span className={t.cls}>{t.label}</span>
                      </span>
                      <span className="arx-scope-meta">
                        {v.scope.environment} · {plural(v.items.length, 'target')}
                        {startOk ? '' : ` · ${plural(v.hosts.length, 'host')}`}
                        {v.latestScan ? ` · ${fmtDate(v.latestScan.created_at)}` : ''}
                      </span>
                    </button>
                  </li>
                );
              })}
            </ul>
          )}
        </nav>

        {/* Main workspace */}
        {view ? (
          <div className={`rsx-main ${(panelOpen && targets.length) || detail ? 'has-panel' : ''}`}>
            <section className="esx-card rsx-work" aria-labelledby="rsx-work-title">
              <div className="esx-head">
                <h3 id="rsx-work-title">{view.scope.application_name}</h3>
                <span className={`${tag(view).cls} rsx-state`}>{tag(view).label}</span>
                <span className="arx-chip">{view.scope.environment}</span>
                <span className="arx-chip">{view.scope.deployment_model}</span>
                <div className="esx-head-action rsx-head-btns">
                  {!canStart(view) ? (
                    <button type="button" className="esx-btn-ghost" onClick={() => navigate('history', 'disc-history')}>Scan history →</button>
                  ) : (
                    !view.scope.last_started_at && (
                      <button type="button" className="arx-link rsx-danger" onClick={() => onDeleteScope(view.scope.id)}>Delete scope</button>
                    )
                  )}
                </div>
              </div>

              <dl className="rsx-glance" aria-label="Selected scope">
                <div><dt>Status</dt><dd>{tag(view).label}</dd></div>
                <div>
                  <dt>Last scan</dt>
                  <dd>{head.latestScan ? <>{fmtDate(head.latestScan.at)} · <button type="button" className="arx-link" onClick={() => inspectScan(head.latestScan.id)}>{head.latestScan.id}</button></> : 'None yet'}</dd>
                </div>
                <div><dt>Targets</dt><dd>{head.targets}{head.scans ? ` · ${head.targetsScanned} scanned` : ''}</dd></div>
                <div>
                  <dt>Hosts, by evidence</dt>
                  <dd>
                    {head.hosts === 0 ? '0' : head.evidence.map((e) => (
                      <span key={e.kind} className={`arx-ev ${EVIDENCE[e.kind].cls}`} title={EVIDENCE[e.kind].label}>{e.count} · {EVIDENCE[e.kind].short}</span>
                    ))}
                  </dd>
                </div>
              </dl>

              <details key={`t-${view.scope.id}`} className="esx-details rsx-targets-d" open={canStart(view) || undefined}>
                <summary>Targets ({head.targets})</summary>
                <div className="rsx-targets">
                  {view.zones.flatMap((z) => z.targets).map((t, i) => (
                    <span className="rsx-target" key={`${t.address}-${i}`}>
                      <code>{t.address}</code> {t.type}
                      <em className={t.scan ? 'arx-c-ok' : 'arx-c-muted'}>{t.scan ? `${scanStatusLabel(t.scan.status)} · ${t.scan.id}` : view.state === 'unknown' ? 'scan not loaded' : 'not scanned'}</em>
                    </span>
                  ))}
                </div>
              </details>

              {pending.length > 0 && (
                <div className="rsx-pending" role="status">
                  {pending.map((s) => (
                    <span key={s.id}><button type="button" className="arx-link" onClick={() => inspectScan(s.id)}>{s.id}</button> {s.host} · {scanStatusLabel(s.status)}</span>
                  ))}
                </div>
              )}

              {(warn.count > 0 || notLatest > 0 || (view.latestScan && view.hosts.length === 0)) && (
                <div className="rsx-why">
                  {view.latestScan && view.hosts.length === 0 && (
                    <p className="arx-status arx-status-warn" role="status">
                      {emptyHostsText(view)}{hosts.length > 0 ? ' The rows below are the scope\'s targets, not discovered hosts.' : ''}
                    </p>
                  )}
                  {notLatest > 0 && (
                    <p className="arx-status arx-status-info">
                      {plural(notLatest, 'host')} {notLatest === 1 ? 'is' : 'are'} shown from {view.evidenceCounts.other ? "another scope's scan of the same addresses" : 'an earlier or unloaded scan'}. The Evidence column names the scan.
                    </p>
                  )}
                  {warn.count > 0 && (
                    <details className="esx-details rsx-warn">
                      <summary>{plural(warn.count, 'warning')} in {view.latestScan.id}</summary>
                      <ul>
                        {warn.items.map((w) => <li key={w.text}>{w.target && <code>{w.target}</code>} {w.text}</li>)}
                        {warn.more > 0 && <li>+{warn.more} more in the scan results.</li>}
                      </ul>
                      <button type="button" className="arx-link" onClick={() => inspectScan(view.latestScan.id)}>Open the scan results →</button>
                    </details>
                  )}
                </div>
              )}

              {canStart(view) ? (
                <div className="csx-body">
                  <div className="rsx-steps">
                    <div><b>1</b><span><strong>First scan, no login.</strong> Tick this scope in the list, then press <strong>Review &amp; start</strong>. The scan finds hosts and open ports and reads TLS, certificates, SSH algorithms and post-quantum key exchange from the network.</span></div>
                    <div><b>2</b><span><strong>Then add a login where you want more.</strong> Pick hosts here after the scan, enter a read-only login and scan them again. The scanner then also reads each host&apos;s crypto configuration.</span></div>
                  </div>
                  <p className={`rsx-scanner-line ${onlineScanners.length ? '' : 'is-warn'}`}>
                    {onlineScanners.length ? `${plural(onlineScanners.length, 'scanner')} connected.` : 'No scanner is connected. Scans wait in the queue until one signs in (Collection Setup).'}
                  </p>
                </div>
              ) : (
                <>
                  {typeSummary.length > 0 && (
                    <div className="rsx-sum" role="group" aria-label="Hosts found, by type">
                      {typeSummary.map((g) => (
                        <button type="button" key={g.type} className={`rsx-sum-card${typeFilter === g.type ? ' is-on' : ''}`}
                          aria-pressed={typeFilter === g.type}
                          onClick={() => setTypeFilter(typeFilter === g.type ? '' : g.type)}>
                          <strong>{g.total}</strong>
                          <span>{g.type}</span>
                          <small>{g.withLogin} with login{g.pqc ? ` · ${g.pqc} PQC` : ''}{g.manual ? ` · ${g.manual} set by you` : ''}</small>
                        </button>
                      ))}
                    </div>
                  )}
                  <div className="rsx-hosts-head">
                    <span className="csx-sub">Hosts · {withLogin} of {hosts.length} scanned with a login</span>
                    <p className="rsx-hint rsx-how">Tick hosts (filter by type to pick a group), then add one read-only login to all of them.</p>
                    <div className="rsx-hosts-tools">
                      <label className="arx-sr" htmlFor="rsx-type-filter">Filter by type</label>
                      <select id="rsx-type-filter" className="rsx-filter" value={typeFilter} onChange={(e) => setTypeFilter(e.target.value)}>
                        <option value="">All types ({hosts.length})</option>
                        {hostTypes.map((t) => <option key={t} value={t}>{t} ({hosts.filter((h) => (h.type || 'Unknown') === t).length})</option>)}
                      </select>
                      <label className="arx-sr" htmlFor="rsx-host-search">Search hosts</label>
                      <input id="rsx-host-search" className="arx-search" type="search" placeholder="Search host…" value={hostQuery} onChange={(e) => setHostQuery(e.target.value)} />
                      {onSetHostType && (
                        <select className="rsx-filter" value="" disabled={!targets.length || typeSaving} aria-label="Set the type of the selected hosts"
                          onChange={(e) => { if (e.target.value !== '-') changeType(targets.map((h) => h.host), e.target.value === '*' ? '' : e.target.value); }}>
                          <option value="-">Set type of selected ({targets.length})…</option>
                          <option value="*">Back to the scanner&apos;s type</option>
                          {HOST_TYPES.map((t) => <option key={t} value={t}>{t}</option>)}
                        </select>
                      )}
                      <button ref={bulkRef} type="button" className="esx-btn-primary rsx-bulk" disabled={!targets.length} onClick={() => openPanel(targets)}>
                        Add login to selected ({targets.length})
                      </button>
                    </div>
                  </div>
                  <div className="arx-table rsx-table" tabIndex={0} role="region" aria-label={`Hosts of ${view.scope.application_name}`}>
                    <table>
                      <thead>
                        <tr>
                          <th scope="col" className="rsx-check">
                            <input type="checkbox" checked={allShownPicked} disabled={!shownHosts.length} onChange={togglePickShown} aria-label="Select all shown hosts" />
                          </th>
                          <th scope="col">Host</th><th scope="col">Type</th><th scope="col">Key exchange</th><th scope="col">Evidence</th><th scope="col">Login</th>
                        </tr>
                      </thead>
                      <tbody>
                        {shownHosts.length === 0 ? (
                          <tr><td colSpan={6} className="arx-empty">{hosts.length ? 'No host matches the search or filter.' : emptyHostsText(view)}</td></tr>
                        ) : shownHosts.map((h) => {
                          const ev = h.evidence ? EVIDENCE[h.evidence.kind] : null;
                          return (
                            <tr key={h.host} className={picked.includes(h.host) ? 'rsx-row-on' : ''}>
                              <td className="rsx-check">
                                <input type="checkbox" checked={picked.includes(h.host)} onChange={() => togglePick(h)} aria-label={`Select ${h.host}`} />
                              </td>
                              <td><button type="button" className="rsx-host" aria-label={`Open the scan results of ${h.host}`} onClick={() => inspectScan(h.scanId)}>{h.host}</button>{h.name && <small className="rsx-name">{h.name}</small>}</td>
                              <td>
                                {onSetHostType ? (
                                  <select className="rsx-type-sel" value={h.manualType || ''} disabled={typeSaving} aria-label={`Type of ${h.host}`} title={h.type}
                                    onChange={(e) => changeType([h.host], e.target.value)}>
                                    <option value="">{h.detectedType || h.type} (found by scan)</option>
                                    {HOST_TYPES.filter((t) => t !== (h.detectedType || h.type)).map((t) => <option key={t} value={t}>{t}</option>)}
                                  </select>
                                ) : h.type}
                                {h.manualType && <small className="rsx-type-note" title={`Set by a person; later scans keep it. The scan found ${h.detectedType}.`}>set by you</small>}
                              </td>
                              <td><span className={`arx-pill ${POSTURE[h.posture].cls}`}>{h.posture === 'pqc' ? h.groups[0] : POSTURE[h.posture].label}</span></td>
                              <td>
                                {ev ? (
                                  <span className={`arx-ev ${ev.cls}`} title={`${ev.label}${h.evidence.app ? ` (${h.evidence.app})` : ''} · ${h.evidence.scanId}`}>{ev.short}</span>
                                ) : <small className="rsx-name">Target</small>}
                              </td>
                              <td className="rsx-actions">
                                {h.login?.state === 'ok' && <span className="rsx-login ok" title={h.login.summary}>✓ Used</span>}
                                {h.login?.state === 'failed' && <span className="rsx-login bad" title={h.login.summary}>✕ Failed</span>}
                                {(!h.login || h.login.state === 'none') && <span className="rsx-login">No login</span>}
                                <button type="button" className="rsx-add" aria-label={`${h.login?.state === 'ok' ? 'Scan again' : h.login?.state === 'failed' ? 'Fix login' : 'Add login'} for ${h.host}`} onClick={() => openPanel([h])}>
                                  {h.login?.state === 'ok' ? 'Scan again' : h.login?.state === 'failed' ? 'Fix login' : '+ Add login'}
                                </button>
                                <button type="button" className="arx-link rsx-details-btn" aria-label={`Details of ${h.host}`} aria-expanded={detailHost === h.host} onClick={(e) => (detailHost === h.host ? closeDetails() : openDetails(h, e.currentTarget))}>
                                  Details
                                </button>
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                  <details className="esx-details rsx-help">
                    <summary>What a read-only login adds{savedLogins.length ? ` · ${plural(savedLogins.length, 'saved login')}` : ''}</summary>
                    <p className="rsx-p">
                      A scan without a login sees only what the network shows. A <strong>read-only</strong> login lets the
                      scanner also read the host&apos;s crypto settings. The secret is encrypted in the browser for one scanner.
                    </p>
                    <div className="rsx-help-grid">
                      {SYSTEMS.map((s) => (
                        <div className="rsx-adds" key={s.id}>
                          <strong>{s.id === 'device' ? 'VPN, firewall or router' : s.label}</strong>
                          <ul>{LOGIN_ADDS[s.id].map((x) => <li key={x}>{x}</li>)}</ul>
                        </div>
                      ))}
                    </div>
                    {savedLogins.length > 0 && (
                      <div className="rsx-adds">
                        <strong>Saved logins</strong>
                        <ul className="rsx-saved">
                          {savedLogins.map((l) => (
                            <li key={l.id}>
                              <span><b>{l.name}</b> · {SYSTEM_LABEL[l.system] || l.system}{l.device_os ? ` (${l.device_os})` : ''} · {l.username || 'user'} · scanner {l.scanner_id}{l.usable ? '' : ' · needs to be saved again'}</span>
                              <button type="button" className="arx-link rsx-danger" aria-label={`Delete saved login ${l.name}`} onClick={() => onDeleteSavedLogin(l)}>Delete</button>
                            </li>
                          ))}
                        </ul>
                      </div>
                    )}
                  </details>
                </>
              )}
            </section>

            {/* Login drawer: opens from a host row or "Add login to selected" */}
            {panelOpen && targets.length > 0 && (
              <aside className="esx-card rsx-drawer" aria-labelledby="rsx-drawer-title">
                <div className="esx-head">
                  <h3 id="rsx-drawer-title" tabIndex={-1} ref={panelRef}>{`Scan ${targets.length === 1 ? 'again' : `${targets.length} hosts`} with a login`}</h3>
                  <button type="button" className="arx-link esx-head-action" onClick={closePanel}>Close</button>
                </div>
                <div className="csx-body">
                <div className="rsx-target-box">
                  {targets.length === 1 ? (
                    <>
                      <code>{targets[0].host}</code>
                      <span>{targets[0].type}{targets[0].name ? ` · ${targets[0].name}` : ''}</span>
                    </>
                  ) : (
                    <span className="rsx-chips">
                      {targets.slice(0, 6).map((h) => <code key={h.host}>{h.host}</code>)}
                      {targets.length > 6 && <em>+{targets.length - 6} more</em>}
                    </span>
                  )}
                  <button type="button" className="arx-link" onClick={closePanel}>Cancel</button>
                </div>
                {targets.length > 1 && new Set(targets.map((h) => h.type || 'Unknown')).size > 1 && (
                  <small className="rsx-hint">These hosts have different types. One login is used on all of them; filter by type to send the right login to each group.</small>
                )}

                <span className="rsx-label" id="rsx-sys-label">System on {targets.length === 1 ? 'this host' : 'these hosts'}</span>
                <div className="esx-seg esx-seg-sm" role="group" aria-labelledby="rsx-sys-label">
                  {SYSTEMS.map((s) => (
                    <button key={s.id} type="button" disabled={login.method === 'saved'} className={login.system === s.id ? 'is-on' : ''} aria-pressed={login.system === s.id} onClick={() => set({ system: s.id })}>{s.label}</button>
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
                      <select value={login.deviceOs} disabled={login.method === 'saved'} onChange={(e) => set({ deviceOs: e.target.value })}>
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
                  <a className="arx-link" href={`/user_guide/${NEEDS[login.system].guide}`}>Full steps in the User Guide →</a>
                </div>

                <span className="rsx-label" id="rsx-method-label">Login</span>
                <div className="esx-seg esx-seg-sm" role="group" aria-labelledby="rsx-method-label">
                  {[['password', 'Password'], ['key', 'Private key'], ['saved', `Saved login${savedLogins.length ? ` (${savedLogins.length})` : ''}`], ['scanner', 'On scanner']].map(([id, lb]) => (
                    <button key={id} type="button" className={login.method === id ? 'is-on' : ''} aria-pressed={login.method === id} onClick={() => (id === 'saved' && savedLogins[0] ? setLogin((l) => {
                      const sl = savedLogins.find((x) => x.id === l.savedLoginId) || savedLogins[0];
                      return { ...l, method: id, secret: '', savedLoginId: sl.id, system: sl.system, deviceOs: sl.device_os || '' };
                    }) : set({ method: id, secret: '' }))}>{lb}</button>
                  ))}
                </div>

                {login.method === 'saved' ? (
                  <div className="csx-fields">
                    <label className="csx-wide"><span>Saved login</span>
                      {savedLogins.length ? (
                        <select value={login.savedLoginId} onChange={(e) => pickSaved(e.target.value)}>
                          {savedLogins.map((l) => (
                            <option key={l.id} value={l.id} disabled={!l.usable}>
                              {l.name} · {l.username || 'user'} · {SYSTEM_LABEL[l.system] || l.system}{l.usable ? '' : ' (save again)'}
                            </option>
                          ))}
                        </select>
                      ) : (
                        <input disabled value="" placeholder="No saved logins yet" />
                      )}
                    </label>
                    <small className="rsx-hint csx-wide">
                      {chosenSaved
                        ? `Encrypted for scanner ${chosenSaved.scanner_id}; that scanner runs these scans. Used ${chosenSaved.use_count} time(s).`
                        : 'Type a password or key once and tick "Save this login as" to reuse it on other hosts.'}
                    </small>
                  </div>
                ) : login.method === 'scanner' ? (
                  <div className="csx-fields">
                    <label className="csx-wide"><span>Login name on the scanner</span>
                      {scannerLogins.length ? (
                        <select value={login.scannerLogin} onChange={(e) => set({ scannerLogin: e.target.value })}>
                          {scannerLogins.map((n) => <option key={n}>{n}</option>)}
                        </select>
                      ) : (
                        <input value={login.scannerLogin} onChange={(e) => set({ scannerLogin: e.target.value })} placeholder="e.g. linux-ro" />
                      )}
                    </label>
                    <small className="rsx-hint csx-wide">
                      {scannerLogins.length ? 'Logins set up in config/credentials.json on the scanner. The secret never leaves the scanner.' : 'No logins reported by the scanner. Add one to config/credentials.json on the scanner machine (see credentials.json.example).'}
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
                    <label className="csx-wide rsx-save">
                      <input type="checkbox" checked={login.save} onChange={(e) => set({ save: e.target.checked, saveAs: login.saveAs || `${login.system}-readonly` })} />
                      <span>Save this login as</span>
                      <input value={login.saveAs} disabled={!login.save} onChange={(e) => set({ saveAs: e.target.value })} placeholder={`${login.system}-readonly`} />
                    </label>
                    {!saveNameOk && <small className="rsx-hint csx-wide rsx-danger">Name: 2–64 letters, digits, dots, dashes or underscores.</small>}
                    <small className="rsx-hint csx-wide">
                      {loginKey
                        ? `Encrypted here in the browser for scanner ${loginKey.scanner}; only that scanner can read it. A saved login keeps only this encrypted copy.`
                        : 'No scanner is online to encrypt the login for. Start the scanner first, or use a saved login.'}
                    </small>
                  </div>
                )}

                <button type="button" className="esx-btn-primary rsx-send" disabled={!canSend || ((login.method === 'password' || login.method === 'key') && !loginKey)} onClick={send}>
                  {sending ? 'Sending…' : targets.length === 1 ? `Scan ${targets[0].host} again with this login →` : `Scan ${targets.length} hosts again with this login →`}
                </button>
                <small className="rsx-hint">All network checks run again, plus the login checks. The earlier scan is kept.</small>
                </div>
              </aside>
            )}

            {/* Host details: technical attributes and evidence, kept out of the table */}
            {detail && !(panelOpen && targets.length) && (
              <aside className="esx-card rsx-drawer rsx-detail" aria-labelledby="rsx-detail-title">
                <div className="esx-head">
                  <h3 id="rsx-detail-title" tabIndex={-1} ref={detailRef}>{detail.host}</h3>
                  <button type="button" className="arx-link esx-head-action" onClick={closeDetails}>Close</button>
                </div>
                <div className="csx-body">
                  <dl className="rsx-facts">
                    {detail.name && <><dt>Name</dt><dd>{detail.name}</dd></>}
                    <dt>Open ports</dt><dd>{detail.ports?.length ? detail.ports.join(', ') : 'None recorded'}</dd>
                    <dt>Type</dt>
                    <dd>{detail.type || 'Unknown'}{detail.manualType ? ` (set by you; the scan found ${detail.detectedType || 'another type'})` : ''}</dd>
                    <dt>Key exchange</dt>
                    <dd>{POSTURE[detail.posture]?.label || detail.posture}{detail.groups?.length ? ` · ${detail.groups.join(', ')}` : ''}</dd>
                    <dt>Evidence</dt>
                    <dd>
                      {detail.evidence ? (
                        <>
                          <span className={`arx-ev ${EVIDENCE[detail.evidence.kind].cls}`}>{EVIDENCE[detail.evidence.kind].short}</span>{' '}
                          {EVIDENCE[detail.evidence.kind].label}{detail.evidence.app ? ` (${detail.evidence.app})` : ''}
                        </>
                      ) : 'A target of this scope; the scan found no service on it.'}
                    </dd>
                    <dt>Scan</dt>
                    <dd><button type="button" className="arx-link" onClick={() => inspectScan(detail.scanId)}>{detail.evidence?.scanId || detail.scanId}</button></dd>
                    <dt>Login</dt>
                    <dd>{detail.login?.state === 'ok' ? 'Used' : detail.login?.state === 'failed' ? 'Failed' : 'No login'}{detail.login?.summary ? ` · ${detail.login.summary}` : ''}</dd>
                  </dl>
                  <button type="button" className="esx-btn-primary" onClick={() => openPanel([detail])}>
                    {detail.login?.state === 'ok' ? 'Scan again with a login' : detail.login?.state === 'failed' ? 'Fix the login' : 'Add a login'}
                  </button>
                </div>
              </aside>
            )}
          </div>
        ) : (
          <div className="esx-card rsx-work"><div className="csx-body"><div className="csx-empty">{scopesLoad === 'loading' ? 'Loading scopes…' : 'Choose or create a scope.'}</div></div></div>
        )}
      </div>
    </div>
  );
}
