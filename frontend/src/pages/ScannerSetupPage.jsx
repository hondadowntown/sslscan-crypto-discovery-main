import React, { useEffect, useMemo, useRef, useState } from 'react';
import { apiDownload, apiFetch, apiUrl } from '../api.js';
import {
  CONNECTED_WINDOW_SECONDS, DEFAULT_DIR, DEFAULT_ID, INSTALL_STEPS, PREREQS,
  cleanInstallDir, cleanWorkerId, containerName, containerUrl, formatAgo, isLocalUrl, isWorkerConnected,
  runCommand, scannerCommands, scannerStatus, serverUrlProblem, setupProgress, troubleshooting,
} from '../utils/setupView.js';

function stripAnsi(text) {
  return String(text || '').replace(/\x1b\[[0-9;]*m/g, '').replace(/\s+/g, ' ').trim();
}

// Short, readable version per tool (the scanner sends raw --version output).
function toolVersion(name, raw) {
  const t = stripAnsi(raw);
  const m = t.match(/v?(\d+\.\d+(?:\.\d+)?)/);
  if (name === 'openssl') return m ? `OpenSSL ${m[1]}` : 'OpenSSL';
  return m ? `${name} ${m[1]}` : name;
}

const OS_LABEL = { windows: 'Windows', linux: 'Linux' };

// A command with a copy button whose name says what it copies.
function Command({ id, label, cmd, note, copiedKey, copyFailed, onCopy }) {
  return (
    <div className="csx-cmd">
      <div className="csx-cmd-top">
        <span id={`csx-cmd-${id}`}>{label}</span>
        <button type="button" className="arx-link" aria-label={`Copy command: ${label}`} onClick={() => onCopy(id, cmd, label)}>
          {copiedKey === id ? '✓ Copied' : copyFailed === id ? 'Copy failed' : 'Copy'}
        </button>
      </div>
      <pre>{cmd}</pre>
      {copyFailed === id && <small className="csx-copy-fail">The browser blocked the clipboard. Select the command and copy it.</small>}
      {note && <small>{note}</small>}
    </div>
  );
}

export default function ScannerSetupPage({ workers = [], workersLoad = 'ok', onRefresh, setMessage }) {
  const [targetOs, setTargetOs] = useState('windows');
  const [workerId, setWorkerId] = useState(DEFAULT_ID);
  const [installDir, setInstallDir] = useState(DEFAULT_DIR.windows);
  const [serverUrl, setServerUrl] = useState(() => apiUrl('').replace(/\/+$/, ''));
  const [info, setInfo] = useState(null);
  const [infoLoad, setInfoLoad] = useState('loading');
  const [downloading, setDownloading] = useState(false);
  const [downloadError, setDownloadError] = useState('');
  const [downloaded, setDownloaded] = useState('');
  const [copiedKey, setCopiedKey] = useState('');
  const [copyFailed, setCopyFailed] = useState('');
  const [announce, setAnnounce] = useState('');
  const [refreshing, setRefreshing] = useState(false);
  const urlTouched = useRef(false);

  useEffect(() => {
    let live = true;
    apiFetch('/api/workers/setup-info')
      .then((i) => {
        if (!live) return;
        setInfo(i || null);
        setInfoLoad('ok');
        if (i?.saas_api_url && !urlTouched.current) setServerUrl(i.saas_api_url);
      })
      .catch(() => { if (live) { setInfo(null); setInfoLoad('error'); } });
    return () => { live = false; };
  }, []);

  const list = useMemo(() => (workers || []).map((w) => ({
    ...w,
    connected: isWorkerConnected(w),
    ago: formatAgo(w),
    tools: Object.entries(w.metadata?.tools || {})
      .filter(([, v]) => v && (v.available === true || v.status === 'available'))
      .map(([k, v]) => toolVersion(k, v.version)),
    sshLogins: (w.metadata?.ssh_credentials || []).length,
    browserLogins: Boolean(w.metadata?.cred_public_key),
  })), [workers]);

  const connected = list.filter((w) => w.connected);
  const isLinux = targetOs === 'linux';
  const cleanId = cleanWorkerId(workerId);
  const container = containerName(cleanId);
  const dir = cleanInstallDir(targetOs, installDir);
  const scriptFile = `zeno-worker-setup-${cleanId}.${isLinux ? 'sh' : 'bat'}`;
  const url = serverUrl.trim().replace(/\/+$/, '');
  const urlProblem = serverUrlProblem(url);
  const inContainerUrl = containerUrl(url);
  const tokenOk = info ? info.token_configured : null;
  const bundleOk = info ? info.bundle_ready : null;
  const heartbeatEvery = Number(info?.poll_interval) || 60;
  const idChanged = cleanId !== workerId.trim();
  const dirChanged = dir !== installDir.trim();
  const existing = list.find((w) => w.id === cleanId) || null;

  const blockers = [];
  if (urlProblem) blockers.push('Fix the server URL first.');
  if (tokenOk === false) blockers.push('WORKER_TOKEN is not set on the server.');
  if (bundleOk === false) blockers.push('The scanner files are not on the server.');
  const canDownload = blockers.length === 0 && !downloading;

  const status = scannerStatus(list, cleanId, workersLoad);
  const steps = setupProgress({ blockers, infoLoad, downloaded, status });
  const help = troubleshooting(targetOs, { serverUrl: url, container, installDir: dir, containerApiUrl: inContainerUrl });

  const setOs = (os) => {
    setTargetOs(os);
    setInstallDir(DEFAULT_DIR[os]);
    setDownloaded('');
  };

  const download = async () => {
    if (!canDownload) return;
    setDownloading(true);
    setDownloadError('');
    try {
      const qs = new URLSearchParams({ os: targetOs, worker_id: cleanId, install_dir: dir, api_url: url }).toString();
      await apiDownload(`/api/workers/download-installer?${qs}`, scriptFile);
      setDownloaded(scriptFile);
      setMessage?.({ type: 'ok', text: `Downloaded ${scriptFile}. Copy it to the scanner machine and run it.` });
    } catch (err) {
      setDownloadError(err.message || 'The download failed.');
    } finally {
      setDownloading(false);
    }
  };

  const copy = async (key, text, label) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopyFailed('');
      setCopiedKey(key);
      setAnnounce(`Copied: ${label}`);
      setTimeout(() => setCopiedKey((k) => (k === key ? '' : k)), 1600);
    } catch {
      setCopiedKey('');
      setCopyFailed(key);
      setAnnounce(`Could not copy ${label}. Select the command and copy it.`);
    }
  };

  const refresh = async () => {
    if (!onRefresh) return;
    setRefreshing(true);
    try { await onRefresh(); } finally { setRefreshing(false); }
  };

  // Stepper: move to a step's card and put focus on its heading (hash links would change the page route).
  const goStep = (n) => {
    const h = document.getElementById(`csx-h${n}`);
    if (!h) return;
    h.closest('section')?.scrollIntoView({ behavior: 'smooth', block: 'start' });
    h.focus({ preventScroll: true });
  };

  const cmdProps = { copiedKey, copyFailed, onCopy: copy };
  const run = runCommand(targetOs, scriptFile);

  const liveText = workersLoad === 'loading' && list.length === 0
    ? 'Checking scanners…'
    : workersLoad === 'error' && list.length === 0
      ? 'Scanner status unavailable'
      : connected.length ? `${connected.length} scanner${connected.length === 1 ? '' : 's'} connected` : 'No scanner connected';

  const check = (v) => (v === true ? { cls: 'ok', mark: '✓', word: '' } : v === false ? { cls: 'bad', mark: '✕', word: '' } : { cls: 'unk', mark: '○', word: ' (not checked)' });
  const tokenC = check(infoLoad === 'ok' ? tokenOk : null);
  const bundleC = check(infoLoad === 'ok' ? bundleOk : null);

  return (
    <div className="esx esx-define csx-page csx-setup">
      <div className="esx-bar">
        <div className="csx-title">
          <span>Install a scanner inside the network you want to scan. It connects out to this server; no inbound ports.</span>
        </div>
        <div className="esx-bar-right">
          <span className={`csx-live ${connected.length ? 'is-on' : ''}`} role="status">
            <i aria-hidden="true" />{liveText}
          </span>
          {onRefresh && (
            <button type="button" className="esx-btn-ghost" onClick={refresh} disabled={refreshing}>
              {refreshing ? 'Refreshing…' : '↻ Refresh'}
            </button>
          )}
        </div>
      </div>
      <div className="arx-sr" aria-live="polite">{announce}</div>

      <nav className="esx-card csx-stepper" aria-label="Setup steps">
        <ol>
          {steps.map((s) => (
            <li key={s.id} className={`csx-st csx-st-${s.state}${s.current ? ' is-current' : ''}`}>
              <button type="button" onClick={() => goStep(s.n)} aria-current={s.current ? 'step' : undefined}>
                <span className="csx-st-n" aria-hidden="true">{s.state === 'done' ? '✓' : s.n}</span>
                <span className="csx-st-text">
                  <span className="arx-sr">Step {s.n}: </span>
                  <strong>{s.title}</strong>
                  <small>{s.label}</small>
                </span>
              </button>
            </li>
          ))}
        </ol>
      </nav>

      <div className="csx-grid">
        {/* 1. Prerequisites */}
        <section className="esx-card" aria-labelledby="csx-h1">
          <div className="esx-head"><span className="csx-step" aria-hidden="true">1</span><h3 id="csx-h1" tabIndex={-1}>Check prerequisites</h3></div>
          <div className="csx-body">
            <div className="esx-seg csx-seg" role="group" aria-label="Scanner machine operating system">
              <button type="button" className={!isLinux ? 'is-on' : ''} aria-pressed={!isLinux} onClick={() => setOs('windows')}>Windows (.bat)</button>
              <button type="button" className={isLinux ? 'is-on' : ''} aria-pressed={isLinux} onClick={() => setOs('linux')}>Linux (.sh)</button>
            </div>
            <ul className="csx-req">
              {PREREQS[targetOs].map((p) => (
                <li key={p.title}>
                  <strong>{p.title}</strong>
                  <span>{p.text}</span>
                  {p.cmd && <Command id={`pre-${targetOs}`} label={p.cmdLabel} cmd={p.cmd} {...cmdProps} />}
                </li>
              ))}
            </ul>
            <a className="arx-link" href="#/user_guide/install-docker">Full Docker install steps in the User Guide →</a>
          </div>
        </section>

        {/* 2. Configure */}
        <section className="esx-card" aria-labelledby="csx-h2">
          <div className="esx-head">
            <span className="csx-step" aria-hidden="true">2</span><h3 id="csx-h2" tabIndex={-1}>Configure scanner</h3>
            <span className="esx-pill">{OS_LABEL[targetOs]} setup file</span>
          </div>
          <div className="csx-body">
            <div className="csx-fields">
              <label>
                <span>Scanner ID</span>
                <input id="csx-id" value={workerId} onChange={(e) => { setWorkerId(e.target.value); setDownloaded(''); }} placeholder="dc1-scanner-01" aria-describedby="csx-id-hint" spellCheck={false} />
                <small id="csx-id-hint" className="csx-hint">
                  {idChanged ? <>Saved as <code>{cleanId}</code> (letters, digits, dot, dash, underscore; up to 64).</> : 'Letters, digits, dot, dash, underscore.'}
                </small>
              </label>
              <label>
                <span>Install folder</span>
                <input id="csx-dir" value={installDir} onChange={(e) => { setInstallDir(e.target.value); setDownloaded(''); }} aria-describedby="csx-dir-hint" spellCheck={false} />
                <small id="csx-dir-hint" className="csx-hint">
                  {dirChanged ? <>Saved as <code>{dir}</code>; some characters are not allowed in the file.</> : `On the scanner machine. Default ${DEFAULT_DIR[targetOs]}.`}
                </small>
              </label>
              <label className="csx-wide">
                <span>Server URL (as the scanner machine sees it)</span>
                <input
                  id="csx-url"
                  value={serverUrl}
                  onChange={(e) => { urlTouched.current = true; setServerUrl(e.target.value.trim()); setDownloaded(''); }}
                  aria-invalid={urlProblem ? 'true' : undefined}
                  aria-describedby="csx-url-hint"
                  spellCheck={false}
                  inputMode="url"
                />
                <small id="csx-url-hint" className={urlProblem ? 'esx-err' : 'csx-hint'}>
                  {urlProblem || 'The setup file checks it can reach this URL before it downloads anything.'}
                </small>
              </label>
            </div>
            {existing && (
              <p className="csx-note" role="note">
                A scanner named <code>{cleanId}</code> already signed in ({existing.connected ? 'connected' : `last seen ${existing.ago}`}).
                Keep this ID only to reinstall that scanner; for a new machine choose another ID, or both will report as one scanner.
              </p>
            )}
            {!urlProblem && isLocalUrl(url) && (
              <p className="csx-note">
                <code>localhost</code> works only when the scanner runs on this same machine. The container will use{' '}
                <code>{inContainerUrl}</code>. For another machine, enter this server&apos;s address.
              </p>
            )}
          </div>
        </section>

        {/* 3. Install */}
        <section className="esx-card" aria-labelledby="csx-h3">
          <div className="esx-head"><span className="csx-step" aria-hidden="true">3</span><h3 id="csx-h3" tabIndex={-1}>Install scanner</h3></div>
          <div className="csx-body">
            <div className="csx-download">
              <div>
                <strong>{scriptFile}</strong>
                <span>Container <code>{container}</code> · folder <code>{dir}</code></span>
              </div>
              <button
                type="button"
                className="esx-btn-primary"
                aria-disabled={!canDownload}
                aria-describedby="csx-dl-reason"
                onClick={download}
              >
                {downloading ? 'Preparing…' : 'Download ↓'}
              </button>
            </div>
            <p id="csx-dl-reason" className={blockers.length ? 'esx-err' : 'csx-hint'}>
              {blockers.length ? `Download is off: ${blockers.join(' ')}` : downloaded ? `Downloaded ${downloaded}. Copy it to the scanner machine and run it.` : 'The file is made for the ID, folder and URL above.'}
            </p>
            {downloadError && <p className="esx-err" role="alert">Download failed: {downloadError}</p>}
            {bundleOk === false && (
              <p className="esx-login-note">
                <strong>The scanner files are not on this server.</strong> Upload the <code>worker</code> folder to{' '}
                <code>{(info?.bundle_searched || [])[0] || 'the folder next to backend'}</code>, or run <code>npm run pack-worker</code> in{' '}
                <code>backend</code> and upload <code>worker-bundle.tar.gz</code> into the backend folder. Then restart the backend.
              </p>
            )}
            {tokenOk === false && (
              <p className="esx-login-note">
                <strong>WORKER_TOKEN is not set.</strong> Add it to <code>backend/.env</code> and restart the backend.
              </p>
            )}
            {infoLoad === 'error' && (
              <p className="esx-login-note" role="alert">
                <strong>Could not check the server setup.</strong> The token and scanner files were not checked; the download may fail.
              </p>
            )}
            <p className="csx-warn">
              The file holds the scanner sign-in token. Send it only to the scanner machine, do not paste it into tickets or chats, and delete it after setup.
            </p>
            <Command id="run" label={run.label} cmd={run.cmd} note={run.note} {...cmdProps} />
            <details className="esx-details csx-details">
              <summary>What the setup file does (6 steps)</summary>
              <ol className="csx-steps">
                {INSTALL_STEPS.map((s, i) => <li key={s}><span className="csx-stepno">[{i + 1}/6]</span> {s}</li>)}
              </ol>
            </details>
          </div>
        </section>

        {/* 4. Verify connectivity */}
        <section className="esx-card" aria-labelledby="csx-h4">
          <div className="esx-head">
            <span className="csx-step" aria-hidden="true">4</span><h3 id="csx-h4" tabIndex={-1}>Verify connectivity</h3>
          </div>
          <div className="csx-body">
            <div className={`csx-verify csx-verify-${status.state}`} role="status" aria-live="polite">
              <strong>
                {status.state === 'connected' && <>✓ {cleanId} is connected</>}
                {status.state === 'offline' && <>{cleanId} is offline</>}
                {status.state === 'waiting' && <>Waiting for {cleanId} to sign in</>}
                {status.state === 'checking' && <>Checking scanners…</>}
                {status.state === 'unknown' && <>Scanner status unavailable</>}
              </strong>
              <span>
                {status.state === 'connected' && `Last heartbeat ${status.ago}. The server marks a scanner connected for ${CONNECTED_WINDOW_SECONDS / 60} minutes after each heartbeat.`}
                {status.state === 'offline' && `Last heartbeat ${status.ago}. It counts as connected again after its next heartbeat; see Troubleshooting below.`}
                {status.state === 'waiting' && `No heartbeat from this ID yet. When the setup file reaches [6/6], the scanner signs in and appears here within about ${heartbeatEvery} seconds.`}
                {status.state === 'checking' && 'Loading the scanner list from the server.'}
                {status.state === 'unknown' && 'The scanner list could not be loaded. Refresh to try again.'}
              </span>
            </div>
            {workersLoad === 'error' && list.length > 0 && (
              <p className="esx-login-note" role="alert">The last refresh failed; the list below may be out of date.</p>
            )}

            <ul className="csx-check" aria-label="Server checks">
              <li className={tokenC.cls}><span aria-hidden="true">{tokenC.mark}</span> Scanner token set on the server{tokenC.word}</li>
              <li className={bundleC.cls}><span aria-hidden="true">{bundleC.mark}</span> Scanner files available to download{info?.bundle_files ? ` (${info.bundle_files} files)` : ''}{bundleC.word}</li>
              <li className={connected.length ? 'ok' : workersLoad === 'ok' ? '' : 'unk'}>
                <span aria-hidden="true">{connected.length ? '✓' : '○'}</span> A scanner sent a heartbeat in the last {CONNECTED_WINDOW_SECONDS / 60} minutes
              </li>
            </ul>

            <details className="esx-details csx-details" open={status.state === 'offline' || undefined}>
              <summary>Troubleshooting ({OS_LABEL[targetOs]})</summary>
              <ul className="csx-help">
                {help.map((h) => (
                  <li key={h.match || h.problem}>
                    {h.match ? <code className="csx-msg">{h.match}</code> : <strong>{h.problem}</strong>}
                    <span>{h.fix}</span>
                    {h.cmd && <pre>{h.cmd}</pre>}
                  </li>
                ))}
              </ul>
            </details>
          </div>
        </section>
      </div>

      {/* After setup: every scanner that signed in, and the commands to run one. */}
      <section className="esx-card csx-after" aria-labelledby="csx-h5">
        <div className="esx-head">
          <h3 id="csx-h5">Installed scanners</h3>
          <span className="esx-num">{list.length}</span>
        </div>
        <div className="csx-body csx-after-body">
          <div className="csx-after-list">
            {list.length === 0 ? (
              <div className="csx-empty">
                {workersLoad === 'loading' ? 'Loading scanners…'
                  : workersLoad === 'error' ? 'The scanner list could not be loaded.'
                    : 'No scanner has signed in yet. After the setup file finishes, the scanner appears here within a minute.'}
              </div>
            ) : (
              <ul className="csx-workers">
                {list.map((w) => (
                  <li className={`csx-worker ${w.connected ? 'is-on' : ''}`} key={w.id}>
                    <div className="csx-worker-top">
                      <strong>{w.id}</strong>
                      <span className={`csx-pill ${w.connected ? 'is-on' : ''}`}>{w.connected ? 'Connected' : 'Offline'}</span>
                    </div>
                    <dl>
                      <dt>Last heartbeat</dt><dd>{w.ago}</dd>
                      <dt>Machine</dt><dd><code>{w.hostname || '—'}</code></dd>
                      {w.metadata?.last_scan_id && (<><dt>Last scan</dt><dd>{w.metadata.last_scan_id}</dd></>)}
                      <dt>SSH logins</dt>
                      <dd>
                        {w.sshLogins ? `${w.sshLogins} saved on scanner` : 'none saved'}
                        {w.browserLogins ? ' · form logins on' : ''}
                      </dd>
                    </dl>
                    {w.tools.length > 0 && (
                      <div className="csx-tools" aria-label="Scan tools">
                        {w.tools.map((t) => <span key={t}>{t}</span>)}
                      </div>
                    )}
                  </li>
                ))}
              </ul>
            )}
          </div>
          <details className="esx-details csx-details csx-manage">
            <summary>Manage the scanner <code>{cleanId}</code> ({OS_LABEL[targetOs]})</summary>
            <div className="csx-cmds">
              {scannerCommands(targetOs, { container, installDir: dir }).map((c) => (
                <Command key={c.key} id={c.key} label={c.label} cmd={c.cmd} {...cmdProps} />
              ))}
            </div>
          </details>
        </div>
      </section>
    </div>
  );
}
