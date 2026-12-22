import React, { useEffect, useMemo, useState } from 'react';
import { apiDownload, apiFetch, apiUrl } from '../api.js';

function stripAnsi(text) {
  return String(text || '').replace(/\x1b\[[0-9;]*m/g, '').replace(/\s+/g, ' ').trim();
}

function isWorkerConnected(w) {
  if (typeof w?.connected === 'boolean') return w.connected;
  if (typeof w?.seconds_ago === 'number') return w.seconds_ago >= -60 && w.seconds_ago <= 300;
  const ts = new Date(w?.last_seen || '').getTime();
  return !Number.isNaN(ts) && Date.now() - ts <= 5 * 60 * 1000;
}

function formatAgo(w) {
  let sec = typeof w?.seconds_ago === 'number' ? w.seconds_ago : NaN;
  if (Number.isNaN(sec)) {
    const ts = new Date(w?.last_seen || '').getTime();
    if (Number.isNaN(ts)) return 'never';
    sec = (Date.now() - ts) / 1000;
  }
  sec = Math.max(0, Math.floor(sec));
  if (sec < 15) return 'just now';
  if (sec < 60) return `${sec}s ago`;
  if (sec < 3600) return `${Math.floor(sec / 60)}m ago`;
  if (sec < 86400) return `${Math.floor(sec / 3600)}h ago`;
  return `${Math.floor(sec / 86400)}d ago`;
}

// Short, readable version per tool (the scanner sends raw --version output).
function toolVersion(name, raw) {
  const t = stripAnsi(raw);
  const m = t.match(/v?(\d+\.\d+(?:\.\d+)?)/);
  if (name === 'openssl') return m ? `OpenSSL ${m[1]}` : 'OpenSSL';
  return m ? `${name} ${m[1]}` : name;
}

const WHAT_IT_DOES = [
  'Checks Docker and Docker Compose',
  'Checks it can reach the server',
  'Downloads the scanner (signed in with the token in the file)',
  'Writes .env and docker-compose.yml in the folder',
  'Builds the image and starts the container',
  'Waits until the scanner signs in, or shows its log',
];

export default function ScannerSetupPage({ workers = [], onRefresh, setMessage }) {
  const [targetOs, setTargetOs] = useState('windows');
  const [workerId, setWorkerId] = useState('zeno-worker-01');
  const [installDir, setInstallDir] = useState('C:\\ZenoWorker');
  const [serverUrl, setServerUrl] = useState(() => apiUrl('').replace(/\/+$/, ''));
  const [info, setInfo] = useState(null);
  const [downloading, setDownloading] = useState(false);
  const [copiedKey, setCopiedKey] = useState('');

  useEffect(() => {
    apiFetch('/api/workers/setup-info')
      .then((i) => {
        setInfo(i || null);
        if (i?.saas_api_url) setServerUrl(i.saas_api_url);
      })
      .catch(() => setInfo(null));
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
  const cleanId = workerId.replace(/[^A-Za-z0-9._-]/g, '') || 'zeno-worker-01';
  const container = /^zeno[-_]/i.test(cleanId) ? cleanId : `zeno-${cleanId}`;
  const isLinux = targetOs === 'linux';
  const scriptFile = `zeno-worker-setup-${cleanId}.${isLinux ? 'sh' : 'bat'}`;
  const isLocal = /^https?:\/\/(localhost|127\.0\.0\.1|\[::1\])([:/]|$)/i.test(serverUrl);
  const containerUrl = serverUrl.replace(/^(https?:\/\/)(localhost|127\.0\.0\.1|\[::1\])(?=[:/]|$)/i, '$1host.docker.internal');
  const tokenOk = info ? info.token_configured : null;
  const bundleOk = info ? info.bundle_ready : null;
  const canDownload = tokenOk !== false && bundleOk !== false && !downloading;

  const setOs = (os) => {
    setTargetOs(os);
    setInstallDir(os === 'linux' ? '/opt/zeno-worker' : 'C:\\ZenoWorker');
  };

  const download = async () => {
    setDownloading(true);
    try {
      const qs = new URLSearchParams({ os: targetOs, worker_id: cleanId, install_dir: installDir, api_url: serverUrl }).toString();
      await apiDownload(`/api/workers/download-installer?${qs}`, scriptFile);
      setMessage?.({ type: 'ok', text: `Downloaded ${scriptFile}. Copy it to the scanner machine and run it.` });
    } catch (err) {
      setMessage?.({ type: 'error', text: err.message });
    } finally {
      setDownloading(false);
    }
  };

  const copy = async (key, text) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      setTimeout(() => setCopiedKey(''), 1600);
    } catch {
      // clipboard not available
    }
  };

  const commands = [
    { key: 'run', label: 'Run the setup file', cmd: isLinux ? `sudo bash ./${scriptFile}` : `.\\${scriptFile}`, note: isLinux ? 'In the folder where you saved it.' : 'Or double-click it. Start Docker Desktop first.' },
    { key: 'logs', label: 'Watch the scanner log', cmd: `docker logs -f ${container}` },
    { key: 'doctor', label: 'Check the scanner tools', cmd: `docker exec ${container} python worker.py --doctor` },
    { key: 'restart', label: 'Restart after changing .env', cmd: `cd ${installDir}${isLinux ? ' && ' : '\n'}docker compose up -d` },
    { key: 'stop', label: 'Stop the scanner', cmd: `docker stop ${container}` },
  ];

  return (
    <div className="esx">
      <div className="esx-bar">
        <div className="csx-title">
          <span>Install a scanner inside the network you want to scan. It connects out to this server; no inbound ports.</span>
        </div>
        <div className="esx-bar-right">
          <span className={`csx-live ${connected.length ? 'is-on' : ''}`}>
            <i />{connected.length ? `${connected.length} scanner${connected.length === 1 ? '' : 's'} connected` : 'No scanner connected'}
          </span>
          {onRefresh && <button type="button" className="esx-btn-ghost" onClick={onRefresh}>↻ Refresh</button>}
        </div>
      </div>

      <div className="csx-grid">
        {/* 1. Before you start */}
        <section className="esx-card">
          <div className="esx-head"><span className="csx-step">1</span><h3>Before you start</h3></div>
          <div className="csx-body">
            <ul className="csx-req">
              <li>
                <strong>A machine inside the network</strong>
                <span>It must reach the hosts and subnets you will scan.</span>
              </li>
              <li>
                <strong>Docker</strong>
                <span>Windows 10/11: Docker Desktop, started. Linux: Docker Engine with the Compose plugin. <a className="arx-link" href="#/user_guide/install-docker">Not installed? How to install →</a></span>
              </li>
              <li>
                <strong>Outbound access to the server</strong>
                <span>HTTPS (or the port in the server URL) to <code>{serverUrl || '—'}</code>. Nothing needs to connect in.</span>
              </li>
              <li>
                <strong>About 1 GB free disk</strong>
                <span>The scanner image is about 320 MB. Scan results are kept in the <code>scans</code> folder.</span>
              </li>
              <li>
                <strong>Internet during the first build</strong>
                <span>The build downloads the base image and the scan tools once.</span>
              </li>
            </ul>
            <div className="csx-sub">What the setup file does</div>
            <ol className="csx-steps">
              {WHAT_IT_DOES.map((s) => <li key={s}>{s}</li>)}
            </ol>
          </div>
        </section>

        {/* 2. Download and run */}
        <section className="esx-card">
          <div className="esx-head"><span className="csx-step">2</span><h3>Download and run the setup file</h3></div>
          <div className="csx-body">
            <div className="esx-seg csx-seg" role="group" aria-label="Scanner machine">
              <button type="button" className={!isLinux ? 'is-on' : ''} onClick={() => setOs('windows')}>Windows (.bat)</button>
              <button type="button" className={isLinux ? 'is-on' : ''} onClick={() => setOs('linux')}>Linux (.sh)</button>
            </div>

            <div className="csx-fields">
              <label>
                <span>Scanner ID</span>
                <input value={workerId} onChange={(e) => setWorkerId(e.target.value)} placeholder="dc1-scanner-01" />
              </label>
              <label>
                <span>Install folder</span>
                <input value={installDir} onChange={(e) => setInstallDir(e.target.value)} />
              </label>
              <label className="csx-wide">
                <span>Server URL (as the scanner machine sees it)</span>
                <input value={serverUrl} onChange={(e) => setServerUrl(e.target.value.trim())} />
              </label>
            </div>
            {isLocal && (
              <p className="csx-note">
                <code>localhost</code> works only when the scanner runs on this same machine. The container will use{' '}
                <code>{containerUrl}</code>. For another machine, enter this server&apos;s address.
              </p>
            )}

            <div className="csx-download">
              <div>
                <strong>{scriptFile}</strong>
                <span>Container <code>{container}</code></span>
              </div>
              <button type="button" className="esx-btn-primary" disabled={!canDownload} onClick={download}>
                {downloading ? 'Preparing…' : 'Download ↓'}
              </button>
            </div>
            {bundleOk === false && (
              <p className="esx-login-note">
                <strong>Download is off: the scanner files are not on this server.</strong> Upload the <code>worker</code> folder to{' '}
                <code>{(info?.bundle_searched || [])[0] || 'the folder next to backend'}</code>, or run <code>npm run pack-worker</code> in{' '}
                <code>backend</code> and upload <code>worker-bundle.tar.gz</code> into the backend folder. Then restart the backend.
              </p>
            )}
            {tokenOk === false && (
              <p className="esx-login-note">
                <strong>Download is off: WORKER_TOKEN is not set.</strong> Add it to <code>backend/.env</code> and restart the backend.
              </p>
            )}
            <p className="csx-warn">
              The file holds the scanner sign-in token. Send it only to the scanner machine and delete it after setup.
            </p>

            <div className="csx-sub">Commands on the scanner machine</div>
            <div className="csx-cmds">
              {commands.map((c) => (
                <div className="csx-cmd" key={c.key}>
                  <div className="csx-cmd-top">
                    <span>{c.label}</span>
                    <button type="button" className="arx-link" onClick={() => copy(c.key, c.cmd)}>
                      {copiedKey === c.key ? '✓ Copied' : 'Copy'}
                    </button>
                  </div>
                  <pre>{c.cmd}</pre>
                  {c.note && <small>{c.note}</small>}
                </div>
              ))}
            </div>
          </div>
        </section>

        {/* 3. Scanners */}
        <section className="esx-card">
          <div className="esx-head">
            <span className="csx-step">3</span><h3>Scanners</h3>
            <span className="esx-num">{list.length}</span>
          </div>
          <div className="csx-body">
            <ul className="csx-check">
              <li className={tokenOk ? 'ok' : tokenOk === false ? 'bad' : ''}>
                {tokenOk ? '✓' : tokenOk === false ? '✕' : '○'} Scanner token set on the server
              </li>
              <li className={bundleOk ? 'ok' : bundleOk === false ? 'bad' : ''}>
                {bundleOk ? '✓' : bundleOk === false ? '✕' : '○'} Scanner files available to download{info?.bundle_files ? ` (${info.bundle_files} files)` : ''}
              </li>
              <li className={connected.length ? 'ok' : ''}>
                {connected.length ? '✓' : '○'} A scanner signed in within the last 5 minutes
              </li>
            </ul>

            {list.length === 0 ? (
              <div className="csx-empty">
                No scanner has signed in yet. After the setup file finishes, the scanner appears here within a minute.
              </div>
            ) : (
              <div className="csx-workers">
                {list.map((w) => (
                  <div className={`csx-worker ${w.connected ? 'is-on' : ''}`} key={w.id}>
                    <div className="csx-worker-top">
                      <strong>{w.id}</strong>
                      <span className={`csx-pill ${w.connected ? 'is-on' : ''}`}>{w.connected ? 'Connected' : 'Offline'}</span>
                    </div>
                    <dl>
                      <dt>Last seen</dt><dd>{w.ago}</dd>
                      <dt>Machine</dt><dd><code>{w.hostname || '—'}</code></dd>
                      {w.metadata?.last_scan_id && (<><dt>Last scan</dt><dd>{w.metadata.last_scan_id}</dd></>)}
                      <dt>SSH logins</dt>
                      <dd>
                        {w.sshLogins ? `${w.sshLogins} saved on scanner` : 'none saved'}
                        {w.browserLogins ? ' · form logins on' : ''}
                      </dd>
                    </dl>
                    {w.tools.length > 0 && (
                      <div className="csx-tools">
                        {w.tools.map((t) => <span key={t}>{t}</span>)}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>
        </section>
      </div>
    </div>
  );
}
