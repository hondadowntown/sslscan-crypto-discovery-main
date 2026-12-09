import React, { useEffect, useMemo, useState } from 'react';
import { apiDownload, apiFetch, apiUrl } from '../api.js';

function stripAnsi(text) {
  return String(text || '').replace(/\x1b\[[0-9;]*m/g, '').trim();
}

function parseUtcTimestamp(w) {
  if (w?.metadata?.updated_at) {
    const raw = String(w.metadata.updated_at).trim();
    const iso = raw.includes('T') ? raw : `${raw.replace(' ', 'T')}Z`;
    const ts = new Date(iso.endsWith('Z') ? iso : `${iso}Z`).getTime();
    if (!Number.isNaN(ts)) return ts;
  }
  if (w?.last_seen) {
    const ts = new Date(w.last_seen).getTime();
    if (!Number.isNaN(ts)) return ts;
  }
  return NaN;
}

function isWorkerConnected(w) {
  if (typeof w?.connected === 'boolean') return w.connected;
  if (typeof w?.seconds_ago === 'number') return w.seconds_ago >= -60 && w.seconds_ago <= 300;
  const ts = parseUtcTimestamp(w);
  if (Number.isNaN(ts)) return false;
  return Date.now() - ts <= 5 * 60 * 1000;
}

function formatAgo(w) {
  if (typeof w?.seconds_ago === 'number') {
    const diffSec = Math.max(0, Math.floor(w.seconds_ago));
    if (diffSec < 15) return 'Just now';
    if (diffSec < 60) return `${diffSec}s ago`;
    const diffMin = Math.floor(diffSec / 60);
    if (diffMin < 60) return `${diffMin}m ago`;
    const diffHr = Math.floor(diffMin / 60);
    if (diffHr < 24) return `${diffHr}h ago`;
    return `${Math.floor(diffHr / 24)}d ago`;
  }
  const ts = parseUtcTimestamp(w);
  if (Number.isNaN(ts)) return 'Never';
  const diffSec = Math.max(0, Math.floor((Date.now() - ts) / 1000));
  if (diffSec < 15) return 'Just now';
  if (diffSec < 60) return `${diffSec}s ago`;
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${diffMin}m ago`;
  const diffHr = Math.floor(diffMin / 60);
  if (diffHr < 24) return `${diffHr}h ago`;
  return `${Math.floor(diffHr / 24)}d ago`;
}

export default function ScannerSetupPage({ workers = [], onRefresh, setMessage }) {
  const [targetOs, setTargetOs] = useState('windows');
  const [workerId, setWorkerId] = useState('zeno-worker-01');
  const [installDir, setInstallDir] = useState('C:\\ZenoWorker');
  const [saasApiUrl, setSaasApiUrl] = useState(() => apiUrl('').replace(/\/+$/, ''));
  const [downloading, setDownloading] = useState(false);
  const [copiedKey, setCopiedKey] = useState('');

  useEffect(() => {
    apiFetch('/api/workers/setup-info')
      .then((info) => {
        if (info?.saas_api_url) setSaasApiUrl(info.saas_api_url);
      })
      .catch(() => {
        // Fallback to frontend API_BASE
      });
  }, []);

  const handleOsChange = (nextOs) => {
    setTargetOs(nextOs);
    setInstallDir(nextOs === 'linux' ? '/opt/zeno-worker' : 'C:\\ZenoWorker');
  };

  const enrichedWorkers = useMemo(() => {
    return (workers || []).map((w) => ({
      ...w,
      connected: isWorkerConnected(w),
      ago: formatAgo(w),
      cleanVersion: stripAnsi(String(w.scanner_version || '—').split('\n')[0]),
      availableTools: Object.entries(w.metadata?.tools || {})
        .filter(([, v]) => v && (v.available === true || v.status === 'available'))
        .map(([k]) => k),
    }));
  }, [workers]);

  const connectedWorkers = enrichedWorkers.filter((w) => w.connected);
  const isAnyConnected = connectedWorkers.length > 0;
  const cleanWorkerId = workerId.replace(/[^A-Za-z0-9._-]/g, '') || 'zeno-worker-01';
  const scriptFile = targetOs === 'linux'
    ? `zeno-worker-setup-${cleanWorkerId}.sh`
    : `zeno-worker-setup-${cleanWorkerId}.bat`;

  const handleDownloadInstaller = async () => {
    setDownloading(true);
    try {
      const qs = new URLSearchParams({
        os: targetOs,
        worker_id: cleanWorkerId,
        install_dir: installDir,
        api_url: saasApiUrl,
      }).toString();
      await apiDownload(`/api/workers/download-installer?${qs}`, scriptFile);
      if (setMessage) {
        setMessage({
          type: 'ok',
          text: `Downloaded ${scriptFile}. Run it on your scanner machine — it will automatically connect to ${saasApiUrl}.`,
        });
      }
    } catch (err) {
      if (setMessage) setMessage({ type: 'error', text: err.message });
    } finally {
      setDownloading(false);
    }
  };

  const copyCommand = async (key, text) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      setTimeout(() => setCopiedKey(''), 1800);
    } catch {
      // Clipboard not available
    }
  };

  const commands = targetOs === 'windows'
    ? [
      {
        key: 'run-bat',
        title: '1. Run Downloaded Setup Batch File (CMD / PowerShell)',
        desc: 'Creates install folder, writes .env with SaaS API & token, registers worker, and starts Docker container.',
        cmd: `.\\${scriptFile}`,
      },
      {
        key: 'docker-up',
        title: '2. Start / Rebuild Worker Container (if running manually)',
        desc: `Run inside ${installDir} (or your worker/ folder).`,
        cmd: `cd ${installDir}\ndocker compose up -d --build`,
      },
      {
        key: 'docker-logs',
        title: '3. Verify Live Worker Logs & Heartbeat',
        desc: 'Confirms outbound connection to SaaS and live scan activity.',
        cmd: 'docker logs -f sslscan-worker',
      },
      {
        key: 'doctor',
        title: '4. Verify Installed Cryptographic Tools & CBOM 1.7 Readiness',
        desc: 'Checks SSLScan 2.1.5, OpenSSL 3.5.9, testssl.sh, ssh-audit, pqcscan, API URL, and token.',
        cmd: 'docker exec sslscan-worker python3 worker.py --doctor',
      },
    ]
    : [
      {
        key: 'run-sh',
        title: '1. Run Downloaded Linux Setup Script (Ubuntu 22.04 / 24.04)',
        desc: 'Creates /opt/zeno-worker, writes 0600 .env with SaaS API & token, and registers worker immediately.',
        cmd: `chmod +x ./${scriptFile}\nsudo ./${scriptFile}`,
      },
      {
        key: 'docker-up',
        title: '2. Start / Rebuild Docker Worker',
        desc: `Run inside ${installDir}.`,
        cmd: `cd ${installDir} && docker compose up -d --build`,
      },
      {
        key: 'docker-logs',
        title: '3. Watch Live Worker Logs',
        desc: 'Confirms outbound HTTPS heartbeats and job polling.',
        cmd: 'docker logs -f sslscan-worker',
      },
      {
        key: 'doctor',
        title: '4. Verify Installed Scanning Tools & CBOM 1.7 Readiness',
        desc: 'Prints tool capability matrix, API URL, token status, and spool state.',
        cmd: 'docker exec sslscan-worker python3 worker.py --doctor',
      },
    ];

  return (
    <div className="eng-shell">
      {/* Executive Hero Banner */}
      <section className="eng-hero">
        <div className="eng-hero-grid" aria-hidden="true" />
        <div className="eng-hero-top">
          <div className="eng-hero-copy">
            <span className="eng-kicker">
              <span className="eng-kicker-dot" />
              02 DISCOVER · COLLECTION SETUP &amp; SCANNER AGENT
            </span>
            <h2>Distributed Scanner Onboarding</h2>

          </div>
          <div className="diw-hero-actions">
            <div className={`setup-live-banner ${isAnyConnected ? 'connected' : 'waiting'}`}>
              <span className="setup-live-dot" />
              <div>
                <strong>{isAnyConnected ? 'Worker Connected to SaaS' : 'No Active Worker Connected'}</strong>
                <small>
                  {isAnyConnected
                    ? `${connectedWorkers.length} active scanner${connectedWorkers.length === 1 ? '' : 's'} online`
                    : 'Download & run the setup script below to connect'}
                </small>
              </div>
            </div>
            {onRefresh && (
              <button type="button" className="insp-hdr-btn" onClick={onRefresh}>
                ↻ Check Connection Status
              </button>
            )}
          </div>
        </div>
      </section>

      <div className="eng-layout">
        {/* Left Main Setup Column */}
        <div className="eng-main">
          {/* Card 01: Machine Specs, Folder & Disk Space */}
          <section className="eng-panel">
            <div className="eng-panel-head">
              <div className="eng-panel-title">
                <span className="eng-badge-num">01</span>
                <div>
                  <h3>Machine Specifications, Install Folder &amp; Storage</h3>
                  <p>Minimum and recommended host requirements before deploying the scanner worker.</p>
                </div>
              </div>
              <span className="eng-tag">Outbound HTTPS Only</span>
            </div>

            <div className="setup-spec-grid">
              <div className="setup-spec-card">
                <span className="setup-spec-kicker">Operating System</span>
                <strong>Ubuntu 22.04 / 24.04 LTS</strong>
                <small>or Windows 10/11 + Docker Desktop (amd64 / arm64)</small>
              </div>
              <div className="setup-spec-card">
                <span className="setup-spec-kicker">CPU &amp; Memory</span>
                <strong>2 vCPU · 2 GB RAM</strong>
                <small>Recommended: 4 vCPU · 4 GB RAM for subnet scans</small>
              </div>
              <div className="setup-spec-card">
                <span className="setup-spec-kicker">Required Disk Space</span>
                <strong>5 GB Free Space</strong>
                <small>~450 MB image · ~500 MB–2 GB bundles · ~100 MB logs</small>
              </div>
              <div className="setup-spec-card">
                <span className="setup-spec-kicker">Network Access</span>
                <strong>Outbound HTTPS (443)</strong>
                <small>Zero inbound ports opened; LAN access to target subnets</small>
              </div>
            </div>

            <div className="setup-folder-box">
              <div className="setup-folder-head">
                <strong>Install Folder &amp; Space Breakdown</strong>
                <span className="eng-mini-pill">Auto-created by setup script</span>
              </div>
              <div className="setup-folder-grid">
                <div>
                  <span>Windows Default Folder</span>
                  <code>C:\ZenoWorker\</code>
                  <small>Stores <code>.env</code>, <code>docker-compose.yml</code>, <code>scans\</code> (~5 GB recommended)</small>
                </div>
                <div>
                  <span>Linux / Ubuntu Default Folder</span>
                  <code>/opt/zeno-worker/</code>
                  <small>Stores <code>.env</code> (mode 0600), <code>scans/</code>, CBOM bundles &amp; SQLite WAL</small>
                </div>
              </div>
            </div>
          </section>

          {/* Card 02: Pre-Configured Setup Batch File Download */}
          <section className="eng-panel">
            <div className="eng-panel-head">
              <div className="eng-panel-title">
                <span className="eng-badge-num">02</span>
                <div>
                  <h3>Download Worker Setup Script</h3>
                  <p>Generates a ready-to-run batch/shell file pre-configured with your SaaS Server API URL and authentication token.</p>
                </div>
              </div>
              <span className="eng-count-pill">Pre-configured</span>
            </div>

            <div className="setup-os-row">
              <button
                type="button"
                className={`eng-method-tile ${targetOs === 'windows' ? 'active' : ''}`}
                onClick={() => handleOsChange('windows')}
              >
                <div className="eng-method-top">
                  <span className="eng-radio-ring">
                    {targetOs === 'windows' && <span className="eng-radio-dot" />}
                  </span>
                  <strong>Windows Batch File (.bat)</strong>
                </div>
                <small>Double-click or run in CMD/PowerShell on Windows + Docker Desktop.</small>
              </button>

              <button
                type="button"
                className={`eng-method-tile ${targetOs === 'linux' ? 'active' : ''}`}
                onClick={() => handleOsChange('linux')}
              >
                <div className="eng-method-top">
                  <span className="eng-radio-ring">
                    {targetOs === 'linux' && <span className="eng-radio-dot" />}
                  </span>
                  <strong>Linux / Ubuntu Shell Script (.sh)</strong>
                </div>
                <small>Run on Ubuntu 22.04/24.04 LTS VM inside your internal network.</small>
              </button>
            </div>

            <div className="eng-grid-2" style={{ marginTop: 14 }}>
              <label className="eng-field">
                <span className="eng-label">Worker ID <em>*</em></span>
                <input
                  type="text"
                  value={workerId}
                  onChange={(e) => setWorkerId(e.target.value)}
                  placeholder="e.g. dc1-scanner-01"
                />
              </label>
              <label className="eng-field">
                <span className="eng-label">Install Folder Path</span>
                <input
                  type="text"
                  value={installDir}
                  onChange={(e) => setInstallDir(e.target.value)}
                />
              </label>
            </div>

            <label className="eng-field" style={{ marginTop: 14 }}>
              <span className="eng-label">Embedded SaaS Server API URL (Auto-detected)</span>
              <input
                type="text"
                value={saasApiUrl}
                onChange={(e) => setSaasApiUrl(e.target.value)}
              />
            </label>

            <div className="setup-download-bar">
              <div>
                <strong>{scriptFile}</strong>
                <small className="muted" style={{ display: 'block' }}>
                  Includes <code>SSLSCAN_API_URL={saasApiUrl}</code> + pre-authorized <code>WORKER_TOKEN</code> + instant SaaS heartbeat test.
                </small>
              </div>
              <button
                type="button"
                className="eng-submit-btn"
                style={{ width: 'auto', padding: '0 22px', whiteSpace: 'nowrap' }}
                disabled={downloading}
                onClick={handleDownloadInstaller}
              >
                <span>{downloading ? 'Generating…' : `Download ${targetOs === 'linux' ? '.sh' : '.bat'} Setup`}</span>
                <span aria-hidden="true">&#8595;</span>
              </button>
            </div>
          </section>

          {/* Card 03: Step-by-Step Commands */}
          <section className="eng-panel">
            <div className="eng-panel-head">
              <div className="eng-panel-title">
                <span className="eng-badge-num">03</span>
                <div>
                  <h3>Setup &amp; Verification Commands</h3>
                  <p>Run these commands on your scanner host after downloading the setup file.</p>
                </div>
              </div>
              <span className="eng-count-pill">{targetOs === 'linux' ? 'Bash' : 'PowerShell / CMD'}</span>
            </div>

            <div className="setup-cmd-list">
              {commands.map((item) => (
                <div className="setup-cmd-card" key={item.key}>
                  <div className="setup-cmd-head">
                    <div>
                      <strong>{item.title}</strong>
                      <small>{item.desc}</small>
                    </div>
                    <button
                      type="button"
                      className="setup-copy-btn"
                      onClick={() => copyCommand(item.key, item.cmd)}
                    >
                      {copiedKey === item.key ? '✓ Copied' : 'Copy'}
                    </button>
                  </div>
                  <pre className="setup-cmd-pre"><code>{item.cmd}</code></pre>
                </div>
              ))}
            </div>
          </section>
        </div>

        {/* Right Sticky Live Worker Connection Status Rail */}
        <aside className="eng-rail">
          <div className="eng-rail-card">
            <div className="eng-rail-head">
              <span className="eng-rail-kicker">LIVE SAAS CONNECTION MONITOR</span>
              <h4>{isAnyConnected ? 'Scanner Connected' : 'Awaiting Connection'}</h4>
              <div className="eng-rail-chips">
                <span className={`setup-status-chip ${isAnyConnected ? 'connected' : 'offline'}`}>
                  <span className="setup-status-dot" />
                  {isAnyConnected ? `${connectedWorkers.length} Connected` : '0 Connected'}
                </span>
                <span className="eng-chip eng-chip-model">{enrichedWorkers.length} Registered</span>
              </div>
            </div>

            {enrichedWorkers.length === 0 ? (
              <div className="start-empty" style={{ padding: '22px 14px' }}>
                <h4 style={{ margin: '0 0 4px', fontSize: 14 }}>No Workers Registered Yet</h4>
                <p className="muted" style={{ margin: 0, fontSize: 12.5 }}>
                  Download &amp; run the setup batch file. As soon as it sends its first heartbeat,
                  it will appear here as <strong>Connected</strong> (auto-refreshes every 5s).
                </p>
              </div>
            ) : (
              <div className="setup-worker-list">
                {enrichedWorkers.map((w) => (
                  <div className={`setup-worker-item ${w.connected ? 'connected' : 'offline'}`} key={w.id}>
                    <div className="setup-worker-top">
                      <strong>{w.id}</strong>
                      <span className={`setup-status-chip ${w.connected ? 'connected' : 'offline'}`}>
                        <span className="setup-status-dot" />
                        {w.connected ? 'Connected' : 'Offline'}
                      </span>
                    </div>
                    <div className="setup-worker-meta">
                      <div><span>Host:</span> <code>{w.hostname || '—'}</code></div>
                      <div><span>Docker:</span> <strong>{w.docker_available ? 'Available' : 'Not Detected'}</strong></div>
                      <div><span>Last Seen:</span> <strong>{w.ago}</strong></div>
                      <div><span>Scanner:</span> <small>{w.cleanVersion}</small></div>
                    </div>
                    {w.availableTools.length > 0 && (
                      <div className="setup-tool-chips">
                        {w.availableTools.map((t) => (
                          <span key={t} className="start-target-type">{t}</span>
                        ))}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}

            <div className="eng-rail-section">
              <span className="eng-rail-subtitle">Connection Checklist</span>
              <ul className="eng-checklist">
                <li className="ok">
                  <span className="eng-check-dot">✓</span>
                  SaaS API endpoint embedded in script
                </li>
                <li className={isAnyConnected ? 'ok' : ''}>
                  <span className="eng-check-dot">{isAnyConnected ? '✓' : '○'}</span>
                  Worker heartbeat received (within 5 min)
                </li>
                <li className={connectedWorkers.some((w) => w.docker_available) ? 'ok' : ''}>
                  <span className="eng-check-dot">{connectedWorkers.some((w) => w.docker_available) ? '✓' : '○'}</span>
                  Docker runtime verified on scanner host
                </li>
              </ul>
            </div>
          </div>
        </aside>
      </div>
    </div>
  );
}
