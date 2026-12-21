import React, { useState } from 'react';
import { PageHeader, Segmented, isOnline } from './dashboardShared.jsx';
import '../stitch-dashboards.css';

const TABS = [
  ['start', 'Getting started'],
  ['scanner', 'Connect scanner'],
  ['scan', 'Run a scan'],
  ['results', 'Read the results'],
  ['menus', 'Menu reference'],
  ['help', 'Troubleshooting'],
];

const MENU = [
  {
    group: 'Overview',
    items: [
      ['Executive Dashboard', 'Summary of the last scan: key findings and a TLS check for every service.', 'overview', 'ov-exec'],
      ['Quantum Readiness Dashboard', 'Which services offer quantum-safe (ML-KEM) key exchange, certificate keys, and score by area.', 'ov_quantum_readiness', 'ov-qreadiness'],
      ['Assessment Coverage Dashboard', 'Hosts and ports scanned, plain HTTP ports, and ports that could not be checked.', 'ov_assessment_coverage', 'ov-coverage'],
    ],
  },
  {
    group: '01 Define',
    items: [
      ['Engagement & Scope', 'Create a scope: application, environment, hosts or subnets, and the checks to run.', 'new', 'define-scope'],
      ['Business Priorities', 'Set criticality and how long data must stay confidential. Used for long-term data risk.', 'priorities', 'define-priorities'],
      ['Architecture & DIWs', 'Hosting model, providers and data flows for each application.', 'architecture', 'define-arch'],
    ],
  },
  {
    group: '02 Discover',
    items: [
      ['Collection Setup', 'Scanner status and setup instructions.', 'setup', 'disc-setup'],
      ['Run Scan / Import', 'Start a scan for one or more saved scopes.', 'start', 'disc-run'],
      ['Scan History', 'Every scan with its status. Inspect, re-scan or delete.', 'history', 'disc-history'],
      ['CBOM Library', 'Download the CycloneDX cryptographic bill of materials per asset.', 'assets', 'disc-cbom'],
      ['Cryptographic Inventory', 'Asset register, algorithms, certificates, keys and dependencies.', 'crypto_register', 'ci-register'],
      ['Coverage & Evidence', 'Protocol, cipher and certificate charts across all assets.', 'analytics', 'disc-cov'],
    ],
  },
  {
    group: '03 Diagnose',
    items: [
      ['PQC Readiness', 'Post-quantum and hybrid key exchange found per service.', 'readiness', 'diag-pqc'],
      ['Quantum Risk Register', 'All findings with severity. Filter and change their status.', 'register', 'diag-risk'],
    ],
  },
  {
    group: '04 Design',
    items: [
      ['Target Requirements', 'Policy baselines the results are checked against (NIST, FIPS 203–205 and others).', 'requirements', 'des-req'],
      ['Migration Roadmap', 'Fixes grouped into waves: clean-up, TLS 1.3, hybrid key exchange, PQC certificates.', 'roadmap', 'des-road'],
      ['Validation Plan', 'Tests to run before a change goes to production.', 'validation', 'des-val'],
    ],
  },
  {
    group: '05 Drive',
    items: [
      ['Actions & Milestones', 'Track each finding: Open, In progress, Mitigated or Accepted.', 'treatment', 'drv-act'],
      ['Inventory Refresh', 'Re-scan fixed assets to confirm the fix.', 'refresh', 'drv-ref'],
      ['Progress & Reporting', 'Progress over time and report / CBOM / CSV downloads.', 'reporting', 'drv-prog'],
    ],
  },
  {
    group: '06 Administration',
    items: [
      ['Users', 'Add and manage user accounts.', 'users', 'admin-users'],
      ['Role / Permission', 'What each role can see and change.', 'roles', 'admin-roles'],
      ['Settings', 'Light or dark theme.', 'settings', 'admin-settings'],
    ],
  },
];

const FAQ = [
  [
    'The scanner shows offline',
    'Run `docker ps` and check that sslscan-worker is Up. Then run `docker logs -f sslscan-worker`. A 401 error means WORKER_TOKEN does not match the backend. A connection error means SSLSCAN_API_URL is wrong. For a backend on the same PC, use http://host.docker.internal:8010.',
  ],
  [
    'My scan stays in "queued"',
    'The scanner checks for new jobs every POLL_INTERVAL seconds (default 120). Wait up to two minutes, or lower POLL_INTERVAL in worker/.env and restart the container.',
  ],
  [
    'A port shows "Could not check"',
    'The port is open, but no direct TLS handshake was possible. SMB (445) and MySQL (3306) do not use direct TLS. SSH on port 22 needs ssh-audit in the scanner. Use Re-scan on the Assessment Coverage page after fixing the cause.',
  ],
  [
    'Key exchange shows "Not reported"',
    'The scanner did not return the list of key-exchange groups for that service, so quantum readiness cannot be decided. Re-scan with the PQC check (engine 03) enabled.',
  ],
  [
    'A certificate shows "Invalid dates"',
    'The certificate has 1970-era or otherwise impossible validity dates. This is common on factory-default device certificates. Replace it with a properly issued certificate.',
  ],
  [
    'Numbers did not change after a fix',
    'Dashboards show the latest completed scan. Run the scope again (Run Scan / Import) or use Inventory Refresh, then wait for the scan to finish.',
  ],
];

function Code({ children }) {
  return <pre className="zd-code"><code>{children}</code></pre>;
}

function Step({ n, title, children, action }) {
  return (
    <li className="zd-step">
      <span className="zd-step-n">{n}</span>
      <div className="zd-step-body">
        <h3 className="zd-step-title">{title}</h3>
        <div className="zd-step-text">{children}</div>
        {action}
      </div>
    </li>
  );
}

function Check({ done, label, hint, onClick, cta }) {
  return (
    <li className="zd-check-item">
      <span className={`zd-check-mark ${done ? 'is-done' : ''}`} aria-hidden="true">{done ? '✓' : ''}</span>
      <div style={{ flex: 1 }}>
        <p className="zd-strong">{label}</p>
        <p className="zd-cell-sub">{hint}</p>
      </div>
      {onClick && (
        <button type="button" className="zd-link-btn" onClick={onClick}>{cta} →</button>
      )}
    </li>
  );
}

export default function UserGuideView({ enterpriseData, workers = [], onNavigate }) {
  const [tab, setTab] = useState('start');
  const go = (t, key) => () => onNavigate?.(t, key);

  const k = enterpriseData?.kpis || {};
  const online = (workers || []).filter(isOnline).length;
  const scopes = k.scopes?.value ?? 0;
  const scanned = k.assessed_assets?.value ?? 0;

  return (
    <div className="z-dash zd-guide">
      <PageHeader
        title="User Guide"
        subtitle="How to connect a scanner, scan your hosts and read the results."
      />

      <article className="zd-card-lg">
        <header className="zd-card-head">
          <h2 className="zd-h2">Your setup</h2>
        </header>
        <ul className="zd-checklist">
          <Check
            done={online > 0}
            label="1. Scanner connected"
            hint={online > 0 ? `${online} of ${workers.length} scanner(s) online` : 'No scanner online yet'}
            onClick={go('setup', 'disc-setup')}
            cta="Collection Setup"
          />
          <Check
            done={scopes > 0}
            label="2. Scope created"
            hint={scopes > 0 ? `${scopes} scope(s) saved` : 'Tell the app which hosts to scan'}
            onClick={go('new', 'define-scope')}
            cta="Engagement & Scope"
          />
          <Check
            done={scanned > 0}
            label="3. Scan completed"
            hint={scanned > 0 ? `${scanned} host(s) scanned` : 'Start a scan for your scope'}
            onClick={go('start', 'disc-run')}
            cta="Run Scan"
          />
          <Check
            done={false}
            label="4. Review and fix"
            hint="Check the dashboards, fix failed checks, then re-scan"
            onClick={go('overview', 'ov-exec')}
            cta="Executive Dashboard"
          />
        </ul>
      </article>

      <Segmented options={TABS} value={tab} onChange={setTab} />

      {tab === 'start' && (
        <article className="zd-card-lg">
          <h2 className="zd-h2">How the app works</h2>
          <p className="zd-step-text">
            A scanner (Docker container) runs inside your network. It picks up scan jobs from this app, connects to each
            host, records which TLS/SSH protocols, ciphers, certificates and key-exchange groups are offered, and sends
            the results back. The dashboards are built only from those results.
          </p>
          <ol className="zd-steps">
            <Step n="1" title="Connect a scanner" action={<button type="button" className="zd-link-btn" onClick={() => setTab('scanner')}>How to connect →</button>}>
              Start the Docker scanner and check that it shows online in Collection Setup.
            </Step>
            <Step n="2" title="Create a scope" action={<button type="button" className="zd-link-btn" onClick={go('new', 'define-scope')}>Engagement & Scope →</button>}>
              Enter the application name, environment and the hosts or subnets to scan.
            </Step>
            <Step n="3" title="Run the scan" action={<button type="button" className="zd-link-btn" onClick={go('start', 'disc-run')}>Run Scan / Import →</button>}>
              Start the scope. Follow progress in Scan History.
            </Step>
            <Step n="4" title="Review the results" action={<button type="button" className="zd-link-btn" onClick={() => setTab('results')}>What the results mean →</button>}>
              Start with the Executive Dashboard. Fix failed checks, then re-scan to confirm.
            </Step>
          </ol>
        </article>
      )}

      {tab === 'scanner' && (
        <article className="zd-card-lg">
          <h2 className="zd-h2">Connect the Docker scanner</h2>
          <ol className="zd-steps">
            <Step n="1" title="Create the settings file">
              In the <code>worker</code> folder, copy <code>.env.example</code> to <code>.env</code>.
            </Step>
            <Step n="2" title="Fill in the settings">
              <table className="zd-table zd-table-flat zd-kv">
                <tbody>
                  <tr><td className="zd-mono">SSLSCAN_API_URL</td><td>Address of this app’s API. Same PC: <code>http://host.docker.internal:8010</code>. Server: your HTTPS API URL.</td></tr>
                  <tr><td className="zd-mono">WORKER_TOKEN</td><td>Must match <code>WORKER_TOKEN</code> in <code>backend/.env</code>.</td></tr>
                  <tr><td className="zd-mono">POLL_INTERVAL</td><td>Seconds between checks for new jobs. Default 120.</td></tr>
                  <tr><td className="zd-mono">WORKER_ID</td><td>Optional name shown in the app, e.g. <code>office-scanner-1</code>.</td></tr>
                </tbody>
              </table>
            </Step>
            <Step n="3" title="Start the container">
              <Code>{'cd worker\ndocker compose up -d --build'}</Code>
            </Step>
            <Step
              n="4"
              title="Check it is online"
              action={<button type="button" className="zd-link-btn" onClick={go('setup', 'disc-setup')}>Open Collection Setup →</button>}
            >
              <Code>{'docker ps\ndocker logs -f sslscan-worker'}</Code>
              The scanner should appear as online in Collection Setup within one poll interval.
            </Step>
          </ol>
          <p className="zd-panel-hint">
            Without Docker (Windows): install Python 3 and sslscan, then run <code>worker\Start-Worker.bat</code>. The same
            <code> .env</code> settings apply.
          </p>
        </article>
      )}

      {tab === 'scan' && (
        <article className="zd-card-lg">
          <h2 className="zd-h2">Create a scope and run a scan</h2>
          <ol className="zd-steps">
            <Step n="1" title="Application information" action={<button type="button" className="zd-link-btn" onClick={go('new', 'define-scope')}>Open Engagement & Scope →</button>}>
              Enter the application name, environment (Production, Staging…) and deployment model.
            </Step>
            <Step n="2" title="Hosts to scan">
              Choose <b>Add individual assets</b> (host name or IP, with ports), <b>Automatic subnet discovery</b> (e.g.{' '}
              <code>192.168.2.0/24</code>) or both. Only scan networks you are authorised to scan.
            </Step>
            <Step n="3" title="Checks to run">
              <table className="zd-table zd-table-flat zd-kv">
                <tbody>
                  <tr><td className="zd-strong">01 Service identification</td><td>Finds open ports and what runs on them.</td></tr>
                  <tr><td className="zd-strong">01/02 TLS / SSH discovery</td><td>Protocols (SSL 2.0 → TLS 1.3) and ciphers offered.</td></tr>
                  <tr><td className="zd-strong">02 Certificates</td><td>Certificate subject, key type and size, expiry.</td></tr>
                  <tr><td className="zd-strong">03 PQC groups</td><td>Whether hybrid ML-KEM key exchange is offered.</td></tr>
                  <tr><td className="zd-strong">04 – 07</td><td>Authenticated, cloud, software and key-management discovery. Need separate permission and read-only credentials.</td></tr>
                </tbody>
              </table>
              Checks 01–03 are on by default and need no credentials.
            </Step>
            <Step n="4" title="Save and start" action={<button type="button" className="zd-link-btn" onClick={go('start', 'disc-run')}>Open Run Scan / Import →</button>}>
              Click <b>Save Scope &amp; Continue</b>, then on Run Scan / Import select the scope and click <b>Start Scan</b>.
            </Step>
            <Step n="5" title="Follow progress" action={<button type="button" className="zd-link-btn" onClick={go('history', 'disc-history')}>Open Scan History →</button>}>
              Scan History shows each scan’s status. Click <b>Inspect</b> on a finished scan for the full evidence.
            </Step>
          </ol>
        </article>
      )}

      {tab === 'results' && (
        <>
          <article className="zd-card-lg">
            <h2 className="zd-h2">TLS security check</h2>
            <p className="zd-step-text">Shown on the Executive Dashboard for every TLS service.</p>
            <table className="zd-table zd-table-flat zd-kv">
              <thead>
                <tr><th>Result</th><th>Meaning</th><th>What to do</th></tr>
              </thead>
              <tbody>
                <tr>
                  <td><span className="zd-pill zd-pill-error">Insecure</span></td>
                  <td>SSL 2.0, SSL 3.0, TLS 1.0 or TLS 1.1 is enabled, a weak cipher (3DES, RC4, DES, NULL, EXPORT, MD5) is accepted, or DH parameters are below 2048 bits.</td>
                  <td>Disable those protocols / ciphers on the server or load balancer.</td>
                </tr>
                <tr>
                  <td><span className="zd-pill zd-pill-warning">Needs update</span></td>
                  <td>No old protocols, but TLS 1.3 is not enabled.</td>
                  <td>Enable TLS 1.3. It is needed for quantum-safe key exchange.</td>
                </tr>
                <tr>
                  <td><span className="zd-pill zd-pill-success">Secure</span></td>
                  <td>Only TLS 1.2 / 1.3 with strong ciphers.</td>
                  <td>Nothing. Keep it that way.</td>
                </tr>
              </tbody>
            </table>
          </article>

          <article className="zd-card-lg">
            <h2 className="zd-h2">Quantum readiness</h2>
            <table className="zd-table zd-table-flat zd-kv">
              <tbody>
                <tr>
                  <td><span className="zd-pill zd-pill-success">Quantum-safe</span></td>
                  <td>The service offers a hybrid ML-KEM group such as <code>X25519MLKEM768</code>.</td>
                </tr>
                <tr>
                  <td><span className="zd-pill zd-pill-error">Vulnerable</span></td>
                  <td>Only classical key exchange (x25519, secp256r1, RSA). Traffic recorded today could be decrypted by a future quantum computer.</td>
                </tr>
                <tr>
                  <td><span className="zd-pill zd-pill-neutral">Not reported</span></td>
                  <td>The scanner did not return key-exchange groups. Re-scan with check 03.</td>
                </tr>
              </tbody>
            </table>
            <p className="zd-panel-hint">
              <b>Readiness score</b> is the average of the areas listed under “Score by area”. An area shows “No data” until the
              information it needs exists, for example vendor details or business priorities.
            </p>
          </article>

          <article className="zd-card-lg">
            <h2 className="zd-h2">Assessment coverage</h2>
            <table className="zd-table zd-table-flat zd-kv">
              <tbody>
                <tr><td className="zd-strong">Checked</td><td>TLS or SSH was confirmed and its settings were recorded.</td></tr>
                <tr><td className="zd-strong">Plain HTTP</td><td>Open port without encryption. Redirect it to HTTPS or close it.</td></tr>
                <tr><td className="zd-strong">Could not check</td><td>Open port where no handshake was possible. The reason is shown in the table. Use Re-scan after fixing it.</td></tr>
                <tr><td className="zd-strong">Coverage %</td><td>Checked ÷ (Checked + Could not check). Plain HTTP is not counted.</td></tr>
              </tbody>
            </table>
          </article>
        </>
      )}

      {tab === 'menus' && (
        <div className="zd-menu-grid">
          {MENU.map((sec) => (
            <article key={sec.group} className="zd-card-lg">
              <h2 className="zd-h2">{sec.group}</h2>
              <ul className="zd-menu-list">
                {sec.items.map(([label, note, t, key]) => (
                  <li key={key}>
                    <button type="button" className="zd-menu-item" onClick={go(t, key)}>
                      <span className="zd-strong">{label}</span>
                      <span className="zd-cell-sub">{note}</span>
                    </button>
                  </li>
                ))}
              </ul>
            </article>
          ))}
        </div>
      )}

      {tab === 'help' && (
        <article className="zd-card-lg">
          <h2 className="zd-h2">Troubleshooting</h2>
          <div className="zd-faq">
            {FAQ.map(([q, a]) => (
              <details key={q} className="zd-faq-item">
                <summary>{q}</summary>
                <p className="zd-step-text">
                  {a.split(/(`[^`]+`)/).map((part, i) =>
                    part.startsWith('`') ? <code key={i}>{part.slice(1, -1)}</code> : part
                  )}
                </p>
              </details>
            ))}
          </div>
        </article>
      )}
    </div>
  );
}
