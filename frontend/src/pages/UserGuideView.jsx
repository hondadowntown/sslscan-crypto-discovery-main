import React, { useEffect, useState } from 'react';
import { PageHeader, Segmented, isOnline } from './dashboardShared.jsx';
import '../stitch-dashboards.css';

const TABS = [
  ['start', 'Getting started'],
  ['scanner', 'Connect scanner'],
  ['scan', 'Run a scan'],
  ['results', 'Read the results'],
  ['menus', 'Menu reference'],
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
      ['Organization', 'Organization details, data location and retention.', 'admin_org', 'admin-org'],
      ['Users & Permissions', 'User accounts and what each role can do.', 'users', 'admin-users'],
      ['Groups & Owners', 'Team and owners for each application.', 'admin_groups', 'admin-groups'],
      ['Cryptographic Policies', 'The rules scan results are checked against.', 'admin_policies', 'admin-policies'],
      ['Assessment Methodology', 'Readiness areas and when a score is shown.', 'admin_methodology', 'admin-method'],
      ['Risk Management Settings', 'Certificate expiry window and quantum horizon.', 'admin_risk', 'admin-risk'],
      ['Remediation Catalogue', 'The fix for each finding and how many are open.', 'admin_remediation', 'admin-remed'],
      ['Compliance Frameworks', 'Turn NIST, NCA and SAMA frameworks on or off.', 'admin_compliance', 'admin-comp'],
      ['Integrations', 'Scanner, CBOM import/export, reports and REST API.', 'admin_integrations', 'admin-integ'],
      ['Sensor Packages', 'Scanner setup files and the tools inside.', 'admin_sensors', 'admin-sensors'],
      ['Notifications', 'Which pop-up messages to show.', 'admin_notifications', 'admin-notify'],
      ['Audit Logs', 'Every change and scan event.', 'audit_logs', 'admin-audit'],
      ['System Settings', 'Theme and server status.', 'settings', 'admin-settings'],
    ],
  },
  {
    group: 'Help & Support',
    items: [
      ['User Guide', 'How to connect a scanner, run a scan and read the results.', 'user_guide', 'help-guide'],
      ['Methodology', 'What the scanner checks and how each finding is scored.', 'methodology', 'help-method'],
      ['Documentation', 'API, exports, scanner settings and files.', 'documentation', 'help-docs'],
      ['Support', 'System status, common problems and what to send when asking for help.', 'support', 'help-support'],
    ],
  },
];

export const FAQ = [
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

  // Links like "#/user_guide/read-only-user" open the right tab and scroll to that section.
  useEffect(() => {
    const SECTION_TAB = { 'install-docker': 'scanner', 'install-docker-windows': 'scanner', 'install-docker-linux': 'scanner', 'docker-problems': 'scanner', 'ssh-logins': 'scanner', 'read-only-user': 'scanner', 'device-read-only': 'scanner', 'windows-read-only': 'scanner' };
    const openSection = () => {
      const section = window.location.hash.replace(/^#\/?/, '').split('/')[1] || '';
      if (!SECTION_TAB[section]) return;
      setTab(SECTION_TAB[section]);
      setTimeout(() => {
        const el = document.getElementById(section);
        if (el) {
          el.scrollIntoView({ behavior: 'smooth', block: 'start' });
          el.classList.add('zd-flash');
          setTimeout(() => el.classList.remove('zd-flash'), 1800);
        }
      }, 80);
    };
    openSection();
    window.addEventListener('hashchange', openSection);
    return () => window.removeEventListener('hashchange', openSection);
  }, []);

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
          <p className="zd-step-text">
            The scanner is a Docker container. It runs on a machine <b>inside the network you want to scan</b> and connects
            out to this app over HTTPS; nothing needs to connect in. Steps: install Docker (once), download the setup file
            from Collection Setup, run it.
          </p>

          <h3 className="zd-h3" id="install-docker" style={{ marginTop: 16 }}>Step 1 · Install Docker (if it is not installed)</h3>
          <p className="zd-step-text">
            Check first. Open PowerShell (Windows) or a terminal (Linux) and run:
          </p>
          <Code>{'docker version\ndocker compose version'}</Code>
          <p className="zd-step-text">
            If both print a version (and <code>docker version</code> shows a <b>Server</b> part), Docker is ready: go to Step 2.
            If you see <i>“docker is not recognized”</i> / <i>“command not found”</i>, install it as below. If you see
            <i> “Cannot connect to the Docker daemon”</i> / <i>“error during connect”</i>, Docker is installed but not started.
          </p>

          <h4 className="zd-h4" id="install-docker-windows">Windows 10 / 11 — Docker Desktop</h4>
          <table className="zd-table zd-table-flat zd-kv">
            <tbody>
              <tr><td className="zd-strong">Needs</td><td>Windows 10 22H2 or Windows 11, 64-bit; virtualization on in the BIOS (Intel VT-x / AMD-V); 4 GB RAM or more; an admin account for the install. Windows Server is not supported by Docker Desktop: use a Linux machine or VM instead.</td></tr>
              <tr><td className="zd-strong">Licence</td><td>Docker Desktop is free for personal use, education and small companies (under 250 employees <b>and</b> under USD 10 million revenue). Larger organizations need a paid Docker subscription. Docker Engine on Linux is free for everyone.</td></tr>
            </tbody>
          </table>
          <ol className="zd-steps">
            <Step n="1" title="Turn on WSL 2">
              Open <b>PowerShell as Administrator</b> (Start → type PowerShell → right-click → Run as administrator) and run:
              <Code>{'wsl --install\nwsl --update'}</Code>
              Restart the computer when it asks.
            </Step>
            <Step n="2" title="Install Docker Desktop">
              Download it from <code>https://www.docker.com/products/docker-desktop/</code> and run
              <code> Docker Desktop Installer.exe</code>. Keep <b>Use WSL 2 instead of Hyper-V</b> ticked. Or install from PowerShell:
              <Code>{'winget install -e --id Docker.DockerDesktop'}</Code>
              Sign out and back in (or restart) when the installer finishes.
            </Step>
            <Step n="3" title="Start it">
              Open <b>Docker Desktop</b> from the Start menu and accept the terms. Signing in to a Docker account is not needed.
              Wait until the bottom-left shows <b>Engine running</b>.
            </Step>
            <Step n="4" title="Start it with Windows">
              Docker Desktop → Settings → General → tick <b>Start Docker Desktop when you sign in to your computer</b>, so the
              scanner comes back after a restart. The machine must stay signed in for the scanner to run.
            </Step>
            <Step n="5" title="Check">
              <Code>{'docker version\ndocker run --rm hello-world'}</Code>
              “Hello from Docker!” means it works.
            </Step>
          </ol>

          <h4 className="zd-h4" id="install-docker-linux">Linux — Docker Engine</h4>
          <p className="zd-step-text">Run as a user with sudo. Pick your system:</p>
          <table className="zd-table zd-table-flat zd-kv">
            <tbody>
              <tr>
                <td className="zd-strong">Ubuntu / Debian</td>
                <td><Code>{'curl -fsSL https://get.docker.com -o get-docker.sh\nsudo sh get-docker.sh\nsudo systemctl enable --now docker'}</Code>
                  This is Docker's official install script; it adds the Docker repository and installs Docker Engine with the Compose plugin.</td>
              </tr>
              <tr>
                <td className="zd-strong">RHEL / Rocky / Alma / CentOS Stream</td>
                <td><Code>{'sudo dnf -y install dnf-plugins-core\nsudo dnf config-manager --add-repo https://download.docker.com/linux/rhel/docker-ce.repo\nsudo dnf -y install docker-ce docker-ce-cli containerd.io docker-compose-plugin\nsudo systemctl enable --now docker'}</Code></td>
              </tr>
              <tr>
                <td className="zd-strong">Also needed</td>
                <td><code>curl</code> and <code>tar</code> (usually already there): <code>sudo apt install -y curl tar</code> or <code>sudo dnf -y install curl tar</code>.</td>
              </tr>
              <tr>
                <td className="zd-strong">Check</td>
                <td><Code>{'sudo docker version\nsudo docker compose version\nsudo docker run --rm hello-world'}</Code></td>
              </tr>
            </tbody>
          </table>
          <p className="zd-step-text">
            <code>enable --now</code> also starts Docker at every boot, so the scanner comes back by itself after a restart.
          </p>

          <h4 className="zd-h4" id="docker-problems">If the install does not work</h4>
          <table className="zd-table zd-table-flat zd-kv">
            <tbody>
              <tr><td className="zd-strong">“WSL 2 installation is incomplete”</td><td>Run <code>wsl --update</code> in an admin PowerShell, restart, open Docker Desktop again.</td></tr>
              <tr><td className="zd-strong">“Virtualization support not detected”</td><td>Turn on Intel VT-x / AMD-V (SVM) in the BIOS / UEFI settings. On a virtual machine, enable nested virtualization, or use Linux instead.</td></tr>
              <tr><td className="zd-strong">Docker Desktop stays on “Starting”</td><td>Quit it from the tray icon, run <code>wsl --shutdown</code>, start it again.</td></tr>
              <tr><td className="zd-strong">“permission denied … docker.sock” (Linux)</td><td>Run the commands with <code>sudo</code>. The setup file is run with sudo too.</td></tr>
              <tr><td className="zd-strong">Download fails behind a proxy</td><td>Windows: Docker Desktop → Settings → Resources → Proxies. Linux: ask your admin to allow <code>download.docker.com</code>, <code>registry-1.docker.io</code> and <code>pypi.org</code>, or set the proxy for Docker.</td></tr>
              <tr><td className="zd-strong">No internet on the scanner machine</td><td>The first build downloads the base image and scan tools, so it needs internet once (Docker Hub, Debian and PyPI). After that only HTTPS to this app is used.</td></tr>
            </tbody>
          </table>

          <h3 className="zd-h3" style={{ marginTop: 20 }}>Step 2 · Download and run the setup file</h3>
          <ol className="zd-steps">
            <Step n="1" title="Download" action={<button type="button" className="zd-link-btn" onClick={go('setup', 'disc-setup')}>Open Collection Setup →</button>}>
              In Collection Setup choose Windows or Linux, give the scanner a name, check the server URL and click <b>Download</b>.
              Copy the file to the scanner machine.
            </Step>
            <Step n="2" title="Run it">
              Windows: start Docker Desktop, then double-click the <code>.bat</code> file. Linux:
              <Code>{'sudo bash ./zeno-worker-setup-<name>.sh'}</Code>
              It checks Docker, reaches the server, downloads the scanner, writes its settings, builds it (5–10 minutes the first
              time) and starts it.
            </Step>
            <Step n="3" title="Check it is connected">
              The file ends with <b>Scanner is connected</b>, and the scanner shows online in Collection Setup and in the header.
              If not, it prints the scanner log. To see the log later:
              <Code>{'docker logs -f zeno-<name>'}</Code>
            </Step>
            <Step n="4" title="Delete the setup file">
              It contains the scanner's sign-in token. The scanner keeps its own copy in the install folder.
            </Step>
          </ol>

          <details className="zd-step-text" style={{ marginTop: 12 }}>
            <summary><b>Manual setup without the setup file (advanced)</b></summary>
            <ol className="zd-steps">
              <Step n="1" title="Create the settings file">
                In the <code>worker</code> folder, copy <code>.env.example</code> to <code>.env</code>.
              </Step>
              <Step n="2" title="Fill in the settings">
                <table className="zd-table zd-table-flat zd-kv">
                  <tbody>
                    <tr><td className="zd-mono">SSLSCAN_API_URL</td><td>Address of this app’s API. Same PC: <code>http://host.docker.internal:8010/api</code>. Server: your HTTPS API URL.</td></tr>
                    <tr><td className="zd-mono">WORKER_TOKEN</td><td>Must match <code>WORKER_TOKEN</code> in <code>backend/.env</code>.</td></tr>
                    <tr><td className="zd-mono">POLL_INTERVAL</td><td>Seconds between checks for new jobs, e.g. 60.</td></tr>
                    <tr><td className="zd-mono">WORKER_ID</td><td>Optional name shown in the app, e.g. <code>office-scanner-1</code>.</td></tr>
                  </tbody>
                </table>
              </Step>
              <Step n="3" title="Start the container">
                <Code>{'cd worker\ndocker compose up -d --build\ndocker logs -f sslscan-worker'}</Code>
              </Step>
            </ol>
          </details>
          <h2 className="zd-h2" id="ssh-logins" style={{ marginTop: 24 }}>Optional: SSH logins for Linux hosts</h2>
          <p className="zd-step-text">
            A login is optional. With one, the scanner also looks inside a Linux host, not only at its network ports.
            <b> Always use a read-only account</b> (a normal user, no sudo / admin rights).
          </p>
          <table className="zd-table zd-table-flat zd-kv">
            <tbody>
              <tr><td className="zd-strong">Without a login</td><td>TLS / SSH protocols and ciphers, certificates the host presents, post-quantum (ML-KEM) support, open services, and the type checks (STARTTLS, JWT keys, DNSSEC).</td></tr>
              <tr><td className="zd-strong">Also with a login</td><td>Installed OpenSSL and crypto library versions (ML-KEM support), OpenSSH version, SSH host keys and allowed algorithms, certificate files stored on the server, nginx / Apache / HAProxy TLS settings, and the system crypto policy.</td></tr>
              <tr><td className="zd-strong">Never read</td><td>Private keys, passwords or application data. Only read-only commands are run.</td></tr>
            </tbody>
          </table>
          <ol className="zd-steps">
            <Step n="1" title="Create a read-only user on the host">
              A normal user is enough (no sudo). Prefer an SSH key over a password.
            </Step>
            <Step n="2" title="Add it to the host in the scope" action={<button type="button" className="zd-link-btn" onClick={go('new', 'define-scope')}>Open Engagement & Scope →</button>}>
              Under a Linux-type host, click <b>+ Add read-only SSH login</b> and enter the username and a password or
              private key. It is encrypted in your browser with the online scanner's key before it is saved, so the app and
              its database only keep ciphertext; only that scanner can open it. If the scanner is reinstalled, enter the
              login again.
              <br />
              <b>Private key:</b> paste the login key you use to SSH into the host (on your computer, usually
              <code> ~/.ssh/id_ed25519</code> or <code>~/.ssh/id_rsa</code>; not the <code>.pub</code> file). Better, make a
              key just for the scanner and allow it for the read-only user on the host:
              <Code>{'ssh-keygen -t ed25519 -N "" -f scanner_key\n# on the host, as the read-only user:\ncat scanner_key.pub >> ~/.ssh/authorized_keys'}</Code>
              Then paste the contents of <code>scanner_key</code> in the form. Keys with a passphrase are not supported.
            </Step>
            <Step n="3" title="Or keep logins only on the scanner (optional)">
              In <code>worker/config</code>, copy <code>credentials.json.example</code> to <code>credentials.json</code>,
              put key files in <code>worker/config/keys/</code>, and restart the scanner (<code>docker compose up -d</code>).
              These logins then appear under <b>Saved on scanner</b> on each host; the app stores just the name.
              <Code>{'{\n  "ssh-prod-readonly": { "username": "scanner", "key_file": "keys/id_ed25519" },\n  "ssh-lab": { "username": "audit", "password_env": "SSH_LAB_PASSWORD", "port": 22 }\n}'}</Code>
            </Step>
          </ol>
          <p className="zd-step-text">
            The first login to a host remembers its SSH host key; if that key changes later, the login is stopped.
          </p>

          <h3 className="zd-h3" id="read-only-user" style={{ marginTop: 20 }}>Create the read-only user</h3>
          <p className="zd-step-text">
            The scanner logs in to the host's <b>operating system</b> (Linux), not to the database or application on it, so
            the user is created the same way on every host type. Run on the host as an admin:
          </p>
          <Code>{'# Debian / Ubuntu\nsudo adduser --disabled-password --gecos "" zq-scanner\n\n# RHEL / Rocky / Alma / CentOS / Amazon Linux\nsudo useradd -m zq-scanner\n\n# Allow the scanner\'s key (paste scanner_key.pub)\nsudo install -d -m 700 -o zq-scanner -g zq-scanner /home/zq-scanner/.ssh\necho "ssh-ed25519 AAAA... scanner" | sudo tee /home/zq-scanner/.ssh/authorized_keys\nsudo chown zq-scanner:zq-scanner /home/zq-scanner/.ssh/authorized_keys\nsudo chmod 600 /home/zq-scanner/.ssh/authorized_keys\n\n# Or, only if you use a password instead of a key:\nsudo passwd zq-scanner'}</Code>
          <p className="zd-step-text">
            Keep it read-only: <b>do not</b> add the user to <code>sudo</code>, <code>wheel</code>, <code>admin</code>,
            <code> docker</code>, <code>root</code> or <code>ssl-cert</code> (that group can read private keys). To allow the key
            only from the scanner, start its line in <code>authorized_keys</code> with <code>from="&lt;scanner IP&gt;" </code>.
            Remove the user when the assessment ends: <code>sudo userdel -r zq-scanner</code>.
          </p>
          <table className="zd-table zd-table-flat zd-kv">
            <tbody>
              <tr><td className="zd-strong">Windows servers</td><td>Choose <b>Windows</b> in the login. See <i>Read-only account on a Windows server</i> below.</td></tr>
              <tr><td className="zd-strong">Server, Other</td><td>The default user is enough: OS, OpenSSL and library versions, SSH host keys and settings, crypto policy.</td></tr>
              <tr><td className="zd-strong">Web / App, Load Balancer / Proxy, API Gateway</td><td>Also reads TLS settings and certificate files of nginx, Apache and HAProxy. These are usually readable. If a certificate folder is root-only, its certificates are skipped; you can allow just the certificate file (never the key): <code>sudo setfacl -m u:zq-scanner:r /path/cert.pem</code> and <code>sudo setfacl -m u:zq-scanner:x</code> on its folders.</td></tr>
              <tr><td className="zd-strong">Database</td><td>Create the user on the server's OS (Linux or Windows), not in the database. The scan also reads Oracle <code>sqlnet.ora</code> and SQL Server's Force Encryption setting and certificate. If <code>sqlnet.ora</code> is not readable for the user, allow just that file: <code>sudo setfacl -m u:zq-scanner:r $ORACLE_HOME/network/admin/sqlnet.ora</code>. SQL Server encryption is also checked from the network without any login.</td></tr>
              <tr><td className="zd-strong">Mail, Message Broker, File Transfer, DNS, Storage, PKI / HSM / KMS</td><td>Create the user on the server's OS. The scan reads the OS crypto (OpenSSL, SSH, crypto policy) and certificates under <code>/etc/pki</code>, <code>/opt</code> and <code>/srv</code>. It does not log in to the service and does not read its own config files yet.</td></tr>
              <tr><td className="zd-strong">Container / Kubernetes</td><td>Create the user on the node (the host machine), not inside a container. Do not add it to the <code>docker</code> group.</td></tr>
              <tr><td className="zd-strong">Directory / Identity</td><td>Linux servers only (e.g. FreeIPA, OpenLDAP). Windows Active Directory has no SSH login here; it gets the network scan only.</td></tr>
              <tr><td className="zd-strong">VPN Gateway, Firewall, Router / Switch</td><td>Choose the <b>Device OS</b> on the host. For a Linux VPN server (strongSwan, Libreswan, OpenVPN) choose Linux and create the user as above. For an appliance, create a read-only admin on the device (below).</td></tr>
              <tr><td className="zd-strong">IoT, OT, Payment, Endpoint, VoIP, Virtualization</td><td>No login option. These get the network scan only.</td></tr>
              <tr><td className="zd-strong">Auto-detect</td><td>No login option, because the host's system is not known yet. Choose its type (for example Server) to add a login.</td></tr>
            </tbody>
          </table>

          <h3 className="zd-h3" id="windows-read-only" style={{ marginTop: 20 }}>Read-only account on a Windows server</h3>
          <p className="zd-step-text">
            In the login choose <b>Windows</b>. The scanner logs in through Windows' own <b>OpenSSH Server</b> and runs a
            PowerShell script that only reads: SChannel protocol settings, TLS cipher suites and key-exchange groups, the
            certificates in <code>LocalMachine\My</code> (public part only), IIS HTTPS bindings, .NET TLS settings and the
            Remote Desktop security layer. Run as an administrator on the server:
          </p>
          <Code>{'# Turn on OpenSSH Server (Windows Server 2019 / Windows 10 1809 and later)\nAdd-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0\nStart-Service sshd\nSet-Service sshd -StartupType Automatic\n\n# A normal local user (not in Administrators)\nNew-LocalUser -Name zq-scanner -Password (Read-Host -AsSecureString "Password")'}</Code>
          <p className="zd-step-text">
            Do not add the user to <b>Administrators</b>. A normal user can read everything above except the IIS bindings,
            which Windows shows only to administrators; that part is then skipped. Remove the user after the assessment:
            <code> Remove-LocalUser zq-scanner</code>. WinRM (without OpenSSH) is not supported yet.
          </p>

          <h3 className="zd-h3" id="device-read-only" style={{ marginTop: 20 }}>Read-only account on a VPN, firewall or router</h3>
          <p className="zd-step-text">
            The scanner logs in over SSH and runs only <b>show / get / print</b> commands for IKE / IPsec, SNMP and the firmware
            version. Pre-shared keys, passwords and SNMP communities are hidden before anything is saved. Commands the account
            may not run are listed in the result, so you can see what was missed. Examples (check your vendor's documentation
            for your version):
          </p>
          <table className="zd-table zd-table-flat zd-kv">
            <tbody>
              <tr><td className="zd-strong">Juniper (Junos)</td><td><code>set system login user zq-scanner class read-only authentication plain-text-password</code></td></tr>
              <tr><td className="zd-strong">MikroTik (RouterOS)</td><td><code>/user add name=zq-scanner group=read password=...</code></td></tr>
              <tr><td className="zd-strong">Palo Alto (PAN-OS)</td><td>Device → Administrators → Add: role <b>Superuser (read-only)</b>.</td></tr>
              <tr><td className="zd-strong">FortiGate (FortiOS)</td><td>System → Admin Profiles: a profile with every group set to <b>Read</b>; then System → Administrators → Create: that profile.</td></tr>
              <tr><td className="zd-strong">Cisco IOS / IOS-XE</td><td>A lower privilege level that may run <code>show crypto</code>, for example <code>privilege exec all level 5 show crypto</code> and <code>username zq-scanner privilege 5 secret ...</code>.</td></tr>
              <tr><td className="zd-strong">Cisco ASA</td><td>A privilege level with <code>show running-config</code> for crypto and snmp-server, and command authorization enabled (<code>aaa authorization command LOCAL</code>).</td></tr>
            </tbody>
          </table>
          <p className="zd-step-text">
            Without a login, VPN gateways, firewalls and routers still get an IKE check on UDP 500 (which algorithms and IKE
            versions are accepted, and ML-KEM support). A gateway that only answers its configured peers gives no answer there.
          </p>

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
              Add hosts (name or IP) or subnets (e.g. <code>192.168.2.0/24</code>), or both. For each host pick its
              <b> type</b>: the ports for that type fill in (you can edit them) and some types ask for one more detail,
              such as the database engine, the JWKS URL of an API gateway or the DNS zone. Only scan networks you are
              authorised to scan.
            </Step>
            <Step n="3" title="What the scan finds">
              <table className="zd-table zd-table-flat zd-kv">
                <tbody>
                  <tr><td className="zd-strong">Every host</td><td>TLS / SSH protocols and ciphers, the server certificate, post-quantum (ML-KEM) support, Heartbleed / renegotiation / compression, STARTTLS on mail, LDAP and database ports, and open services. No login needed.</td></tr>
                  <tr><td className="zd-strong">A subnet</td><td>First finds the live hosts and guesses each one's type (router / switch, firewall, VPN, server, database …), including IPsec VPN and SNMPv3 over UDP. Addresses in the <b>Do not scan</b> list are skipped. You can correct a type later in Start Scans.</td></tr>
                  <tr><td className="zd-strong">By host type</td><td>IPsec VPN (IKE) on VPN gateways, firewalls and routers, SQL Server encryption on databases, JWT signing keys on API gateways, DNSSEC keys on DNS servers.</td></tr>
                  <tr><td className="zd-strong">With an SSH login</td><td>Crypto libraries, SSH host keys, certificate files and TLS settings inside Linux hosts (see Connect scanner).</td></tr>
                </tbody>
              </table>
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
                  <td><span className="zd-pill zd-pill-error">Fail</span></td>
                  <td>SSL 2.0, SSL 3.0, TLS 1.0 or TLS 1.1 is enabled, or a weak cipher (3DES, RC4, DES, NULL, EXPORT, MD5) is accepted.</td>
                  <td>Disable those protocols / ciphers on the server or load balancer.</td>
                </tr>
                <tr>
                  <td><span className="zd-pill zd-pill-warning">Warning</span></td>
                  <td>No old protocols, but TLS 1.3 is not enabled.</td>
                  <td>Enable TLS 1.3. It is needed for quantum-safe key exchange.</td>
                </tr>
                <tr>
                  <td><span className="zd-pill zd-pill-success">Pass</span></td>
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

    </div>
  );
}
