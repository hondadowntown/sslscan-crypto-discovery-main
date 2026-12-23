import React, { useEffect, useState } from 'react';
import { toast } from 'sonner';
import { apiFetch } from '../api.js';
import { PageHeader, Segmented, isOnline } from './dashboardShared.jsx';
import { FAQ } from './UserGuideView.jsx';
import '../stitch-dashboards.css';

function Code({ children }) {
  return <pre className="zd-code"><code>{children}</code></pre>;
}

function withCode(text) {
  return text.split(/(`[^`]+`)/).map((part, i) =>
    part.startsWith('`') ? <code key={i}>{part.slice(1, -1)}</code> : part
  );
}

/* ------------------------------------------------------------------ */
/* Methodology: how the scanner finds things and how risk is scored   */
/* ------------------------------------------------------------------ */

const STAGES = [
  ['01 Define', 'Name the application, add hosts or subnets with their type and ports, and set business priorities (criticality, data classification, how long data must stay secret).'],
  ['02 Discover', 'The scanner finds open ports, checks every encrypted service and builds the cryptographic inventory (CBOM).'],
  ['03 Diagnose', 'Each finding is scored against the business priorities and listed in the Quantum Risk Register.'],
  ['04 Design', 'Target requirements, migration roadmap and validation plan are drawn from the findings.'],
  ['05 Drive', 'Actions are tracked, hosts are re-scanned, and progress is reported.'],
];

const COLLECT = [
  ['Port discovery', 'TCP connect to the ports set for each host (or the common list for Auto-detect / subnets).', 'All targets'],
  ['TLS handshake', 'sslscan records every protocol version (SSL 2.0 – TLS 1.3) and cipher suite the service accepts.', 'All TLS ports'],
  ['Certificates', 'Key type and size, signature algorithm, issuer, validity and self-signed status of the presented certificate.', 'All TLS ports'],
  ['Post-quantum groups', 'OpenSSL 3.5 offers ML-KEM groups (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM512/768/1024) and records which the server accepts.', 'All TLS ports'],
  ['STARTTLS', 'SMTP (25, 587), POP3 (110), IMAP (143), LDAP (389, 3268), FTP (21), MySQL (3306), PostgreSQL (5432) and XMPP (5222) are upgraded to TLS first, then checked.', 'Mail, Database, Directory, File Transfer'],
  ['SSH algorithms', 'Key exchange, host key, cipher and MAC algorithms offered by the SSH server.', 'SSH ports'],
  ['JWT signing keys', 'Downloads the JWKS URL you entered and lists key types and sizes.', 'API Gateway'],
  ['DNSSEC', 'Queries the DNSKEY records of the zone you entered and lists their algorithms.', 'DNS Server'],
  ['Windows inventory (optional)', 'With a read-only login over OpenSSH: SChannel protocols, cipher suites and key-exchange groups, certificates in the machine store, IIS bindings, .NET TLS and the Remote Desktop security layer.', 'Windows hosts with a login'],
  ['SQL Server', 'Finds instances through SQL Browser (UDP 1434), sends a TDS PRELOGIN to each port to read whether encryption is off, on, required or not supported, then runs a TLS handshake inside TDS to record the accepted TLS versions, cipher and certificate. SQL Server 2022 strict mode (TDS 8) is checked as plain TLS. No database login is made.', 'Database, port 1433'],
  ['Database server settings (optional)', 'With a login to the database server: Oracle sqlnet.ora (Native Network Encryption, algorithms, checksums, TCPS), SQL Server Force Encryption and its certificate (Windows registry) or mssql.conf (Linux).', 'Database servers with a login'],
  ['IPsec VPN (IKE)', 'Sends IKEv2 / IKEv1 offers to UDP 500: which suite the gateway chooses, whether it still accepts DES, 3DES, MD5, SHA-1 or DH groups 1/2/5, and whether it accepts ML-KEM (RFC 9370). Gateways that only answer configured peers give no answer.', 'VPN Gateway, Firewall, Router / Switch'],
  ['Device configuration (optional)', 'With a read-only login and the Device OS chosen: the vendor\'s show commands for IKE / IPsec proposals, IKE version, SNMP and firmware. Pre-shared keys and passwords are hidden before anything is saved.', 'Cisco IOS / ASA, FortiGate, Palo Alto, Juniper, MikroTik'],
  ['Host inventory (optional)', 'With a read-only SSH login: OpenSSL / OpenSSH versions, host keys, certificate files, web server TLS settings and crypto policy.', 'Linux hosts with a login'],
];

const RULES = [
  ['TLS-DEPRECATED-PROTOCOL', 'SSL 2.0, SSL 3.0, TLS 1.0 or TLS 1.1 is enabled.', 'Classical', 4],
  ['TLS-1.3-MISSING', 'TLS 1.3 is not enabled.', 'Classical', 3],
  ['TLS-WEAK-CIPHERS', 'Weak, medium, NULL or anonymous cipher suites are accepted.', 'Classical', '3–4'],
  ['TLS-HEARTBLEED', 'The TLS server is vulnerable to Heartbleed (CVE-2014-0160).', 'Classical', 5],
  ['TLS-INSECURE-RENEGOTIATION', 'Insecure TLS renegotiation is supported (CVE-2009-3555).', 'Classical', 3],
  ['TLS-COMPRESSION', 'TLS compression is enabled (CRIME, CVE-2012-4929).', 'Classical', 3],
  ['CERT-EXPIRED / CERT-NOT-YET-VALID', 'Certificate is outside its validity period.', 'Classical', '5 / 4'],
  ['CERT-SELF-SIGNED', 'Certificate is self-signed.', 'Classical', 3],
  ['CERT-WEAK-SIGNATURE', 'Certificate signed with MD5 or SHA-1.', 'Classical', 5],
  ['CERT-SHORT-RSA-KEY', 'RSA key shorter than 2048 bits.', 'Classical', 4],
  ['PQC-NO-HYBRID-KEX', 'No ML-KEM (post-quantum) key exchange is offered.', 'Quantum', 'From data lifetime'],
  ['SSH-WEAK-ALGORITHMS', 'SSH offers SHA-1 key exchange, DSA / ssh-rsa host keys, CBC / 3DES / arcfour ciphers or MD5 / SHA-1 / 96-bit MACs.', 'Classical', 4],
  ['SSH-NO-PQC-KEX', 'SSH offers no mlkem768x25519 / sntrup761x25519 key exchange.', 'Quantum', 'From data lifetime'],
  ['STARTTLS-NOT-OFFERED', 'A mail / directory / database port does not offer STARTTLS.', 'Classical', 5],
  ['JWKS-SECRET-EXPOSED', 'The JWKS URL publishes private or symmetric key material.', 'Classical', 5],
  ['JWT-SIGNING-NOT-PQC', 'JWT signing keys are RSA / EC only.', 'Quantum', 3],
  ['DNSSEC-UNSIGNED / DNSSEC-NOT-PQC', 'Zone is unsigned, or signed only with classical algorithms.', 'Classical / Quantum', '3 / 2'],
  ['IKE-WEAK-ACCEPTED', 'The VPN gateway accepts DES, 3DES, MD5, SHA-1 or DH group 1/2/5 when offered.', 'Classical', 4],
  ['IKEV1-ENABLED', 'The VPN gateway answers IKEv1.', 'Classical', 3],
  ['IKE-NO-PQC', 'The VPN gateway does not accept an ML-KEM additional key exchange.', 'Quantum', 3],
  ['VPN-CONFIG-WEAK-ALGORITHMS', 'Device or host VPN configuration names DES, 3DES, MD5, SHA-1 or DH group 1/2/5.', 'Classical', 4],
  ['VPN-CONFIG-IKEV1', 'VPN configuration uses IKEv1 (4 with Aggressive Mode).', 'Classical', '3–4'],
  ['VPN-CONFIG-NO-PQC', 'VPN configuration has no ML-KEM / PPK.', 'Quantum', 3],
  ['DEVICE-SNMP-WEAK', 'SNMP v1/v2c is enabled, or SNMPv3 uses MD5, SHA-1 or DES.', 'Classical', 3],
  ['WIN-SCHANNEL-OLD-PROTOCOL', 'SSL 2.0/3.0 or TLS 1.0/1.1 is switched on for the server in the registry.', 'Classical', 4],
  ['WIN-WEAK-CIPHER-SUITES', 'Windows cipher suite list contains RC4, DES, 3DES, EXPORT or MD5 suites.', 'Classical', 4],
  ['WIN-TLS-NO-PQC', 'Windows TLS key-exchange groups have no ML-KEM.', 'Quantum', 3],
  ['WIN-DOTNET-WEAK-TLS', '.NET Framework strong crypto is not set.', 'Classical', 2],
  ['WIN-RDP-NO-TLS', 'Remote Desktop uses the old RDP security layer instead of TLS.', 'Classical', 4],
  ['MSSQL-NO-ENCRYPTION', 'SQL Server does not support encryption: logins and data in clear text.', 'Classical', 5],
  ['MSSQL-ENCRYPTION-NOT-FORCED', 'SQL Server offers encryption but does not force it.', 'Classical', 3],
  ['MSSQL-OLD-TLS', 'SQL Server accepts TLS 1.0 or 1.1.', 'Classical', 4],
  ['MSSQL-WEAK-CERT', 'SQL Server uses its self-signed fallback certificate, a short RSA key, SHA-1 / MD5 or an expired certificate.', 'Classical', 3],
  ['ORACLE-NNE-NOT-REQUIRED', 'Oracle SQLNET.ENCRYPTION_SERVER is not REQUIRED (4 if REJECTED).', 'Classical', '3–4'],
  ['ORACLE-NNE-WEAK-ALGORITHMS', 'Oracle allows DES, 3DES, RC4, MD5 or SHA-1, or ALLOW_WEAK_CRYPTO is TRUE.', 'Classical', 4],
  ['ORACLE-TCPS-OLD-TLS', 'Oracle SSL_VERSION allows TLS 1.0 / 1.1.', 'Classical', 4],
  ['HOST-*', 'Findings from the SSH host inventory: OpenSSL without ML-KEM, weak SSH host keys, SSH without PQC, weak or expired certificate files, old TLS in web server config, legacy crypto policy.', 'Both', '3–4'],
];

export function MethodologyView({ onNavigate }) {
  const go = (t, key) => () => onNavigate?.(t, key);
  return (
    <div className="z-dash zd-guide">
      <PageHeader title="Methodology" subtitle="How the scanner collects evidence and how each finding is scored." />

      <article className="zd-card-lg">
        <h2 className="zd-h2">Assessment stages</h2>
        <table className="zd-table zd-table-flat zd-kv">
          <tbody>
            {STAGES.map(([s, d]) => <tr key={s}><td className="zd-strong">{s}</td><td>{d}</td></tr>)}
          </tbody>
        </table>
      </article>

      <article className="zd-card-lg">
        <h2 className="zd-h2">What the scanner collects</h2>
        <p className="zd-step-text">
          Everything is observed from the network unless a read-only SSH login is added. The scanner never changes a target.
        </p>
        <table className="zd-table zd-table-flat zd-kv">
          <thead><tr><th>Check</th><th>How</th><th>Applies to</th></tr></thead>
          <tbody>
            {COLLECT.map(([c, how, to]) => <tr key={c}><td className="zd-strong">{c}</td><td>{how}</td><td>{to}</td></tr>)}
          </tbody>
        </table>
      </article>

      <article className="zd-card-lg">
        <h2 className="zd-h2">How a finding is scored</h2>
        <p className="zd-step-text">
          <b>Risk score = Impact × Likelihood</b> (each 1–5).
        </p>
        <table className="zd-table zd-table-flat zd-kv">
          <tbody>
            <tr><td className="zd-strong">Impact</td><td>From <b>Business Priorities</b>: application criticality (Critical 5, High 4, Medium 3, Low 2; unknown 3). Confidential data raises it to at least 4, highly confidential to 5.</td></tr>
            <tr><td className="zd-strong">Likelihood</td><td>Set by each rule (table below). For quantum findings it comes from how long the data must stay secret (“harvest now, decrypt later”): more than 10 years 5, 5–10 years 4, 1–5 years 3, less than 1 year lower.</td></tr>
            <tr>
              <td className="zd-strong">Severity</td>
              <td>
                <span className="zd-pill zd-pill-error">Critical</span> 16 or more ·{' '}
                <span className="zd-pill zd-pill-warning">High</span> 10–15 ·{' '}
                <span className="zd-pill zd-pill-neutral">Medium</span> 5–9 ·{' '}
                <span className="zd-pill zd-pill-success">Low</span> below 5
              </td>
            </tr>
            <tr><td className="zd-strong">Channel</td><td><b>Classical</b>: weak today. <b>Quantum</b>: safe today, but breakable by a future quantum computer.</td></tr>
          </tbody>
        </table>
        <button type="button" className="zd-link-btn" onClick={go('priorities', 'define-priorities')}>Set business priorities →</button>
      </article>

      <article className="zd-card-lg">
        <h2 className="zd-h2">Rules</h2>
        <table className="zd-table zd-table-flat zd-kv">
          <thead><tr><th>Rule</th><th>Raised when</th><th>Channel</th><th>Likelihood</th></tr></thead>
          <tbody>
            {RULES.map(([id, when, ch, l]) => (
              <tr key={id}><td><code>{id}</code></td><td>{when}</td><td>{ch}</td><td>{l}</td></tr>
            ))}
          </tbody>
        </table>
        <p className="zd-panel-hint">
          TLS rules run only when a TLS service was seen, so hosts without TLS do not get TLS findings.
        </p>
      </article>

      <article className="zd-card-lg">
        <h2 className="zd-h2">References</h2>
        <table className="zd-table zd-table-flat zd-kv">
          <tbody>
            <tr><td className="zd-strong">NIST FIPS 203</td><td>ML-KEM, the post-quantum key exchange checked in TLS and SSH.</td></tr>
            <tr><td className="zd-strong">NIST FIPS 204 / 205</td><td>ML-DSA and SLH-DSA, post-quantum signatures (target for certificates and JWT keys).</td></tr>
            <tr><td className="zd-strong">CycloneDX 1.6 / 1.7 CBOM</td><td>Format of the cryptographic bill of materials export.</td></tr>
          </tbody>
        </table>
      </article>
    </div>
  );
}

/* ------------------------------------------------------------------ */
/* Documentation: API, exports, scanner configuration, files          */
/* ------------------------------------------------------------------ */

const API = [
  ['GET', '/api/health', 'Backend and database status, scanners online.'],
  ['GET', '/api/workers', 'Scanners with status and last heartbeat.'],
  ['GET', '/api/scopes', 'Saved scopes.'],
  ['POST', '/api/scopes', 'Create a scope.'],
  ['POST', '/api/scopes/start', 'Queue scans for a saved scope.'],
  ['GET', '/api/scans', 'All scans with status.'],
  ['GET', '/api/scans/:id', 'One scan: request, result, risks.'],
  ['GET', '/api/scans/:id/workspace', 'Scan detail tabs (services, algorithms, certificates, actions).'],
  ['POST', '/api/scans', 'Queue a scan for one target.'],
  ['POST', '/api/scans/:id/rescan', 'Scan the same target again with the same settings.'],
  ['GET', '/api/scans/:id/cbom?version=1.7', 'CycloneDX CBOM of one scan (1.6 or 1.7).'],
  ['GET', '/api/cbom?version=1.7', 'CycloneDX CBOM of all scans.'],
  ['GET', '/api/risk/register', 'Quantum risk register.'],
  ['GET', '/api/reports/export', 'Executive risk report (JSON).'],
];

const ENV = [
  ['SSLSCAN_API_URL', 'Backend URL the scanner talks to. Same PC: http://host.docker.internal:8010.'],
  ['WORKER_TOKEN', 'Shared secret; must match the backend.'],
  ['WORKER_ID', 'Scanner name shown in the app (default: host name).'],
  ['POLL_INTERVAL', 'Seconds between job checks (default 120).'],
  ['SCANNER_CREDENTIALS_FILE', 'Path of the SSH logins file (default config/credentials.json).'],
];

const FILES = [
  ['worker/.env', 'Scanner settings above. Not in git.'],
  ['worker/config/credentials.json', 'Optional SSH logins kept on the scanner. Not in git.'],
  ['worker/config/keys/', 'Private key files for those logins. Not in git.'],
  ['worker/scans/scanner_cred_key.pem', 'Scanner key that opens logins saved in the scope form. Created automatically. Not in git; if deleted, saved logins must be entered again.'],
  ['worker/scans/ssh_known_hosts', 'SSH host keys remembered on first login.'],
  ['worker/scans/runs/', 'Raw evidence of each scan run.'],
];

export function DocumentationView() {
  const [tab, setTab] = useState('api');
  return (
    <div className="z-dash zd-guide">
      <PageHeader title="Documentation" subtitle="API, exports, scanner configuration and files." />
      <Segmented
        value={tab}
        onChange={setTab}
        options={[['api', 'API'], ['exports', 'Exports'], ['scanner', 'Scanner configuration']]}
      />

      {tab === 'api' && (
        <article className="zd-card-lg">
          <h2 className="zd-h2">REST API</h2>
          <p className="zd-step-text">
            Base URL is the backend (for example <code>http://localhost:8010</code>). Send the admin token in every request:
          </p>
          <Code>{'curl -H "Authorization: Bearer <ADMIN_TOKEN>" http://localhost:8010/api/scans'}</Code>
          <table className="zd-table zd-table-flat zd-kv">
            <thead><tr><th>Method</th><th>Path</th><th>Purpose</th></tr></thead>
            <tbody>
              {API.map(([m, p, d]) => (
                <tr key={m + p}><td className="zd-strong">{m}</td><td><code>{p}</code></td><td>{d}</td></tr>
              ))}
            </tbody>
          </table>
        </article>
      )}

      {tab === 'exports' && (
        <article className="zd-card-lg">
          <h2 className="zd-h2">Exports</h2>
          <table className="zd-table zd-table-flat zd-kv">
            <tbody>
              <tr><td className="zd-strong">CBOM (CycloneDX 1.6 / 1.7)</td><td>Algorithms, protocols, certificates and keys found, as a cryptographic bill of materials. From CBOM Library, or <code>/api/cbom</code>.</td></tr>
              <tr><td className="zd-strong">Executive risk report (JSON)</td><td>KPIs and risk register. From Executive Dashboard → Download report, or <code>/api/reports/export</code>.</td></tr>
              <tr><td className="zd-strong">Scan result</td><td>Full result of one scan as JSON from <code>/api/scans/:id</code>.</td></tr>
            </tbody>
          </table>
        </article>
      )}

      {tab === 'scanner' && (
        <>
          <article className="zd-card-lg">
            <h2 className="zd-h2">Environment variables (worker/.env)</h2>
            <table className="zd-table zd-table-flat zd-kv">
              <tbody>
                {ENV.map(([k, d]) => <tr key={k}><td><code>{k}</code></td><td>{d}</td></tr>)}
              </tbody>
            </table>
            <p className="zd-step-text">After a change: <code>docker compose up -d</code>. After a code update: <code>docker compose up -d --build</code>.</p>
          </article>
          <article className="zd-card-lg">
            <h2 className="zd-h2">Files on the scanner</h2>
            <table className="zd-table zd-table-flat zd-kv">
              <tbody>
                {FILES.map(([k, d]) => <tr key={k}><td><code>{k}</code></td><td>{d}</td></tr>)}
              </tbody>
            </table>
          </article>
        </>
      )}
    </div>
  );
}

/* ------------------------------------------------------------------ */
/* Support: live status, troubleshooting, what to send                */
/* ------------------------------------------------------------------ */

export function SupportView({ workers = [], scans = [], onNavigate }) {
  const [health, setHealth] = useState(null);
  const [healthErr, setHealthErr] = useState('');
  const go = (t, key) => () => onNavigate?.(t, key);

  useEffect(() => {
    let alive = true;
    apiFetch('/api/health')
      .then((h) => { if (alive) { setHealth(h); setHealthErr(''); } })
      .catch((e) => { if (alive) setHealthErr(e?.message || 'Backend not reachable'); });
    return () => { alive = false; };
  }, []);

  const online = workers.filter(isOnline);
  const failed = scans.filter((s) => /fail|partial|warning/i.test(String(s.status || ''))).slice(0, 5);

  const summary = [
    `App: ${window.location.origin}`,
    `Backend: ${health ? `${health.status}, database ${health.database}` : `not reachable (${healthErr || 'checking'})`}`,
    `Scanners online: ${online.length} of ${workers.length}${online.length ? ` (${online.map((w) => w.id).join(', ')})` : ''}`,
    ...workers.map((w) => `  ${w.id}: ${w.status || '-'}, last seen ${w.last_seen || '-'}, version ${w.scanner_version || '-'}`),
    `Scans: ${scans.length}`,
    ...failed.map((s) => `  ${s.id || s.scan_id}: ${s.status}`),
    `Browser: ${navigator.userAgent}`,
    `Time: ${new Date().toISOString()}`,
  ].join('\n');

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(summary);
      toast.success('System details copied');
    } catch {
      toast.error('Could not copy. Select the text and copy it.');
    }
  };

  return (
    <div className="z-dash zd-guide">
      <PageHeader title="Support" subtitle="System status, common problems, and what to include when you ask for help." />

      <article className="zd-card-lg">
        <h2 className="zd-h2">System status</h2>
        <table className="zd-table zd-table-flat zd-kv">
          <tbody>
            <tr>
              <td className="zd-strong">Backend & database</td>
              <td>
                {health ? <span className="zd-pill zd-pill-success">OK</span>
                  : healthErr ? <span className="zd-pill zd-pill-error">Not reachable</span>
                  : <span className="zd-pill zd-pill-neutral">Checking…</span>}
                {healthErr && <span className="zd-cell-sub"> {healthErr}</span>}
              </td>
            </tr>
            <tr>
              <td className="zd-strong">Scanners</td>
              <td>
                {workers.length === 0 ? (
                  <>No scanner has connected yet. <button type="button" className="zd-link-btn" onClick={go('user_guide', 'help-guide')}>Connect a scanner →</button></>
                ) : workers.map((w) => (
                  <div key={w.id}>
                    <span className={`zd-pill ${isOnline(w) ? 'zd-pill-success' : 'zd-pill-error'}`}>{isOnline(w) ? 'Online' : 'Offline'}</span>{' '}
                    <b>{w.id}</b> <span className="zd-cell-sub">last seen {w.last_seen || '—'}{w.scanner_version ? ` · ${w.scanner_version}` : ''}</span>
                  </div>
                ))}
              </td>
            </tr>
            <tr>
              <td className="zd-strong">Scans needing attention</td>
              <td>
                {failed.length === 0 ? 'None' : failed.map((s) => (
                  <div key={s.id || s.scan_id}><code>{s.id || s.scan_id}</code> · {s.status}</div>
                ))}
                {failed.length > 0 && <button type="button" className="zd-link-btn" onClick={go('history', 'disc-history')}>Open Scan History →</button>}
              </td>
            </tr>
          </tbody>
        </table>
      </article>

      <article className="zd-card-lg">
        <h2 className="zd-h2">Common problems</h2>
        <div className="zd-faq">
          {FAQ.map(([q, a]) => (
            <details key={q} className="zd-faq-item">
              <summary>{q}</summary>
              <p className="zd-step-text">{withCode(a)}</p>
            </details>
          ))}
        </div>
      </article>

      <article className="zd-card-lg">
        <h2 className="zd-h2">Asking for help</h2>
        <p className="zd-step-text">Send these to your platform administrator. They contain no passwords or tokens.</p>
        <ol className="zd-step-text" style={{ paddingLeft: 18, lineHeight: 1.7 }}>
          <li>The system details below (Copy).</li>
          <li>The scan ID from Scan History and what you expected to see.</li>
          <li>The last scanner log lines: <code>docker logs --tail 200 sslscan-worker</code> (check that no password appears in them).</li>
          <li>A screenshot of the page.</li>
        </ol>
        <Code>{summary}</Code>
        <button type="button" className="zd-link-btn" onClick={copy}>Copy system details</button>
      </article>
    </div>
  );
}
