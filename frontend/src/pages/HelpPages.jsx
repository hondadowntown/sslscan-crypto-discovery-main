import React, { useCallback, useEffect, useRef, useState } from 'react';
import { toast } from 'sonner';
import { apiFetch } from '../api.js';
import { PageHeader, Segmented, isOnline } from './dashboardShared.jsx';
import { FAQ } from './UserGuideView.jsx';
import {
  SECTIONS, STAGES, COLLECT, IMPACT_ROWS, HNDL_LIKELIHOOD, SEVERITY_BANDS, SCORE_TIMING, SERVER_RULE_NOTE, TLS_ONLY_NOTE,
  GLOSSARY, REFERENCES, APPLIED_NOTE, AREA_RULE, appliedConfig, eligibility, areas, hndlText, ruleGroups, serverRules,
  sectionFromHash, sectionHref,
} from '../utils/methodologyHelpView.js';
import { axisLabel } from '../utils/policiesView.js';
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
// PAGE-040. Content and logic live in utils/methodologyHelpView.js. Configurable values come from
// the server (dashboard methodology, GET /api/enterprise/rules); this page computes no score.

function useRules() {
  const [s, setS] = useState({ data: null, loading: true, error: '' });
  const load = useCallback(async () => {
    setS((x) => ({ ...x, loading: true, error: '' }));
    try { setS({ data: await apiFetch('/api/enterprise/rules'), loading: false, error: '' }); }
    catch (err) { setS({ data: null, loading: false, error: err.message }); }
  }, []);
  useEffect(() => { load(); }, [load]);
  return { ...s, reload: load };
}

function Section({ id, title, children }) {
  return (
    <section className="zd-card-lg mhx-section" aria-labelledby={`mhx-h-${id}`}>
      <h2 className="zd-h2" id={`mhx-h-${id}`} tabIndex={-1}>{title}</h2>
      {children}
    </section>
  );
}

// Tables of 3+ columns keep a readable minimum width and scroll sideways in their own region on
// narrow screens instead of breaking words.
function Table({ id, caption, cols, children }) {
  const wide = cols && cols.length >= 3;
  const ref = useRef(null);
  const [over, setOver] = useState(false);
  useEffect(() => {
    const el = ref.current;
    if (!wide || !el) return undefined;
    const measure = () => setOver(el.scrollWidth > el.clientWidth + 1);
    measure();
    if (typeof ResizeObserver === 'undefined') return undefined;
    const ro = new ResizeObserver(measure);
    ro.observe(el);
    return () => ro.disconnect();
  }, [wide]);
  return (
    <>
    {wide && <p className="mhx-scroll-hint" aria-hidden="true" hidden={!over}>Scroll the table sideways to see all columns.</p>}
    <div className="mhx-scroll" ref={ref} role="region" aria-labelledby={`mhx-cap-${id}`} tabIndex={0}>
      <table className={`zd-table zd-table-flat zd-kv mhx-table${wide ? ` mhx-cols-${cols.length}` : ''}`}>
        <caption id={`mhx-cap-${id}`} className="arx-sr">{caption}</caption>
        {cols && <thead><tr>{cols.map((c) => <th key={c} scope="col">{c}</th>)}</tr></thead>}
        {children}
      </table>
    </div>
    </>
  );
}

const sectionTitle = (id) => SECTIONS.find((s) => s.id === id)?.label || id;

export function MethodologyView({ onNavigate, methodology, dashboardLoad = 'loading' }) {
  const go = (t, key) => () => onNavigate?.(t, key);
  const rules = useRules();
  const applied = appliedConfig(methodology, dashboardLoad);
  const elig = eligibility(methodology);
  const server = serverRules(rules);
  const groups = ruleGroups();

  // /methodology/<section> scrolls to the section and moves focus to its heading.
  const jump = useCallback((id) => {
    const el = document.getElementById(id.startsWith('rules-') ? `mhx-g-${id.slice(6)}` : `mhx-h-${id}`);
    if (!el) return;
    el.scrollIntoView({ block: 'start' });
    el.focus({ preventScroll: true });
  }, []);
  useEffect(() => {
    const onHash = () => { const id = sectionFromHash(window.location.pathname); if (id) setTimeout(() => jump(id), 0); };
    onHash();
    window.addEventListener('popstate', onHash);
    return () => window.removeEventListener('popstate', onHash);
  }, [jump]);
  // A link to the section already in the hash fires no hashchange: jump directly.
  const onLink = (id) => (e) => { if (window.location.pathname === sectionHref(id)) { e.preventDefault(); jump(id); } };

  return (
    <div className="z-dash zd-guide mhx-page">
      <PageHeader title="Methodology" subtitle="How the scanner collects evidence, how each finding is scored and when a readiness score is shown." />

      <nav className="zd-card-lg mhx-toc" aria-label="On this page">
        <h2 className="mhx-toc-title" id="mhx-toc-title">On this page</h2>
        <ol aria-labelledby="mhx-toc-title">
          {SECTIONS.map((s) => <li key={s.id}><a href={sectionHref(s.id)} onClick={onLink(s.id)}>{s.label}</a></li>)}
        </ol>
      </nav>

      <Section id="stages" title={sectionTitle('stages')}>
        <Table id="stages" caption="Assessment stages, in order" cols={['Stage', 'What happens']}>
          <tbody>{STAGES.map(([s, d]) => <tr key={s}><th scope="row" className="zd-strong">{s}</th><td>{d}</td></tr>)}</tbody>
        </Table>
      </Section>

      <Section id="collection" title={sectionTitle('collection')}>
        <p className="zd-step-text">Everything is observed from the network unless a read-only SSH login is added. The scanner never changes a target.</p>
        <Table id="collect" caption="Checks the scanner runs, how, and which targets they apply to" cols={['Check', 'How', 'Applies to']}>
          <tbody>{COLLECT.map(([c, how, to]) => <tr key={c}><th scope="row" className="zd-strong">{c}</th><td>{how}</td><td>{to}</td></tr>)}</tbody>
        </Table>
      </Section>

      <Section id="finding-score" title={sectionTitle('finding-score')}>
        <p className="zd-step-text"><b>Risk score = Impact × Likelihood</b> (each 1–5) for scanner rules. {SERVER_RULE_NOTE}</p>
        <h3 className="zd-h4">Impact, from Business Priorities</h3>
        <Table id="impact" caption="How impact is set" cols={['Input', 'Impact']}>
          <tbody>{IMPACT_ROWS.map(([k, v]) => <tr key={k}><th scope="row" className="zd-strong">{k}</th><td>{v}</td></tr>)}</tbody>
        </Table>
        <h3 className="zd-h4">Likelihood</h3>
        <p className="zd-step-text">Set by each rule (Rule index). For quantum rules marked “From data lifetime”, it comes from how long the data must stay secret (“harvest now, decrypt later”):</p>
        <Table id="hndl" caption="Likelihood of quantum findings by data lifetime" cols={['Data lifetime', 'Likelihood']}>
          <tbody>{HNDL_LIKELIHOOD.map(([k, v]) => <tr key={k}><th scope="row">{k}</th><td>{v}</td></tr>)}</tbody>
        </Table>
        <h3 className="zd-h4">Severity</h3>
        <ul className="mhx-bands">
          {SEVERITY_BANDS.map((b) => <li key={b.label}><span className={`zd-pill zd-pill-${b.tone}`}>{b.label}</span> score {b.range}</li>)}
        </ul>
        <p className="zd-step-text">{SCORE_TIMING}</p>
        <button type="button" className="zd-link-btn" onClick={go('priorities', 'define-priorities')}>Set business priorities →</button>
      </Section>

      <Section id="readiness-score" title={sectionTitle('readiness-score')}>
        <h3 className="zd-h4">Scoring configuration in use</h3>
        {applied.state === 'ok' ? (
          <>
            <dl className="mhx-kv">
              {applied.rows.map((r) => <div key={r.key}><dt>{r.label}</dt><dd>{r.value}</dd></div>)}
            </dl>
            <p className="zd-panel-hint">{APPLIED_NOTE}</p>
          </>
        ) : (
          <p className={applied.state === 'loading' ? 'cbx-hint' : 'rrx-error'} role={applied.state === 'loading' ? 'status' : 'alert'}>{applied.text}</p>
        )}
        <h3 className="zd-h4">The overall score is shown only when</h3>
        <ul className="mhx-list">
          {elig.gates.map((t) => <li key={t}>{t}</li>)}
          {elig.fixed.map((t) => <li key={t}>{t}</li>)}
        </ul>
        <p className="zd-step-text">Otherwise dashboards show “not enough evidence” with the unmet reason. {AREA_RULE}</p>
        <h3 className="zd-h4">Areas</h3>
        <Table id="areas" caption="Readiness areas and what each one measures" cols={['Area', 'Measures']}>
          <tbody>{areas().map((a) => <tr key={a.key}><th scope="row" className="zd-strong">{a.name}</th><td>{a.text}</td></tr>)}</tbody>
        </Table>
        <p className="zd-step-text">{hndlText(applied.state === 'ok' ? applied.horizon : 'the configured')}</p>
        <p className="mhx-links">
          <button type="button" className="zd-link-btn" onClick={go('ov_quantum_readiness', 'ov-qreadiness')}>See the current scores and reasons (Quantum Readiness Dashboard) →</button>
          <button type="button" className="zd-link-btn" onClick={go('admin_methodology', 'admin-method')}>Versions and gates (Assessment Methodology) →</button>
        </p>
      </Section>

      <Section id="rules" title={sectionTitle('rules')}>
        <h3 className="zd-h4">Scanner rules</h3>
        <p className="zd-step-text">Jump to a group:</p>
        <ul className="mhx-index" aria-label="Scanner rule groups">
          {groups.map((g) => <li key={g.id}><a href={sectionHref(`rules-${g.id}`)} onClick={onLink(`rules-${g.id}`)}>{g.label} <span className="mhx-count">({g.rules.length})</span></a></li>)}
        </ul>
        <Table id="rules" caption="Scanner rules by group: when each is raised, its channel and likelihood" cols={['Rule', 'Raised when', 'Channel', 'Likelihood']}>
          {groups.map((g) => (
            <tbody key={g.id}>
              <tr className="mhx-group"><th scope="rowgroup" colSpan={4} id={`mhx-g-${g.id}`} tabIndex={-1}>{g.label}</th></tr>
              {g.rules.map(([rid, when, ch, l]) => <tr key={rid}><th scope="row"><code>{rid}</code></th><td>{when}</td><td>{ch}</td><td>{l}</td></tr>)}
            </tbody>
          ))}
        </Table>
        <p className="zd-panel-hint">{TLS_ONLY_NOTE}</p>

        <h3 className="zd-h4">Server ruleset{server.state === 'ok' ? ` ${server.version}` : ''}</h3>
        {server.state === 'ok' ? (
          <Table id="server-rules" caption="Server ruleset: fixed severity, area and published sources of each rule" cols={['Rule', 'Raised when', 'Area', 'Severity', 'Sources']}>
            <tbody>{server.rows.map((r) => <tr key={r.id}><th scope="row"><code>{r.id}</code></th><td>{r.title}</td><td>{axisLabel(r.axis)}</td><td>{r.severity}</td><td>{r.sources.join('; ') || 'None listed'}</td></tr>)}</tbody>
          </Table>
        ) : (
          <div>
            <p className={server.state === 'loading' ? 'cbx-hint' : 'rrx-error'} role={server.state === 'loading' ? 'status' : 'alert'}>{server.text}</p>
            {server.state === 'error' && <button type="button" className="esx-btn-ghost" onClick={rules.reload}>Try again</button>}
          </div>
        )}
        <button type="button" className="zd-link-btn" onClick={go('admin_policies', 'admin-policies')}>Rationale and fix for each server rule (Cryptographic Policies) →</button>
      </Section>

      <Section id="glossary" title={sectionTitle('glossary')}>
        <dl className="mhx-glossary">
          {GLOSSARY.map(([t, d]) => <div key={t}><dt>{t}</dt><dd>{d}</dd></div>)}
        </dl>
      </Section>

      <Section id="references" title={sectionTitle('references')}>
        <Table id="refs" caption="Standards the methodology refers to" cols={['Standard', 'Used for']}>
          <tbody>{REFERENCES.map(([k, v]) => <tr key={k}><th scope="row" className="zd-strong">{k}</th><td>{v}</td></tr>)}</tbody>
        </Table>
        <p className="zd-panel-hint">Each server rule lists its own sources in the Rule index.</p>
      </Section>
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
