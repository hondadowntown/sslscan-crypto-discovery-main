import React, { useEffect, useMemo, useRef, useState } from 'react';
import { apiFetch } from '../api.js';
import { handOff, takeFocus } from '../utils/focusHandoff.js';
import { hostCompatibility } from '../utils/handover.js';
import MoreInfo from '../components/MoreInfo.jsx';
import useTraceSources from '../components/useTraceSources.js';
import { ImpactBadge, ImpactPanel, ImpactSummary } from '../components/ChangeImpact.jsx';
import { impactCounts, impactFromSources, impactOf } from '../utils/changeImpact.js';
import ScenarioDialog from '../components/ScenarioDialog.jsx';
import { buildHosts } from '../utils/hostCoverageView.js';
import { riskRows } from '../utils/riskRegisterView.js';
import {
  CRITERION_CLASSES, OUTCOMES, OUTCOME_ORDER, assess, assessmentSummary, criteriaFrom, outsideCatalogue,
} from '../utils/compatibilityView.js';

// PAGE: Compatibility Assessment (prompt 13, 03 Diagnose). Criteria: the server's versioned rule
// catalogue (GET /api/enterprise/rules). Evidence: the analysed scan results (enterprise dashboard)
// and the findings (GET /api/risk/register). Every outcome is computed here from those, read-only.
// A failed criterion can be developed into a risk scenario: that is a person's choice, saved through
// the same dialog as the Quantum Risk Register (POST /api/risk/scenarios, write:assessments, audited).

const SHOW = 12;

function OutcomeBadge({ k, n }) {
  return <span className={`cpx-out cpx-out-${k}`}>{OUTCOMES[k].label}{n !== undefined ? ` ${n}` : ''}</span>;
}

export default function CompatibilityPage({ enterpriseData, risks = [], assets = [], loading = false, loadError = false, onNavigate }) {
  const [cat, setCat] = useState({ data: null, error: '' });
  const [cls, setCls] = useState('ALL');
  const [outcome, setOutcome] = useState('ALL');
  const [focus] = useState(() => takeFocus('criterion')); // contextual navigation (prompt 18)
  const [q, setQ] = useState(focus || '');
  const [open, setOpen] = useState(() => new Set(focus ? [focus] : []));
  // Prompt 23: a host handed over from Coverage & Evidence (DISCOVER); every criterion shows only it.
  const [hostFocus, setHostFocus] = useState(() => takeFocus('compat-host') || '');
  const [dialog, setDialog] = useState(null); // { criterion, opener }
  const [status, setStatus] = useState('');
  const statusRef = useRef(null);

  useEffect(() => {
    let live = true;
    apiFetch('/api/enterprise/rules').then((d) => { if (live) setCat({ data: d, error: '' }); }).catch((e) => { if (live) setCat({ data: null, error: e.message || 'failed' }); });
    return () => { live = false; };
  }, []);

  const criteria = useMemo(() => criteriaFrom(cat.data), [cat.data]);
  const hosts = useMemo(() => buildHosts(enterpriseData), [enterpriseData]);
  const findings = useMemo(() => riskRows(risks), [risks]);
  const ctx = useMemo(() => {
    const assetHost = new Map((enterpriseData?.assets || []).map((a) => [a.id, String(a.host || '').trim()]));
    const certHosts = new Set();
    for (const c of enterpriseData?.certificates?.items || []) {
      if (c.chain_role && c.chain_role !== 'leaf') continue;
      for (const ep of c.associated_endpoints || []) certHosts.add(String(ep).replace(/:\d+$/, ''));
    }
    return { assetHost, certHosts };
  }, [enterpriseData]);
  const rows = useMemo(() => assess(criteria, hosts, findings, ctx), [criteria, hosts, findings, ctx]);
  const sum = useMemo(() => assessmentSummary(rows), [rows]);
  const outside = useMemo(() => outsideCatalogue(criteria, findings), [criteria, findings]);
  const hostRows = useMemo(() => (hostFocus ? hostCompatibility(rows, hostFocus) : []), [rows, hostFocus]);
  const hostIds = useMemo(() => new Set(hostRows.map((x) => x.id)), [hostRows]);
  // Prompt 24: a criterion needs review when a fix for it failed validation (same sources as DRIVE).
  const src = useTraceSources();
  const impact = useMemo(() => impactFromSources({ risks, assets, scenarios: src.scenarios, scenariosOk: src.scenariosOk, catalogue: src.catalogue }).index, [risks, assets, src]);
  const impCounts = useMemo(() => impactCounts(impact, ['criterion'], { criterion: rows.length }), [impact, rows.length]);
  const hostFailing = hostRows.flatMap((x) => (x.outcome === 'fail' ? x.findings : []));
  const impNav = (tab, menu) => { if (tab === 'compatibility') { const id = takeFocus('criterion'); if (id) openCrit(id); return; } onNavigate?.(tab, menu); };
  const openCrit = (id) => { setOpen((x) => new Set([...x, id])); setTimeout(() => document.querySelector(`[data-crit="${CSS.escape(id)}"]`)?.scrollIntoView({ block: 'start' }), 0); };
  const shown = rows.filter((r) => (!hostFocus || hostIds.has(r.id)) && (cls === 'ALL' || r.cls === cls) && (outcome === 'ALL' || r.outcome === outcome)
    && (!q.trim() || `${r.id} ${r.title} ${r.sources.join(' ')}`.toLowerCase().includes(q.trim().toLowerCase())));
  const ready = !loading && !loadError && cat.data;
  const failMsg = loadError ? 'The scan results or findings could not be loaded. Reload the page to try again.' : cat.error ? `The criteria catalogue could not be loaded (${cat.error}).` : '';
  const toggle = (id) => setOpen((s) => { const n = new Set(s); if (n.has(id)) n.delete(id); else n.add(id); return n; });
  const onSaved = (id) => {
    const c = dialog?.criterion;
    setDialog(null);
    setStatus(`Risk scenario ${id} created from ${c ? `criterion ${c.id}` : `the failures on ${dialog?.host}`}. Its findings keep their state and treatment.`);
    setTimeout(() => statusRef.current?.focus(), 0);
  };

  return (
    <div className="esx esx-define arx-page cbx-page rgx-page cpx-page">
      <section className="esx-card cbx-intro" aria-labelledby="cpx-sum-title">
        <div className="esx-head">
          <h2 id="cpx-sum-title">Compatibility assessment</h2>
          <span className="cbx-hint">{cat.data ? `Criteria: rule catalogue ${cat.data.ruleset_version || ''}, ${sum.classical} classical and ${sum.pqc} PQC; evidence: the latest analysed scan of ${hosts.length} hosts` : 'Evidence and findings measured against versioned classical and PQC criteria'}</span>
        </div>
        {!ready ? <p className="cbx-hint" role={failMsg ? 'alert' : 'status'}>{failMsg || 'Loading the criteria and evidence…'}</p> : (
          <dl className="cbx-stats cpx-stats">
            <div><dt>Criteria</dt><dd>{sum.criteria}</dd><small>{sum.classical} classical · {sum.pqc} PQC</small></div>
            {OUTCOME_ORDER.map((k) => (
              <div key={k} className={`cpx-stat-${k}`}><dt>{OUTCOMES[k].label}</dt><dd>{sum[k]}</dd><small>{k === 'fail' ? `${sum.candidates} ${sum.candidates === 1 ? 'is a candidate' : 'are candidates'} for a risk scenario` : OUTCOMES[k].meaning.split(':')[0].split('(')[0].trim()}</small></div>
            ))}
          </dl>
        )}
        <MoreInfo id="compatibility-method">
          <p className="cbx-lead">
            Each criterion is a rule of the server's versioned catalogue, with the sources it cites and the evidence it needs. Each host gets one outcome per criterion: <strong>Fail</strong> (the latest scan raised a finding), <strong>Pass</strong> (the evidence was read and no finding was raised; inferred, because the rules record failures only), <strong>Partial</strong> (no finding on the ports read, other ports could not be read), <strong>Unknown</strong> (the evidence is missing) or <strong>Not applicable</strong> (no service of that kind). A criterion fails when any host fails. A failed criterion is not a risk by itself: develop it into a risk scenario if it matters to the business.
          </p>
        </MoreInfo>
      </section>

      <p ref={statusRef} tabIndex={-1} className={status ? 'rrx-status cpx-status' : 'arx-sr'} role="status">
        {status}{status && onNavigate && <> <button type="button" className="rrx-link" onClick={() => onNavigate('register', 'diag-risk')}>Open the Quantum Risk Register</button></>}
      </p>
      <ImpactSummary counts={impCounts} kinds={['criterion']} ready={!loading && !loadError && Boolean(cat.data) && src.state !== 'loading'} id="cpx-imp-sum" />

      {ready && (<>
        {hostFocus && (
          <section className="esx-card cbx-card cpx-hostfocus" aria-labelledby="cpx-hf-title">
            <div className="esx-head"><h2 id="cpx-hf-title">Compatibility of {hostFocus}</h2><span className="cbx-hint">Handed over from Coverage &amp; Evidence. The criteria below show only this host.</span></div>
            {hostRows.length ? (
              <ul className="cpx-hf">
                {hostRows.map((x) => (
                  <li key={x.id}>
                    <OutcomeBadge k={x.outcome} /> <button type="button" className="rrx-link" onClick={() => openCrit(x.id)}>{x.title}</button> <code>{x.id}</code>
                    <small className="rgx-sub">{x.reason}</small>
                    {x.findings.length > 0 && onNavigate && <small className="rgx-sub">Findings: {x.findings.map((fid, k) => <React.Fragment key={fid}>{k ? ', ' : ''}<button type="button" className="rrx-link" onClick={() => { handOff('finding', fid); onNavigate('register'); }}>{fid}</button></React.Fragment>)}</small>}
                  </li>
                ))}
              </ul>
            ) : <p className="cbx-hint">No criterion applies to {hostFocus}, or it is not in the latest analysed scans.</p>}
            <p className="rsc-acts">
              {hostFailing.length > 0 && <button type="button" className="esx-btn-primary" aria-haspopup="dialog" onClick={(e) => setDialog({ host: hostFocus, ids: hostFailing, opener: e.currentTarget })}>Develop risk scenario from its {hostFailing.length} failing {hostFailing.length === 1 ? 'finding' : 'findings'}</button>}
              <button type="button" className="esx-btn-ghost" onClick={() => setHostFocus('')}>Show all hosts</button>
            </p>
          </section>
        )}
        <section className="esx-card cbx-card" aria-label="Criteria">
          <div className="alx-toolbar" role="search" aria-label="Filter criteria">
            <label className="ent-field ent-field-search"><span>Search criteria</span>
              <input type="search" className="ent-search-input" placeholder="Rule ID, title, source…" value={q} onChange={(e) => setQ(e.target.value)} />
            </label>
            <label className="ent-field"><span>Class</span>
              <select value={cls} onChange={(e) => setCls(e.target.value)}>
                <option value="ALL">All ({rows.length})</option>
                {Object.keys(CRITERION_CLASSES).map((k) => <option key={k} value={k}>{CRITERION_CLASSES[k]} ({rows.filter((r) => r.cls === k).length})</option>)}
              </select>
            </label>
            <label className="ent-field"><span>Outcome</span>
              <select value={outcome} onChange={(e) => setOutcome(e.target.value)}>
                <option value="ALL">Any ({rows.length})</option>
                {OUTCOME_ORDER.map((k) => <option key={k} value={k}>{OUTCOMES[k].label} ({sum[k]})</option>)}
              </select>
            </label>
            {(q || cls !== 'ALL' || outcome !== 'ALL') && <button type="button" className="esx-btn-ghost" onClick={() => { setQ(''); setCls('ALL'); setOutcome('ALL'); }}>Clear filters</button>}
            <p className="cbx-hint alx-showing" aria-live="polite">{shown.length} of {rows.length} criteria shown</p>
          </div>
          {shown.length === 0 ? <p className="cbx-hint cpx-empty">{rows.length ? 'No criterion matches these filters.' : 'The catalogue lists no criteria.'}</p> : (
            <ul className="cpx-list">
              {shown.map((c, i) => {
                const isOpen = open.has(c.id);
                const bodyId = `cpx-c-${i}`;
                return (
                  <li key={c.id} className={`cpx-crit cpx-crit-${c.outcome}`} data-crit={c.id}>
                    <div className="cpx-head">
                      <button type="button" className="cpx-toggle" aria-expanded={isOpen} aria-controls={bodyId} onClick={() => toggle(c.id)}>
                        <span className="cpx-caret" aria-hidden="true">{isOpen ? '▾' : '▸'}</span>
                        <OutcomeBadge k={c.outcome} />
                        <span className="cpx-title"><strong>{c.title}</strong><small><code>{c.id}</code> · version {c.version} · {CRITERION_CLASSES[c.cls]}</small></span>
                      </button>
                      <span className="cpx-counts" aria-label={`Hosts: ${OUTCOME_ORDER.map((k) => `${c.counts[k]} ${OUTCOMES[k].label}`).join(', ')}`}>
                        {OUTCOME_ORDER.filter((k) => c.counts[k]).map((k) => <OutcomeBadge key={k} k={k} n={c.counts[k]} />)}
                      </span>
                      {impactOf(impact, 'criterion', c.id).status !== 'current' && <ImpactBadge impact={impactOf(impact, 'criterion', c.id)} />}
                      {c.outcome === 'fail' && (
                        <button type="button" className="esx-btn-ghost cpx-dev" aria-haspopup="dialog" onClick={(e) => setDialog({ criterion: c, opener: e.currentTarget })}>
                          Develop risk scenario<span className="arx-sr"> from {c.id}</span>
                        </button>
                      )}
                    </div>
                    {isOpen && (
                      <div id={bodyId} className="cpx-body" role="region" aria-label={`${c.id}: sources, evidence and hosts`}>
                        {impactOf(impact, 'criterion', c.id).status !== 'current' && <ImpactPanel impact={impactOf(impact, 'criterion', c.id)} navigate={onNavigate ? impNav : null} id={`cpx-imp-${i}`} />}
                        <dl className="rgx-dl cpx-dl">
                          <div><dt>Sources</dt><dd>{c.sources.length ? <ul className="cpx-src">{c.sources.map((s) => <li key={s}>{s}</li>)}</ul> : 'None cited'}</dd></div>
                          <div><dt>Evidence needed</dt><dd>{c.evidence_required.map((e) => e.replace(/_/g, ' ')).join('; ') || 'Not stated'}</dd></div>
                          <div><dt>Why</dt><dd>{c.rationale || '—'}</dd></div>
                          <div><dt>Recommended change</dt><dd>{c.migration_direction || '—'}</dd></div>
                        </dl>
                        <HostTable c={c} only={hostFocus} />
                      </div>
                    )}
                  </li>
                );
              })}
            </ul>
          )}
        </section>
      </>)}

      {ready && outside.length > 0 && (
        <details className="esx-card cbx-card cpx-outside">
          <summary><span className="cpx-outside-t">Findings from rules outside this catalogue</span><span className="cbx-hint">{((n) => `${n} ${n === 1 ? 'finding' : 'findings'}`)(outside.reduce((n, g) => n + g.count, 0))} from {outside.length} {outside.length === 1 ? 'rule' : 'rules'} of another rule set; not assessed here, kept in the register</span></summary>
          <div className="cpx-outside-wrap" tabIndex={0} role="region" aria-label="Rules outside the catalogue">
            <table className="cpx-table">
              <thead><tr><th scope="col">Rule</th><th scope="col">Rule version</th><th scope="col">Findings</th><th scope="col">Assets</th></tr></thead>
              <tbody>{outside.map((g) => (
                <tr key={g.rule_id}><td><code>{g.rule_id}</code><small className="rgx-sub">{g.title}</small></td><td>{g.versions.join(', ') || 'Not recorded'}</td><td>{g.count}</td><td>{g.assets}</td></tr>
              ))}</tbody>
            </table>
          </div>
          {onNavigate && <p className="cpx-outside-go"><button type="button" className="rrx-link" onClick={() => onNavigate('register', 'diag-risk')}>Open them in the Quantum Risk Register</button></p>}
        </details>
      )}

      {dialog && (
        <ScenarioDialog
          findings={findings}
          preselected={dialog.criterion ? dialog.criterion.failing_ids : dialog.ids}
          draft={!dialog.criterion ? { title: `Cryptographic failures on ${dialog.host}`, description: `Developed from the compatibility of host ${dialog.host}: ${dialog.ids.length} failing ${dialog.ids.length === 1 ? 'finding' : 'findings'} of the latest analysed scan.` } : { title: `${dialog.criterion.title} (${dialog.criterion.failing_assets} ${dialog.criterion.failing_assets === 1 ? 'asset' : 'assets'})`, description: `Developed from criterion ${dialog.criterion.id} version ${dialog.criterion.version}. Sources: ${dialog.criterion.sources.join('; ') || 'none cited'}.` }}
          onCancel={() => { const o = dialog.opener; setDialog(null); setTimeout(() => o?.focus?.(), 0); }}
          onSaved={onSaved}
        />
      )}
    </div>
  );
}

// Per-host outcomes of one criterion, with the evidence behind each (findings, or the scan read).
function HostTable({ c, only = '' }) {
  const [n, setN] = useState(SHOW);
  const list = only ? c.hosts.filter((h) => h.ip === only) : c.hosts.filter((h) => h.outcome !== 'na' || c.hosts.length <= SHOW);
  const hiddenNa = only ? 0 : c.hosts.length - list.length;
  return (
    <div className="cpx-hosts">
      <div className="cpx-table-wrap" tabIndex={0} role="region" aria-label={`Hosts for ${c.id}`}>
        <table className="cpx-table">
          <thead><tr><th scope="col">Host</th><th scope="col">Outcome</th><th scope="col">Reason</th><th scope="col">Evidence</th></tr></thead>
          <tbody>
            {list.slice(0, n).map((h) => (
              <tr key={h.ip}>
                <td><strong>{h.ip}</strong><small className="rgx-sub">{h.application}</small></td>
                <td><OutcomeBadge k={h.outcome} /></td>
                <td>{h.reason}</td>
                <td>{h.related.length ? h.related.map((f) => <small key={f.id} className="rgx-sub">Related: <code>{f.rule_id}</code> <code>{f.id}</code> {f.component}</small>)
                  : h.findings.length ? h.findings.map((f) => <small key={f.id} className="rgx-sub"><code>{f.id}</code> {f.component}{f.rule_version ? ` · rule ${f.rule_version}` : ''}</small>)
                  : h.scan_id ? <small className="rgx-sub">Scan <code>{h.scan_id}</code> · {h.last_assessed}</small> : <small className="rgx-sub">{h.host_state}</small>}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <p className="cbx-hint cpx-more">
        {list.length > n && <button type="button" className="esx-btn-ghost" onClick={() => setN((x) => x + SHOW * 2)}>Show more hosts</button>}
        {' '}{Math.min(n, list.length)} of {list.length} hosts shown{hiddenNa ? `; ${hiddenNa} not applicable not listed` : ''}.
      </p>
    </div>
  );
}
