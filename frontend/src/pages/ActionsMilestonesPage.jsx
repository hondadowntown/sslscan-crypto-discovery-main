import React, { useMemo, useState } from 'react';
import { sevBadge } from '../utils/uiHelpers.js';
import TablePagination, { usePagination } from '../components/TablePagination.jsx';
import ScanPicker from '../components/ScanPicker.jsx';
import { groupByScanId, scanTarget, shortWhen } from '../utils/scanScope.js';
import { evaluate } from '../utils/targetRequirements.js';
import { WAVES, plan } from '../utils/migrationWaves.js';
import { STATE_LABEL, buildRiskRows } from '../utils/riskRows.js';

/*
 * Actions are the Risk Register rows (one per asset and issue) with their treatment state.
 * Milestones are the Migration Roadmap waves; their completion comes from the scan results, so a
 * milestone only completes when a scan shows the endpoints passing.
 */
const WAVE_OF_ISSUE = { cipher: 'w1', 'cert-expired': 'w1', 'cert-rsa': 'w1', 'cert-self': 'w1', proto: 'w2', tls13: 'w3', kex: 'w3' };
const waveOf = (r) => WAVE_OF_ISSUE[r.issue] || (r.type === 'Quantum' ? 'w3' : r.type === 'Certificate' ? 'w1' : 'w2');
const WAVE_NUM = Object.fromEntries(WAVES.map((w) => [w.id, w.num]));
const KPI_TONE = { critical: 'ov-kpi-critical', high: 'ov-kpi-high', quantum: 'ov-kpi-quantum', blue: 'ov-kpi-blue' };

/** Milestone progress: share of endpoint checks in the wave that pass. */
function milestones(p, actions) {
  return p.waves.map((w) => {
    const checked = w.tasks.reduce((n, t) => n + t.checked, 0);
    const failing = w.tasks.reduce((n, t) => n + t.endpoints.length, 0);
    const pct = checked ? Math.round(((checked - failing) / checked) * 100) : null;
    const acts = actions.filter((a) => a.wave === w.id);
    return {
      ...w,
      pct,
      done: checked > 0 && failing === 0,
      open: acts.filter((a) => a.stateClass === 'open').length,
      progress: acts.filter((a) => a.stateClass === 'progress').length,
      resolved: acts.filter((a) => a.stateClass === 'resolved').length,
    };
  });
}

function counts(actions) {
  return {
    open: actions.filter((a) => a.stateClass === 'open').length,
    progress: actions.filter((a) => a.stateClass === 'progress').length,
    resolved: actions.filter((a) => a.stateClass === 'resolved').length,
    critical: actions.filter((a) => a.stateClass !== 'resolved' && a.sev.toLowerCase() === 'critical').length,
  };
}

export default function ActionsMilestonesPage({ enterpriseData, risks = [], assets = [], scans = [], updateTreatment, inspectScan, navigate }) {
  const [scanFilter, setScanFilter] = useState('ALL');
  const [stateFilter, setStateFilter] = useState('ALL');
  const [waveFilter, setWaveFilter] = useState('ALL');
  const [search, setSearch] = useState('');

  const scansById = useMemo(() => new Map(scans.map((s) => [s.id, s])), [scans]);
  const services = enterpriseData?.services || [];
  const certs = enterpriseData?.certificates?.items || [];
  const keyReuse = enterpriseData?.certificates?.spki_key_reuse || [];

  const actions = useMemo(
    () => buildRiskRows({ risks, enterpriseData, assets }).rows.map((r) => ({ ...r, wave: waveOf(r), scanKeys: r.scanIds.length ? r.scanIds : ['NONE'] })),
    [risks, enterpriseData, assets]
  );

  const perScan = useMemo(() => {
    const by = new Map();
    for (const s of services) {
      if (!(s.port > 0)) continue;
      const id = s.scan_id || 'NONE';
      if (!by.has(id)) by.set(id, []);
      by.get(id).push(s);
    }
    const ids = new Set([...by.keys(), ...actions.flatMap((a) => a.scanKeys)]);
    return groupByScanId([...ids].map((id) => ({ scanId: id })), scansById).map((g) => {
      const acts = actions.filter((a) => a.scanKeys.includes(g.id));
      const p = plan(evaluate(by.get(g.id) || [], certs, keyReuse));
      const ms = milestones(p, acts);
      const c = counts(acts);
      return { ...g, count: c.open + c.progress, acts, ms, c, endpoints: p.endpoints };
    });
  }, [services, actions, certs, keyReuse, scansById]);

  const allMs = useMemo(() => milestones(plan(evaluate(services, certs, keyReuse)), actions), [services, certs, keyReuse, actions]);
  const selected = scanFilter === 'ALL' ? null : perScan.find((g) => g.id === scanFilter) || null;
  const scoped = selected ? selected.acts : actions;
  const ms = selected ? selected.ms : allMs;
  const c = selected ? selected.c : counts(actions);
  const msDone = ms.filter((m) => m.done).length;

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return scoped.filter((a) => {
      if (stateFilter !== 'ALL' && a.stateClass !== stateFilter) return false;
      if (waveFilter !== 'ALL' && a.wave !== waveFilter) return false;
      if (q) {
        const hay = [a.asset_id, a.app, a.label, a.detail, a.where.join(' '), a.sev, a.rules.join(' ')].join(' ').toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [scoped, stateFilter, waveFilter, search]);
  const paged = usePagination(filtered, 10);

  const pickScan = (id) => {
    setScanFilter(id);
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  const exportCsv = () => {
    const header = ['Asset', 'Where', 'Issue', 'Detail', 'Milestone', 'Severity', 'State', 'Fix', 'Found by scan'];
    const rows = filtered.map((a) => [a.asset_id, a.where.join(' '), a.label, a.detail, WAVE_NUM[a.wave], a.sev, STATE_LABEL[a.stateClass], a.fix, a.scanIds.join(' ')]);
    const lines = [header, ...rows].map((r) => r.map((v) => `"${String(v ?? '').replace(/"/g, '""')}"`).join(','));
    const blob = new Blob([lines.join('\n')], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = 'zeno-actions-milestones.csv';
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  };

  const ScanLink = ({ g }) =>
    g.scan ? (
      <button type="button" className="cbom-scan-link" onClick={() => inspectScan?.(g.id)}>{g.id}</button>
    ) : (
      <span className="cbom-scan-id-gone" title={g.id === 'NONE' ? 'Not linked to a scan' : 'This scan was deleted'}>{g.id === 'NONE' ? 'No scan' : g.id}</span>
    );

  const total = c.open + c.progress + c.resolved;

  return (
    <div className="eng-shell">
      <section className="eng-hero">
        <div className="eng-hero-grid" aria-hidden="true" />
        <div className="eng-hero-top">
          <div className="eng-hero-copy">
            <span className="eng-kicker">
              <span className="eng-kicker-dot" />
              05 DRIVE · ACTIONS &amp; MILESTONES
            </span>
            <h2>Actions &amp; Milestones</h2>
          </div>
          <div className="diw-hero-actions">
            <div className="diw-hero-meta">
              <span className="diw-hero-pill cbom-pill-warn">{c.open} Open</span>
              <span className="diw-hero-pill">{c.progress} In Progress</span>
              <span className="diw-hero-pill diw-hero-pill-live">{c.resolved} Resolved</span>
            </div>
            <div className="ov-hero-btns">
              {navigate && (
                <button type="button" className="diw-hero-cta" onClick={() => navigate('start', 'disc-run')}>
                  Re-scan To Verify →
                </button>
              )}
              <button type="button" className="ov-hero-btn-ghost" onClick={exportCsv}>Export CSV</button>
            </div>
          </div>
        </div>
      </section>

      <ScanPicker groups={perScan} value={scanFilter} onChange={pickScan} unit="open action" inspectScan={inspectScan} />

      <section className="ov-kpi-grid" style={{ gridTemplateColumns: 'repeat(4, minmax(0, 1fr))' }} aria-label="Actions and milestones summary">
        <div className="ov-kpi-card ov-kpi-critical">
          <div className="ov-kpi-top"><span className="ov-kpi-label">Open Actions</span><span className="ov-kpi-tag">To start</span></div>
          <strong className="ov-kpi-val">{c.open}</strong>
          <small className="ov-kpi-sub">{c.critical} critical not yet resolved</small>
        </div>
        <div className="ov-kpi-card ov-kpi-high">
          <div className="ov-kpi-top"><span className="ov-kpi-label">In Progress</span><span className="ov-kpi-tag">Active</span></div>
          <strong className="ov-kpi-val">{c.progress}</strong>
          <small className="ov-kpi-sub">Being fixed now</small>
        </div>
        <div className="ov-kpi-card cbom-kpi-emerald">
          <div className="ov-kpi-top"><span className="ov-kpi-label">Resolved</span><span className="ov-kpi-tag">Closed</span></div>
          <strong className="ov-kpi-val">{c.resolved} <small className="qr-kpi-of">/ {total}</small></strong>
          <small className="ov-kpi-sub">Marked resolved; a re-scan confirms</small>
        </div>
        <div className="ov-kpi-card ov-kpi-blue">
          <div className="ov-kpi-top"><span className="ov-kpi-label">Milestones Done</span><span className="ov-kpi-tag">From scans</span></div>
          <strong className="ov-kpi-val">{msDone} <small className="qr-kpi-of">/ {ms.length}</small></strong>
          <small className="ov-kpi-sub">Waves with every endpoint passing</small>
        </div>
      </section>

      <section className="eng-panel">
        <div className="eng-panel-head">
          <span className="eng-badge-num">01</span>
          <div className="ov-panel-title-wrap">
            <h3>Milestones{selected ? ` · ${selected.id}` : ''}</h3>
            <p>Completion is the share of endpoint checks in each wave that pass in the scan results. Click a wave to list its actions.</p>
          </div>
          <span className="eng-count-pill">{msDone} of {ms.length} done</span>
        </div>

        <div className="road-waves-grid">
          {ms.map((m) => {
            const active = waveFilter === m.id;
            return (
              <article
                key={m.id}
                className={`road-wave-card tone-${m.tone} am-ms-card ${active ? 'am-ms-active' : ''}`}
                role="button"
                tabIndex={0}
                aria-pressed={active}
                onClick={() => setWaveFilter(active ? 'ALL' : m.id)}
                onKeyDown={(e) => (e.key === 'Enter' || e.key === ' ') && (e.preventDefault(), setWaveFilter(active ? 'ALL' : m.id))}
              >
                <div className="road-wave-top">
                  <span className="road-wave-badge">{m.num}</span>
                  <span className={`cbom-assess-pill tone-${m.pct === null ? 'unassessed' : m.done ? 'hybrid' : m.tone === 'critical' ? 'notls' : 'conventional'}`}>
                    {m.pct === null ? 'Nothing to check' : m.done ? 'Done' : `${m.horizon}`}
                  </span>
                </div>
                <h4>{m.title}</h4>
                <div className="inv-algo-top" style={{ marginTop: 2 }}>
                  <span className="road-hosts-lbl">Completion</span>
                  <span className="inv-algo-count"><strong>{m.pct === null ? '—' : `${m.pct}%`}</strong></span>
                </div>
                <div className="qr-res-track">
                  <div className={`qr-res-fill ${m.done ? 'qr-res-good' : m.pct >= 50 ? 'qr-res-warn' : 'qr-res-bad'}`} style={{ width: `${m.pct || 0}%` }} />
                </div>
                <div className="am-ms-foot">
                  <span>{m.endpoints} endpoint{m.endpoints === 1 ? '' : 's'} left</span>
                  <span className="am-ms-acts">
                    <b className="am-open">{m.open} open</b>
                    <b className="am-prog">{m.progress} in progress</b>
                    <b className="am-done">{m.resolved} resolved</b>
                  </span>
                </div>
              </article>
            );
          })}
        </div>
      </section>

      <section className="eng-panel">
        <div className="eng-panel-head">
          <span className="eng-badge-num">02</span>
          <div className="ov-panel-title-wrap">
            <h3>Actions{waveFilter !== 'ALL' ? ` · ${WAVE_NUM[waveFilter]}` : ''}</h3>
            <p>One action per asset and issue, the same rows as the Risk Register. Mark progress here; re-scan to confirm.</p>
          </div>
          <span className="eng-count-pill">{filtered.length} of {scoped.length}</span>
        </div>

        <div className="cov-filter-row">
          <div className="cbom-cat-tabs">
            {[
              { id: 'ALL', label: `All (${scoped.length})` },
              { id: 'open', label: `Open (${c.open})` },
              { id: 'progress', label: `In Progress (${c.progress})` },
              { id: 'resolved', label: `Resolved (${c.resolved})` },
            ].map((t) => (
              <button key={t.id} type="button" className={`cbom-cat-tab ${stateFilter === t.id ? 'active' : ''}`} onClick={() => setStateFilter(t.id)}>
                {t.label}
              </button>
            ))}
            {waveFilter !== 'ALL' && (
              <button type="button" className="cbom-cat-tab active" onClick={() => setWaveFilter('ALL')}>{WAVE_NUM[waveFilter]} ✕</button>
            )}
          </div>
          <input
            type="search"
            className="diw-search cbom-search"
            placeholder="Search asset, issue, endpoint..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
        </div>

        {filtered.length === 0 ? (
          <div className="ov-empty-state">
            <strong>No actions match</strong>
            <p>Change the filters, or pick another scan.</p>
          </div>
        ) : (
          <>
            <div className="table cbom-table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Asset</th>
                    <th>Action</th>
                    <th>Milestone</th>
                    <th>Severity</th>
                    <th>State</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {paged.pageItems.map((a) => (
                    <tr key={a.id}>
                      <td>
                        <div className="cbom-asset-cell">
                          <strong className="ov-cell-strong">{a.asset_id}</strong>
                          {a.where.length > 0 && (
                            <small className="cbom-algo-sub">{a.where.slice(0, 2).join(', ')}{a.where.length > 2 ? ` +${a.where.length - 2}` : ''}</small>
                          )}
                        </div>
                      </td>
                      <td style={{ whiteSpace: 'normal', maxWidth: 420 }}>
                        <div className="cbom-asset-cell">
                          <strong className="ov-cell-strong">{a.label}{a.detail ? <span className="ov-cell-muted"> · {a.detail}</span> : null}</strong>
                          <small className="cbom-algo-sub">{a.fix}</small>
                        </div>
                      </td>
                      <td><code className="hist-id-chip">{WAVE_NUM[a.wave]}</code></td>
                      <td><span className={sevBadge(a.sev)}>{a.sev}</span></td>
                      <td><span className={`rr-state-pill state-${a.stateClass}`}>{STATE_LABEL[a.stateClass]}</span></td>
                      <td>
                        <div className="cbom-actions">
                          {a.stateClass === 'open' && (
                            <button type="button" className="cbom-act-btn" onClick={() => updateTreatment(a.ids, 'In Progress')}>Start</button>
                          )}
                          {a.stateClass !== 'resolved' ? (
                            <button type="button" className="cbom-act-btn primary" onClick={() => updateTreatment(a.ids, 'Resolved')}>Resolve</button>
                          ) : (
                            <button type="button" className="cbom-act-btn" onClick={() => updateTreatment(a.ids, 'Open')}>Reopen</button>
                          )}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <TablePagination
              page={paged.page}
              totalPages={paged.totalPages}
              total={paged.total}
              pageSize={paged.pageSize}
              onPageChange={paged.setPage}
              onPageSizeChange={paged.setPageSize}
            />
          </>
        )}
      </section>

      <section className="eng-panel">
        <div className="eng-panel-head">
          <span className="eng-badge-num">03</span>
          <div className="ov-panel-title-wrap">
            <h3>Results by scan</h3>
            <p>Actions and milestone completion for each scan.</p>
          </div>
          <span className="eng-count-pill">{perScan.length} scans</span>
        </div>
        <div className="table cbom-table-wrap">
          <table className="tr-matrix">
            <thead>
              <tr>
                <th>Scan</th>
                <th>Open</th>
                <th>In progress</th>
                <th>Resolved</th>
                {WAVES.map((w) => <th key={w.id} title={w.title}>{w.num}<br />{w.title}</th>)}
                <th />
              </tr>
            </thead>
            <tbody>
              {perScan.map((g) => {
                const active = g.id === scanFilter;
                return (
                  <tr key={g.id} className={active ? 'qr-res-active' : undefined}>
                    <td>
                      <div className="cbom-scan-cell">
                        <ScanLink g={g} />
                        <small>{g.scan ? `${scanTarget(g.scan)} · ${shortWhen(g.scan.completed_at || g.scan.created_at)}` : g.id === 'NONE' ? 'Findings not linked to a scan' : 'Deleted; results kept'}</small>
                      </div>
                    </td>
                    <td className={`tr-cell ${g.c.open ? 'tr-bad' : 'tr-ok'}`}>{g.c.open}</td>
                    <td className="tr-cell tr-na">{g.c.progress}</td>
                    <td className="tr-cell tr-na">{g.c.resolved}</td>
                    {g.ms.map((m) => {
                      const tone = m.pct === null ? 'na' : m.done ? 'ok' : m.pct >= 50 ? 'warn' : 'bad';
                      return (
                        <td key={m.id} className={`tr-cell tr-${tone}`} title={`${m.title}: ${m.pct === null ? 'nothing to check' : `${m.pct}% complete, ${m.endpoints} endpoints left`}`}>
                          {m.pct === null ? '—' : m.done ? '✓' : `${m.pct}%`}
                        </td>
                      );
                    })}
                    <td>
                      <button type="button" className="cbom-act-btn" onClick={() => pickScan(active ? 'ALL' : g.id)}>
                        {active ? 'Show all' : 'Show'}
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
