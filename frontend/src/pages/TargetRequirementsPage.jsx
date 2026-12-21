import React, { useMemo, useState } from 'react';
import ScanPicker from '../components/ScanPicker.jsx';
import { groupByScanId, scanTarget, shortWhen } from '../utils/scanScope.js';
import { DOMAINS, REQUIREMENTS, evaluate, statusOf } from '../utils/targetRequirements.js';

const STATUS_TONE = { ok: 'hybrid', warn: 'conventional', bad: 'notls', na: 'unassessed' };

export default function TargetRequirementsPage({ enterpriseData, scans = [], inspectScan }) {
  const [scanFilter, setScanFilter] = useState('ALL');
  const [domainFilter, setDomainFilter] = useState('ALL');
  const [expandedId, setExpandedId] = useState(null);

  const scansById = useMemo(() => new Map(scans.map((s) => [s.id, s])), [scans]);
  const services = enterpriseData?.services || [];
  const certs = enterpriseData?.certificates?.items || [];
  const keyReuse = enterpriseData?.certificates?.spki_key_reuse || [];

  const perScan = useMemo(() => {
    const by = new Map();
    for (const s of services) {
      if (!(s.port > 0)) continue;
      const id = s.scan_id || 'NONE';
      if (!by.has(id)) by.set(id, []);
      by.get(id).push(s);
    }
    return groupByScanId([...by.keys()].map((id) => ({ scanId: id })), scansById).map((g) => {
      const res = evaluate(by.get(g.id), certs, keyReuse);
      return { ...g, count: res.endpoints, res };
    });
  }, [services, certs, keyReuse, scansById]);

  const selected = scanFilter === 'ALL' ? null : perScan.find((g) => g.id === scanFilter) || null;
  const all = useMemo(() => evaluate(services, certs, keyReuse), [services, certs, keyReuse]);
  const res = selected ? selected.res : all;

  const reqs = REQUIREMENTS.map((r) => ({ ...r, status: statusOf(res, r.id), impacted: res.fails[r.id], checked: res.checked[r.id] }));
  const met = reqs.filter((r) => r.status[0] === 'ok').length;
  const gaps = reqs.filter((r) => r.status[0] === 'bad' || r.status[0] === 'warn').length;
  const applicable = reqs.filter((r) => r.status[0] !== 'na').length;
  const filtered = domainFilter === 'ALL' ? reqs : reqs.filter((r) => r.domain === domainFilter);

  const pickScan = (id) => {
    setScanFilter(id);
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  const exportCsv = () => {
    const header = ['Scan', 'Domain', 'Requirement', 'Target', 'Standard', 'Priority', 'Status', 'Endpoints failing', 'Endpoints checked', 'Failing endpoints'];
    const lines = [
      header.join(','),
      ...filtered.map((r) =>
        [selected ? selected.id : 'All scans', r.domain, r.title, r.target, r.standard, r.priority, r.status[1], r.impacted.length, r.checked, r.impacted.join(' ')]
          .map((v) => `"${String(v).replace(/"/g, '""')}"`)
          .join(',')
      ),
    ];
    const blob = new Blob([lines.join('\n')], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'zeno-target-requirements.csv';
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  const ScanLink = ({ g }) =>
    g.scan ? (
      <button type="button" className="cbom-scan-link" onClick={() => inspectScan?.(g.id)}>{g.id}</button>
    ) : (
      <span className="cbom-scan-id-gone" title="This scan was deleted">{g.id}</span>
    );

  return (
    <div className="eng-shell">
      <section className="eng-hero">
        <div className="eng-hero-grid" aria-hidden="true" />
        <div className="eng-hero-top">
          <div className="eng-hero-copy">
            <span className="eng-kicker">
              <span className="eng-kicker-dot" />
              04 DESIGN · TARGET REQUIREMENTS
            </span>
            <h2>Target Cryptographic Requirements</h2>
          </div>
          <div className="diw-hero-actions">
            <div className="diw-hero-meta">
              <span className="diw-hero-pill diw-hero-pill-live">{met} Met</span>
              {gaps > 0 && <span className="diw-hero-pill cbom-pill-warn">{gaps} With Gaps</span>}
              <span className="diw-hero-pill">{res.endpoints} Endpoints Checked</span>
            </div>
            <div className="ov-hero-btns">
              <button type="button" className="diw-hero-cta" onClick={exportCsv}>Export CSV</button>
            </div>
          </div>
        </div>
      </section>

      <ScanPicker groups={perScan} value={scanFilter} onChange={setScanFilter} unit="endpoint" inspectScan={inspectScan} />

      <section className="ov-kpi-grid" style={{ gridTemplateColumns: 'repeat(4, minmax(0, 1fr))' }} aria-label="Requirement summary">
        <div className="ov-kpi-card cbom-kpi-emerald">
          <div className="ov-kpi-top"><span className="ov-kpi-label">Requirements Met</span><span className="ov-kpi-tag">Pass</span></div>
          <strong className="ov-kpi-val">{met} <small className="qr-kpi-of">/ {applicable}</small></strong>
          <small className="ov-kpi-sub">{REQUIREMENTS.length - applicable ? `${REQUIREMENTS.length - applicable} not applicable` : 'Met by every checked endpoint'}</small>
        </div>
        <div className="ov-kpi-card ov-kpi-critical">
          <div className="ov-kpi-top"><span className="ov-kpi-label">Requirements With Gaps</span><span className="ov-kpi-tag">Action</span></div>
          <strong className="ov-kpi-val">{gaps}</strong>
          <small className="ov-kpi-sub">{reqs.filter((r) => r.status[0] === 'bad' && r.priority === 'Critical').length} of them critical</small>
        </div>
        <div className="ov-kpi-card ov-kpi-high">
          <div className="ov-kpi-top"><span className="ov-kpi-label">Endpoints With Gaps</span><span className="ov-kpi-tag">Fix</span></div>
          <strong className="ov-kpi-val">{res.gapEndpoints} <small className="qr-kpi-of">/ {res.endpoints}</small></strong>
          <small className="ov-kpi-sub">Fail at least one requirement</small>
        </div>
        <div className="ov-kpi-card ov-kpi-quantum">
          <div className="ov-kpi-top"><span className="ov-kpi-label">Post-Quantum Ready</span><span className="ov-kpi-tag">FIPS 203</span></div>
          <strong className="ov-kpi-val">{res.encrypted - res.fails.pqc.length} <small className="qr-kpi-of">/ {res.encrypted}</small></strong>
          <small className="ov-kpi-sub">Encrypted endpoints with hybrid ML-KEM</small>
        </div>
      </section>

      <section className="cbom-filter-panel">
        <div className="cbom-cat-tabs" role="tablist" aria-label="Filter requirements by domain">
          {['ALL', ...DOMAINS].map((dom) => (
            <button
              key={dom}
              type="button"
              role="tab"
              aria-selected={domainFilter === dom}
              className={`cbom-cat-tab ${domainFilter === dom ? 'active' : ''}`}
              onClick={() => setDomainFilter(dom)}
            >
              <span>{dom === 'ALL' ? 'All Domains' : dom}</span>
            </button>
          ))}
        </div>
      </section>

      <section className="eng-panel">
        <div className="eng-panel-head">
          <span className="eng-badge-num">01</span>
          <div className="ov-panel-title-wrap">
            <h3>Requirements{selected ? ` · ${selected.id}` : ''}</h3>
            <p>Click a requirement to see the endpoints that fail it and what to change.</p>
          </div>
          <span className="eng-count-pill">{filtered.length} requirements</span>
        </div>

        <div className="table cbom-table-wrap">
          <table>
            <thead>
              <tr>
                <th>Requirement</th>
                <th>Domain</th>
                <th>Priority</th>
                <th>Status</th>
                <th>Endpoints failing</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((req) => {
                const isOpen = expandedId === req.id;
                return (
                  <React.Fragment key={req.id}>
                    <tr className={`cbom-row ${isOpen ? 'is-open' : ''}`} onClick={() => setExpandedId(isOpen ? null : req.id)}>
                      <td>
                        <div className="cbom-asset-cell" style={{ whiteSpace: 'normal', maxWidth: 460 }}>
                          <strong className="ov-cell-strong">{req.title}</strong>
                          <small className="cbom-algo-sub">{req.target} · {req.standard}</small>
                        </div>
                      </td>
                      <td><span className="cbom-app-tag">{req.domain}</span></td>
                      <td><span className={`badge ${req.priority.toLowerCase()}`}>{req.priority}</span></td>
                      <td><span className={`cbom-assess-pill tone-${STATUS_TONE[req.status[0]]}`}>{req.status[1]}</span></td>
                      <td>
                        {!req.checked ? (
                          <span className="muted">—</span>
                        ) : req.impacted.length === 0 ? (
                          <span className="cbom-clean-tag">0 of {req.checked}</span>
                        ) : (
                          <span className="cbom-weak-badge">{req.impacted.length} of {req.checked} ▾</span>
                        )}
                      </td>
                    </tr>

                    {isOpen && (
                      <tr className="cbom-detail-tr">
                        <td colSpan={5}>
                          <div className="cbom-detail-box">
                            <div className="cbom-detail-grid">
                              <div className="cbom-detail-card">
                                <h4>What to change</h4>
                                <p className="cov-info-body">{req.action}</p>
                              </div>
                              <div className="cbom-detail-card">
                                <h4>Failing endpoints ({req.impacted.length})</h4>
                                {req.impacted.length === 0 ? (
                                  <span className="cbom-clean-tag">{req.checked ? 'All checked endpoints meet this requirement.' : 'Nothing to check in this scope.'}</span>
                                ) : (
                                  <div className="cbom-ports-row">
                                    {req.impacted.map((ep) => <code key={ep} className="hist-id-chip">{ep}</code>)}
                                  </div>
                                )}
                              </div>
                            </div>
                          </div>
                        </td>
                      </tr>
                    )}
                  </React.Fragment>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>

      <section className="eng-panel">
        <div className="eng-panel-head">
          <span className="eng-badge-num">02</span>
          <div className="ov-panel-title-wrap">
            <h3>Results by scan</h3>
            <p>Endpoints failing each requirement in every scan. ✓ means every checked endpoint meets it; — means nothing to check.</p>
          </div>
          <span className="eng-count-pill">{perScan.length} scans</span>
        </div>
        <div className="table cbom-table-wrap">
          <table className="tr-matrix">
            <thead>
              <tr>
                <th>Scan</th>
                {REQUIREMENTS.map((r) => <th key={r.id} title={r.title}>{r.title}</th>)}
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
                        <small>{g.scan ? `${scanTarget(g.scan)} · ${shortWhen(g.scan.completed_at || g.scan.created_at)}` : 'Deleted; results kept'}</small>
                      </div>
                    </td>
                    {REQUIREMENTS.map((r) => {
                      const [tone] = statusOf(g.res, r.id);
                      const n = g.res.fails[r.id].length;
                      return (
                        <td key={r.id} className={`tr-cell tr-${tone}`} title={`${r.title}: ${tone === 'na' ? 'nothing to check' : `${n} of ${g.res.checked[r.id]} failing`}`}>
                          {tone === 'na' ? '—' : tone === 'ok' ? '✓' : n}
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
