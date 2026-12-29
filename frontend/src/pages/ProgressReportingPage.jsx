import React, { useEffect, useMemo, useState } from 'react';
import { apiDownload } from '../api.js';
import EnterpriseDataTable from '../components/EnterpriseDataTable.jsx';
import { formatEvidenceUtc } from '../utils/uiHelpers.js';
import { scanStatusLabel } from '../utils/scanStatus.js';
import {
  BUNDLE_EXPORT_COLUMNS, EXPORTS, STAGE_STATUS, bundleRows, closureOf, hostCounts, scanCounts, stageFacts, summaryText,
} from '../utils/reportingView.js';
import MoreInfo from '../components/MoreInfo.jsx';

// PAGE-025 Progress & Reporting. No composite score: each stage lists counts from the loaded data
// with the rule that produced them. Exports say what they contain, their format, and when the
// content is made. Every download is a GET; nothing on this page changes data or starts a scan.

const fmt = (v) => formatEvidenceUtc(v) || '—';
const isoNow = () => new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');

function Pill({ tone, children }) {
  return <span className={`vpx-status vpx-status-${tone}`}>{children}</span>;
}

export default function ProgressReportingPage({
  assets = [], assetsLoad = 'ok', savedScopes = [], scopesLoad = 'ok', scans = [], scansLoad = 'ok', risks = [], risksLoad = 'ok',
  workers = [], setMessage, inspectScan, navigate,
}) {
  const [dl, setDl] = useState({}); // id -> { busy, at, error }
  const [loadedAt, setLoadedAt] = useState(null);
  const loads = [assetsLoad, scopesLoad, scansLoad, risksLoad];
  const loading = loads.includes('loading');
  const failed = [['assets', assetsLoad], ['saved scopes', scopesLoad], ['scans', scansLoad], ['risk findings', risksLoad]].filter(([, s]) => s === 'error').map(([n]) => n);

  useEffect(() => { if (!loading) setLoadedAt(isoNow()); }, [loading, assets, savedScopes, scans, risks]);

  const facts = useMemo(() => stageFacts({ assets, scans, scopes: savedScopes, risks, workers }), [assets, scans, savedScopes, risks, workers]);
  const closure = useMemo(() => closureOf(risks), [risks]);
  const hosts = useMemo(() => hostCounts(assets), [assets]);
  const sc = useMemo(() => scanCounts(scans), [scans]);
  const bundles = useMemo(() => bundleRows(scans), [scans]);
  const ctx = { withResult: hosts.withResult, assets: hosts.assets, risks: closure.total };

  const run = async (id, fn) => {
    if (dl[id]?.busy) return;
    setDl((d) => ({ ...d, [id]: { busy: true } }));
    try {
      await fn();
      setDl((d) => ({ ...d, [id]: { at: isoNow() } }));
    } catch (err) {
      setDl((d) => ({ ...d, [id]: { error: err.message || 'Download failed.' } }));
      setMessage?.({ type: 'error', text: err.message || 'Download failed.' });
    }
  };
  const downloadSummary = () => {
    const now = isoNow();
    const blob = new Blob([summaryText(facts, closure, { generatedAt: now, loadedAt })], { type: 'text/plain;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `zeno-executive-report-${now.slice(0, 10)}.txt`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };
  const doExport = (e) => run(e.id, () => (e.path ? apiDownload(e.path, e.file) : Promise.resolve(downloadSummary())));

  const bundleColumns = [
    { key: 'id', label: 'Scan', sticky: true, render: (s) => <span className="vpx-cell"><code>{s.id}</code><small className="cbx-hint">{s.application}</small></span> },
    { key: 'run_key', label: 'Run', render: (s) => <span className="cbx-hint">{s.run_label}</span> },
    { key: 'target', label: 'Target', render: (s) => <strong>{s.target}</strong> },
    { key: 'status', label: 'Status', render: (s) => <Pill tone={s.status === 'Completed' ? 'pass' : 'part'}>{scanStatusLabel(s.status)}</Pill> },
    { key: 'worker_id', label: 'Collector', defaultHidden: true, render: (s) => s.worker_id || <span className="cbx-hint">Not recorded</span> },
    { key: 'finished_at', label: 'Completed', sortValue: (s) => s.finished_at || '', render: (s) => fmt(s.finished_at) },
    { key: 'duration_seconds', label: 'Duration', sortValue: (s) => Number(s.duration_seconds) || 0, render: (s) => (s.duration_seconds != null ? `${s.duration_seconds} s` : <span className="cbx-hint">—</span>) },
    { key: 'exports', label: 'Exports', sortable: false, render: (s) => {
      const st = dl[`scan-${s.id}`] || {};
      return (
        <span className="prx-acts">
          <button type="button" className="esx-btn-ghost rrx-act" disabled={st.busy} aria-label={`Download CycloneDX 1.7 CBOM of scan ${s.id}`}
            onClick={() => run(`scan-${s.id}`, () => apiDownload(`/api/scans/${s.id}/cbom?version=1.7&download=1`, `cbom-${s.id}-1.7.json`))}>
            {st.busy ? 'Downloading…' : 'CBOM 1.7 (JSON)'}
          </button>
          {inspectScan && <button type="button" className="esx-btn-ghost rrx-act" onClick={() => inspectScan(s.id)} aria-label={`Open scan ${s.id}`}>Open scan</button>}
          {st.error && <small className="rrx-error" role="alert">{st.error}</small>}
          {st.at && <small className="cbx-hint" role="status">Downloaded {fmt(st.at)}</small>}
        </span>
      );
    } },
  ];

  return (
    <div className="esx esx-define arx-page cbx-page ivx-page rgx-page rrx-page vpx-page prx-page">
      <section className="esx-card cbx-intro" aria-labelledby="prx-sum-title">
        <div className="esx-head"><h2 id="prx-sum-title">Program progress</h2>
          <span className="cbx-hint" role="status">{loading ? 'Loading data…' : `Data loaded ${fmt(loadedAt)}`}</span>
        </div>
        {failed.length > 0 && <p className="rrx-error vpx-pad" role="alert">Could not load {failed.join(', ')}. Figures that depend on them are not shown.</p>}
        {loading ? <p className="cbx-hint" role="status">Loading assets, scans, scopes and risk findings…</p> : (
          <dl className="cbx-stats">
            <div><dt>Risks resolved</dt><dd>{risksLoad === 'error' ? '—' : closure.total ? `${closure.treatedPct}%` : '—'}</dd><small>{risksLoad === 'error' ? 'not loaded' : closure.treatedText}</small></div>
            <div><dt>Verified by a later scan</dt><dd>{risksLoad === 'error' ? '—' : closure.total ? `${closure.verifiedPct}%` : '—'}</dd><small>{risksLoad === 'error' ? 'not loaded' : closure.verifiedText}</small></div>
            <div><dt>Completed scans</dt><dd>{scansLoad === 'error' ? '—' : sc.COMPLETED}</dd><small>{scansLoad === 'error' ? 'not loaded' : `in ${sc.runsWithCompleted} run${sc.runsWithCompleted === 1 ? '' : 's'} · ${sc.scans} scans in all`}</small></div>
            <div><dt>Hosts in scan results</dt><dd>{assetsLoad === 'error' ? '—' : hosts.hosts}</dd><small>{assetsLoad === 'error' ? 'not loaded' : `${hosts.never} asset${hosts.never === 1 ? '' : 's'} never scanned`}</small></div>
          </dl>
        )}
        <MoreInfo id="progress-summary">
          <p className="cbx-lead">
            Scope: every saved scope, asset, scan and risk finding in this Zeno instance, with no filter. Zeno does not calculate an overall progress score; each stage below lists what the data shows and how it is counted.
          </p>
          <p className="cbx-hint">
            <strong>Resolved</strong> is the state a person set in the risk register; <strong>verified</strong> means the latest scan of that asset no longer finds the risk. Only the stored state "Resolved" counts; other stored values are listed as "other".
            {' '}A <strong>scan</strong> is one target; a <strong>run</strong> is one start and can hold several scans, as on Scan History.
          </p>
        </MoreInfo>
      </section>

      <section className="esx-card cbx-card ivx-card" aria-labelledby="prx-st-title">
        <div className="esx-head"><h2 id="prx-st-title">Lifecycle stages</h2><span className="cbx-hint">Counts, not scores</span></div>
        {loading ? <p className="cbx-hint vpx-pad" role="status">Loading…</p> : (
          <ol className="prx-stages">
            {facts.map((s) => (
              <li key={s.id} className="prx-stage">
                <div className="prx-stage-head">
                  <span className="cbx-hint">{s.code}</span>
                  <h3>{s.label}</h3>
                  <Pill tone={STAGE_STATUS[s.status].tone}>{STAGE_STATUS[s.status].label}</Pill>
                </div>
                <ul>{s.facts.map((f) => <li key={f}>{f}</li>)}</ul>
                {navigate && <button type="button" className="rrx-link" onClick={() => navigate(s.tab)}>Open {s.link}</button>}
              </li>
            ))}
          </ol>
        )}
        {!loading && (
          <MoreInfo id="progress-stage-rules" summary="How each stage is counted">
            <ul className="prx-rules">{facts.map((s) => <li key={s.id}><strong>{s.label}:</strong> {s.rule}</li>)}</ul>
          </MoreInfo>
        )}
      </section>

      <section className="esx-card cbx-card ivx-card" aria-labelledby="prx-ex-title">
        <div className="esx-head"><h2 id="prx-ex-title">Report exports</h2><span className="cbx-hint">{EXPORTS.length} files · downloads only read data</span></div>
        <ul className="prx-exports">
          {/* The executive progress summary, this screen's main deliverable, comes first. */}
          {[...EXPORTS].sort((a, b) => (b.id === 'summary') - (a.id === 'summary')).map((e) => {
            const st = dl[e.id] || {};
            return (
              <li key={e.id} className="prx-export" aria-labelledby={`prx-ex-${e.id}`}>
                <h3 id={`prx-ex-${e.id}`}>{e.title}</h3>
                <dl className="rrx-dlg-dl">
                  <div><dt>Format</dt><dd>{e.format}</dd></div>
                  <div><dt>Contains</dt><dd>{loading ? 'Loading…' : e.selection(ctx)}</dd></div>
                </dl>
                <MoreInfo id={`export-${e.id}`} summary="File details" className="prx-export-more">
                  <dl className="rrx-dlg-dl">
                    <div><dt>Generated</dt><dd>{e.made}</dd></div>
                    <div><dt>File name</dt><dd><code>{e.file}</code></dd></div>
                  </dl>
                </MoreInfo>
                <div className="prx-export-foot">
                  <button type="button" className={e.id === 'summary' ? 'esx-btn-primary' : 'ent-btn-secondary'} disabled={st.busy || (e.id === 'summary' && loading)} onClick={() => doExport(e)} aria-label={`Download ${e.title}, ${e.format}`} aria-describedby={`prx-ex-st-${e.id}`}>
                    {st.busy ? 'Downloading…' : `Download ${e.format.split(' · ').pop()}`}
                  </button>
                  <span id={`prx-ex-st-${e.id}`} role="status" className="cbx-hint">
                    {st.at ? `Downloaded ${fmt(st.at)}` : ''}
                  </span>
                  {st.error && <span className="rrx-error" role="alert">{st.error}</span>}
                </div>
              </li>
            );
          })}
        </ul>
      </section>

      <section className="esx-card cbx-card ivx-card" aria-labelledby="prx-bu-title">
        <div className="esx-head"><h2 id="prx-bu-title">Completed scan bundles</h2>
          <span className="cbx-hint">{scansLoad === 'ok' ? `${bundles.length} completed of ${sc.scans} scans · failed, stopped and running scans are not listed` : ''}</span>
        </div>
        <EnterpriseDataTable
          tableId="reporting-bundles-v2"
          title="Completed scans"
          subtitle="CBOM as stored by the collector, or built from the result when none was stored."
          rows={bundles}
          columns={bundleColumns}
          exportColumns={BUNDLE_EXPORT_COLUMNS}
          loading={scansLoad === 'loading'}
          error={scansLoad === 'error' ? 'Scans could not be loaded.' : ''}
          emptyTitle="No completed scans yet"
          emptyDescription="A scan appears here once it completes. Start one from Run Scan."
          exportFilename="zeno-completed-scans.csv"
        />
      </section>
    </div>
  );
}
