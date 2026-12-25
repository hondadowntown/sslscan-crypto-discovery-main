import React, { useCallback, useEffect, useRef, useState } from 'react';
import { apiFetch } from '../api.js';
import { formatEvidenceUtc } from '../utils/uiHelpers.js';
import ConfirmDialog from './ConfirmDialog.jsx';
import {
  EFFECT, GROUPS, RESULT_LEGEND, activationBody, changeCue, changeLines, conflictOf, frameworksOf, resultCell, summaryText,
} from '../utils/complianceView.js';

// PAGE-033 Compliance Frameworks. "Measuring" (on/off) is kept apart from each control's measured
// result. The only change is the existing activation POST, behind a confirmation, a fresh read and
// the server's permission check. Labels change only after the server answers.

const PATH = '/api/enterprise/compliance';
const toneClass = (t) => `cmx-res cmx-res-${t || 'none'}`;

function useGet(path) {
  const [s, setS] = useState({ data: null, loading: true, error: '' });
  const load = useCallback(async () => {
    setS((x) => ({ ...x, loading: true, error: '' }));
    try { setS({ data: await apiFetch(path), loading: false, error: '' }); }
    catch (err) { setS((x) => ({ data: x.data, loading: false, error: err.message })); }
  }, [path]);
  useEffect(() => { load(); }, [load]);
  return { ...s, reload: load };
}

function ControlDetails({ r, id }) {
  return (
    <div className="cmx-details" id={id}>
      <dl className="adx-kv plx-kv">
        <div><dt>Check type</dt><dd><code>{r.check_type || 'not recorded'}</code> · {r.domain}</dd></div>
        <div><dt>Observations checked</dt><dd>{r.observations === null ? 'Unknown: no server result' : r.observations}</dd></div>
        <div className="plx-kv-wide"><dt>Evidence the server reads</dt><dd>{r.evidence_expected}</dd></div>
        <div className="plx-kv-wide"><dt>Evidence used (server)</dt><dd>{r.server_evidence || 'Not recorded'}</dd></div>
        <div className="plx-kv-wide"><dt>Gaps</dt><dd>{r.gaps || 'Not recorded'}</dd></div>
        <div className="plx-kv-wide"><dt>Next action</dt><dd>{r.actions || 'Not recorded'}</dd></div>
        {r.failing_assets.length > 0 && <div className="plx-kv-wide"><dt>Failing assets ({r.failing_assets.length})</dt><dd>{r.failing_assets.join(', ')}</dd></div>}
        {r.scope_assets.length > 0 && <div className="plx-kv-wide"><dt>Assets in scope ({r.scope_assets.length})</dt><dd>A document check covers every asset; none of them is counted as failing. {r.scope_assets.join(', ')}</dd></div>}
      </dl>
    </div>
  );
}

export default function ComplianceFrameworks({ ctx = {} }) {
  const comp = useGet(PATH);
  const [pick, setPick] = useState('');
  const [confirmed, setConfirmed] = useState(false);
  const [dialog, setDialog] = useState(null); // 'on' | 'off'
  const [saving, setSaving] = useState(false);
  const [note, setNote] = useState(null); // { type: 'ok' | 'error', text }
  const [open, setOpen] = useState(() => new Set());
  const detailRef = useRef(null);

  const frameworks = comp.data ? frameworksOf(comp.data) : [];
  const fw = frameworks.find((x) => x.id === pick) || frameworks[0] || null;
  const cue = changeCue(ctx.sessionRole);
  useEffect(() => { setConfirmed(false); setOpen(new Set()); }, [fw?.id]);

  const choose = (id) => {
    if (id !== fw?.id) setNote(null);
    setPick(id);
    if (typeof window !== 'undefined' && window.matchMedia?.('(max-width: 1023px)').matches) setTimeout(() => detailRef.current?.focus(), 0);
  };
  const toggle = (id) => setOpen((s) => { const n = new Set(s); if (n.has(id)) n.delete(id); else n.add(id); return n; });

  const save = async (on) => {
    setDialog(null);
    setSaving(true);
    setNote(null);
    try {
      const latest = await apiFetch(PATH);
      const now = (latest?.baselines || []).find((x) => x.id === fw.id) || null;
      const clash = conflictOf(fw.raw, now);
      if (clash) { setNote({ type: 'error', text: clash }); await comp.reload(); return; }
      await apiFetch(`/api/enterprise/baselines/${encodeURIComponent(fw.id)}/validate-activate`, { method: 'POST', body: JSON.stringify(activationBody(fw.raw, on, confirmed)) });
      await comp.reload();
      setConfirmed(false);
      setNote({ type: 'ok', text: `Saved: ${fw.name} is ${on ? 'now measured' : 'no longer measured'}. The change is in the audit log.` });
      ctx.onRefresh?.();
    } catch (err) {
      setNote({ type: 'error', text: `Not saved: ${err.message}. ${fw.name} is unchanged.` });
    } finally { setSaving(false); }
  };

  if (comp.loading && !comp.data) return <section className="esx-card esx-grow"><p className="cbx-hint adx-pad" role="status">Loading compliance frameworks…</p></section>;
  if (!comp.data) {
    return (
      <section className="esx-card esx-grow">
        <p className="rrx-error adx-pad" role="alert">Could not load the compliance frameworks: {comp.error || 'no answer'}.</p>
        <div className="adx-pad"><button type="button" className="esx-btn-ghost" onClick={comp.reload}>Try again</button></div>
      </section>
    );
  }
  if (!frameworks.length) {
    return (
      <div className="esx-define ogx-page plx-page cmx-page rrx-page vpx-page">
        <p className="ogx-cue" role="note">{EFFECT}</p>
        <section className="esx-card"><p className="cbx-hint adx-pad" role="status">The server has no compliance framework stored, so there is nothing to turn on or measure. Frameworks are added with the server release.</p></section>
      </div>
    );
  }

  const m = fw.measuring;
  const measuredOn = m.key === 'on';
  const isOn = Boolean(fw.raw.is_active);
  const blocked = cue.allowed === false;

  return (
    <div className="esx-define ogx-page plx-page cmx-page rrx-page vpx-page">
      <p className="ogx-cue" role="note">{EFFECT}</p>
      <p className={`ogx-cue ${cue.allowed === false ? 'ogx-cue-no' : ''}`} role="note">{cue.text}</p>
      {comp.error && (
        <div className="rrx-error plx-banner" role="alert">Could not refresh ({comp.error}); showing the last data loaded.
          <button type="button" className="esx-btn-ghost" onClick={comp.reload}>Try again</button></div>
      )}

      <div className="plx-grid">
        <section className="esx-card plx-list" aria-labelledby="cmx-list-title">
          <div className="esx-head"><h2 id="cmx-list-title">Frameworks</h2><span className="cbx-hint">{frameworks.filter((x) => x.measuring.key === 'on').length} of {frameworks.length} measuring</span></div>
          <ul className="plx-rules">
            {frameworks.map((x) => (
              <li key={x.id}>
                <button type="button" className={`plx-rule ${fw.id === x.id ? 'is-on' : ''}`} aria-current={fw.id === x.id ? 'true' : undefined} aria-controls="cmx-detail" onClick={() => choose(x.id)}>
                  <span className="plx-rule-top"><span className={`cmx-meas cmx-meas-${x.measuring.key}`}>{x.measuring.label}</span><span className="plx-rule-title">{x.name}</span></span>
                  <span className="plx-rule-meta"><span>{x.framework_code} {x.version}</span><span>{x.authority}</span></span>
                  <span className="plx-rule-meta"><span>Results: {summaryText(x.summary)}</span></span>
                </button>
              </li>
            ))}
          </ul>
        </section>

        <section className="esx-card plx-detail" id="cmx-detail" aria-labelledby="cmx-detail-title">
          <div className="esx-head">
            <h2 id="cmx-detail-title" ref={detailRef} tabIndex={-1}>{fw.name}</h2>
            <span className={`cmx-meas cmx-meas-${m.key}`}>{m.label}</span>
          </div>
          <div className="esx-body adx-detail">
            <dl className="adx-kv plx-kv">
              <div><dt>Authority</dt><dd>{fw.authority || 'Not recorded'}</dd></div>
              <div><dt>Document and version</dt><dd>{fw.framework_code || 'Not recorded'} · {fw.version || 'version not recorded'}</dd></div>
              <div><dt>Applies to</dt><dd>{fw.jurisdiction || 'Not recorded'}</dd></div>
              <div><dt>Approval</dt><dd>{fw.approval}: {fw.approval_detail}</dd></div>
              {fw.scope && <div className="plx-kv-wide"><dt>Scope</dt><dd>{fw.scope}</dd></div>}
              <div className="plx-kv-wide"><dt>Applicability notes</dt><dd>{fw.applicability_notes || 'Not recorded'}</dd></div>
            </dl>

            <h3>Measurement</h3>
            <p>{m.detail}</p>
            <h3>Control results</h3>
            {measuredOn ? (
              <ul className="cmx-sum" aria-label="Control results">
                {GROUPS.filter((g) => g.key !== 'off').map((g) => <li key={g.key}><b>{fw.summary[g.key]}</b><span>{g.label}</span></li>)}
              </ul>
            ) : <p className="cbx-hint">Not measured: turn measuring on to get results. The {fw.controls.length} control{fw.controls.length === 1 ? '' : 's'} below are the target policy only.</p>}
            {measuredOn && fw.summary.unknown > 0 && <p className="cbx-hint">Unknown means no measured result: no evidence of that kind yet, a document check scans cannot prove, or no result from the server. It is not a pass.</p>}
          </div>

          {fw.controls.length === 0 ? <p className="cbx-hint adx-pad" role="status">This framework stores no controls.</p> : (
            <div className="arx-table adx-table adx-wrap cmx-table" role="region" aria-labelledby="cmx-cap" tabIndex={0}>
              <table>
                <caption id="cmx-cap" className="arx-sr">Controls of {fw.name}, {fw.framework_code} {fw.version}</caption>
                <thead><tr><th scope="col">Control</th><th scope="col">Requirement</th><th scope="col">Result from scans</th><th scope="col"><span className="arx-sr">Details</span></th></tr></thead>
                <tbody>
                  {fw.controls.map((r) => {
                    const c = resultCell(r);
                    const did = `cmx-d-${String(r.control_id).replace(/[^A-Za-z0-9_-]/g, '_')}`;
                    const isOpen = open.has(r.control_id);
                    return (
                      <React.Fragment key={r.id}>
                        <tr>
                          <th scope="row"><code>{r.control_id}</code><small className="adx-sub">{r.domain}</small></th>
                          <td>{r.requirement || 'Not recorded'}</td>
                          <td><span className={toneClass(c.tone)}>{c.label}</span>{c.count && <small className="adx-sub">{c.count}</small>}<small className="adx-sub">{c.meaning}</small></td>
                          <td><button type="button" className="esx-btn-ghost cmx-more" aria-expanded={isOpen} aria-controls={did} onClick={() => toggle(r.control_id)}>{isOpen ? 'Hide evidence' : 'Evidence'}<span className="arx-sr"> for {r.control_id}</span></button></td>
                        </tr>
                        {isOpen && <tr className="cmx-detail-row"><td colSpan={4}><ControlDetails r={r} id={did} /></td></tr>}
                      </React.Fragment>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}

          <div className="esx-foot cmx-foot">
            {note && <p className={note.type === 'ok' ? 'cmx-ok' : 'rrx-error'} role={note.type === 'ok' ? 'status' : 'alert'}>{note.text}</p>}
            {isOn ? (
              <div className="cmx-act">
                <span className="cbx-hint">Turned on{fw.validated_by ? ` by ${fw.validated_by}` : ''}{fw.validated_at ? `, ${formatEvidenceUtc(fw.validated_at) || fw.validated_at}` : ''}.</span>
                <button type="button" className="esx-btn-ghost" disabled={saving || blocked} onClick={() => setDialog('off')}>{saving ? 'Saving…' : 'Turn off measuring…'}</button>
              </div>
            ) : (
              <div className="cmx-act">
                <label className="esx-check"><input type="checkbox" checked={confirmed} disabled={saving || blocked} onChange={(e) => setConfirmed(e.target.checked)} /> I checked these requirements and they apply to our organization</label>
                {confirmed && !saving && <span className="cmx-unsaved" role="status">Not saved yet: turn on measuring to save.</span>}
                <button type="button" className="esx-btn-primary" disabled={!confirmed || saving || blocked} onClick={() => setDialog('on')}>{saving ? 'Saving…' : 'Turn on measuring…'}</button>
              </div>
            )}
          </div>
        </section>
      </div>

      <section className="esx-card" aria-labelledby="cmx-legend-title">
        <div className="esx-head"><h2 id="cmx-legend-title">What each result means</h2></div>
        <dl className="cmx-legend">
          {RESULT_LEGEND.map((x) => <div key={x.key}><dt><span className={toneClass(x.tone)}>{x.label}</span></dt><dd>{x.meaning}</dd></div>)}
        </dl>
        <p className="cbx-hint adx-pad">Results are worked out by the server from the latest scan evidence each time this page loads; this page never decides compliance itself.</p>
      </section>

      {dialog && (
        <ConfirmDialog
          title={dialog === 'on' ? `Turn on measuring for ${fw.name}?` : `Turn off measuring for ${fw.name}?`}
          confirmLabel={dialog === 'on' ? 'Turn on measuring' : 'Turn off measuring'}
          onCancel={() => setDialog(null)}
          onConfirm={() => save(dialog === 'on')}
        >
          <p>{fw.framework_code} {fw.version}, {fw.authority}.</p>
          <ul className="ogx-dlg-list">{changeLines(fw, dialog === 'on').map((t) => <li key={t}>{t}</li>)}</ul>
        </ConfirmDialog>
      )}
    </div>
  );
}
