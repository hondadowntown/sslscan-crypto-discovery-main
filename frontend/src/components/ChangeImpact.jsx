import React, { useMemo } from 'react';
import useChangeHistory from './useChangeHistory.js';
import { changeHistory } from '../utils/traceView.js';
import { IMPACT, IMPACT_KINDS, recordVersions } from '../utils/changeImpact.js';
import { handOff } from '../utils/focusHandoff.js';
import { formatEvidenceUtc } from '../utils/uiHelpers.js';

// Prompt 24: one change-impact indicator and panel, used the same way in DISCOVER, DIAGNOSE, DESIGN
// and DRIVE. Read only: links open the originating change where a person reviews it.
const fmt = (v) => formatEvidenceUtc(v) || v || '';

/** Opens a [tab, focusTarget, id, menuKey?] link through the contextual handover. */
export function openLink(navigate, link) {
  if (!navigate || !link) return;
  const [tab, target, id, menu] = link;
  if (target) handOff(target, id);
  if (menu) navigate(tab, menu); else navigate(tab);
}

export function ImpactBadge({ impact, status }) {
  const s = IMPACT[impact?.status || status] ? (impact?.status || status) : 'current';
  return <span className={`cix-badge cix-${IMPACT[s].tone}`} title={IMPACT[s].meaning}>{IMPACT[s].label}</span>;
}

/** Drawer section: the record's status and, for each reason, the change it came from. */
export function ImpactPanel({ impact, navigate, id = 'cix-panel' }) {
  if (!impact) return null;
  return (
    <section className="cbx-sect cix-panel" aria-labelledby={id} data-impact={impact.status}>
      <h3 id={id}>Change impact <ImpactBadge impact={impact} /></h3>
      <p className="cbx-hint">{IMPACT[impact.status].meaning}</p>
      {impact.reasons.length > 0 && (
        <ul className="cix-reasons">
          {impact.reasons.map((r, k) => (
            <li key={k}>
              <strong>{r.label}</strong>{r.at ? <small className="cbx-hint"> · {fmt(r.at)}</small> : null}
              <span className="cix-text">{r.text}</span>
              {r.origin && (
                <span className="cix-origin">Originating change:{' '}
                  {navigate ? <button type="button" className="rrx-link" onClick={() => openLink(navigate, r.origin.link)}>{r.origin.label}</button> : r.origin.label}
                </span>
              )}
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

/** Page strip: how many records of this module's kinds need review or validation. */
export function ImpactSummary({ counts, kinds, ready = true, onReview = null, id = 'cix-sum' }) {
  if (!ready || !counts) return null;
  const parts = kinds.map((k) => ({ k, c: counts[k] })).filter((x) => x.c);
  const flagged = parts.reduce((s, x) => s + x.c.review + x.c.awaiting_validation, 0);
  return (
    <section className="esx-card cix-sum" aria-labelledby={id} data-flagged={flagged}>
      <h2 id={id}>Change impact</h2>
      <ul className="cix-sum-list">
        {parts.map(({ k, c }) => {
          const [one, many] = IMPACT_KINDS[k];
          return (
            <li key={k}>
              <span className="cix-kind">{c.total === null ? many : `${c.total} ${c.total === 1 ? one : many}`}</span>
              {c.review > 0 && <span className="cix-badge cix-fail">{c.review} {IMPACT.review.label}</span>}
              {c.awaiting_validation > 0 && <span className="cix-badge cix-part">{c.awaiting_validation} {IMPACT.awaiting_validation.label}</span>}
              {c.current !== null && <span className="cix-badge cix-pass">{c.current} {IMPACT.current.label}</span>}
            </li>
          );
        })}
      </ul>
      <p className="cbx-hint">
        {flagged ? 'Open a record to see what changed upstream and a link to that change.' : 'No upstream change waits for review here.'}
        {' '}Read from scans, treatments, risk scenarios and the audit log; nothing changes on its own, and earlier versions stay in the audit log.
        {flagged > 0 && onReview && <> <button type="button" className="rrx-link" onClick={onReview}>Show them</button></>}
      </p>
    </section>
  );
}

/** Versions of records from the audit log: the newest change of each field is Current, older ones Superseded. */
export function RecordVersions({ subjects, enabled = true, navigate, id = 'cix-ver', title = 'Versions and decisions' }) {
  const hist = useChangeHistory(subjects, enabled);
  const rows = useMemo(() => recordVersions(changeHistory(hist.entries)), [hist.entries]);
  return (
    <section className="cbx-sect cix-ver" aria-labelledby={id}>
      <h3 id={id}>{title}</h3>
      <p className="cbx-hint">Every recorded change from the audit log, newest first. An earlier decision is never overwritten: it stays here as Superseded, with the change that replaced it.</p>
      {hist.state === 'loading' && <p className="cbx-hint" role="status">Loading the versions…</p>}
      {hist.state === 'error' && <p className="cbx-hint" role="note">The audit log could not be read.</p>}
      {hist.state === 'ok' && (rows.length ? (
        <ol className="rsc-flist cix-ver-list">{rows.slice(0, 25).map((h) => (
          <li key={h.id} data-status={h.status}>
            <span className="cix-ver-head">v{h.version} · {fmt(h.at)} · <strong>{h.action.replace(/_/g, ' ')}</strong> <ImpactBadge status={h.status} /> <small className="cbx-hint">{h.subject}{h.actor ? ` · by ${h.actor}` : ''}</small></span>
            {h.changes.length > 0 && <span className="amx-hist-ch">{h.changes.map((c) => <span key={c.field}>{c.field}: <del>{String(c.from) || 'empty'}</del> → <ins>{String(c.to) || 'empty'}</ins></span>)}</span>}
            {h.summary && <small className="cbx-hint"> {h.summary}{h.recorded_before ? ' (recorded before previous values were kept)' : ''}</small>}
            {h.reason && <span className="amx-hist-why">Reason: {h.reason}</span>}
            {h.superseded_by && <small className="cix-by">Superseded by the change of {fmt(h.superseded_by.at)}{h.superseded_by.actor ? ` by ${h.superseded_by.actor}` : ''}.</small>}
          </li>
        ))}</ol>
      ) : <p className="cbx-hint">No change recorded yet.</p>)}
      {navigate && <p className="cbx-hint">All changes are in <button type="button" className="rrx-link" onClick={() => navigate('audit_logs')}>Audit Logs</button>.</p>}
    </section>
  );
}
