import React, { useEffect, useMemo, useState } from 'react';
import EngagementSteps from '../components/EngagementSteps.jsx';
import { apiFetch } from '../api.js';
import {
  CONFIDENTIALITY_PERIOD_OPTIONS,
  CRITICALITY_OPTIONS,
  DATA_CLASSIFICATION_OPTIONS,
} from '../utils/uiHelpers.js';
import {
  hndlEffect,
  horizonYears,
  initialContext,
  lastAuthRecord,
  prioritiesPayload,
  scopeAuthState,
  scopeCounts,
} from '../utils/prioritiesView.js';

const fmtTime = (v) => {
  const d = new Date(v);
  return Number.isNaN(d.getTime()) ? String(v || '') : d.toLocaleString(undefined, { day: '2-digit', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit' });
};

export default function BusinessPrioritiesPage({
  savedScopes,
  scopesLoad = 'ok',
  activeScopeId,
  setActiveScopeId,
  onSavePriorities,
  navigate,
  methodology,
}) {
  const [authorized, setAuthorized] = useState(false);
  const [saving, setSaving] = useState(false);
  const [ctx, setCtx] = useState(initialContext(null));
  const [saveError, setSaveError] = useState('');
  const [blockedTry, setBlockedTry] = useState(false);
  // Audit log: the confirmation already recorded for the selected scope.
  const [audit, setAudit] = useState({ state: 'loading', rows: [], error: '' });
  const [auditKey, setAuditKey] = useState(0);

  const selectedScope =
    savedScopes.find((s) => s.id === activeScopeId) ||
    savedScopes[0] ||
    null;

  useEffect(() => {
    setCtx(initialContext(selectedScope));
    setAuthorized(false);
    setSaveError('');
    setBlockedTry(false);
  }, [selectedScope?.id]);

  useEffect(() => {
    let live = true;
    setAudit((a) => ({ ...a, state: 'loading' }));
    apiFetch('/api/audit?limit=1000')
      .then((rows) => { if (live) setAudit({ state: 'ok', rows: Array.isArray(rows) ? rows : [], error: '' }); })
      .catch((err) => { if (live) setAudit({ state: 'error', rows: [], error: err.message }); });
    return () => { live = false; };
  }, [auditKey]);

  const record = useMemo(() => lastAuthRecord(audit.rows, selectedScope?.id), [audit.rows, selectedScope?.id]);
  const horizon = horizonYears(methodology);
  const effect = hndlEffect(ctx.confidentialityPeriod, horizon);

  const steps = (
    <EngagementSteps active={1} navigate={navigate} allowForward />
  );

  if (!selectedScope) {
    const loading = scopesLoad === 'loading';
    const failed = scopesLoad === 'error';
    return (
      <div className="esx esx-define">
        <div className="esx-bar">{steps}</div>
        <section className="esx-card esx-empty" aria-live="polite">
          {loading ? (
            <p className="esx-muted">Loading saved scopes…</p>
          ) : failed ? (
            <>
              <h3>Saved scopes could not be loaded</h3>
              <p className="esx-err" role="alert">The server did not return the saved scopes. Nothing was changed; try again in a moment.</p>
            </>
          ) : (
            <>
              <h3>No saved scope yet</h3>
              <p className="esx-muted">Save an application and its targets first, then set its risk context and authorize scanning here.</p>
              <button type="button" className="esx-btn-primary" onClick={() => navigate('new', 'define-scope')}>
                Go to Engagement &amp; Scope →
              </button>
            </>
          )}
        </section>
      </div>
    );
  }

  const items = selectedScope.items || [];
  const counts = scopeCounts(items);
  const auth = scopeAuthState(selectedScope);
  const appName = selectedScope.application_name || 'Untitled scope';
  const env = selectedScope.environment || 'Production';
  const contextSet = ctx.criticality !== 'Unknown' || ctx.dataClassification !== 'Unknown' || ctx.confidentialityPeriod !== 'Unknown';
  const set = (key) => (value) => setCtx((c) => ({ ...c, [key]: value }));

  const handleSubmit = async (e) => {
    e.preventDefault();
    if (!authorized) {
      setBlockedTry(true);
      document.getElementById('bp-authorize')?.focus();
      return;
    }
    setSaving(true);
    setSaveError('');
    try {
      const result = await onSavePriorities(selectedScope.id, prioritiesPayload(ctx, authorized));
      if (result && result.ok === false) setSaveError(result.error || 'The save failed.');
      else setAuditKey((k) => k + 1);
    } finally {
      setSaving(false);
    }
  };

  const reason = saving ? 'Saving…' : authorized ? `Saves the risk context and records the authorization for ${appName}.` : 'Tick the scan authorization in step 2 first.';

  return (
    <form onSubmit={handleSubmit} className="esx esx-define" noValidate>
      <div className="esx-bar">
        {steps}
        <div className="esx-bar-right">
          <span id="bp-save-reason" className={`esx-save-reason ${authorized ? 'is-ok' : ''}`}>{reason}</span>
          <button type="submit" className={`esx-btn-primary ${authorized ? '' : 'is-blocked'}`} disabled={saving}
            aria-disabled={authorized ? undefined : true} aria-describedby="bp-save-reason">
            {saving ? 'Saving…' : 'Save & continue →'}
          </button>
        </div>
      </div>

      <div className="esx-grid esx-grid-bp">
        {/* Step 1: which saved scope */}
        <section className="esx-card" aria-labelledby="bp-scope-title">
          <header className="esx-head">
            <span className="esx-num">1</span>
            <h3 id="bp-scope-title">Scope</h3>
            <span className="esx-pill">{savedScopes.length}</span>
          </header>
          <div className="esx-body esx-scroll">
            <ul className="esx-saved esx-pick">
              {savedScopes.map((sc) => {
                const on = sc.id === selectedScope.id;
                const st = scopeAuthState(sc);
                return (
                  <li key={sc.id} className={on ? 'is-editing' : ''}>
                    <button type="button" className="esx-pick-btn" onClick={() => setActiveScopeId(sc.id)} aria-pressed={on}>
                      <span className={`esx-radio ${on ? 'is-on' : ''}`} aria-hidden="true" />
                      <span className="esx-saved-main">
                        <strong>{sc.application_name || 'Untitled scope'}</strong>
                        <small>{sc.environment || '—'} · {sc.deployment_model || '—'} · {sc.target_count ?? (sc.items?.length || 0)} target(s)</small>
                      </span>
                      <span className={`esx-pill bp-state bp-state-${st.key}`} title={`Status: ${sc.status || 'Saved'}`}>{st.label}</span>
                    </button>
                  </li>
                );
              })}
            </ul>
          </div>
        </section>

        {/* Step 2: risk context (optional) and the scan authorization (required) */}
        <section className="esx-card" aria-labelledby="bp-risk-title">
          <header className="esx-head">
            <span className="esx-num">2</span>
            <h3 id="bp-risk-title">Risk context</h3>
            <span className="esx-pill esx-pill-muted">Optional</span>
          </header>
          <div className="esx-body">
            <p className="esx-note" style={{ marginTop: 0 }}>
              Used to rank Harvest Now, Decrypt Later (HNDL) exposure for {appName}. Anything left as Unknown is saved as Unknown; nothing is guessed.
            </p>
            <div className="esx-field">
              <span id="bp-crit-label">Application criticality</span>
              <div className="bp-pill-row" role="radiogroup" aria-labelledby="bp-crit-label">
                {CRITICALITY_OPTIONS.map((opt) => {
                  const active = ctx.criticality === opt;
                  return (
                    <button key={opt} type="button" role="radio" aria-checked={active} className={`bp-choice-pill ${active ? 'active' : ''}`} onClick={() => set('criticality')(opt)}>
                      <span className={`bp-dot bp-dot-${opt.toLowerCase().replace(/\s+/g, '-')}`} aria-hidden="true" />
                      {opt}
                    </button>
                  );
                })}
              </div>
            </div>
            <label className="esx-field">
              <span>Data classification</span>
              <select value={ctx.dataClassification} onChange={(e) => set('dataClassification')(e.target.value)}>
                {DATA_CLASSIFICATION_OPTIONS.map((opt) => <option key={opt} value={opt}>{opt}</option>)}
              </select>
            </label>
            <label className="esx-field">
              <span>How long the data must stay confidential</span>
              <select value={ctx.confidentialityPeriod} onChange={(e) => set('confidentialityPeriod')(e.target.value)} aria-describedby={effect.tone === 'unknown' ? undefined : 'bp-hndl-effect'}>
                {CONFIDENTIALITY_PERIOD_OPTIONS.map((opt) => <option key={opt} value={opt}>{opt}</option>)}
              </select>
            </label>
            {/* Unknown lifetime: no effect box; the Review card already says "HNDL not scored". */}
            {effect.tone !== 'unknown' && (
              <p id="bp-hndl-effect" className={`bp-hndl bp-hndl-${effect.tone}`}>
                <strong>Effect on HNDL:</strong> {effect.text}
              </p>
            )}
            <p className="esx-muted bp-small">A lifetime set on a single host in Assets takes priority over this value.</p>

            <div className="bp-auth-section" role="group" aria-labelledby="bp-auth-title">
              <h4 id="bp-auth-title" className="bp-auth-title">Scan authorization <span className="esx-pill">Required</span></h4>
              <label className={`bp-auth-box esx-auth-box ${authorized ? 'checked' : ''}`} htmlFor="bp-authorize">
                <input id="bp-authorize" type="checkbox" checked={authorized} onChange={(e) => { setAuthorized(e.target.checked); setBlockedTry(false); }}
                  aria-describedby="bp-audit-line" aria-invalid={blockedTry && !authorized ? true : undefined} />
                <div>
                  <strong>I confirm I am authorized to scan the {counts.targets} target{counts.targets === 1 ? '' : 's'} of “{appName}” ({env}) listed in step 3.</strong>
                  <small id="bp-audit-line">Saving writes a <code>scope_priorities_saved</code> entry for scope <code>{selectedScope.id}</code> to the audit log, with your user name and the time.</small>
                </div>
              </label>
              {blockedTry && !authorized && (
                <p className="esx-err" role="alert">Tick the confirmation above to save. Nothing was saved.</p>
              )}
              {saveError && <p className="esx-err" role="alert">Not saved: {saveError}</p>}
            </div>
          </div>
        </section>

        {/* Step 3: exactly what the authorization in step 2 covers */}
        <section className="esx-card" aria-labelledby="bp-review-title">
          <header className="esx-head">
            <span className="esx-num">3</span>
            <h3 id="bp-review-title">Review</h3>
            <span className={`esx-pill bp-state bp-state-${auth.key}`}>{auth.label}</span>
          </header>
          <div className="esx-body esx-scroll">
            <dl className="bp-summary">
              <div><dt>Application</dt><dd>{appName}</dd></div>
              <div><dt>Environment</dt><dd>{env} · {selectedScope.deployment_model || '—'}</dd></div>
              <div><dt>Targets</dt><dd>{counts.targets} ({counts.zones} zone{counts.zones === 1 ? '' : 's'}, {counts.subnets} subnet{counts.subnets === 1 ? '' : 's'}, {counts.hosts} host{counts.hosts === 1 ? '' : 's'})</dd></div>
              <div><dt>Criticality</dt><dd>{ctx.criticality}</dd></div>
              <div><dt>Classification</dt><dd>{ctx.dataClassification}</dd></div>
              <div><dt>Lifetime</dt><dd>{ctx.confidentialityPeriod}{effect.tone === 'unknown' ? ' (HNDL not scored)' : ''}</dd></div>
            </dl>

            {items.length === 0 ? (
              <p className="esx-muted">This scope has no targets.</p>
            ) : (
              <ul className="esx-targets" aria-label={`Targets of ${appName}`}>
                {items.map((it, i) => (
                  <li key={it.id || i}>
                    <code>{it.ip_address || it.hostname || '—'}</code>
                    <small>{[it.asset_name || it.name, it.hosting_type, it.location].filter(Boolean).join(' · ') || (String(it.ip_address || '').includes('/') ? 'Subnet' : 'Host')}</small>
                  </li>
                ))}
              </ul>
            )}

            {auth.key === 'scanned' && (
              <p className="bp-note-warn">
                This scope was scanned{selectedScope.last_started_at ? ` on ${fmtTime(selectedScope.last_started_at)}` : ''}. Saving here updates its risk context for the results; the server also sets its status back to Ready.
              </p>
            )}

            {/* Status of this scope: last recorded confirmation and what is ready to save. */}
            <div className="bp-review-status" role="group" aria-label="Authorization status">
              <p className="bp-record" aria-live="polite">
                {audit.state === 'loading' ? 'Reading the audit log…'
                  : audit.state === 'error' ? `Could not read the audit log: ${audit.error}`
                    : record ? <>Last confirmed {fmtTime(record.created_at)} by <b>{record.actor}</b> (audit entry #{record.id}).</>
                      : 'No confirmation recorded for this scope in the last 1,000 audit entries.'}
              </p>
              <ul className="esx-ready">
                <li className="ok">✓ Scope selected</li>
                <li className={contextSet ? 'ok' : ''}>{contextSet ? '✓' : '○'} Risk context set (optional)</li>
                <li className={authorized ? 'ok' : ''}>{authorized ? '✓' : '○'} Scan authorization confirmed</li>
              </ul>
            </div>
          </div>
        </section>
      </div>
    </form>
  );
}
