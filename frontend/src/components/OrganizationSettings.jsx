import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { apiFetch } from '../api.js';
import ConfirmDialog from './ConfirmDialog.jsx';
import EnterpriseDataTable from './EnterpriseDataTable.jsx';
import { formatEvidenceUtc } from '../utils/uiHelpers.js';
import { fmtDate } from '../utils/scopeView.js';
import {
  GOV_LABELS, PROFILE_FIELDS, PROFILE_LABELS, REGIONS, RETENTION, changedFields, daysLabel, governanceBody, governanceOf,
  profileOf, retentionImpact, saveCue, serverAdjusted, validateGovernance, validateProfile,
} from '../utils/orgView.js';

// PAGE-026 Organization. Profile and data governance are separate cards, each showing the saved
// values next to the form, the fields changed and not yet saved, and errors before anything is sent.
// The two PUT requests and their bodies are unchanged; the server still checks the admin role.

function useOrgs() {
  const [s, setS] = useState({ data: null, loading: true, error: '' });
  const load = useCallback(async () => {
    setS((x) => ({ ...x, loading: true, error: '' }));
    try { setS({ data: await apiFetch('/api/enterprise/organizations'), loading: false, error: '' }); }
    catch (err) { setS({ data: null, loading: false, error: err.message }); }
  }, []);
  useEffect(() => { load(); }, [load]);
  return { ...s, reload: load };
}

function Changes({ list, idBase }) {
  if (!list.length) return <p className="cbx-hint" id={`${idBase}-state`} role="status">No unsaved changes.</p>;
  return (
    <div className="ogx-changes" id={`${idBase}-state`} role="status">
      <strong>{list.length} unsaved change{list.length === 1 ? '' : 's'}:</strong>
      <ul>{list.map((c) => <li key={c.key}>{c.label}: <s>{c.from}</s> → <b>{c.to}</b></li>)}</ul>
    </div>
  );
}

function Field({ id, label, error, hint, children }) {
  return (
    <div className={`esx-field ogx-field${error ? ' ogx-invalid' : ''}`}>
      <label htmlFor={id}>{label}</label>
      {children}
      {hint && <small className="cbx-hint" id={`${id}-hint`}>{hint}</small>}
      {error && <small className="rrx-error" id={`${id}-err`} role="alert">{error}</small>}
    </div>
  );
}

export default function OrganizationSettings({ ctx }) {
  const orgs = useOrgs();
  const [users, setUsers] = useState({ n: null });
  const list = Array.isArray(orgs.data) ? orgs.data : [];
  const org = list[0] || null;
  const savedProfile = useMemo(() => profileOf(org), [org]);
  const savedGov = useMemo(() => governanceOf(org), [org]);
  const [form, setForm] = useState(savedProfile);
  const [gov, setGov] = useState(savedGov);
  const [touched, setTouched] = useState({});
  const [saving, setSaving] = useState('');
  const [result, setResult] = useState({}); // card -> { ok, text }
  const [confirm, setConfirm] = useState(false);
  const cue = saveCue(ctx.sessionRole);

  useEffect(() => { setForm(savedProfile); }, [savedProfile]);
  useEffect(() => { setGov(savedGov); }, [savedGov]);
  useEffect(() => {
    apiFetch('/api/enterprise/users').then((d) => setUsers({ n: Array.isArray(d) ? d.length : null })).catch(() => setUsers({ n: null, error: true }));
  }, []);

  const pChanges = changedFields(savedProfile, form, PROFILE_LABELS);
  const gChanges = changedFields(savedGov, gov, GOV_LABELS);
  const pv = validateProfile(form, savedProfile);
  const gv = validateGovernance(gov);
  const dirty = pChanges.length + gChanges.length > 0;
  useEffect(() => {
    if (!dirty) return undefined;
    const warn = (e) => { e.preventDefault(); e.returnValue = ''; };
    window.addEventListener('beforeunload', warn);
    return () => window.removeEventListener('beforeunload', warn);
  }, [dirty]);

  const impact = useMemo(() => retentionImpact(ctx.scans || [], savedGov.retention_days, gov.retention_days), [ctx.scans, savedGov.retention_days, gov.retention_days]);
  const holds = useMemo(() => {
    const a = ctx.assets || [];
    return { scopes: (ctx.savedScopes || []).length, assets: a.length, withResult: a.filter((x) => x.latest).length, scans: (ctx.scans || []).length, workers: (ctx.workers || []).length };
  }, [ctx.assets, ctx.savedScopes, ctx.scans, ctx.workers]);

  if (orgs.loading && !orgs.data) return <section className="esx-card esx-grow"><p className="cbx-hint adx-pad" role="status">Loading the organization…</p></section>;
  if (orgs.error) return <section className="esx-card esx-grow"><p className="rrx-error adx-pad" role="alert">Could not load the organization: {orgs.error}</p><div className="adx-pad"><button type="button" className="esx-btn-ghost" onClick={orgs.reload}>Try again</button></div></section>;
  if (!org) return <section className="esx-card esx-grow"><p className="cbx-hint adx-pad" role="status">The server returned no organization record, so there is nothing to edit. The server creates the default organization when it starts.</p></section>;

  const blockSave = cue.allowed === false;
  const saveProfile = async () => {
    setTouched((t) => ({ ...t, profile: true }));
    if (!pv.valid || !pChanges.length || blockSave) return;
    setSaving('profile'); setResult((r) => ({ ...r, profile: null }));
    try {
      await apiFetch(`/api/enterprise/organizations/${org.id}`, { method: 'PUT', body: JSON.stringify(form) });
      setResult((r) => ({ ...r, profile: { ok: true, text: `Saved ${formatEvidenceUtc(new Date().toISOString())}: ${pChanges.map((c) => c.label).join(', ')}.` } }));
      ctx.setMessage?.({ type: 'ok', text: 'Organization details saved.' });
      await orgs.reload();
    } catch (err) {
      setResult((r) => ({ ...r, profile: { ok: false, text: `Not saved: ${err.message}` } }));
    } finally { setSaving(''); }
  };
  const askGov = () => {
    setTouched((t) => ({ ...t, gov: true }));
    if (!gv.valid || !gChanges.length || blockSave) return;
    setConfirm(true);
  };
  const saveGov = async () => {
    setConfirm(false);
    setSaving('gov'); setResult((r) => ({ ...r, gov: null }));
    const body = governanceBody(gov, org);
    try {
      const res = await apiFetch('/api/enterprise/residency-retention', { method: 'PUT', body: JSON.stringify(body) });
      const adj = serverAdjusted(body, res);
      setResult((r) => ({ ...r, gov: { ok: true, text: `Saved ${formatEvidenceUtc(new Date().toISOString())}.${adj.length ? ` The server changed the values: ${adj.join('; ')}.` : ''}` } }));
      ctx.setMessage?.({ type: 'ok', text: 'Data location and retention saved.' });
      await orgs.reload();
    } catch (err) {
      setResult((r) => ({ ...r, gov: { ok: false, text: `Not saved: ${err.message}` } }));
    } finally { setSaving(''); }
  };

  const pErr = (k) => ((touched.profile || pChanges.some((c) => c.key === k)) ? pv.errors[k] : '');
  const gErr = (k) => ((touched.gov || gChanges.some((c) => c.key === k)) ? gv.errors[k] : '');
  const scopeColumns = [
    { key: 'application_name', label: 'Scope', sticky: true, render: (s) => <strong>{s.application_name || s.id}</strong> },
    { key: 'environment', label: 'Environment', render: (s) => s.environment || <span className="cbx-hint">Not recorded</span> },
    { key: 'targets', label: 'Targets', sortValue: (s) => Number(s.target_count ?? (s.items || []).length), exportValue: (s) => String(s.target_count ?? (s.items || []).length), render: (s) => s.target_count ?? (s.items || []).length },
    { key: 'status', label: 'Status', render: (s) => s.status || <span className="cbx-hint">Not recorded</span> },
    { key: 'created_at', label: 'Created', sortValue: (s) => s.created_at || '', exportValue: (s) => s.created_at || '', render: (s) => fmtDate(s.created_at) },
  ];

  return (
    <div className="esx-define ogx-page rrx-page vpx-page">
      <p className={`ogx-cue${cue.allowed === false ? ' ogx-cue-no' : ''}`} role="note">{cue.text} Each save writes an audit log entry.</p>
      {list.length > 1 && <p className="rrx-info" role="note">The server returned {list.length} organizations. This page edits the first one ({org.id}); data location and retention are saved to the organization of your session.</p>}
      <div className="adx-grid-2">
        <div className="esx-col">
          <section className="esx-card" aria-labelledby="ogx-p-title">
            <div className="esx-head"><h3 id="ogx-p-title">Organization profile</h3><span className="esx-pill">ID {org.id}</span></div>
            <div className="esx-body">
              <dl className="ogx-saved" aria-label="Saved profile">
                {PROFILE_FIELDS.map((f) => <div key={f.key}><dt>{f.label}</dt><dd>{savedProfile[f.key] || <span className="cbx-hint">Not set</span>}</dd></div>)}
                <div><dt>Created</dt><dd>{fmtDate(org.created_at)}</dd></div>
              </dl>
              {PROFILE_FIELDS.map((f) => (
                <Field key={f.key} id={`ogx-${f.key}`} label={`${f.label}${f.required ? ' (required)' : ''}`} error={pErr(f.key)} hint={f.key === 'name' ? 'Used in reports.' : ''}>
                  <input id={`ogx-${f.key}`} type="text" value={form[f.key]} maxLength={f.max + 20} aria-invalid={Boolean(pErr(f.key))}
                    aria-describedby={[f.key === 'name' ? `ogx-${f.key}-hint` : '', pErr(f.key) ? `ogx-${f.key}-err` : ''].filter(Boolean).join(' ') || undefined}
                    onChange={(e) => setForm({ ...form, [f.key]: e.target.value })} />
                </Field>
              ))}
              <Changes list={pChanges} idBase="ogx-p" />
            </div>
            <div className="esx-foot adx-foot ogx-foot">
              {result.profile && <span className={result.profile.ok ? 'cbx-hint' : 'rrx-error'} role={result.profile.ok ? 'status' : 'alert'}>{result.profile.text}</span>}
              <button type="button" className="esx-btn-ghost" disabled={!pChanges.length || saving === 'profile'} onClick={() => { setForm(savedProfile); setTouched((t) => ({ ...t, profile: false })); }}>Discard</button>
              <button type="button" className="esx-btn-primary" disabled={!pChanges.length || saving === 'profile' || blockSave} aria-describedby="ogx-p-state" onClick={saveProfile}>{saving === 'profile' ? 'Saving…' : 'Save profile'}</button>
            </div>
          </section>

          <section className="esx-card" aria-labelledby="ogx-g-title">
            <div className="esx-head"><h3 id="ogx-g-title">Data governance</h3><span className="cbx-hint">Data location and retention</span></div>
            <div className="esx-body">
              <dl className="ogx-saved" aria-label="Saved data governance">
                <div><dt>Data location</dt><dd>{savedGov.residency_region || <span className="cbx-hint">Not set</span>}</dd></div>
                <div><dt>Keep scan data</dt><dd>{savedGov.retention_days ? daysLabel(savedGov.retention_days) : <span className="cbx-hint">Not set</span>}</dd></div>
              </dl>
              <Field id="ogx-region" label="Data location" error={gErr('residency_region')} hint={`The server accepts these ${REGIONS.length} locations only.`}>
                <select id="ogx-region" value={gov.residency_region} aria-invalid={Boolean(gErr('residency_region'))} aria-describedby={`ogx-region-hint${gErr('residency_region') ? ' ogx-region-err' : ''}`} onChange={(e) => setGov({ ...gov, residency_region: e.target.value })}>
                  {!REGIONS.includes(gov.residency_region) && <option value={gov.residency_region}>{gov.residency_region ? `${gov.residency_region} (not accepted)` : 'Choose a location'}</option>}
                  {REGIONS.map((r) => <option key={r} value={r}>{r}</option>)}
                </select>
              </Field>
              <Field id="ogx-days" label="Keep scan data (days)" error={gErr('retention_days')} hint={`Whole days, ${RETENTION.min} to ${RETENTION.max}.`}>
                <input id="ogx-days" type="text" inputMode="numeric" value={gov.retention_days} aria-invalid={Boolean(gErr('retention_days'))} aria-describedby={`ogx-days-hint ogx-impact${gErr('retention_days') ? ' ogx-days-err' : ''}`} onChange={(e) => setGov({ ...gov, retention_days: e.target.value })} />
              </Field>
              <div className="ogx-impact" id="ogx-impact">
                <strong>What a retention change does</strong>
                <p>It records the period for reports and audits. Zeno has no job that deletes old data, so saving a shorter period deletes nothing and a longer one keeps nothing extra. You can change it back at any time.</p>
                {!(ctx.scans || []).length ? <p className="cbx-hint">No scans are loaded, so no scan falls outside either period.</p> : (
                  <p className="cbx-hint">
                    Of {impact.total} scans, {impact.olderThanSaved == null ? 'none can be compared with the saved period (not set)' : `${impact.olderThanSaved} are older than the saved period`}
                    {gv.valid && gChanges.some((c) => c.key === 'retention_days') ? ` and ${impact.olderThanNext} are older than ${daysLabel(gov.retention_days)}` : ''}.
                    {impact.undated ? ` ${impact.undated} have no date.` : ''} They stay stored either way.
                  </p>
                )}
              </div>
              <Changes list={gChanges} idBase="ogx-g" />
            </div>
            <div className="esx-foot adx-foot ogx-foot">
              {result.gov && <span className={result.gov.ok ? 'cbx-hint' : 'rrx-error'} role={result.gov.ok ? 'status' : 'alert'}>{result.gov.text}</span>}
              <button type="button" className="esx-btn-ghost" disabled={!gChanges.length || saving === 'gov'} onClick={() => { setGov(savedGov); setTouched((t) => ({ ...t, gov: false })); }}>Discard</button>
              <button type="button" className="esx-btn-primary" aria-haspopup="dialog" disabled={!gChanges.length || saving === 'gov' || blockSave} aria-describedby="ogx-g-state" onClick={askGov}>{saving === 'gov' ? 'Saving…' : 'Review and save…'}</button>
            </div>
          </section>
        </div>

        <section className="esx-card" aria-labelledby="ogx-h-title">
          <div className="esx-head"><h3 id="ogx-h-title">What this workspace holds</h3><span className="cbx-hint">Counted from the loaded data</span></div>
          <dl className="cbx-stats ogx-stats">
            <div><dt>Saved scopes</dt><dd>{holds.scopes}</dd></div>
            <div><dt>Assets</dt><dd>{holds.assets}</dd><small>{holds.withResult} with a scan result</small></div>
            <div><dt>Scans</dt><dd>{holds.scans}</dd></div>
            <div><dt>Collectors</dt><dd>{holds.workers}</dd></div>
            <div><dt>Users</dt><dd>{users.n == null ? '—' : users.n}</dd>{users.error && <small>could not load</small>}</div>
          </dl>
          <EnterpriseDataTable
            tableId="org-scopes-v2"
            title="Saved scopes"
            rows={ctx.savedScopes || []}
            columns={scopeColumns}
            searchable={false}
            emptyTitle="No saved scopes yet"
            emptyDescription="Create one on Run Scan."
            exportFilename="zeno-organization-scopes.csv"
          />
        </section>
      </div>

      {confirm && (
        <ConfirmDialog title="Save data location and retention?" confirmLabel="Save changes" onCancel={() => setConfirm(false)} onConfirm={saveGov}>
          <ul className="ogx-dlg-list">{gChanges.map((c) => <li key={c.key}>{c.label}: <s>{c.from}</s> → <b>{c.key === 'retention_days' ? daysLabel(c.to) : c.to}</b></li>)}</ul>
          <p className="rrx-info" role="note">The value is recorded for reports and audits and an audit log entry is written. No data is moved or deleted, and you can change it back later.</p>
        </ConfirmDialog>
      )}
    </div>
  );
}
