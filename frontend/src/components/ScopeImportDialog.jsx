import React, { useEffect, useRef, useState } from 'react';
import { ALLOWED, CSV_COLUMNS, buildImport, csvTemplate, jsonTemplate, rowsFromFile, scopePayload } from '../utils/scopeImport.js';

function save(name, text, type) {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  a.click();
  URL.revokeObjectURL(url);
}

export function downloadScopeTemplate(kind) {
  if (kind === 'json') save('scope-template.json', jsonTemplate(), 'application/json');
  else save('scope-template.csv', `\uFEFF${csvTemplate()}`, 'text/csv');
}

export default function ScopeImportDialog({ open, onClose, savedScopes = [], onCreate }) {
  const [file, setFile] = useState(null);
  const [result, setResult] = useState(null);
  const [readError, setReadError] = useState('');
  const [authorized, setAuthorized] = useState(false);
  const [busy, setBusy] = useState(false);
  const [drag, setDrag] = useState(false);
  const [expanded, setExpanded] = useState({});
  const inputRef = useRef(null);

  useEffect(() => {
    if (!open) { setFile(null); setResult(null); setReadError(''); setAuthorized(false); setBusy(false); setExpanded({}); }
  }, [open]);
  useEffect(() => {
    if (!open) return undefined;
    const onKey = (e) => { if (e.key === 'Escape' && !busy) onClose(); };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, busy, onClose]);

  if (!open) return null;

  const existing = new Set(savedScopes.map((s) => String(s.application_name || '').trim().toLowerCase()));

  const readFile = async (f) => {
    setResult(null);
    setReadError('');
    setExpanded({});
    if (!f) return;
    if (f.size > 2 * 1024 * 1024) { setReadError('The file is larger than 2 MB.'); return; }
    if (!/\.(csv|json|txt)$/i.test(f.name)) { setReadError('Choose a .csv or .json file.'); return; }
    setFile(f);
    try {
      const text = await f.text();
      const built = buildImport(rowsFromFile(f.name, text));
      if (!built.scopes.length && !built.errors.length) built.errors.push('The file has no targets.');
      setResult(built);
    } catch (err) {
      setReadError(err.message);
    }
  };

  const scopes = (result?.scopes || []).map((s) => ({ ...s, exists: existing.has(s.application_name.toLowerCase()) }));
  const toCreate = scopes.filter((s) => !s.exists);
  const targetCount = toCreate.reduce((n, s) => n + s.targets.length, 0);

  const create = async () => {
    setBusy(true);
    const ok = await onCreate(toCreate.map(scopePayload));
    setBusy(false);
    if (ok) onClose();
  };

  return (
    <div className="six-backdrop" role="presentation" onMouseDown={(e) => { if (e.target === e.currentTarget && !busy) onClose(); }}>
      <div className="six-dialog" role="dialog" aria-modal="true" aria-label="Import scopes">
        <header className="six-head">
          <div>
            <h3>Import scopes from a file</h3>
            <span>Each application in the file becomes one scope. Targets with the same application name are grouped.</span>
          </div>
          <button type="button" className="six-x" onClick={onClose} disabled={busy} aria-label="Close">×</button>
        </header>

        <div className="six-body">
          <div className="six-left">
            <div className="six-step"><b>1</b> Download a template and fill it in</div>
            <div className="six-tpl">
              <button type="button" className="esx-btn-ghost" onClick={() => downloadScopeTemplate('csv')}>CSV template ↓</button>
              <button type="button" className="esx-btn-ghost" onClick={() => downloadScopeTemplate('json')}>JSON template ↓</button>
            </div>
            <details className="six-help" open>
              <summary>Columns</summary>
              <ul>
                <li><code>application_name</code> required · one scope per name</li>
                <li><code>target</code> required · IP, host name or subnet (10.0.0.0/24)</li>
                <li><code>asset_type</code> e.g. Web / App Server, Database, Firewall · empty = Auto-detect</li>
                <li><code>ports</code> e.g. 443, 8443 · empty = the usual ports for the type</li>
                <li><code>device_os</code> for Firewall / VPN / Router; <code>db_engine</code> for Database; <code>dns_zone</code> for DNS; <code>jwks_url</code> for API Gateway</li>
                <li><code>environment</code>, <code>deployment_model</code>, <code>application_criticality</code>, <code>data_classification</code>, <code>confidentiality_period</code>, <code>hosting_platform</code>, <code>location</code> · optional</li>
              </ul>
              <p>Allowed environments: {ALLOWED.environment.join(', ')}. Other allowed values are in the template.</p>
              <p className="six-warn">Do not put passwords in the file. Add read-only logins later per host in Run Scan.</p>
            </details>
            <div className="six-cols">{CSV_COLUMNS.length} columns · CSV may use , or ; separators</div>
          </div>

          <div className="six-right">
            <div className="six-step"><b>2</b> Upload the file</div>
            <div
              className={`six-drop ${drag ? 'is-drag' : ''}`}
              onClick={() => inputRef.current?.click()}
              onDragOver={(e) => { e.preventDefault(); setDrag(true); }}
              onDragLeave={() => setDrag(false)}
              onDrop={(e) => { e.preventDefault(); setDrag(false); readFile(e.dataTransfer.files?.[0]); }}
              role="button"
              tabIndex={0}
              onKeyDown={(e) => { if (e.key === 'Enter' || e.key === ' ') inputRef.current?.click(); }}
            >
              <input ref={inputRef} type="file" accept=".csv,.json,text/csv,application/json" hidden onChange={(e) => { readFile(e.target.files?.[0]); e.target.value = ''; }} />
              <strong>{file ? file.name : 'Drop a .csv or .json file here'}</strong>
              <span>{file ? 'Click to choose another file' : 'or click to choose · max 2 MB'}</span>
            </div>

            {readError && <p className="six-error">{readError}</p>}

            {result && (
              <>
                <div className="six-step"><b>3</b> Check and create</div>
                <div className="six-preview">
                  {scopes.map((s) => (
                    <div key={s.application_name} className={`six-scope ${s.exists ? 'is-skip' : ''}`}>
                      <div className="six-scope-top">
                        <strong>{s.application_name}</strong>
                        <span>{s.environment} · {s.deployment_model}</span>
                        <em>{s.exists ? 'Already exists, skipped' : `${s.targets.length} target${s.targets.length === 1 ? '' : 's'}`}</em>
                      </div>
                      <ul>
                        {(expanded[s.application_name] ? s.targets : s.targets.slice(0, 6)).map((t) => (
                          <li key={t.target}><code>{t.target}</code> {t.isSubnet ? 'Subnet' : t.asset_type}{t.ports.length ? ` · ${t.ports.join(', ')}` : ''}{t.type_params.device_os ? ` · ${t.type_params.device_os}` : ''}{t.type_params.db_engine ? ` · ${t.type_params.db_engine}` : ''}</li>
                        ))}
                        {s.targets.length > 6 && (
                          <li className="six-more">
                            <button type="button" className="esx-link" aria-expanded={Boolean(expanded[s.application_name])}
                              onClick={() => setExpanded((x) => ({ ...x, [s.application_name]: !x[s.application_name] }))}>
                              {expanded[s.application_name] ? 'Show fewer' : `Show all ${s.targets.length} targets`}
                            </button>
                          </li>
                        )}
                      </ul>
                    </div>
                  ))}
                  {result.duplicates?.length > 0 && (
                    <div className="six-dupes">
                      <strong>{result.duplicates.length} duplicate target{result.duplicates.length === 1 ? '' : 's'} kept once</strong>
                      <span>The same target was listed again for the same application. Only the first row is used, so it is scanned once.</span>
                      <ul>{result.duplicates.slice(0, 12).map((d, i) => <li key={i}>Row {d.row}: <code>{d.target}</code> for {d.application_name}, already in row {d.first}</li>)}</ul>
                      {result.duplicates.length > 12 && <span>+ {result.duplicates.length - 12} more</span>}
                    </div>
                  )}
                  {result.errors.length > 0 && (
                    <div className="six-errors">
                      <strong>{result.errors.length} problem{result.errors.length === 1 ? '' : 's'} (those rows are left out or use the default):</strong>
                      <ul>{result.errors.slice(0, 12).map((e, i) => <li key={i}>{e}</li>)}</ul>
                      {result.errors.length > 12 && <span>+ {result.errors.length - 12} more</span>}
                    </div>
                  )}
                </div>
              </>
            )}
          </div>
        </div>

        <footer className="six-foot">
          <label className="esx-check">
            <input type="checkbox" checked={authorized} onChange={(e) => setAuthorized(e.target.checked)} />
            I am authorized to scan these targets
          </label>
          <div className="six-foot-btns">
            <button type="button" className="esx-btn-ghost" onClick={onClose} disabled={busy}>Cancel</button>
            <button type="button" className="esx-btn-primary" disabled={!toCreate.length || !authorized || busy} onClick={create}>
              {busy ? 'Creating…' : toCreate.length ? `Create ${toCreate.length} scope${toCreate.length === 1 ? '' : 's'} (${targetCount} target${targetCount === 1 ? '' : 's'})` : 'Create scopes'}
            </button>
          </div>
        </footer>
      </div>
    </div>
  );
}
