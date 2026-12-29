import React, { useRef, useState } from 'react';
import { apiFetch } from '../api.js';

// Upload of a result file from another tool: the server reads it (preview, nothing saved), then the
// person confirms. Imported hosts are marked as imported, never as scanned by Zeno.
const MAX_BYTES = 8 * 1024 * 1024;

export default function ImportResultsPanel({ onImported, onClose }) {
  const inputRef = useRef(null);
  const [file, setFile] = useState(null); // { name, content }
  const [preview, setPreview] = useState(null);
  const [replace, setReplace] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [done, setDone] = useState(null);

  const post = (path, extra) => apiFetch(path, { method: 'POST', body: JSON.stringify(extra) });

  async function pick(picked) {
    if (!picked) return;
    setError(''); setPreview(null); setDone(null); setReplace(false); setFile(null);
    if (picked.size > MAX_BYTES) { setError('The file is larger than 8 MB.'); return; }
    setBusy(true);
    try {
      const next = { name: picked.name, content: await picked.text() };
      setPreview(await post('/api/imports/preview', { file_name: next.name, content: next.content }));
      setFile(next);
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function confirm() {
    if (!file || busy) return;
    setBusy(true); setError('');
    try {
      const out = await post('/api/imports/commit', { file_name: file.name, content: file.content, replace_existing: replace });
      setDone(out); setPreview(null); setFile(null);
      onImported?.();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  const rows = preview?.rows || [];
  const existing = rows.filter((r) => r.exists).length;
  const count = replace ? rows.length : rows.length - existing;

  return (
    <section className="esx-card rsx-import" aria-labelledby="rsx-import-title">
      <div className="esx-head">
        <h3 id="rsx-import-title">Import results from another tool</h3>
        <button type="button" className="arx-link esx-head-action" onClick={onClose}>Close</button>
      </div>
      <p className="cbx-hint">sslscan XML, Nmap XML, testssl.sh JSON or CSV, or a CycloneDX CBOM in JSON. Up to 8 MB. Nothing is saved until you confirm. Do not upload private keys or passwords.</p>
      <button type="button" className="esx-btn-ghost" disabled={busy} onClick={() => inputRef.current?.click()}>Choose file…</button>
      <input ref={inputRef} type="file" accept=".xml,.json,.csv" hidden onChange={(e) => { pick(e.target.files?.[0]); e.target.value = ''; }} />
      {busy && <p className="cbx-hint" role="status">Reading…</p>}
      {error && <p className="arx-status arx-status-warn" role="alert">{error}</p>}
      {done && (
        <p className="rsx-import-done" role="status">
          Imported {done.imported} {done.imported === 1 ? 'entry' : 'entries'}.
          {done.skipped_existing > 0 && ` ${done.skipped_existing} already had a result and were left unchanged.`}
          {done.skipped_older > 0 && ` ${done.skipped_older} already had a newer result and were left unchanged.`}
        </p>
      )}
      {preview && file && (
        <>
          <p><b>{file.name}</b> · {preview.label} · {rows.length} {rows.length === 1 ? 'entry' : 'entries'}</p>
          <div className="arx-table rsx-import-table" tabIndex={0} role="region" aria-label="What the file holds">
            <table>
              <thead><tr><th>Host</th><th>Port</th><th>Protocols</th><th>Ciphers</th><th>Certificates</th><th>Open ports</th><th>Scan date</th><th>In inventory</th></tr></thead>
              <tbody>
                {rows.slice(0, 100).map((r) => (
                  <tr key={`${r.host}:${r.port}`}>
                    <td>{r.host}</td>
                    <td>{r.port || '—'}</td>
                    <td>{r.components ? `${r.components} CBOM components` : r.protocols.join(', ') || '—'}</td>
                    <td>{r.ciphers}</td>
                    <td>{r.certificates}</td>
                    <td>{r.open_ports}</td>
                    <td>{r.observed_at ? r.observed_at.slice(0, 10) : 'not in file'}</td>
                    <td>{r.exists ? 'Has a result' : 'New'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {rows.length > 100 && <p className="cbx-hint">The first 100 of {rows.length} are shown; all are imported.</p>}
          {rows.some((r) => !r.observed_at) && <p className="cbx-hint">Where the file has no scan date, the time of this import is used.</p>}
          {existing > 0 && (
            <label className="rsx-import-replace">
              <input type="checkbox" checked={replace} onChange={(e) => setReplace(e.target.checked)} />
              <span>Replace the current result of {existing} {existing === 1 ? 'entry' : 'entries'} already in the inventory (a newer result is never replaced)</span>
            </label>
          )}
          <button type="button" className="esx-btn-primary" disabled={busy || count === 0} onClick={confirm}>
            {count ? `Import ${count} ${count === 1 ? 'entry' : 'entries'}` : 'Nothing new to import'}
          </button>
        </>
      )}
    </section>
  );
}
