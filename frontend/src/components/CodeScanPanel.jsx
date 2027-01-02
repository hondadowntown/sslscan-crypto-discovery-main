import React, { useState } from 'react';
import { apiFetch } from '../api.js';

// Start a source code scan: a scanner reads a folder from its own "code" folder. The code stays on the
// scanner; only file names, line numbers and algorithm names come back.
export default function CodeScanPanel({ workers, isOnline, onStarted, onClose }) {
  const capable = (workers || []).filter((w) => Array.isArray(w.metadata?.code_folders));
  const [scannerId, setScannerId] = useState('');
  const [folder, setFolder] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [done, setDone] = useState(null);
  const scanner = capable.find((w) => w.id === scannerId) || capable.find(isOnline) || capable[0];

  async function start() {
    setBusy(true); setError(''); setDone(null);
    try {
      const out = await apiFetch('/api/scans', {
        method: 'POST',
        body: JSON.stringify({ scan_mode: 'source_code', folder, assigned_scanner_id: scanner.id, authorized: true }),
      });
      setDone(out);
      onStarted?.();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="esx-card rsx-import" aria-labelledby="rsx-code-title">
      <div className="esx-head">
        <h3 id="rsx-code-title">Scan source code</h3>
        <button type="button" className="arx-link esx-head-action" onClick={onClose}>Close</button>
      </div>
      <p className="cbx-hint">Finds where cryptography is mentioned in your code, and settings in Dockerfiles, Terraform and config files that switch protection off. Put the project in the scanner&apos;s <code>code</code> folder. Files are only read, never built or run, and the code itself stays on the scanner.</p>
      {!scanner ? (
        <p className="cbx-hint" role="status">No scanner can scan source code yet. Update the scanner, create a <code>code</code> folder next to its <code>docker-compose.yml</code> and start it again.</p>
      ) : (
        <div className="rsx-code-form">
          <label>Scanner
            <select value={scanner.id} onChange={(e) => { setScannerId(e.target.value); setFolder(''); }}>
              {capable.map((w) => <option key={w.id} value={w.id}>{w.id}{isOnline(w) ? '' : ' (offline)'}</option>)}
            </select>
          </label>
          <label>Folder
            <select value={folder} onChange={(e) => setFolder(e.target.value)}>
              <option value="">Everything in the code folder</option>
              {scanner.metadata.code_folders.map((f) => <option key={f} value={f}>{f}</option>)}
            </select>
          </label>
          <button type="button" className="esx-btn-primary" disabled={busy} onClick={start}>{busy ? 'Starting…' : 'Start code scan'}</button>
        </div>
      )}
      {error && <p className="rsx-import-error" role="alert">{error}</p>}
      {done && <p className="cbx-hint" role="status">Code scan requested. Open it in <a href={`/history/scan/${encodeURIComponent(done.id)}`}>Scan History</a>; results appear when the scanner finishes.</p>}
    </section>
  );
}
