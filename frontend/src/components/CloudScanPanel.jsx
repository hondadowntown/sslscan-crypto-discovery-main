import React, { useState } from 'react';
import { apiFetch } from '../api.js';

// Start an AWS scan: a scanner reads one account with a read-only login saved on that scanner.
// The app only ever sees the login's name.
export default function CloudScanPanel({ workers, isOnline, onStarted, onClose }) {
  const capable = (workers || []).filter((w) => Array.isArray(w.metadata?.cloud_accounts) && w.metadata.cloud_accounts.length);
  const [scannerId, setScannerId] = useState('');
  const [account, setAccount] = useState('');
  const [regions, setRegions] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [done, setDone] = useState(null);
  const scanner = capable.find((w) => w.id === scannerId) || capable.find(isOnline) || capable[0];
  const accounts = scanner?.metadata.cloud_accounts || [];
  const chosen = accounts.includes(account) ? account : accounts[0];

  async function start() {
    setBusy(true); setError(''); setDone(null);
    try {
      const out = await apiFetch('/api/scans', {
        method: 'POST',
        body: JSON.stringify({ scan_mode: 'cloud', cloud_account: chosen, cloud_regions: regions, assigned_scanner_id: scanner.id, authorized: true }),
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
    <section className="esx-card rsx-import" aria-labelledby="rsx-cloud-title">
      <div className="esx-head">
        <h3 id="rsx-cloud-title">Scan AWS account</h3>
        <button type="button" className="arx-link esx-head-action" onClick={onClose}>Close</button>
      </div>
      <p className="cbx-hint">Reads encryption settings of load balancers, certificates (ACM), keys (KMS), databases (RDS), disks (EBS) and CloudFront. Only settings are read, never your data. The access key stays on the scanner.</p>
      {!scanner ? (
        <p className="cbx-hint" role="status">No scanner has an AWS login yet. Add a read-only one (policy <code>SecurityAudit</code>) to the scanner&apos;s <code>config/credentials.json</code> and restart it.</p>
      ) : (
        <div className="rsx-code-form">
          <label>Scanner
            <select value={scanner.id} onChange={(e) => setScannerId(e.target.value)}>
              {capable.map((w) => <option key={w.id} value={w.id}>{w.id}{isOnline(w) ? '' : ' (offline)'}</option>)}
            </select>
          </label>
          <label>AWS login
            <select value={chosen} onChange={(e) => setAccount(e.target.value)}>
              {accounts.map((a) => <option key={a} value={a}>{a}</option>)}
            </select>
          </label>
          <label>Regions (optional)
            <input type="text" value={regions} placeholder="us-east-1, eu-west-1" onChange={(e) => setRegions(e.target.value)} />
          </label>
          <button type="button" className="esx-btn-primary" disabled={busy} onClick={start}>{busy ? 'Starting…' : 'Start AWS scan'}</button>
        </div>
      )}
      {error && <p className="rsx-import-error" role="alert">{error}</p>}
      {done && <p className="cbx-hint" role="status">AWS scan requested. Open it in <a href={`/history/scan/${encodeURIComponent(done.id)}`}>Scan History</a>; results appear when the scanner finishes.</p>}
    </section>
  );
}
