import React, { useState } from 'react';

// The result page of an AWS scan (Scan History).
const STATUS = { risk: 'Risk', unknown: 'Not checked', ok: 'OK' };
const QUANTUM = { vulnerable: 'Quantum vulnerable', safe: 'Quantum safe' };
const PAGE = 200;

export default function CloudScanResult({ scan }) {
  const report = scan?.result?.cloud_scan;
  const [only, setOnly] = useState('');
  const [shown, setShown] = useState(PAGE);
  const rows = (report?.items || []).filter((i) => !only || i.status === only);

  return (
    <div className="cscan">
      <p><a href="/history">← Back to Scan History</a></p>
      <h2>AWS scan: {report?.account || scan?.request?.cloud_account || ''}</h2>
      <p className="cbx-hint">Scan {scan?.id} · {scan?.status}{scan?.message ? ` · ${scan.message}` : ''}</p>
      {!report ? <p className="cbx-hint" role="status">No results yet.</p> : (
        <>
          <p className="cbx-hint">
            Account {report.account_id} · {report.regions.length} region(s): {report.regions.join(', ')}.
            {report.truncated ? ' The scan reached its limit, so this list is not complete.' : ''}
            {' '}These results stay on this scan; they are not added to the Risk Register or Inventory.
          </p>
          <section className="esx-card">
            <h3>Checks ({rows.length})</h3>
            <label className="cscan-check">Show
              <select value={only} onChange={(e) => { setOnly(e.target.value); setShown(PAGE); }}>
                <option value="">Everything</option>
                {Object.entries(STATUS).map(([id, label]) => <option key={id} value={id}>{label} ({report.counts[id]})</option>)}
              </select>
            </label>
            <div className="cscan-wrap">
              <table className="cscan-table">
                <thead><tr><th>Result</th><th>Severity</th><th>Service</th><th>Region</th><th>Resource</th><th>Check</th><th>Quantum</th><th>Details</th></tr></thead>
                <tbody>
                  {rows.slice(0, shown).map((i, n) => (
                    <tr key={`${i.service}:${i.region}:${i.resource}:${i.check}:${n}`}>
                      <td>{STATUS[i.status] || i.status}</td><td>{i.status === 'risk' ? i.severity : ''}</td><td>{i.service}</td><td>{i.region}</td>
                      <td className="cscan-file">{i.resource}</td><td>{i.check}</td><td>{QUANTUM[i.quantum] || ''}</td><td>{i.summary}</td>
                    </tr>
                  ))}
                  {!rows.length && <tr><td colSpan="8">Nothing to show.</td></tr>}
                </tbody>
              </table>
            </div>
            {rows.length > shown && <button type="button" className="esx-btn-ghost" onClick={() => setShown(shown + PAGE)}>Show more</button>}
          </section>
        </>
      )}
    </div>
  );
}
