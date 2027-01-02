import React, { useState } from 'react';

// The result page of a source code scan (Scan History). Findings are places where an algorithm is
// mentioned, not proof that it is used.
const GROUPS = { vulnerable: 'Quantum vulnerable', weak: 'Weak today', review: 'Review', safe: 'Post-quantum', exposed: 'Exposed secret' };
const PAGE = 200;

export default function CodeScanResult({ scan }) {
  const report = scan?.result?.code_scan;
  const [algorithm, setAlgorithm] = useState('');
  const [comments, setComments] = useState(false);
  const [shown, setShown] = useState(PAGE);
  const all = report?.findings || [];
  const rows = all.filter((f) => (comments || !f.in_comment) && (!algorithm || f.algorithm === algorithm));

  return (
    <div className="cscan">
      <p><a href="/history">← Back to Scan History</a></p>
      <h2>Source code scan: {report?.folder || (scan?.request?.code_folder ?? '') || 'code folder'}</h2>
      <p className="cbx-hint">Scan {scan?.id} · {scan?.status}{scan?.message ? ` · ${scan.message}` : ''}</p>
      {!report ? <p className="cbx-hint" role="status">No results yet.</p> : (
        <>
          <p className="cbx-hint">
            {report.files_scanned} file(s) read, {report.files_skipped} skipped (too large or binary).
            {report.truncated ? ' The scan reached its limit, so this list is not complete.' : ''}
            {' '}A finding means the name or setting appears in a file, not that it is proven to be in use.
          </p>
          <section className="esx-card">
            <h3>By algorithm or setting</h3>
            <div className="cscan-wrap">
              <table className="cscan-table">
                <thead><tr><th>Algorithm / setting</th><th>Status</th><th>Severity</th><th>Mentions</th><th>Files</th></tr></thead>
                <tbody>
                  {report.summary.map((s) => (
                    <tr key={s.algorithm}>
                      <td><button type="button" className="arx-link" aria-pressed={algorithm === s.algorithm} onClick={() => { setAlgorithm(algorithm === s.algorithm ? '' : s.algorithm); setShown(PAGE); }}>{s.algorithm}</button></td>
                      <td>{GROUPS[s.quantum] || s.quantum}</td><td>{s.severity}</td><td>{s.count}</td><td>{s.files}</td>
                    </tr>
                  ))}
                  {!report.summary.length && <tr><td colSpan="5">No cryptography names or weak settings found (outside comments).</td></tr>}
                </tbody>
              </table>
            </div>
          </section>
          <section className="esx-card">
            <h3>Places{algorithm ? `: ${algorithm}` : ''} ({rows.length})</h3>
            <label className="cscan-check"><input type="checkbox" checked={comments} onChange={(e) => setComments(e.target.checked)} /> Include comment lines</label>
            <div className="cscan-wrap">
              <table className="cscan-table">
                <thead><tr><th>File</th><th>Line</th><th>Finding</th><th>Severity</th><th>What to do</th></tr></thead>
                <tbody>
                  {rows.slice(0, shown).map((f, i) => (
                    <tr key={`${f.file}:${f.line}:${f.algorithm}:${i}`}>
                      <td className="cscan-file">{f.file}</td><td>{f.line}</td><td>{f.algorithm}</td><td>{f.severity}</td><td>{f.advice}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            {rows.length > shown && <button type="button" className="esx-btn-ghost" onClick={() => setShown(shown + PAGE)}>Show more</button>}
          </section>
          {report.libraries.length > 0 && (
            <section className="esx-card">
              <h3>Crypto libraries</h3>
              <div className="cscan-wrap">
                <table className="cscan-table">
                  <thead><tr><th>Library</th><th>Version</th><th>Declared in</th></tr></thead>
                  <tbody>{report.libraries.map((l, i) => <tr key={`${l.file}:${l.line}:${i}`}><td>{l.name}</td><td>{l.version || 'Not stated'}</td><td className="cscan-file">{l.file}:{l.line}</td></tr>)}</tbody>
                </table>
              </div>
            </section>
          )}
        </>
      )}
    </div>
  );
}
