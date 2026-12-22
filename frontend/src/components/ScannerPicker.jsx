import React, { useEffect, useState } from 'react';

const ago = (secs) => {
  if (secs == null) return '—';
  if (secs < 60) return 'just now';
  return `${Math.round(secs / 60)} min ago`;
};

// Asks which connected scanner should run the scan. Shown only when more than one is connected.
// request = { title, detail, scanners, requireKey }; onDone(id | null for "any" | false for cancel).
export default function ScannerPicker({ request, onDone }) {
  const [pick, setPick] = useState('');
  useEffect(() => {
    if (request) setPick(request.scanners[0]?.id || '');
  }, [request]);
  useEffect(() => {
    if (!request) return undefined;
    const onKey = (e) => { if (e.key === 'Escape') onDone(false); };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [request, onDone]);
  if (!request) return null;

  return (
    <div className="six-backdrop" role="presentation" onMouseDown={(e) => { if (e.target === e.currentTarget) onDone(false); }}>
      <div className="spx-dialog" role="dialog" aria-modal="true" aria-label="Choose a scanner">
        <header className="six-head">
          <div>
            <h3>{request.title || 'Which scanner should run this scan?'}</h3>
            <span>{request.detail || `${request.scanners.length} scanners are connected. Pick the one inside the network of the targets.`}</span>
          </div>
          <button type="button" className="six-x" onClick={() => onDone(false)} aria-label="Close">×</button>
        </header>
        <ul className="spx-list">
          {request.scanners.map((w) => {
            const disabled = request.requireKey && !(w.metadata?.cred_public_key && w.metadata?.cred_key_id);
            return (
              <li key={w.id}>
                <label className={`spx-item ${pick === w.id ? 'is-on' : ''} ${disabled ? 'is-off' : ''}`}>
                  <input type="radio" name="spx" value={w.id} checked={pick === w.id} disabled={disabled} onChange={() => setPick(w.id)} />
                  <span className="spx-main">
                    <strong>{w.id}</strong>
                    <small>
                      Signed in {ago(w.seconds_ago)}
                      {w.metadata?.last_scan_id ? ` · last scan ${w.metadata.last_scan_id}` : ''}
                      {disabled ? ' · cannot take a typed login (old scanner version)' : ''}
                    </small>
                  </span>
                  <span className="spx-dot" />
                </label>
              </li>
            );
          })}
          {!request.requireKey && (
            <li>
              <label className={`spx-item ${pick === '' ? 'is-on' : ''}`}>
                <input type="radio" name="spx" value="" checked={pick === ''} onChange={() => setPick('')} />
                <span className="spx-main">
                  <strong>Any connected scanner</strong>
                  <small>The first scanner that asks for work takes it. Use only if every scanner can reach the targets.</small>
                </span>
              </label>
            </li>
          )}
        </ul>
        <footer className="six-foot">
          <span className="esx-muted esx-note">A host or subnet is only found if the chosen scanner&apos;s network can reach it.</span>
          <div className="six-foot-btns">
            <button type="button" className="esx-btn-ghost" onClick={() => onDone(false)}>Cancel</button>
            <button type="button" className="esx-btn-primary" disabled={request.requireKey && !pick} onClick={() => onDone(pick || null)}>Send to {pick || 'any scanner'}</button>
          </div>
        </footer>
      </div>
    </div>
  );
}
