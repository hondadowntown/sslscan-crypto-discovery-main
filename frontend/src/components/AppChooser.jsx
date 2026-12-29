import React, { useEffect, useRef } from 'react';
import { APPS, displayUrl } from '../utils/appChoice.js';

// Prompt 25: shown after sign-in. Two cards; the main app opens here, the second app's link is
// followed in the same tab. Nothing is sent to the server.
export default function AppChooser({ actor = '', onChoose, onSignOut }) {
  const headRef = useRef(null);
  useEffect(() => { headRef.current?.focus(); }, []);
  return (
    <div className="login-shell apx-shell">
      <main className="apx-card" aria-labelledby="apx-title">
        <img src="/zeno-logo.png" alt="ZENO Post Quantum Clarity" className="login-logo" />
        <h1 id="apx-title" ref={headRef} tabIndex={-1}>Choose an application</h1>
        <p className="apx-sub">{actor ? <>Signed in as <strong>{actor}</strong>. </> : null}Where do you want to go?</p>
        <ul className="apx-grid">
          {APPS.map((a) => (
            <li key={a.id}>
              <button type="button" className={`apx-app apx-app-${a.id}`} onClick={() => onChoose(a)} data-app={a.id}>
                <span className="apx-name">{a.name}</span>
                <span className="apx-about">{a.about}</span>
                <span className="apx-url">{displayUrl(a.url)}</span>
                <span className="apx-go" aria-hidden="true">Open →</span>
              </button>
            </li>
          ))}
        </ul>
        {onSignOut && <p className="apx-foot"><button type="button" className="apx-link" onClick={onSignOut}>Sign out</button></p>}
      </main>
    </div>
  );
}
