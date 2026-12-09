import React from 'react';

export default function SettingsPage({ theme = 'light', setTheme, username = 'admin' }) {
  const selectTheme = (next) => {
    setTheme?.(next);
  };

  return (
    <div className="eng-shell">
      <section className="eng-hero">
        <div className="eng-hero-grid" aria-hidden="true" />
        <div className="eng-hero-top">
          <div className="eng-hero-copy">
            <span className="eng-kicker">
              <span className="eng-kicker-dot" />
              06 ADMINISTRATION · WORKSPACE SETTINGS
            </span>
            <h2>Settings &amp; Appearance</h2>
          </div>
          <div className="diw-hero-actions">
            <div className="diw-hero-meta">
              <span className="diw-hero-pill">
                Active View: {theme === 'dark' ? 'Dark Mode' : 'Light Mode'}
              </span>
              <span className="diw-hero-pill">User: {username || 'admin'}</span>
            </div>
          </div>
        </div>
      </section>

      <section className="eng-panel">
        <div className="eng-panel-head">
          <span className="eng-badge-num">01</span>
          <div className="ov-panel-title-wrap">
            <h3>Interface View Mode (Light &amp; Dark)</h3>
            <p>Choose your preferred display theme. Your selection is saved automatically in this browser.</p>
          </div>
          <span className="eng-count-pill">2 Views</span>
        </div>

        <div className="eng-grid-2" style={{ gap: 16 }}>
          {/* Light Mode Card */}
          <button
            type="button"
            onClick={() => selectTheme('light')}
            aria-pressed={theme === 'light'}
            className={`eng-model-tile ${theme === 'light' ? 'active' : ''}`}
            style={{
              textAlign: 'left',
              padding: 18,
              display: 'flex',
              flexDirection: 'column',
              alignItems: 'stretch',
              gap: 12,
            }}
          >
            <div
              style={{
                borderRadius: 10,
                padding: 12,
                background: '#f2f5f8',
                border: '1px solid #d6dfe9',
                display: 'flex',
                flexDirection: 'column',
                gap: 8,
              }}
            >
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <span style={{ width: 68, height: 10, borderRadius: 4, background: '#174da1', display: 'inline-block' }} />
                <span style={{ width: 32, height: 10, borderRadius: 99, background: '#cbd5e1', display: 'inline-block' }} />
              </div>
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr', gap: 6 }}>
                <div style={{ height: 28, borderRadius: 6, background: '#ffffff', border: '1px solid #d6dfe9' }} />
                <div style={{ height: 28, borderRadius: 6, background: '#ffffff', border: '1px solid #d6dfe9' }} />
                <div style={{ height: 28, borderRadius: 6, background: '#ffffff', border: '1px solid #d6dfe9' }} />
              </div>
            </div>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <div>
                <strong style={{ display: 'block', fontSize: 15 }}>☀ Light View</strong>
                <small style={{ color: 'var(--muted)' }}>Crisp daytime executive workspace (default)</small>
              </div>
              <span className="eng-model-check" aria-hidden="true">
                {theme === 'light' ? '✓' : ''}
              </span>
            </div>
          </button>

          {/* Dark Mode Card */}
          <button
            type="button"
            onClick={() => selectTheme('dark')}
            aria-pressed={theme === 'dark'}
            className={`eng-model-tile ${theme === 'dark' ? 'active' : ''}`}
            style={{
              textAlign: 'left',
              padding: 18,
              display: 'flex',
              flexDirection: 'column',
              alignItems: 'stretch',
              gap: 12,
            }}
          >
            <div
              style={{
                borderRadius: 10,
                padding: 12,
                background: '#0b1120',
                border: '1px solid #1e293b',
                display: 'flex',
                flexDirection: 'column',
                gap: 8,
              }}
            >
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <span style={{ width: 68, height: 10, borderRadius: 4, background: '#3b82f6', display: 'inline-block' }} />
                <span style={{ width: 32, height: 10, borderRadius: 99, background: '#334155', display: 'inline-block' }} />
              </div>
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr', gap: 6 }}>
                <div style={{ height: 28, borderRadius: 6, background: '#111827', border: '1px solid #1f2937' }} />
                <div style={{ height: 28, borderRadius: 6, background: '#111827', border: '1px solid #1f2937' }} />
                <div style={{ height: 28, borderRadius: 6, background: '#111827', border: '1px solid #1f2937' }} />
              </div>
            </div>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <div>
                <strong style={{ display: 'block', fontSize: 15 }}>🌙 Dark View</strong>
                <small style={{ color: 'var(--muted)' }}>Low-glare dark SOC / operations console</small>
              </div>
              <span className="eng-model-check" aria-hidden="true">
                {theme === 'dark' ? '✓' : ''}
              </span>
            </div>
          </button>
        </div>
      </section>
    </div>
  );
}
