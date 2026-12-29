import React, { useEffect, useRef } from 'react';
import { detailGroups } from '../utils/registerView.js';
import { ScopeContextBar } from './ScopeContext.jsx';

// Row details for a register record: every field, grouped and labelled, plus the raw record as the
// API sent it. A dialog: focus moves in, Tab stays inside, Escape closes, focus returns to the opener.
const slug = (s) => String(s).toLowerCase().replace(/[^a-z0-9]+/g, '-');

// children: extra sections shown after the fields, before the raw record (for example the evidence
// records behind an aggregate row).
// raw: the record exactly as the API sent it, when row is a view of it (defaults to row); null when
// the row is computed on the page and there is no API record to show.
export default function RecordDrawer({ row, fields, title, kicker, onClose, children = null, raw = undefined }) {
  const ref = useRef(null);
  const openerRef = useRef(undefined);
  const closeRef = useRef(onClose);
  closeRef.current = onClose;
  if (openerRef.current === undefined) openerRef.current = typeof document !== 'undefined' ? document.activeElement : null;

  useEffect(() => {
    const opener = openerRef.current;
    const node = ref.current;
    node?.querySelector('h2')?.focus();
    const onKey = (e) => {
      if (e.key === 'Escape') { e.preventDefault(); closeRef.current(); return; }
      if (e.key !== 'Tab' || !node) return;
      // Only what can take focus now: the raw record inside a closed <details> cannot.
      const f = [...node.querySelectorAll('button:not([disabled]), [href], summary, [tabindex="0"]')].filter((el) => {
        const closed = el.closest('details:not([open])');
        return el.getClientRects().length > 0 && (!closed || el.parentElement === closed && el.tagName === 'SUMMARY');
      });
      if (!f.length) return;
      const first = f[0]; const last = f[f.length - 1];
      if (e.shiftKey && (document.activeElement === first || !node.contains(document.activeElement))) { e.preventDefault(); last.focus(); }
      else if (!e.shiftKey && (document.activeElement === last || !node.contains(document.activeElement))) { e.preventDefault(); first.focus(); }
    };
    window.addEventListener('keydown', onKey);
    return () => {
      window.removeEventListener('keydown', onKey);
      setTimeout(() => {
        if (node && node.isConnected) return;
        if (opener && opener.isConnected && typeof opener.focus === 'function') opener.focus();
      }, 0);
    };
  }, []);

  const groups = detailGroups(row, fields);
  const total = groups.reduce((n, g) => n + g.items.length, 0);
  const filled = groups.reduce((n, g) => n + g.items.filter((i) => !i.empty).length, 0);

  return (
    <div className="drawer-backdrop cbx-backdrop" onClick={onClose}>
      <aside ref={ref} className="drawer cbx-drawer rgx-drawer" role="dialog" aria-modal="true" aria-labelledby="rgx-drawer-title" onClick={(e) => e.stopPropagation()}>
        <div className="cbx-drawer-head">
          <div>
            {kicker && <span className="cbx-kicker">{kicker}</span>}
            <h2 id="rgx-drawer-title" tabIndex={-1}>{title}</h2>
            <small className="cbx-hint">{total} fields, {filled} with a value</small>
            <ScopeContextBar compact />
          </div>
          <button type="button" className="esx-btn-ghost" onClick={onClose} aria-label="Close details">Close</button>
        </div>
        {groups.map((g) => (
          <section key={g.group} className="cbx-sect" aria-labelledby={`rgx-g-${slug(g.group)}`}>
            <h3 id={`rgx-g-${slug(g.group)}`}>{g.group}</h3>
            <dl className="rgx-dl">
              {g.items.map((i) => (
                <div key={i.key}>
                  <dt>{i.label}</dt>
                  <dd>{i.empty ? <span className="cbx-hint">Not recorded</span> : i.value}</dd>
                </div>
              ))}
            </dl>
          </section>
        ))}
        {children}
        {raw !== null && (
          <details className="cbx-sect rgx-raw">
            <summary>Raw record (as returned by the API)</summary>
            <pre tabIndex={0}>{JSON.stringify(raw === undefined ? row : raw, null, 2)}</pre>
          </details>
        )}
      </aside>
    </div>
  );
}
