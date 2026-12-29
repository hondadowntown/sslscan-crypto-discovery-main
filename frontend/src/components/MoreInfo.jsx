import React, { useState } from 'react';

// Progressive disclosure: secondary explanations, technical attributes and notes sit in a
// closed section that opens in place. Nothing is removed: the content stays in the page,
// opens with a click or the keyboard (native <details>), and is read by screen readers.
// With `id`, the open / closed choice is remembered in this browser.
const KEY = (id) => `zeno_more_${id}`;

function readOpen(id, fallback) {
  if (!id) return fallback;
  try {
    const v = window.localStorage.getItem(KEY(id));
    return v === null ? fallback : v === '1';
  } catch {
    return fallback;
  }
}

export default function MoreInfo({ id, summary = 'How these figures are counted', defaultOpen = false, className = '', children }) {
  const [open, setOpen] = useState(() => readOpen(id, defaultOpen));
  const onToggle = (e) => {
    const next = e.currentTarget.open;
    setOpen(next);
    if (id) { try { window.localStorage.setItem(KEY(id), next ? '1' : '0'); } catch { /* storage off: still works for this visit */ } }
  };
  return (
    <details className={`ux-more ${className}`.trim()} open={open} onToggle={onToggle} data-more={id || undefined}>
      <summary>{summary}</summary>
      <div className="ux-more-body">{children}</div>
    </details>
  );
}
