import React from 'react';

// The three 01 Define steps. Earlier steps are done and can be opened; later ones open only when allowed.
const STEPS = [
  { tab: 'new', key: 'define-scope', label: 'Engagement & Scope' },
  { tab: 'priorities', key: 'define-priorities', label: 'Business Priorities' },
  { tab: 'architecture', key: 'define-arch', label: 'Architecture & DIWs' },
];

export default function EngagementSteps({ active, navigate, allowForward = false }) {
  return (
    <ol className="esx-steps" aria-label="Engagement workflow">
      {STEPS.map((s, i) => {
        const done = i < active;
        const current = i === active;
        const canOpen = navigate && !current && (done || allowForward);
        return (
          <li
            key={s.tab}
            className={done ? 'is-done' : current ? 'is-active' : canOpen ? 'is-next' : ''}
            onClick={canOpen ? () => navigate(s.tab, s.key) : undefined}
            aria-current={current ? 'step' : undefined}
          >
            <span>{done ? '✓' : i + 1}</span>
            {s.label}
          </li>
        );
      })}
    </ol>
  );
}
