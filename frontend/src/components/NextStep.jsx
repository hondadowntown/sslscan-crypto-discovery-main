import React from 'react';

// Contextual next step in the 5D methodology, at the end of a screen. It only navigates.
export default function NextStep({ step, targetLabel, onNavigate }) {
  if (!step || !onNavigate) return null;
  return (
    <section className="ux-next" aria-labelledby="ux-next-title">
      <div className="ux-next-text">
        <span className="ux-next-kicker">Next step · {step.stage}</span>
        <h2 id="ux-next-title">{step.title}</h2>
        <p>{step.why}</p>
      </div>
      <button type="button" className="ux-next-btn" onClick={() => onNavigate(step.to)}>
        Open {targetLabel || step.to}<span aria-hidden="true"> →</span>
      </button>
    </section>
  );
}
