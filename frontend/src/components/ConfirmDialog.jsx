import React, { useRef } from 'react';
import { useModalFocus } from './TreatmentDialog.jsx';

// A plain confirmation for an action with consequences (for example queuing scans). Nothing happens
// until the confirm button is pressed; Cancel, Escape or a click outside closes it without a request.
// Same modal behaviour and look as the treatment confirmation.
export default function ConfirmDialog({ title, children, confirmLabel, onCancel, onConfirm }) {
  const ref = useRef(null);
  const busyRef = useRef(false);
  const cancelRef = useRef(onCancel);
  cancelRef.current = onCancel;
  useModalFocus(ref, busyRef, cancelRef);
  const confirm = () => { if (busyRef.current) return; busyRef.current = true; onConfirm(); };

  return (
    <div className="six-backdrop" role="presentation" onMouseDown={(e) => { if (e.target === e.currentTarget) onCancel(); }}>
      <div ref={ref} className="rrx-dialog" role="dialog" aria-modal="true" aria-labelledby="cfx-dlg-title" aria-describedby="cfx-dlg-desc">
        <h2 id="cfx-dlg-title" tabIndex={-1}>{title}</h2>
        <div id="cfx-dlg-desc" className="cfx-body">{children}</div>
        <div className="rrx-dlg-actions">
          <button type="button" className="esx-btn-ghost" onClick={onCancel}>Cancel</button>
          <button type="button" className="esx-btn-primary" onClick={confirm}>{confirmLabel}</button>
        </div>
      </div>
    </div>
  );
}
