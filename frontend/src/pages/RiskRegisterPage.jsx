import React from 'react';
import { sevBadge } from '../utils/uiHelpers.js';

export default function RiskRegisterPage({ risks, updateTreatment }) {
  return (
    <section className="card">
      <div className="table register-table">
        <table>
          <thead>
            <tr>
              <th>Asset</th>
              <th>Rule</th>
              <th>Component</th>
              <th>Automated</th>
              <th>Effective</th>
              <th>State</th>
              <th>Treatment</th>
            </tr>
          </thead>
          <tbody>
            {risks.map((r) => (
              <tr key={r.id}>
                <td>{r.asset_id}</td>
                <td>{r.rule_id}</td>
                <td>{r.component}</td>
                <td><span className={sevBadge(r.automated_severity)}>{r.automated_severity}</span></td>
                <td><span className={sevBadge(r.effective_severity)}>{r.effective_severity}</span></td>
                <td>{r.state}</td>
                <td className="inline">
                  <button onClick={() => updateTreatment(r.id, 'In Progress')}>In Progress</button>
                  <button onClick={() => updateTreatment(r.id, 'Resolved')}>Resolve</button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}
