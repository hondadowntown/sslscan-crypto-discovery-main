import React from 'react';

export default function AuditLogsPage({ audit }) {
  return (
    <section className="card">
      <div className="table">
        <table>
          <thead>
            <tr>
              <th>Time</th>
              <th>Actor</th>
              <th>Action</th>
              <th>Subject</th>
              <th>Details</th>
            </tr>
          </thead>
          <tbody>
            {audit.map((a) => (
              <tr key={a.id}>
                <td>{a.created_at}</td>
                <td>{a.actor}</td>
                <td>{a.action}</td>
                <td><code>{a.subject}</code></td>
                <td>{a.details}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}
