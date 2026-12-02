import React from 'react';

export default function AnalyticsPage({ analytics }) {
  return (
    <section className="card">
      <h2>Protocol &amp; PQC Adoption</h2>
      <p>
        <strong>Total assets:</strong> {analytics?.total_assets ?? 0} · <strong>Hybrid/PQC ready:</strong> {analytics?.hybrid_ready_assets ?? 0}
      </p>
      <div className="table">
        <table>
          <thead>
            <tr><th>Protocol</th><th>Enabled Assets</th></tr>
          </thead>
          <tbody>
            {Object.entries(analytics?.protocol_counts || {}).map(([proto, count]) => (
              <tr key={proto}><td>{proto}</td><td>{count}</td></tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}
