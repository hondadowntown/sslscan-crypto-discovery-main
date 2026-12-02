import React from 'react';

export default function ScannerSetupPage({ workers }) {
  return (
    <section className="card">
      <h2>Remote Python Workers</h2>
      <p className="muted">
        Run <code>python worker/worker.py --api-url http://&lt;NODE_IP&gt;:8010 --token &lt;WORKER_TOKEN&gt;</code> on remote scanner machines.
      </p>
      <div className="table">
        <table>
          <thead>
            <tr>
              <th>Worker ID</th>
              <th>Hostname</th>
              <th>Docker</th>
              <th>SSLScan Version</th>
              <th>Last Seen</th>
            </tr>
          </thead>
          <tbody>
            {workers.map((w) => (
              <tr key={w.id}>
                <td><code>{w.id}</code></td>
                <td>{w.hostname}</td>
                <td>{w.docker_available ? 'Available' : 'Unavailable'}</td>
                <td>{w.scanner_version || '-'}</td>
                <td>{w.last_seen}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}
