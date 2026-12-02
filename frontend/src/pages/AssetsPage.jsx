import React from 'react';
import { apiDownload } from '../api.js';

export default function AssetsPage({ assets, setMessage }) {
  return (
    <section className="card">
      <div className="action-row" style={{ marginBottom: 12 }}>
        <button
          type="button"
          className="secondary"
          onClick={() => apiDownload('/api/cbom?version=1.7&download=1', 'zeno-cbom-1.7.json').catch((err) => setMessage({ type: 'error', text: err.message }))}
        >
          Export CycloneDX CBOM 1.7
        </button>
        <button
          type="button"
          className="secondary"
          onClick={() => apiDownload('/api/cbom?version=1.6&download=1', 'zeno-cbom-1.6.json').catch((err) => setMessage({ type: 'error', text: err.message }))}
        >
          Export CycloneDX CBOM 1.6
        </button>
      </div>
      <div className="table">
        <table>
          <thead>
            <tr>
              <th>Application</th>
              <th>Asset Name</th>
              <th>Asset Type</th>
              <th>Target</th>
              <th>Environment</th>
              <th>Deployment Model</th>
              <th>Hosting Platform</th>
              <th>Location</th>
              <th>Latest Scan</th>
            </tr>
          </thead>
          <tbody>
            {assets.map((a) => {
              const ctx = a.context || {};
              return (
                <tr key={a.id}>
                  <td>{ctx.application_name || '-'}</td>
                  <td>{ctx.asset_name || '-'}</td>
                  <td>{ctx.asset_type || '-'}</td>
                  <td>{a.id}</td>
                  <td>{ctx.environment || '-'}</td>
                  <td>{ctx.deployment_type || '-'}</td>
                  <td>{ctx.hosting_type || '-'}</td>
                  <td>{ctx.location || '-'}</td>
                  <td><code>{a.latest_scan_id || '-'}</code></td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </section>
  );
}
