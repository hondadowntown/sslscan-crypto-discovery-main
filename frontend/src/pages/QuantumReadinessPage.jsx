import React from 'react';
import QuantumReadinessView from '../QuantumReadinessView.jsx';

export default function QuantumReadinessPage({ assets, assetFilter }) {
  const readinessRecords = assets
    .filter((a) => !assetFilter || a.id === assetFilter)
    .map((a) => ({
      id: a.latest_scan_id || a.id,
      host: a.host,
      port: a.port,
      asset_metadata: a.context || {},
      result: a.latest,
    }));
  const firstMeta = readinessRecords[0]?.asset_metadata || {};

  return (
    <QuantumReadinessView
      records={readinessRecords}
      appName={assetFilter ? (firstMeta.application_name || firstMeta.asset_name || assetFilter) : 'All Scanned Applications'}
      environment={assetFilter ? (firstMeta.environment || 'Production') : 'All Environments'}
      reference="PQC-ASMT-001"
    />
  );
}
