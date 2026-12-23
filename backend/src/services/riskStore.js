// Shared rules for rows in the `risks` table, used by the scanner result path (routes/worker.js)
// and the backend rules (services/evidenceProcessor.js), so both write the same id and length.
import crypto from 'node:crypto';

// risks.component is VARCHAR(255). A subnet scan can join the same value once per host
// ("tls 1.1, tls 1.1, ..."), which made the whole result fail to save and the scan run again.
export function cleanRiskComponent(value) {
  let text = String(value || '').trim() || 'endpoint';
  if (text.includes(',')) text = [...new Set(text.split(/\s*,\s*/).filter(Boolean))].join(', ');
  return text.length > 255 ? `${text.slice(0, 252)}...` : text;
}

// One risk per asset, rule and component.
export function riskIdFor(assetId, ruleId, component) {
  return crypto.createHash('sha256').update(`${assetId}|${ruleId}|${component}`).digest('hex').slice(0, 24);
}
