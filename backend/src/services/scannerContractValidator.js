/**
 * Shared Machine-Readable Scanner <-> SaaS Contract Loader & Validator (Sections 24, 25, 26)
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const CONTRACT_V2_PATH = path.resolve(__dirname, '../../../contracts/scanner-saas-contract.v2.json');

let cachedContract = null;

export function loadScannerSaasContract() {
  if (cachedContract) return cachedContract;
  cachedContract = JSON.parse(fs.readFileSync(CONTRACT_V2_PATH, 'utf8'));
  return cachedContract;
}

export function evaluateApiCompatibility(schemaVersion) {
  const contract = loadScannerSaasContract();
  const ver = String(schemaVersion || '2.0').trim();
  if (ver === '2.0' || ver === contract.contract_version) {
    return { compatible: true, status: 'compatible', schema_version: ver, contract_version: contract.contract_version };
  }
  if ((contract.supported_schema_versions || []).includes(ver)) {
    return { compatible: true, status: 'compatible_legacy', schema_version: ver, contract_version: contract.contract_version };
  }
  return {
    compatible: false,
    status: 'incompatible',
    schema_version: ver,
    contract_version: contract.contract_version,
    reason: `Unsupported scanner schema_version "${ver}". Supported versions: ${(contract.supported_schema_versions || []).join(', ')}.`,
  };
}

/**
 * Validate any inbound worker operation payload against `contracts/scanner-saas-contract.v2.json`.
 */
export function validateContractOperation(operationName, payload = {}, direction = 'request') {
  const contract = loadScannerSaasContract();
  const op = contract.operations?.[operationName];
  if (!op) {
    return { valid: false, errors: [`Unknown contract operation "${operationName}".`] };
  }
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    return { valid: false, errors: [`${operationName} ${direction} payload must be a JSON object.`] };
  }

  const errors = [];
  const reqFields = direction === 'response' ? (op.required_response_fields || []) : (op.required_request_fields || []);
  for (const field of reqFields) {
    if (payload[field] === undefined || payload[field] === null || payload[field] === '') {
      errors.push(`Missing required ${direction} field "${field}" for ${operationName}.`);
    }
  }

  if (direction === 'request') {
    if (payload.schema_version !== undefined) {
      const compat = evaluateApiCompatibility(payload.schema_version);
      if (!compat.compatible) errors.push(compat.reason);
    }

    if (operationName === 'submit_results') {
      const res = payload.result;
      if (!res || typeof res !== 'object') {
        errors.push('submit_results.result must be an object.');
      } else {
        for (const rf of op.required_result_fields || []) {
          if (!res[rf]) errors.push(`submit_results.result.${rf} is required.`);
        }
        if (res.target && (!res.target.host || typeof res.target.host !== 'string')) {
          errors.push('submit_results.result.target.host must be a non-empty string.');
        }
      }
    }

    if (operationName === 'ack_control' && payload.ack_state) {
      if (!(op.allowed_ack_states || []).includes(payload.ack_state)) {
        errors.push(`ack_control.ack_state must be one of: ${(op.allowed_ack_states || []).join(', ')}.`);
      }
    }
  }

  return {
    valid: errors.length === 0,
    contract_version: contract.contract_version,
    errors,
  };
}
