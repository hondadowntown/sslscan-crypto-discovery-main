// AWS encryption settings scan. A scanner reads one account with a read-only login saved on the scanner.
// Like a source code scan it is not a network target: it never creates an asset, a risk or a catalogue entry.
const NAME_RE = /^[A-Za-z0-9._-]{1,64}$/;
const REGION_RE = /^[a-z]{2}(-gov)?-[a-z]+-\d{1,2}$/;

export const isCloudScanRequest = (request) => String(request?.scan_mode || '').toLowerCase() === 'cloud';

const parse = (v) => { if (typeof v !== 'string') return v || {}; try { return JSON.parse(v); } catch { return {}; } };

/** The AWS logins a scanner offers (names only), or null when it has none. */
export function cloudAccountsOf(workerRow) {
  const names = parse(workerRow?.metadata).cloud_accounts;
  return Array.isArray(names) && names.length ? names.filter((n) => typeof n === 'string') : null;
}

const refuse = (message) => Object.assign(new Error(message), { status: 400 });

/** Checks a request for a cloud scan and picks the scanner that holds the login. */
export function planCloudScan(body, workerRows) {
  const account = String(body.cloud_account || '').trim();
  if (!NAME_RE.test(account)) throw refuse('Choose the AWS login to scan with.');
  const raw = Array.isArray(body.cloud_regions) ? body.cloud_regions : String(body.cloud_regions || '').split(/[\s,;]+/);
  const regions = [...new Set(raw.map((r) => String(r).trim().toLowerCase()).filter(Boolean))];
  if (regions.length > 30 || regions.some((r) => !REGION_RE.test(r))) {
    throw refuse('Give AWS region names such as us-east-1, separated by commas.');
  }
  const owners = (workerRows || []).filter((w) => cloudAccountsOf(w)?.includes(account));
  const wanted = body.assigned_scanner_id && body.assigned_scanner_id !== 'auto' ? String(body.assigned_scanner_id) : null;
  const scanner = wanted ? owners.find((w) => w.id === wanted) : owners[0];
  if (!scanner) throw refuse(`The AWS login "${account}" is not set up on ${wanted ? `scanner "${wanted}"` : 'any connected scanner'}.`);
  return {
    host: `cloud:${account}`,
    name: account,
    request: { scan_mode: 'cloud', cloud_account: account, cloud_regions: regions, assigned_scanner_id: scanner.id },
  };
}
