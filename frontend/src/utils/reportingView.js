// PAGE-025 Progress & Reporting: stage facts counted from the loaded data, the scan/run definitions
// Scan History uses, and the export pack with what each file contains. No composite score: every
// number here is a count of rows the page loaded, with its rule written next to it.
import { buildRuns } from './historyView.js';
import { scanStatusGroup } from './scanStatus.js';
import { riskRows, normSeverity } from './riskRegisterView.js';
import { progressOf } from './roadmapView.js';
import { scopeState } from './refreshView.js';
import { isScannerOnline } from './uiHelpers.js';

// Hosts seen in stored scan results: an asset's discovered hosts when the scan found several,
// otherwise the asset itself. An asset with no stored result is "never scanned", not a host.
export function hostCounts(assets = []) {
  const hosts = new Set();
  const tls = new Set();
  let never = 0;
  for (const a of assets || []) {
    const latest = a?.latest;
    if (!latest) { never++; continue; }
    const sub = latest.discovered_hosts || [];
    const items = sub.length ? sub.map((h) => ({ id: h.host || h.ip || a.id, r: h })) : [{ id: a.id, r: latest }];
    for (const { id, r } of items) {
      hosts.add(id);
      if (r?.crypto_summary?.encryption_enabled === 'Yes' || (r?.certificates || []).length > 0) tls.add(id);
    }
  }
  return { hosts: hosts.size, tls: tls.size, nonTls: hosts.size - tls.size, assets: (assets || []).length, withResult: (assets || []).length - never, never };
}

// Scans and runs, as Scan History defines them: a run is one start (a scope start, a re-scan, a
// scheduled run or a reassessment) and holds one scan per target.
export function scanCounts(scans = []) {
  const by = { ACTIVE: 0, COMPLETED: 0, FAILED: 0, STOPPED: 0, OTHER: 0 };
  let warnings = 0;
  for (const s of scans || []) {
    by[scanStatusGroup(s)]++;
    if (s?.status === 'Completed with Warnings') warnings++;
  }
  const runs = buildRuns(scans || []);
  return { scans: (scans || []).length, ...by, warnings, runs: runs.length, runsWithCompleted: runs.filter((r) => r.completed > 0).length, multiScanRuns: runs.filter((r) => r.scans.length > 1).length, runList: runs };
}

// Completed scans (with or without warnings): the rows of the audit bundle table, each with its run.
export function bundleRows(scans = []) {
  const runs = buildRuns(scans || []);
  const runOf = new Map();
  for (const r of runs) for (const s of r.scans) runOf.set(s.id, r);
  return (scans || [])
    .filter((s) => scanStatusGroup(s) === 'COMPLETED')
    .map((s) => {
      const r = runOf.get(s.id);
      return {
        ...s,
        target: Number(s.port) > 0 ? `${s.host}:${s.port}` : s.host,
        application: s.asset_metadata?.application_name || 'Not recorded',
        run_key: r?.runId || r?.key || '',
        run_label: r ? `${r.scans.length === 1 ? '1 scan' : `${r.scans.length} scans`} · ${r.runId ? r.runId : 'grouped by time'}` : '—',
        finished_at: s.completed_at || null,
      };
    })
    .sort((a, b) => String(b.finished_at || b.created_at || '').localeCompare(String(a.finished_at || a.created_at || '')));
}

export function riskCounts(risks = []) {
  const rows = riskRows(risks || []);
  const p = progressOf(rows);
  const sev = (k) => rows.filter((r) => normSeverity(r.severity) === k).length;
  return { ...p, high: sev('High'), critical: sev('Critical') };
}

// Stage facts. "status" says what the data shows, never a percentage: started | none | external.
export function stageFacts({ assets = [], scans = [], scopes = [], risks = [], workers = [] } = {}) {
  const h = hostCounts(assets);
  const s = scanCounts(scans);
  const r = riskCounts(risks);
  const sc = { total: (scopes || []).length, ready: 0, started: 0, other: 0 };
  for (const x of scopes || []) sc[scopeState(x)]++;
  const online = (workers || []).filter((w) => isScannerOnline(w)).length;
  return [
    { id: 'define', code: '01 Define', label: 'Engagement scope', tab: 'start', link: 'Run Scan',
      status: sc.total ? 'started' : 'none',
      facts: [`${sc.total} saved scope${sc.total === 1 ? '' : 's'}`, `${sc.started} already scanned`, `${sc.ready} ready to start`, `${sc.other} not authorized yet`],
      rule: 'Counts the saved scopes and their stored status.' },
    { id: 'discover', code: '02 Discover', label: 'Collection and inventory', tab: 'history', link: 'Scan History',
      status: s.COMPLETED ? 'started' : 'none',
      facts: [`${s.COMPLETED} completed scan${s.COMPLETED === 1 ? '' : 's'} in ${s.runsWithCompleted} run${s.runsWithCompleted === 1 ? '' : 's'}`, `${s.ACTIVE} in progress · ${s.FAILED} failed · ${s.STOPPED} stopped`, `${h.withResult} of ${h.assets} assets have a result · ${h.never} never scanned`, `${h.hosts} hosts in results (${h.tls} with TLS)`, `${online} collector${online === 1 ? '' : 's'} online now`],
      rule: 'A scan is one target; a run is one start and can hold several scans (as on Scan History).' },
    { id: 'diagnose', code: '03 Diagnose', label: 'Quantum risk findings', tab: 'register', link: 'Quantum Risk Register',
      status: r.total ? 'started' : 'none',
      facts: [`${r.total} risk finding${r.total === 1 ? '' : 's'} on ${r.assets} asset${r.assets === 1 ? '' : 's'}`, `${r.critical} critical · ${r.high} high`],
      rule: 'Counts the risk register rows the server returned.' },
    { id: 'design', code: '04 Design', label: 'Requirements, roadmap and validation', tab: 'validation', link: 'Validation Plan',
      status: 'external',
      facts: ['Not measured on this page'],
      rule: 'Target requirements, migration waves and validation gates are shown on their own pages; this page does not score them.' },
    { id: 'drive', code: '05 Drive', label: 'Risk treatment', tab: 'treatment', link: 'Actions & Milestones',
      status: r.total ? (r.resolved || r.progress ? 'started' : 'none') : 'none',
      facts: [`${r.resolved} resolved (${r.verified} verified by a later scan)`, `${r.progress} in progress · ${r.open} open${r.other ? ` · ${r.other} other` : ''}`],
      rule: 'Resolved is the register state a person set; verified means the latest scan of the asset no longer finds it.' },
  ];
}

export const STAGE_STATUS = {
  started: { label: 'Has data', tone: 'pass' },
  none: { label: 'Nothing yet', tone: 'none' },
  external: { label: 'See its page', tone: 'part' },
};

// Closure figures shown in the summary: the formula is part of the value.
export function closureOf(risks) {
  const r = riskCounts(risks);
  return {
    ...r,
    treatedText: r.total ? `${r.resolved} of ${r.total} (${r.treatedPct}%)` : 'No risk findings',
    verifiedText: r.total ? `${r.verified} of ${r.total} (${r.verifiedPct}%)` : 'No risk findings',
  };
}

// The export pack. Each entry says what is selected, the format, and when the content is made.
export const EXPORTS = [
  { id: 'cbom17', title: 'Consolidated CBOM', format: 'CycloneDX 1.7 · JSON', path: '/api/cbom?version=1.7&download=1', file: 'zeno-cbom-1.7.json',
    selection: (f) => `Every asset with a stored scan result (${f.withResult} of ${f.assets}).`,
    made: 'Built by the server when you download. It is not schema-checked on download; checked CBOM snapshots are on CBOM Library.' },
  { id: 'cbom16', title: 'Consolidated CBOM (legacy)', format: 'CycloneDX 1.6 · JSON', path: '/api/cbom?version=1.6&download=1', file: 'zeno-cbom-1.6.json',
    selection: (f) => `Same assets as the 1.7 file (${f.withResult}), in the older format for tools that need it.`,
    made: 'Built by the server when you download; not schema-checked on download.' },
  { id: 'risk', title: 'Risk register report', format: 'JSON', path: '/api/reports/export', file: 'sslscan-risk-report.json',
    selection: (f) => `All risk findings (${f.risks}), with the server's scope, methodology and reconciliation manifest.`,
    made: 'The server writes generated_at in the file when you download.' },
  { id: 'summary', title: 'Executive progress summary', format: 'Plain text · .txt', path: null, file: 'zeno-executive-report-<date>.txt',
    selection: () => 'The stage facts and risk treatment figures shown on this page.',
    made: 'Written in your browser from the data loaded on this page; the file records its UTC time.' },
];

export function summaryText(facts, closure, { generatedAt, loadedAt } = {}) {
  const line = '========================================================================';
  return [
    line,
    'ZENO QUANTUM CLARITY - PROGRESS SUMMARY',
    line,
    `Generated (UTC)        : ${generatedAt}`,
    `Data loaded (UTC)      : ${loadedAt || 'unknown'}`,
    'Scope                  : all saved scopes, assets, scans and risk findings in this Zeno instance',
    `Risks resolved         : ${closure.treatedText}`,
    `Verified by later scan : ${closure.verifiedText}`,
    '',
    'Resolved is the register state a person set. Verified means the latest scan of the asset no',
    'longer finds the risk. No overall score is calculated.',
    '',
    ...facts.flatMap((s) => [`${s.code} - ${s.label}`, ...s.facts.map((f) => `  - ${f}`), `  Rule: ${s.rule}`, '']),
    line,
    '',
  ].join('\n');
}

export const BUNDLE_EXPORT_COLUMNS = [
  { key: 'id', label: 'Scan ID' },
  { key: 'run_key', label: 'Run' },
  { key: 'target', label: 'Target' },
  { key: 'application', label: 'Application' },
  { key: 'status', label: 'Status' },
  { key: 'worker_id', label: 'Collector' },
  { key: 'finished_at', label: 'Completed (UTC)' },
  { key: 'duration_seconds', label: 'Duration (s)' },
];
