/**
 * Enterprise 18-Report Engine, Cross-Layer Count Reconciliation,
 * Original Observation vs SaaS-Derived Finding Attribution,
 * and Zero-Dependency Native PDF 1.4 & Excel (.xlsx OOXML) Exporters (Section 27).
 */

import zlib from 'node:zlib';
import { RULESET_VERSION } from './cryptoRulesEngine.js';

export const REPORT_CATALOG = [
  { id: 'executive_readiness', title: 'Executive Quantum Readiness Report', formats: ['pdf', 'xlsx', 'json'] },
  { id: 'technical_discovery', title: 'Technical Cryptographic Discovery Report', formats: ['pdf', 'xlsx', 'csv', 'json'] },
  { id: 'infrastructure_inventory', title: 'Infrastructure Asset Inventory Report', formats: ['pdf', 'xlsx', 'csv', 'json'] },
  { id: 'service_inventory', title: 'Service Instances & Protocol Inventory Report', formats: ['pdf', 'xlsx', 'csv', 'json'] },
  { id: 'crypto_inventory', title: '23-Attribute Cryptographic Asset Register Report', formats: ['pdf', 'xlsx', 'csv', 'json'] },
  { id: 'algorithm_inventory', title: 'Algorithm Inventory (9 Function Groups) Report', formats: ['pdf', 'xlsx', 'csv', 'json'] },
  { id: 'certificate_inventory', title: 'X.509 Certificate & SPKI Inventory Report', formats: ['pdf', 'xlsx', 'csv', 'json'] },
  { id: 'cbom', title: 'CycloneDX 1.7 / 1.6 CBOM Export Report', formats: ['cdx17', 'cdx16', 'json'] },
  { id: 'pqc_discovery', title: 'Post-Quantum & Hybrid Discovery Report', formats: ['pdf', 'xlsx', 'csv', 'json'] },
  { id: 'quantum_exposure', title: 'Classical vs Quantum Exposure Report', formats: ['pdf', 'xlsx', 'csv', 'json'] },
  { id: 'hndl', title: 'Harvest-Now-Decrypt-Later (HNDL) Risk Report', formats: ['pdf', 'xlsx', 'csv', 'json'] },
  { id: 'crypto_agility', title: 'Cryptographic Agility Assessment Report', formats: ['pdf', 'xlsx', 'csv', 'json'] },
  { id: 'vendor_readiness', title: 'Vendor PQC Readiness Report', formats: ['pdf', 'xlsx', 'csv', 'json'] },
  { id: 'compliance', title: 'Regulatory & Baseline Compliance Report', formats: ['pdf', 'xlsx', 'csv', 'json'] },
  { id: 'migration_roadmap', title: 'Migration Roadmap & Remediation Tasks Report', formats: ['pdf', 'xlsx', 'csv', 'json'] },
  { id: 'coverage', title: 'Assessment Coverage (9-Slice / 11-State) Report', formats: ['pdf', 'xlsx', 'csv', 'json'] },
  { id: 'warnings', title: 'Operational Warning Register Report', formats: ['pdf', 'xlsx', 'csv', 'json'] },
  { id: 'historical_comparison', title: 'Historical Posture & Scan Comparison Report', formats: ['pdf', 'xlsx', 'csv', 'json'] },
];

/**
 * Compile any of the 18 enterprise reports directly from the single canonical database dataset,
 * reconciling counts across scanner, canonical DB, dashboards, tables, reports, and exports,
 * and distinguishing `original_collector_observation` from `saas_derived_finding`.
 */
export function buildEnterpriseReport(reportType, ctx = {}) {
  const {
    analytics = {},
    coverageReport = null,
    hndlReport = null,
    agilityVendor = null,
    complianceReport = null,
    migrationTasks = [],
    orgName = 'Zeno Enterprise Organization',
    dateBasis = 'report',
  } = ctx;

  const catalogItem = REPORT_CATALOG.find((r) => r.id === reportType) || REPORT_CATALOG[0];
  const nowUtc = new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
  const k = analytics.kpis || {};
  const readiness = analytics.readiness || {};

  // Cross-Layer Count Reconciliation Manifest (Section 27)
  const dbCounts = {
    assets: (analytics.assets || []).length,
    services: (analytics.services || []).length,
    unique_components: (analytics.crypto_register?.unique_components || []).length,
    implementations: (analytics.crypto_register?.implementations || []).length,
    observations: (analytics.crypto_register?.endpoint_observations || []).length,
    certificates: (analytics.certificates?.items || []).length,
    pqc_records: (analytics.pqc_discovery?.items || []).length,
  };
  const dashboardCounts = {
    assets: k.discovered_assets?.value ?? 0,
    services: k.total_services?.value ?? 0,
    unique_components: k.unique_components?.value ?? 0,
    implementations: k.implementations?.value ?? 0,
    observations: k.observations?.value ?? 0,
    certificates: k.certificates?.value ?? 0,
    pqc_records: (analytics.pqc_discovery?.items || []).length,
  };
  const reconciled = Object.keys(dbCounts).every((key) => dbCounts[key] === dashboardCounts[key]);

  let rows = [];
  let recommendations = [];
  const limitations = [
    ...(readiness.suppression_reasons || []),
    ...((analytics.services || [])
      .filter((s) => s.limitations)
      .slice(0, 8)
      .map((s) => `${s.endpoint}: ${s.limitations}`)),
  ];

  switch (catalogItem.id) {
    case 'executive_readiness':
      rows = (readiness.dimensions || []).map((d) => ({
        origin_type: 'saas_derived_finding',
        dimension: d.title,
        score_pct: d.suppressed ? 'Suppressed' : `${d.score}%`,
        evidence_completeness_pct: `${d.evidence_completeness_pct}%`,
        scope_coverage_pct: `${d.coverage_pct}%`,
        summary: d.suppressed ? d.suppression_reason : d.summary,
      }));
      recommendations = [
        'Eliminate P1 classically broken primitives (RC4, DES, 3DES, MD5, SHA-1, <2048-bit RSA) immediately.',
        'Enable TLS 1.3 and stage FIPS 203 hybrid ML-KEM (X25519MLKEM768) on high-confidentiality internet-facing services.',
        'Complete owner confidentiality lifetime (X) and migration duration (Y) context for suppressed HNDL assessments.',
      ];
      break;
    case 'technical_discovery':
    case 'crypto_inventory':
      rows = (analytics.crypto_register?.implementations || []).map((i) => ({
        origin_type: i.claim_type === 'negotiated' || i.claim_type === 'offered_by_server' || i.claim_type === 'present_in_certificate'
          ? 'original_collector_observation + saas_derived_classification'
          : 'saas_derived_finding',
        endpoint: i.endpoint,
        application: i.application,
        protocol: i.protocol_version,
        algorithm: i.algorithm,
        purpose: i.purpose,
        parameter_set: i.parameter_set,
        claim_type: i.claim_type,
        classical_security: i.classical_security,
        quantum_classification: i.quantum_classification,
        migration_priority: i.migration_priority,
      }));
      break;
    case 'infrastructure_inventory':
      rows = (analytics.assets || []).map((a) => ({
        origin_type: a.verified_by ? 'owner_verified_asset' : 'original_collector_observation',
        asset_id: a.id,
        display_name: a.display_name,
        host: a.host,
        asset_type: a.asset_type,
        application: a.application,
        environment: a.environment,
        ownership_verified: a.ownership_verified ? 'Verified' : 'Candidate (Subnet)',
        assessment_status: a.assessment_status,
        quantum_exposure: a.quantum_exposure,
      }));
      break;
    case 'service_inventory':
      rows = (analytics.services || []).map((s) => ({
        origin_type: 'original_collector_observation',
        endpoint: s.endpoint,
        port: s.port,
        transport: s.transport,
        protocol: s.detected_protocol,
        crypto_status: s.crypto_status,
        versions: (s.tls_ssh_versions || []).join(', '),
        pqc_status: s.pqc_status,
        limitations: s.limitations || 'None',
      }));
      break;
    case 'algorithm_inventory':
      rows = (analytics.algorithm_inventory?.all || []).map((a) => ({
        origin_type: 'saas_derived_aggregation',
        function_group: a.function_group,
        algorithm: a.name,
        parameter_set: a.parameter_set,
        classical_status: a.classical_status,
        quantum_status: a.quantum_status,
        affected_apps: a.affected_applications_count,
        affected_assets: a.affected_assets_count,
        affected_services: a.affected_services_count,
        observations: a.observation_count,
        migration_direction: a.migration_direction,
      }));
      break;
    case 'certificate_inventory':
      rows = (analytics.certificates?.items || []).map((c) => ({
        origin_type: 'original_collector_observation',
        subject: c.subject,
        issuer: c.issuer,
        fingerprint_verified: c.fingerprint_verified ? 'DER SHA-256 Verified' : 'Provisional Metadata ID',
        identifier: c.der_sha256 || c.provisional_metadata_id,
        spki_sha256: c.spki_sha256 || 'Not Captured',
        pk_algorithm: `${c.pk_algorithm}-${c.pk_bits || '?'}`,
        signature_algorithm: c.signature_algorithm,
        validity_status: c.validity_status,
        days_remaining: c.days_remaining ?? '—',
        date_basis: c.date_basis_type,
      }));
      break;
    case 'pqc_discovery':
      rows = (analytics.pqc_discovery?.items || []).map((p) => ({
        origin_type: 'original_collector_observation',
        application: p.application,
        endpoint: p.endpoint,
        protocol: p.protocol,
        family_bucket: p.family_bucket,
        algorithm: p.algorithm,
        hybrid_combination: p.hybrid_combination,
        verification_status: p.verification_status,
        evidence: p.evidence,
      }));
      break;
    case 'quantum_exposure':
      rows = (analytics.crypto_register?.implementations || [])
        .filter((i) => i.quantum_classification.includes('Vulnerable') || i.classical_security.startsWith('Broken'))
        .map((i) => ({
          origin_type: 'saas_derived_finding',
          endpoint: i.endpoint,
          application: i.application,
          algorithm: i.algorithm,
          purpose: i.purpose,
          classical_security: i.classical_security,
          quantum_classification: i.quantum_classification,
          migration_priority: i.migration_priority,
          migration_direction: i.migration_direction,
        }));
      break;
    case 'hndl':
      rows = (hndlReport?.items || []).map((h) => ({
        origin_type: 'saas_derived_finding + owner_business_context',
        application: h.application,
        asset: h.asset_name,
        kex_vulnerability: h.kex_vulnerability,
        confidentiality_x: h.confidentiality_lifetime_years ?? 'Missing',
        migration_y: h.migration_duration_years ?? 'Missing',
        scenario_z: `${h.horizon_years}y (${h.threat_scenario_name})`,
        risk_rating: h.risk_rating,
        missing_information: (h.missing_information || []).join(', ') || 'None',
        treatment: h.treatment,
      }));
      break;
    case 'crypto_agility':
    case 'vendor_readiness':
      rows = (agilityVendor?.all || []).map((a) => ({
        origin_type: a.evidence_source_type,
        application: a.application,
        vendor_product: `${a.vendor_product} ${a.product_version || ''}`.trim(),
        algorithm_replacement: a.algorithm_replacement,
        upgrades: a.library_firmware_protocol_upgrades,
        pki_kms_hsm: a.pki_kms_hsm_migration,
        vendor_support: a.vendor_support,
        eol_status: a.eol_status,
        review_status: a.review_status,
      }));
      break;
    case 'compliance':
      rows = (complianceReport?.evaluations || []).map((e) => ({
        origin_type: 'saas_derived_compliance_evaluation',
        baseline: e.baseline_name,
        control: e.control,
        requirement: e.requirement,
        status: e.status,
        impacted_assets: e.affected_assets_count,
        observations: e.observations,
        gaps: e.gaps,
      }));
      break;
    case 'migration_roadmap':
      rows = (migrationTasks || []).map((t) => ({
        origin_type: 'saas_derived_remediation_plan',
        task_id: t.id,
        wave: t.wave,
        application: t.application,
        endpoint: t.service_endpoint,
        current_mechanism: t.current_mechanism,
        purpose: t.purpose,
        target: t.treatment_target,
        priority: t.priority,
        owner: t.owner || 'Unassigned',
        implementation_status: t.implementation_status,
        validation_status: t.validation_status,
      }));
      break;
    case 'coverage':
      rows = (coverageReport?.slices?.app || []).map((r) => ({
        origin_type: 'saas_derived_coverage_accounting',
        application: r.label,
        planned: r.planned,
        attempted: r.attempted,
        completed: r.completed,
        failed: r.failed,
        timeout: r.timeout,
        unsupported: r.unsupported,
        denied: r.denied,
        excluded: r.excluded,
        not_assessed: r.not_assessed,
        not_applicable: r.not_applicable,
        unverified: r.unverified,
        effective_denominator: r.effective_denominator,
        coverage_pct: r.coverage_pct != null ? `${r.coverage_pct}%` : 'N/A',
      }));
      break;
    case 'warnings':
      rows = (coverageReport?.warning_register || []).map((w) => ({
        origin_type: 'original_collector_warning',
        id: w.id,
        job: w.scan_id,
        endpoint: w.endpoint,
        stage: w.stage,
        category: w.category,
        description: w.description,
        assessment_impact: w.assessment_impact,
        resolution_status: w.resolution_status,
      }));
      break;
    case 'historical_comparison':
      rows = (readiness.historical_trends || []).map((h, i) => ({
        origin_type: 'saas_historical_snapshot',
        point: i + 1,
        timestamp: h.timestamp || h.label,
        assessed_assets: h.assessed_assets,
        vulnerable_implementations: h.vulnerable_implementations,
        hybrid_implementations: h.hybrid_implementations,
        coverage_pct: `${h.coverage_pct}%`,
      }));
      break;
    default:
      rows = [];
  }

  return {
    report_id: `RPT-${catalogItem.id.toUpperCase()}-${nowUtc.slice(0, 10)}`,
    report_type: catalogItem.id,
    title: catalogItem.title,
    generated_at_utc: nowUtc,
    scope: {
      organization: orgName,
      applications_count: k.applications?.value ?? 0,
      environments_count: k.environments?.value ?? 0,
      discovered_assets_count: dbCounts.assets,
      services_count: dbCounts.services,
    },
    methodology: {
      scoring_version: analytics.methodology?.version || 'Zeno-QRM-v2.0',
      ruleset_version: RULESET_VERSION,
      certificate_date_basis: dateBasis,
      overall_score_suppressed: Boolean(readiness.overall_suppressed),
      overall_score: readiness.overall_score ?? null,
    },
    reconciliation_manifest: {
      reconciled,
      canonical_db_counts: dbCounts,
      dashboard_kpi_counts: dashboardCounts,
      exported_row_count: rows.length,
      provenance_policy: 'Original collector observations are tagged separately from SaaS-derived rule classifications and owner-supplied business context.',
    },
    limitations,
    recommendations,
    rows,
  };
}

// ---------------------------------------------------------------------------
// Zero-Dependency RFC 4180 CSV Renderer
// ---------------------------------------------------------------------------
export function renderReportAsCsv(report) {
  const rows = report.rows || [];
  if (!rows.length) {
    return `"Notice"\n"No records observed for ${report.title} at ${report.generated_at_utc} (empty report is not a clean security claim)."\n`;
  }
  const cols = Object.keys(rows[0]);
  const esc = (v) => `"${String(v ?? '').replace(/"/g, '""')}"`;
  const lines = [cols.map(esc).join(','), ...rows.map((r) => cols.map((c) => esc(r[c])).join(','))];
  return `\uFEFF${lines.join('\n')}\n`;
}

// ---------------------------------------------------------------------------
// Zero-Dependency Native PDF 1.4 Multi-Page Generator (.pdf)
// ---------------------------------------------------------------------------
function escapePdfText(str) {
  return String(str ?? '')
    .replace(/[^\x20-\x7E]/g, ' ')
    .replace(/\\/g, '\\\\')
    .replace(/\(/g, '\\(')
    .replace(/\)/g, '\\)');
}

export function renderReportAsPdf(report) {
  const lines = [
    `ZENO QUANTUM CLARITY — ${report.title.toUpperCase()}`,
    `Report ID: ${report.report_id} | Generated (UTC): ${report.generated_at_utc}`,
    `Organization: ${report.scope.organization} | Methodology: ${report.methodology.scoring_version} (Ruleset v${report.methodology.ruleset_version})`,
    `Reconciliation: ${report.reconciliation_manifest.reconciled ? 'VERIFIED PARITY' : 'CHECK'} | Assets: ${report.scope.discovered_assets_count} | Services: ${report.scope.services_count} | Rows: ${report.rows.length}`,
    '----------------------------------------------------------------------------------------------------',
  ];

  if (report.methodology.overall_score_suppressed) {
    lines.push('NOTICE: Overall readiness score is SUPPRESSED due to unmet minimum evidence gates.');
  }

  lines.push('RECORDS (Original Collector Observations vs SaaS-Derived Findings Tagged):');
  if (!report.rows.length) {
    lines.push('  [No records in scope — empty result does NOT constitute a clean/validated assessment.]');
  } else {
    report.rows.slice(0, 120).forEach((row, idx) => {
      const summary = Object.entries(row)
        .slice(0, 6)
        .map(([k, v]) => `${k}=${String(v ?? '—').slice(0, 32)}`)
        .join(' | ');
      lines.push(`${idx + 1}. ${summary.slice(0, 108)}`);
    });
  }

  if (report.limitations.length > 0) {
    lines.push('----------------------------------------------------------------------------------------------------');
    lines.push('ASSESSMENT LIMITATIONS & GAPS:');
    report.limitations.slice(0, 15).forEach((l) => lines.push(`  - ${String(l).slice(0, 104)}`));
  }

  if (report.recommendations.length > 0) {
    lines.push('----------------------------------------------------------------------------------------------------');
    lines.push('RECOMMENDATIONS:');
    report.recommendations.forEach((r) => lines.push(`  * ${String(r).slice(0, 104)}`));
  }

  // Split lines into pages of 46 lines each
  const pagesLines = [];
  for (let i = 0; i < lines.length; i += 46) {
    pagesLines.push(lines.slice(i, i + 46));
  }
  if (!pagesLines.length) pagesLines.push(['Zeno Quantum Clarity Report']);

  const objects = [];
  // Obj 1: Catalog, Obj 2: Pages, Obj 3: Helvetica Font
  objects.push('1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n');
  const pageObjIds = pagesLines.map((_, idx) => 4 + idx * 2);
  objects.push(`2 0 obj\n<< /Type /Pages /Kids [${pageObjIds.map((id) => `${id} 0 R`).join(' ')}] /Count ${pageObjIds.length} >>\nendobj\n`);
  objects.push('3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n');

  pagesLines.forEach((pLines, idx) => {
    const pageId = 4 + idx * 2;
    const contentId = pageId + 1;
    const streamCmds = ['BT', '/F1 9 Tf', '40 755 Td', '14 TL'];
    pLines.forEach((ln, lIdx) => {
      streamCmds.push(lIdx === 0 ? `(${escapePdfText(ln)}) Tj` : `T* (${escapePdfText(ln)}) Tj`);
    });
    streamCmds.push('ET');
    const streamStr = streamCmds.join('\n');
    objects.push(`${pageId} 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 3 0 R >> >> /Contents ${contentId} 0 R >>\nendobj\n`);
    objects.push(`${contentId} 0 obj\n<< /Length ${Buffer.byteLength(streamStr, 'utf8')} >>\nstream\n${streamStr}\nendstream\nendobj\n`);
  });

  let pdf = '%PDF-1.4\n';
  const offsets = [0];
  for (const obj of objects) {
    offsets.push(Buffer.byteLength(pdf, 'utf8'));
    pdf += obj;
  }
  const xrefOffset = Buffer.byteLength(pdf, 'utf8');
  pdf += `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n`;
  for (let i = 1; i <= objects.length; i++) {
    pdf += `${String(offsets[i]).padStart(10, '0')} 00000 n \n`;
  }
  pdf += `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xrefOffset}\n%%EOF\n`;
  return Buffer.from(pdf, 'utf8');
}

// ---------------------------------------------------------------------------
// Zero-Dependency Native Excel (.xlsx OOXML Multi-Sheet ZIP) Generator
// ---------------------------------------------------------------------------
const CRC_TABLE = new Uint32Array(256);
for (let n = 0; n < 256; n++) {
  let c = n;
  for (let k = 0; k < 8; k++) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
  CRC_TABLE[n] = c >>> 0;
}
function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

function buildZipBuffer(files) {
  const localParts = [];
  const centralParts = [];
  let offset = 0;
  for (const { name, data } of files) {
    const nameBuf = Buffer.from(name, 'utf8');
    const rawBuf = Buffer.isBuffer(data) ? data : Buffer.from(String(data), 'utf8');
    const compBuf = zlib.deflateRawSync(rawBuf);
    const crc = crc32(rawBuf);

    const lh = Buffer.alloc(30);
    lh.writeUInt32LE(0x04034b50, 0);
    lh.writeUInt16LE(20, 4);
    lh.writeUInt16LE(0, 6);
    lh.writeUInt16LE(8, 8); // deflate
    lh.writeUInt32LE(crc, 14);
    lh.writeUInt32LE(compBuf.length, 18);
    lh.writeUInt32LE(rawBuf.length, 22);
    lh.writeUInt16LE(nameBuf.length, 26);
    localParts.push(lh, nameBuf, compBuf);

    const ch = Buffer.alloc(46);
    ch.writeUInt32LE(0x02014b50, 0);
    ch.writeUInt16LE(20, 4);
    ch.writeUInt16LE(20, 6);
    ch.writeUInt16LE(0, 8);
    ch.writeUInt16LE(8, 10);
    ch.writeUInt32LE(crc, 16);
    ch.writeUInt32LE(compBuf.length, 20);
    ch.writeUInt32LE(rawBuf.length, 24);
    ch.writeUInt16LE(nameBuf.length, 28);
    ch.writeUInt32LE(offset, 42);
    centralParts.push(ch, nameBuf);

    offset += lh.length + nameBuf.length + compBuf.length;
  }

  const centralDir = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(files.length, 8);
  eocd.writeUInt16LE(files.length, 10);
  eocd.writeUInt32LE(centralDir.length, 12);
  eocd.writeUInt32LE(offset, 16);

  return Buffer.concat([...localParts, centralDir, eocd]);
}

function xmlEsc(v) {
  return String(v ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function sheetXmlFromRows(rows2d) {
  const rowXml = rows2d
    .map((cells, rIdx) => {
      const cellsXml = cells
        .map((val, cIdx) => {
          const colRef = String.fromCharCode(65 + (cIdx % 26)) + (rIdx + 1);
          if (typeof val === 'number' && Number.isFinite(val)) {
            return `<c r="${colRef}"><v>${val}</v></c>`;
          }
          return `<c r="${colRef}" t="inlineStr"><is><t>${xmlEsc(val)}</t></is></c>`;
        })
        .join('');
      return `<row r="${rIdx + 1}">${cellsXml}</row>`;
    })
    .join('');
  return `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>${rowXml}</sheetData></worksheet>`;
}

export function renderReportAsXlsx(report) {
  const summaryRows = [
    ['Zeno Quantum Clarity Enterprise Report', report.title],
    ['Report ID', report.report_id],
    ['Generated (UTC)', report.generated_at_utc],
    ['Organization', report.scope.organization],
    ['Methodology / Ruleset', `${report.methodology.scoring_version} / Ruleset v${report.methodology.ruleset_version}`],
    ['Count Reconciliation Status', report.reconciliation_manifest.reconciled ? 'VERIFIED_PARITY' : 'CHECK_REQUIRED'],
    ['Canonical DB Assets', report.reconciliation_manifest.canonical_db_counts.assets],
    ['Canonical DB Services', report.reconciliation_manifest.canonical_db_counts.services],
    ['Canonical DB Implementations', report.reconciliation_manifest.canonical_db_counts.implementations],
    ['Exported Data Rows', report.rows.length],
  ];

  const dataRows = report.rows.length
    ? [Object.keys(report.rows[0]), ...report.rows.map((r) => Object.keys(report.rows[0]).map((k) => r[k] ?? ''))]
    : [['Notice'], ['No observed records — empty export is not a clean security assessment.']];

  const limRows = [
    ['Category', 'Detail'],
    ...report.limitations.map((l) => ['Limitation', l]),
    ...report.recommendations.map((r) => ['Recommendation', r]),
  ];

  return buildZipBuffer([
    {
      name: '[Content_Types].xml',
      data: '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/><Override PartName="/xl/worksheets/sheet2.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/><Override PartName="/xl/worksheets/sheet3.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/></Types>',
    },
    {
      name: '_rels/.rels',
      data: '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>',
    },
    {
      name: 'xl/workbook.xml',
      data: '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Summary_Reconciliation" sheetId="1" r:id="rId1"/><sheet name="Data_Ledger" sheetId="2" r:id="rId2"/><sheet name="Limitations_Actions" sheetId="3" r:id="rId3"/></sheets></workbook>',
    },
    {
      name: 'xl/_rels/workbook.xml.rels',
      data: '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet2.xml"/><Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet3.xml"/></Relationships>',
    },
    { name: 'xl/worksheets/sheet1.xml', data: sheetXmlFromRows(summaryRows) },
    { name: 'xl/worksheets/sheet2.xml', data: sheetXmlFromRows(dataRows) },
    { name: 'xl/worksheets/sheet3.xml', data: sheetXmlFromRows(limRows) },
  ]);
}
