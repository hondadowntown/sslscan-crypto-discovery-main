import crypto from 'node:crypto';
import mysql from 'mysql2/promise';

export function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(String(password), salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

export function verifyPassword(password, stored) {
  if (!stored || !stored.includes(':')) return false;
  const [salt, hex] = stored.split(':');
  const expected = Buffer.from(hex, 'hex');
  const actual = crypto.scryptSync(String(password), salt, 64);
  if (expected.length !== actual.length) return false;
  return crypto.timingSafeEqual(expected, actual);
}

export function hashToken(token) {
  return crypto.createHash('sha256').update(String(token)).digest('hex');
}

const pool = mysql.createPool({
  host: process.env.DB_HOST || '127.0.0.1',
  port: Number(process.env.DB_PORT || 3306),
  user: process.env.DB_USER || 'root',
  password: process.env.DB_PASSWORD || '',
  database: process.env.DB_NAME || 'wwwvesto_ssl_app',
  waitForConnections: true,
  connectionLimit: 10,
  namedPlaceholders: false,
  // DATETIME columns are written in UTC (toMysqlDate); read them back as UTC, not server-local time.
  timezone: 'Z',
});

export function toMysqlDate(isoOrDate) {
  const d = isoOrDate ? new Date(isoOrDate) : new Date();
  if (Number.isNaN(d.getTime())) return new Date().toISOString().slice(0, 23).replace('T', ' ');
  return d.toISOString().slice(0, 23).replace('T', ' ');
}

export async function ensureSchema() {
  const dbName = process.env.DB_NAME || 'wwwvesto_ssl_app';
  const bootstrap = await mysql.createConnection({
    host: process.env.DB_HOST || '127.0.0.1',
    port: Number(process.env.DB_PORT || 3306),
    user: process.env.DB_USER || 'root',
    password: process.env.DB_PASSWORD || '',
  });
  try {
    await bootstrap.query(
      `CREATE DATABASE IF NOT EXISTS \`${dbName.replace(/`/g, '')}\` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci`
    );
  } finally {
    await bootstrap.end();
  }

  const statements = [
    `CREATE TABLE IF NOT EXISTS workers (
      id VARCHAR(128) PRIMARY KEY,
      hostname VARCHAR(255) NOT NULL,
      scanner_version VARCHAR(64) NULL,
      docker_available BOOLEAN NOT NULL DEFAULT FALSE,
      status VARCHAR(32) NOT NULL DEFAULT 'online',
      last_seen DATETIME(3) NOT NULL,
      metadata JSON NULL
    ) ENGINE=InnoDB`,
    `CREATE TABLE IF NOT EXISTS scans (
      id VARCHAR(64) PRIMARY KEY,
      host VARCHAR(253) NOT NULL,
      port INT NOT NULL,
      status VARCHAR(32) NOT NULL DEFAULT 'Queued',
      discovery_status VARCHAR(64) NULL,
      assessment_status VARCHAR(32) NOT NULL DEFAULT 'pending',
      worker_id VARCHAR(128) NULL,
      request_json JSON NOT NULL,
      result_json LONGTEXT NULL,
      raw_xml LONGTEXT NULL,
      message TEXT NULL,
      exit_code INT NULL,
      duration_seconds DECIMAL(10,2) NULL,
      created_at DATETIME(3) NOT NULL,
      started_at DATETIME(3) NULL,
      completed_at DATETIME(3) NULL,
      INDEX idx_scans_status (status, created_at),
      INDEX idx_scans_target (host, port)
    ) ENGINE=InnoDB`,
    `CREATE TABLE IF NOT EXISTS assets (
      id VARCHAR(265) PRIMARY KEY,
      host VARCHAR(253) NOT NULL,
      port INT NOT NULL,
      first_observed DATETIME(3) NOT NULL,
      last_observed DATETIME(3) NOT NULL,
      latest_scan_id VARCHAR(64) NULL,
      latest_json LONGTEXT NULL,
      context_json JSON NULL,
      context_revision INT NOT NULL DEFAULT 0,
      INDEX idx_assets_host (host, port)
    ) ENGINE=InnoDB`,
    `CREATE TABLE IF NOT EXISTS assessments (
      id BIGINT AUTO_INCREMENT PRIMARY KEY,
      asset_id VARCHAR(265) NOT NULL,
      scan_id VARCHAR(64) NOT NULL,
      rule_version VARCHAR(32) NOT NULL DEFAULT '1.0',
      context_revision INT NOT NULL DEFAULT 0,
      assessed_at DATETIME(3) NOT NULL,
      payload_json LONGTEXT NOT NULL,
      UNIQUE KEY uq_scan_assessment (scan_id, rule_version, context_revision),
      INDEX idx_assessments_asset (asset_id, assessed_at DESC)
    ) ENGINE=InnoDB`,
    `CREATE TABLE IF NOT EXISTS risks (
      id VARCHAR(128) PRIMARY KEY,
      asset_id VARCHAR(265) PRIMARY KEY_BLOCK_SIZE 0,
      rule_id VARCHAR(128) NOT NULL,
      component VARCHAR(255) NOT NULL,
      state VARCHAR(32) NOT NULL DEFAULT 'Open',
      observed BOOLEAN NOT NULL DEFAULT TRUE,
      automated_severity VARCHAR(32) NOT NULL DEFAULT 'Unscored',
      effective_severity VARCHAR(32) NOT NULL DEFAULT 'Unscored',
      first_seen DATETIME(3) NOT NULL,
      last_seen DATETIME(3) NOT NULL,
      assessment_id BIGINT NOT NULL,
      payload_json LONGTEXT NOT NULL,
      treatment_json JSON NULL,
      severity_override_json JSON NULL,
      UNIQUE KEY uq_asset_rule_component (asset_id, rule_id, component),
      INDEX idx_risks_asset_state (asset_id, state, observed)
    ) ENGINE=InnoDB`.replace(' PRIMARY KEY_BLOCK_SIZE 0', ' NOT NULL'),
    `CREATE TABLE IF NOT EXISTS audit_logs (
      id BIGINT AUTO_INCREMENT PRIMARY KEY,
      created_at DATETIME(3) NOT NULL,
      actor VARCHAR(128) NOT NULL,
      action VARCHAR(64) NOT NULL,
      subject VARCHAR(255) NOT NULL,
      details TEXT NOT NULL,
      INDEX idx_audit_created (created_at DESC)
    ) ENGINE=InnoDB`,
    `CREATE TABLE IF NOT EXISTS users (
      id BIGINT AUTO_INCREMENT PRIMARY KEY,
      username VARCHAR(128) NOT NULL UNIQUE,
      password_hash VARCHAR(255) NOT NULL,
      role VARCHAR(64) NOT NULL DEFAULT 'admin',
      org_id VARCHAR(64) NOT NULL DEFAULT 'org-default',
      is_active BOOLEAN NOT NULL DEFAULT TRUE,
      created_at DATETIME(3) NOT NULL,
      last_login_at DATETIME(3) NULL
    ) ENGINE=InnoDB`,
    `CREATE TABLE IF NOT EXISTS user_sessions (
      token_hash CHAR(64) PRIMARY KEY,
      user_id BIGINT NOT NULL,
      username VARCHAR(128) NOT NULL,
      role VARCHAR(64) NOT NULL DEFAULT 'admin',
      org_id VARCHAR(64) NOT NULL DEFAULT 'org-default',
      created_at DATETIME(3) NOT NULL,
      expires_at DATETIME(3) NOT NULL,
      revoked_at DATETIME(3) NULL,
      INDEX idx_sessions_user (user_id, expires_at)
    ) ENGINE=InnoDB`,
    `CREATE TABLE IF NOT EXISTS scan_scopes (
      id VARCHAR(64) PRIMARY KEY,
      application_name VARCHAR(255) NOT NULL,
      environment VARCHAR(64) NOT NULL,
      deployment_model VARCHAR(64) NOT NULL,
      items_json JSON NOT NULL,
      target_count INT NOT NULL DEFAULT 0,
      status VARCHAR(32) NOT NULL DEFAULT 'Saved',
      created_by VARCHAR(128) NULL,
      created_at DATETIME(3) NOT NULL,
      last_started_at DATETIME(3) NULL,
      INDEX idx_scopes_created (created_at DESC)
    ) ENGINE=InnoDB`,
    // Named read-only logins. enc_json is the login encrypted in the browser for one scanner (key_id);
    // the app never holds the password or private key in clear text.
    `CREATE TABLE IF NOT EXISTS saved_logins (
      id VARCHAR(64) PRIMARY KEY,
      name VARCHAR(64) NOT NULL,
      scanner_id VARCHAR(128) NOT NULL,
      key_id VARCHAR(32) NOT NULL,
      platform VARCHAR(16) NOT NULL,
      device_os VARCHAR(64) NULL,
      username VARCHAR(64) NULL,
      enc_json JSON NOT NULL,
      created_by VARCHAR(128) NULL,
      created_at DATETIME(3) NOT NULL,
      last_used_at DATETIME(3) NULL,
      use_count INT NOT NULL DEFAULT 0,
      UNIQUE KEY uq_saved_logins_name (name)
    ) ENGINE=InnoDB`,
    `CREATE TABLE IF NOT EXISTS worker_logs (
      id BIGINT AUTO_INCREMENT PRIMARY KEY,
      worker_id VARCHAR(128) NOT NULL,
      scan_id VARCHAR(64) NULL,
      direction VARCHAR(16) NOT NULL,
      event_type VARCHAR(64) NOT NULL,
      status VARCHAR(32) NOT NULL DEFAULT 'ok',
      message TEXT NULL,
      payload_json LONGTEXT NULL,
      created_at DATETIME(3) NOT NULL,
      INDEX idx_worker_logs_worker (worker_id, created_at DESC),
      INDEX idx_worker_logs_scan (scan_id)
    ) ENGINE=InnoDB`,
    `CREATE TABLE IF NOT EXISTS organizations (
      id VARCHAR(64) PRIMARY KEY,
      name VARCHAR(255) NOT NULL,
      industry VARCHAR(128) NULL,
      country VARCHAR(64) NULL,
      settings_json JSON NULL,
      created_at DATETIME(3) NOT NULL
    ) ENGINE=InnoDB`,
    `CREATE TABLE IF NOT EXISTS applications (
      id VARCHAR(64) PRIMARY KEY,
      org_id VARCHAR(64) NOT NULL DEFAULT 'org-default',
      identifier VARCHAR(128) NULL,
      name VARCHAR(255) NOT NULL,
      owners VARCHAR(255) NULL,
      criticality VARCHAR(32) NOT NULL DEFAULT 'Unknown',
      data_classification VARCHAR(64) NOT NULL DEFAULT 'Unknown',
      confidentiality_lifetime VARCHAR(64) NOT NULL DEFAULT 'Unknown',
      description TEXT NULL,
      url VARCHAR(512) NULL,
      deployment_model VARCHAR(64) NOT NULL DEFAULT 'Hybrid',
      providers_json JSON NULL,
      environments_json JSON NULL,
      created_at DATETIME(3) NOT NULL,
      updated_at DATETIME(3) NOT NULL,
      UNIQUE KEY uq_org_app_name (org_id, name)
    ) ENGINE=InnoDB`,
    `CREATE TABLE IF NOT EXISTS application_environments (
      id VARCHAR(64) PRIMARY KEY,
      app_id VARCHAR(64) NOT NULL,
      name VARCHAR(128) NOT NULL,
      env_type VARCHAR(64) NOT NULL DEFAULT 'Production',
      hosting_type VARCHAR(128) NOT NULL DEFAULT 'On-premises',
      provider_name VARCHAR(128) NULL,
      location VARCHAR(255) NULL,
      exclusions_json JSON NULL,
      assigned_scanner_id VARCHAR(128) NULL,
      created_at DATETIME(3) NOT NULL,
      INDEX idx_app_envs (app_id)
    ) ENGINE=InnoDB`,
    `CREATE TABLE IF NOT EXISTS asset_applications (
      asset_id VARCHAR(265) NOT NULL,
      app_id VARCHAR(64) NOT NULL,
      app_name VARCHAR(255) NOT NULL,
      env_name VARCHAR(128) NOT NULL DEFAULT 'Production',
      relationship_type VARCHAR(32) NOT NULL DEFAULT 'candidate_subnet',
      discovery_source VARCHAR(64) NOT NULL DEFAULT 'subnet',
      verified_by VARCHAR(128) NULL,
      verified_at DATETIME(3) NULL,
      created_at DATETIME(3) NOT NULL,
      PRIMARY KEY (asset_id, app_id, env_name),
      INDEX idx_asset_apps_app (app_id)
    ) ENGINE=InnoDB`,
    `CREATE TABLE IF NOT EXISTS service_instances (
      id VARCHAR(128) PRIMARY KEY,
      asset_id VARCHAR(265) NOT NULL,
      address VARCHAR(253) NOT NULL,
      port INT NOT NULL,
      transport VARCHAR(16) NOT NULL DEFAULT 'tcp',
      detected_protocol VARCHAR(64) NOT NULL DEFAULT 'unknown',
      product_name VARCHAR(128) NULL,
      product_version VARCHAR(128) NULL,
      verification_status VARCHAR(64) NOT NULL DEFAULT 'port_heuristic',
      crypto_status VARCHAR(64) NOT NULL DEFAULT 'not_assessed',
      tls_ssh_versions_json JSON NULL,
      algorithms_json JSON NULL,
      pqc_status VARCHAR(64) NOT NULL DEFAULT 'unknown',
      evidence_json JSON NULL,
      limitations TEXT NULL,
      scan_id VARCHAR(64) NULL,
      first_observed DATETIME(3) NOT NULL,
      last_observed DATETIME(3) NOT NULL,
      INDEX idx_svc_asset (asset_id),
      INDEX idx_svc_endpoint (address, port)
    ) ENGINE=InnoDB`,
    `CREATE TABLE IF NOT EXISTS certificates_catalog (
      id VARCHAR(96) PRIMARY KEY,
      der_sha256 CHAR(64) NULL,
      spki_sha256 CHAR(64) NULL,
      provisional_metadata_id VARCHAR(96) NULL,
      fingerprint_verified BOOLEAN NOT NULL DEFAULT FALSE,
      subject_dn TEXT NOT NULL,
      issuer_dn TEXT NULL,
      serial_number VARCHAR(128) NULL,
      sans_json JSON NULL,
      pk_algorithm VARCHAR(64) NULL,
      pk_bits INT NULL,
      sig_algorithm VARCHAR(128) NULL,
      not_valid_before VARCHAR(64) NULL,
      not_valid_after VARCHAR(64) NULL,
      trust_status VARCHAR(64) NOT NULL DEFAULT 'unverified',
      validity_status VARCHAR(64) NOT NULL DEFAULT 'unverified',
      suspicious_flags_json JSON NULL,
      quantum_status VARCHAR(64) NOT NULL DEFAULT 'shor_vulnerable',
      chain_json JSON NULL,
      endpoints_json JSON NULL,
      first_seen DATETIME(3) NOT NULL,
      last_seen DATETIME(3) NOT NULL,
      INDEX idx_cert_der (der_sha256),
      INDEX idx_cert_spki (spki_sha256)
    ) ENGINE=InnoDB`,
    `CREATE TABLE IF NOT EXISTS cbom_snapshots (
      id VARCHAR(64) PRIMARY KEY,
      scope_level VARCHAR(32) NOT NULL,
      scope_ref VARCHAR(255) NOT NULL,
      label VARCHAR(255) NOT NULL,
      spec_version VARCHAR(16) NOT NULL DEFAULT '1.7',
      serial_number VARCHAR(128) NOT NULL,
      schema_valid BOOLEAN NOT NULL DEFAULT TRUE,
      schema_errors_json JSON NULL,
      semantic_valid BOOLEAN NOT NULL DEFAULT TRUE,
      semantic_errors_json JSON NULL,
      completeness_pct INT NOT NULL DEFAULT 0,
      completeness_notes_json JSON NULL,
      component_count INT NOT NULL DEFAULT 0,
      service_count INT NOT NULL DEFAULT 0,
      dependency_count INT NOT NULL DEFAULT 0,
      cbom_json LONGTEXT NOT NULL,
      created_at DATETIME(3) NOT NULL,
      INDEX idx_cbom_scope (scope_level, scope_ref, created_at DESC)
    ) ENGINE=InnoDB`,
    `CREATE TABLE IF NOT EXISTS methodology_configs (
      version VARCHAR(32) PRIMARY KEY,
      is_active BOOLEAN NOT NULL DEFAULT FALSE,
      name VARCHAR(255) NOT NULL,
      config_json JSON NOT NULL,
      created_at DATETIME(3) NOT NULL
    ) ENGINE=InnoDB`,
    `CREATE TABLE IF NOT EXISTS posture_snapshots (
      id BIGINT AUTO_INCREMENT PRIMARY KEY,
      scope_ref VARCHAR(255) NOT NULL DEFAULT 'org-default',
      scan_id VARCHAR(64) NULL,
      captured_at DATETIME(3) NOT NULL,
      metrics_json JSON NOT NULL,
      INDEX idx_posture_time (scope_ref, captured_at ASC)
    ) ENGINE=InnoDB`,
    `CREATE TABLE IF NOT EXISTS warnings_register (
      id VARCHAR(64) PRIMARY KEY,
      scan_id VARCHAR(64) NULL,
      asset_id VARCHAR(265) NULL,
      endpoint VARCHAR(280) NULL,
      stage VARCHAR(64) NOT NULL DEFAULT 'collect',
      collector VARCHAR(64) NOT NULL DEFAULT 'sslscan',
      category VARCHAR(64) NOT NULL DEFAULT 'operational',
      description TEXT NOT NULL,
      assessment_impact TEXT NOT NULL,
      resolution_status VARCHAR(32) NOT NULL DEFAULT 'open',
      resolution_note TEXT NULL,
      resolved_by VARCHAR(128) NULL,
      resolved_at DATETIME(3) NULL,
      created_at DATETIME(3) NOT NULL,
      INDEX idx_warn_scan (scan_id),
      INDEX idx_warn_status (resolution_status, created_at DESC)
    ) ENGINE=InnoDB`,
    `CREATE TABLE IF NOT EXISTS threat_scenarios (
      id VARCHAR(64) PRIMARY KEY,
      name VARCHAR(255) NOT NULL,
      horizon_years DECIMAL(5,1) NOT NULL,
      description TEXT NOT NULL,
      is_default BOOLEAN NOT NULL DEFAULT FALSE,
      created_at DATETIME(3) NOT NULL
    ) ENGINE=InnoDB`,
    // Risk scenarios (prompt 11): written and rated by a person, separate from the rule findings in
    // `risks`. A scenario links one or more findings; the findings keep their own ids and treatment.
    `CREATE TABLE IF NOT EXISTS risk_scenarios (
      id VARCHAR(64) PRIMARY KEY,
      title VARCHAR(255) NOT NULL,
      description TEXT NOT NULL,
      rating VARCHAR(32) NOT NULL,
      likelihood TINYINT NULL,
      impact TINYINT NULL,
      state VARCHAR(32) NOT NULL DEFAULT 'Draft',
      owner VARCHAR(128) NULL,
      created_by VARCHAR(128) NOT NULL,
      created_at DATETIME(3) NOT NULL,
      updated_by VARCHAR(128) NULL,
      updated_at DATETIME(3) NOT NULL
    ) ENGINE=InnoDB`,
    `CREATE TABLE IF NOT EXISTS risk_scenario_findings (
      scenario_id VARCHAR(64) NOT NULL,
      risk_id VARCHAR(128) NOT NULL,
      linked_by VARCHAR(128) NOT NULL,
      linked_at DATETIME(3) NOT NULL,
      PRIMARY KEY (scenario_id, risk_id),
      INDEX idx_rsf_risk (risk_id)
    ) ENGINE=InnoDB`,
    `CREATE TABLE IF NOT EXISTS hndl_context_profiles (
      id VARCHAR(160) PRIMARY KEY,
      target_type VARCHAR(32) NOT NULL DEFAULT 'application',
      target_ref VARCHAR(255) NOT NULL,
      criticality VARCHAR(32) NOT NULL DEFAULT 'Unknown',
      data_classification VARCHAR(64) NOT NULL DEFAULT 'Unknown',
      confidentiality_lifetime_years DECIMAL(6,2) NULL,
      retention_years DECIMAL(6,2) NULL,
      migration_duration_years DECIMAL(6,2) NULL,
      network_exposure VARCHAR(64) NOT NULL DEFAULT 'Unknown',
      compensating_controls_json JSON NULL,
      threat_scenario_id VARCHAR(64) NULL,
      treatment VARCHAR(64) NOT NULL DEFAULT 'Pending Context',
      owner VARCHAR(128) NULL,
      notes TEXT NULL,
      updated_by VARCHAR(128) NULL,
      updated_at DATETIME(3) NOT NULL,
      INDEX idx_hndl_ref (target_type, target_ref)
    ) ENGINE=InnoDB`,
    `CREATE TABLE IF NOT EXISTS agility_vendor_assessments (
      id VARCHAR(64) PRIMARY KEY,
      scope_type VARCHAR(32) NOT NULL DEFAULT 'service',
      scope_ref VARCHAR(265) NOT NULL,
      application VARCHAR(255) NULL,
      vendor_product VARCHAR(255) NOT NULL,
      product_version VARCHAR(128) NULL,
      evidence_source_type VARCHAR(32) NOT NULL DEFAULT 'manual_assessment',
      algorithm_replacement VARCHAR(128) NOT NULL DEFAULT 'Not Assessed',
      library_firmware_protocol_upgrades VARCHAR(128) NOT NULL DEFAULT 'Not Assessed',
      certificate_replacement VARCHAR(128) NOT NULL DEFAULT 'Not Assessed',
      pki_kms_hsm_migration VARCHAR(128) NOT NULL DEFAULT 'Not Assessed',
      vendor_support VARCHAR(128) NOT NULL DEFAULT 'Unknown',
      hw_sw_dependencies TEXT NULL,
      eol_status VARCHAR(64) NOT NULL DEFAULT 'Unknown',
      blockers TEXT NULL,
      evidence_attachment_json JSON NULL,
      owner VARCHAR(128) NULL,
      review_status VARCHAR(32) NOT NULL DEFAULT 'unreviewed',
      reviewed_by VARCHAR(128) NULL,
      validation_date DATETIME(3) NULL,
      created_at DATETIME(3) NOT NULL,
      updated_at DATETIME(3) NOT NULL,
      INDEX idx_agility_source (evidence_source_type, review_status)
    ) ENGINE=InnoDB`,
    `CREATE TABLE IF NOT EXISTS compliance_baselines (
      id VARCHAR(64) PRIMARY KEY,
      authority VARCHAR(128) NOT NULL,
      framework_code VARCHAR(64) NOT NULL,
      version VARCHAR(64) NOT NULL,
      name VARCHAR(255) NOT NULL,
      jurisdiction VARCHAR(64) NOT NULL DEFAULT 'International',
      applicability_notes TEXT NOT NULL,
      is_validated BOOLEAN NOT NULL DEFAULT FALSE,
      is_active BOOLEAN NOT NULL DEFAULT FALSE,
      validated_by VARCHAR(128) NULL,
      validated_at DATETIME(3) NULL,
      applicability_scope_json JSON NULL,
      controls_json LONGTEXT NOT NULL,
      created_at DATETIME(3) NOT NULL
    ) ENGINE=InnoDB`,
    `CREATE TABLE IF NOT EXISTS migration_tasks (
      id VARCHAR(64) PRIMARY KEY,
      application VARCHAR(255) NOT NULL DEFAULT 'Unassigned',
      environment VARCHAR(128) NOT NULL DEFAULT 'Production',
      asset_id VARCHAR(265) NOT NULL,
      service_endpoint VARCHAR(280) NOT NULL,
      current_mechanism VARCHAR(255) NOT NULL,
      purpose VARCHAR(128) NOT NULL,
      protocol VARCHAR(64) NOT NULL DEFAULT 'TLS',
      quantum_concern TEXT NOT NULL,
      classical_concern TEXT NOT NULL,
      treatment_target TEXT NOT NULL,
      dependencies_json JSON NULL,
      vendor_capability VARCHAR(255) NOT NULL DEFAULT 'Unverified (Product Version Required)',
      prerequisites_json JSON NULL,
      validation_tests_json JSON NULL,
      priority VARCHAR(32) NOT NULL DEFAULT 'P2 Short-Term',
      wave VARCHAR(32) NOT NULL DEFAULT 'Wave 2',
      owner VARCHAR(128) NULL,
      target_date VARCHAR(32) NULL,
      implementation_status VARCHAR(32) NOT NULL DEFAULT 'planned',
      validation_status VARCHAR(32) NOT NULL DEFAULT 'not_validated',
      risk_acceptance_json JSON NULL,
      evidence_json JSON NULL,
      last_reassessment_scan_id VARCHAR(64) NULL,
      created_at DATETIME(3) NOT NULL,
      updated_at DATETIME(3) NOT NULL,
      INDEX idx_mig_status (implementation_status, validation_status),
      INDEX idx_mig_asset (asset_id)
    ) ENGINE=InnoDB`,
    // --- Sections 24, 25, 26, 28: Versioned Migrations, 17 Canonical Entities, Fleet Credentials & Tenant Backups ---
    `CREATE TABLE IF NOT EXISTS schema_migrations (
      version VARCHAR(32) PRIMARY KEY,
      description VARCHAR(255) NOT NULL,
      applied_at DATETIME(3) NOT NULL
    ) ENGINE=InnoDB`,
    `CREATE TABLE IF NOT EXISTS asset_observations (
      id VARCHAR(64) PRIMARY KEY,
      org_id VARCHAR(64) NOT NULL DEFAULT 'org-default',
      network_zone VARCHAR(64) NOT NULL DEFAULT 'default',
      asset_id VARCHAR(265) NOT NULL,
      scan_id VARCHAR(64) NOT NULL,
      host VARCHAR(253) NOT NULL,
      display_name VARCHAR(255) NULL,
      detected_asset_type VARCHAR(128) NULL,
      reachability VARCHAR(32) NOT NULL DEFAULT 'Reachable',
      open_ports_json JSON NULL,
      observed_at DATETIME(3) NOT NULL,
      INDEX idx_aobs_org_asset (org_id, asset_id, observed_at DESC)
    ) ENGINE=InnoDB`,
    `CREATE TABLE IF NOT EXISTS protocol_implementations (
      id VARCHAR(64) PRIMARY KEY,
      org_id VARCHAR(64) NOT NULL DEFAULT 'org-default',
      network_zone VARCHAR(64) NOT NULL DEFAULT 'default',
      service_id VARCHAR(128) NOT NULL,
      asset_id VARCHAR(265) NOT NULL,
      protocol_type VARCHAR(32) NOT NULL,
      protocol_version VARCHAR(32) NOT NULL,
      deprecated BOOLEAN NOT NULL DEFAULT FALSE,
      cipher_suites_json JSON NULL,
      scan_id VARCHAR(64) NULL,
      last_observed DATETIME(3) NOT NULL,
      INDEX idx_proto_org_svc (org_id, service_id)
    ) ENGINE=InnoDB`,
    `CREATE TABLE IF NOT EXISTS crypto_components (
      id VARCHAR(64) PRIMARY KEY,
      org_id VARCHAR(64) NOT NULL DEFAULT 'org-default',
      algorithm VARCHAR(128) NOT NULL,
      family VARCHAR(64) NOT NULL,
      function_group VARCHAR(64) NOT NULL,
      parameter_set VARCHAR(128) NULL,
      key_length INT NULL,
      classical_security VARCHAR(64) NOT NULL,
      quantum_classification VARCHAR(64) NOT NULL,
      pqc_status VARCHAR(64) NOT NULL,
      updated_at DATETIME(3) NOT NULL,
      INDEX idx_ccomp_org_fam (org_id, family)
    ) ENGINE=InnoDB`,
    `CREATE TABLE IF NOT EXISTS crypto_implementations (
      id VARCHAR(64) PRIMARY KEY,
      org_id VARCHAR(64) NOT NULL DEFAULT 'org-default',
      network_zone VARCHAR(64) NOT NULL DEFAULT 'default',
      component_id VARCHAR(64) NOT NULL,
      asset_id VARCHAR(265) NOT NULL,
      service_id VARCHAR(128) NULL,
      endpoint VARCHAR(280) NOT NULL,
      protocol_version VARCHAR(64) NULL,
      cipher_suite VARCHAR(255) NULL,
      named_group VARCHAR(128) NULL,
      protection_state VARCHAR(64) NOT NULL DEFAULT 'In Transit',
      claim_type VARCHAR(64) NOT NULL DEFAULT 'offered_by_server',
      migration_priority VARCHAR(64) NOT NULL DEFAULT 'P3 Hybrid / PQC',
      last_observed DATETIME(3) NOT NULL,
      INDEX idx_cimpl_org_asset (org_id, asset_id)
    ) ENGINE=InnoDB`,
    `CREATE TABLE IF NOT EXISTS crypto_observations (
      id VARCHAR(64) PRIMARY KEY,
      org_id VARCHAR(64) NOT NULL DEFAULT 'org-default',
      network_zone VARCHAR(64) NOT NULL DEFAULT 'default',
      implementation_id VARCHAR(64) NOT NULL,
      scan_id VARCHAR(64) NOT NULL,
      endpoint VARCHAR(280) NOT NULL,
      claim_type VARCHAR(64) NOT NULL,
      tool_version VARCHAR(128) NULL,
      confidence DECIMAL(4,2) NOT NULL DEFAULT 0.85,
      evidence_json JSON NULL,
      observed_at DATETIME(3) NOT NULL,
      INDEX idx_cobs_org_scan (org_id, scan_id)
    ) ENGINE=InnoDB`,
    `CREATE TABLE IF NOT EXISTS spki_public_keys (
      id VARCHAR(80) PRIMARY KEY,
      org_id VARCHAR(64) NOT NULL DEFAULT 'org-default',
      spki_sha256 CHAR(64) NOT NULL,
      pk_algorithm VARCHAR(64) NULL,
      pk_bits INT NULL,
      certificate_ids_json JSON NULL,
      endpoints_json JSON NULL,
      reused BOOLEAN NOT NULL DEFAULT FALSE,
      last_observed DATETIME(3) NOT NULL,
      INDEX idx_spki_org_hash (org_id, spki_sha256)
    ) ENGINE=InnoDB`,
    `CREATE TABLE IF NOT EXISTS pqc_observations (
      id VARCHAR(64) PRIMARY KEY,
      org_id VARCHAR(64) NOT NULL DEFAULT 'org-default',
      network_zone VARCHAR(64) NOT NULL DEFAULT 'default',
      scan_id VARCHAR(64) NOT NULL,
      asset_id VARCHAR(265) NOT NULL,
      endpoint VARCHAR(280) NOT NULL,
      protocol VARCHAR(64) NULL,
      algorithm VARCHAR(128) NOT NULL,
      family_bucket VARCHAR(32) NOT NULL,
      hybrid_combination VARCHAR(128) NULL,
      claim_type VARCHAR(64) NOT NULL,
      verification_status VARCHAR(64) NOT NULL,
      evidence_text TEXT NULL,
      observed_at DATETIME(3) NOT NULL,
      INDEX idx_pqc_org_bucket (org_id, family_bucket)
    ) ENGINE=InnoDB`,
    `CREATE TABLE IF NOT EXISTS dependency_edges (
      id VARCHAR(64) PRIMARY KEY,
      org_id VARCHAR(64) NOT NULL DEFAULT 'org-default',
      source_node VARCHAR(255) NOT NULL,
      source_type VARCHAR(32) NOT NULL,
      target_node VARCHAR(255) NOT NULL,
      target_type VARCHAR(32) NOT NULL,
      relationship VARCHAR(64) NOT NULL,
      confidence_type VARCHAR(32) NOT NULL DEFAULT 'confirmed',
      evidence_text TEXT NULL,
      scan_id VARCHAR(64) NULL,
      last_observed DATETIME(3) NOT NULL,
      INDEX idx_dep_org_src (org_id, source_node)
    ) ENGINE=InnoDB`,
    `CREATE TABLE IF NOT EXISTS cloud_resources (
      id VARCHAR(128) PRIMARY KEY,
      org_id VARCHAR(64) NOT NULL DEFAULT 'org-default',
      network_zone VARCHAR(64) NOT NULL DEFAULT 'default',
      asset_id VARCHAR(265) NOT NULL,
      provider VARCHAR(128) NOT NULL,
      hosting_model VARCHAR(64) NOT NULL,
      region_location VARCHAR(255) NULL,
      application VARCHAR(255) NULL,
      environment VARCHAR(128) NULL,
      last_observed DATETIME(3) NOT NULL,
      INDEX idx_cloud_org_prov (org_id, provider)
    ) ENGINE=InnoDB`,
    `CREATE TABLE IF NOT EXISTS software_components (
      id VARCHAR(128) PRIMARY KEY,
      org_id VARCHAR(64) NOT NULL DEFAULT 'org-default',
      asset_id VARCHAR(265) NOT NULL,
      endpoint VARCHAR(280) NULL,
      product_name VARCHAR(128) NOT NULL,
      product_version VARCHAR(128) NULL,
      source_type VARCHAR(64) NOT NULL DEFAULT 'service_banner',
      last_observed DATETIME(3) NOT NULL,
      INDEX idx_sw_org_asset (org_id, asset_id)
    ) ENGINE=InnoDB`,
    `CREATE TABLE IF NOT EXISTS key_management_entities (
      id VARCHAR(128) PRIMARY KEY,
      org_id VARCHAR(64) NOT NULL DEFAULT 'org-default',
      asset_id VARCHAR(265) NOT NULL,
      endpoint VARCHAR(280) NULL,
      key_type VARCHAR(64) NOT NULL,
      algorithm VARCHAR(128) NOT NULL,
      key_bits INT NULL,
      spki_sha256 CHAR(64) NULL,
      custody_source VARCHAR(64) NOT NULL DEFAULT 'x509_endpoint',
      last_observed DATETIME(3) NOT NULL,
      INDEX idx_km_org_asset (org_id, asset_id)
    ) ENGINE=InnoDB`,
    `CREATE TABLE IF NOT EXISTS coverage_records (
      id VARCHAR(64) PRIMARY KEY,
      org_id VARCHAR(64) NOT NULL DEFAULT 'org-default',
      scan_id VARCHAR(64) NOT NULL,
      asset_id VARCHAR(265) NOT NULL,
      endpoint VARCHAR(280) NOT NULL,
      engine_name VARCHAR(64) NOT NULL,
      check_name VARCHAR(128) NOT NULL,
      coverage_state VARCHAR(32) NOT NULL,
      recorded_at DATETIME(3) NOT NULL,
      INDEX idx_cov_org_scan (org_id, scan_id)
    ) ENGINE=InnoDB`,
    `CREATE TABLE IF NOT EXISTS evidence_artifacts (
      id VARCHAR(64) PRIMARY KEY,
      org_id VARCHAR(64) NOT NULL DEFAULT 'org-default',
      scan_id VARCHAR(64) NULL,
      asset_id VARCHAR(265) NULL,
      endpoint VARCHAR(280) NULL,
      artifact_type VARCHAR(64) NOT NULL,
      sha256 CHAR(64) NOT NULL,
      origin_type VARCHAR(32) NOT NULL DEFAULT 'original_collector_observation',
      payload_json LONGTEXT NOT NULL,
      created_at DATETIME(3) NOT NULL,
      INDEX idx_ev_org_scan (org_id, scan_id)
    ) ENGINE=InnoDB`,
    `CREATE TABLE IF NOT EXISTS assessment_limitations (
      id VARCHAR(64) PRIMARY KEY,
      org_id VARCHAR(64) NOT NULL DEFAULT 'org-default',
      scan_id VARCHAR(64) NULL,
      asset_id VARCHAR(265) NULL,
      endpoint VARCHAR(280) NULL,
      limitation_code VARCHAR(64) NOT NULL,
      description TEXT NOT NULL,
      recorded_at DATETIME(3) NOT NULL,
      INDEX idx_lim_org_scan (org_id, scan_id)
    ) ENGINE=InnoDB`,
    `CREATE TABLE IF NOT EXISTS ingestion_idempotency_ledger (
      idempotency_key VARCHAR(128) PRIMARY KEY,
      org_id VARCHAR(64) NOT NULL DEFAULT 'org-default',
      endpoint VARCHAR(128) NOT NULL,
      payload_sha256 CHAR(64) NOT NULL,
      receipt_id VARCHAR(64) NOT NULL,
      response_json LONGTEXT NOT NULL,
      created_at DATETIME(3) NOT NULL,
      INDEX idx_idem_created (created_at DESC)
    ) ENGINE=InnoDB`,
    `CREATE TABLE IF NOT EXISTS scanner_credentials (
      id VARCHAR(64) PRIMARY KEY,
      worker_id VARCHAR(128) NOT NULL,
      org_id VARCHAR(64) NOT NULL DEFAULT 'org-default',
      token_hash CHAR(64) NOT NULL UNIQUE,
      token_prefix VARCHAR(24) NOT NULL,
      status VARCHAR(32) NOT NULL DEFAULT 'active',
      created_by VARCHAR(128) NOT NULL DEFAULT 'admin',
      created_at DATETIME(3) NOT NULL,
      revoked_at DATETIME(3) NULL,
      last_used_at DATETIME(3) NULL,
      expires_at DATETIME(3) NULL,
      token_type VARCHAR(32) NOT NULL DEFAULT 'enrollment',
      INDEX idx_scred_worker (worker_id, status)
    ) ENGINE=InnoDB`,
    `CREATE TABLE IF NOT EXISTS scan_result_chunks (
      id VARCHAR(64) PRIMARY KEY,
      scan_id VARCHAR(64) NOT NULL,
      worker_id VARCHAR(128) NOT NULL,
      org_id VARCHAR(64) NOT NULL DEFAULT 'org-default',
      domain VARCHAR(64) NOT NULL,
      chunk_index INT NOT NULL,
      total_chunks INT NOT NULL DEFAULT 1,
      idempotency_key VARCHAR(128) NOT NULL UNIQUE,
      collected_at_utc DATETIME(3) NULL,
      payload_json LONGTEXT NOT NULL,
      received_at DATETIME(3) NOT NULL,
      INDEX idx_chunk_scan (scan_id, domain, chunk_index)
    ) ENGINE=InnoDB`,
    `CREATE TABLE IF NOT EXISTS scheduled_reassessments (
      id VARCHAR(64) PRIMARY KEY,
      org_id VARCHAR(64) NOT NULL DEFAULT 'org-default',
      application_name VARCHAR(255) NOT NULL,
      environment VARCHAR(64) NOT NULL DEFAULT 'Production',
      target_host VARCHAR(255) NOT NULL,
      target_port INT NOT NULL DEFAULT 0,
      scan_profile VARCHAR(64) NOT NULL DEFAULT 'standard',
      cron_expression VARCHAR(64) NOT NULL,
      assigned_scanner_id VARCHAR(128) NULL,
      is_active BOOLEAN NOT NULL DEFAULT TRUE,
      last_run_at DATETIME(3) NULL,
      created_by VARCHAR(128) NOT NULL DEFAULT 'admin',
      created_at DATETIME(3) NOT NULL,
      INDEX idx_sched_org (org_id, is_active)
    ) ENGINE=InnoDB`,
    `CREATE TABLE IF NOT EXISTS tenant_backups (
      id VARCHAR(64) PRIMARY KEY,
      org_id VARCHAR(64) NOT NULL DEFAULT 'org-default',
      snapshot_type VARCHAR(64) NOT NULL DEFAULT 'logical_manifest',
      residency_region VARCHAR(64) NOT NULL DEFAULT 'KSA-Riyadh',
      storage_region VARCHAR(64) NOT NULL DEFAULT 'KSA-Riyadh',
      manifest_sha256 CHAR(64) NOT NULL DEFAULT '',
      checksum_sha256 CHAR(64) NOT NULL DEFAULT '',
      signature_hmac CHAR(64) NOT NULL,
      record_counts_json JSON NOT NULL,
      backup_json LONGTEXT NULL,
      status VARCHAR(32) NOT NULL DEFAULT 'verified',
      created_by VARCHAR(128) NOT NULL DEFAULT 'admin',
      created_at DATETIME(3) NOT NULL,
      INDEX idx_backup_org (org_id, created_at DESC)
    ) ENGINE=InnoDB`,
  ];

  for (const sql of statements) {
    await pool.query(sql);
  }

  // Non-destructive column additions on existing tables
  const safeAlters = [
    'ALTER TABLE assets ADD COLUMN manual_overrides_json JSON NULL',
    'ALTER TABLE assets ADD COLUMN verified_by VARCHAR(128) NULL',
    'ALTER TABLE assets ADD COLUMN verified_at DATETIME(3) NULL',
    "ALTER TABLE assets ADD COLUMN org_id VARCHAR(64) NOT NULL DEFAULT 'org-default'",
    "ALTER TABLE assets ADD COLUMN network_zone VARCHAR(64) NOT NULL DEFAULT 'default'",
    "ALTER TABLE scans ADD COLUMN control_action VARCHAR(32) NOT NULL DEFAULT 'none'",
    'ALTER TABLE scans ADD COLUMN control_ack_at DATETIME(3) NULL',
    'ALTER TABLE scans ADD COLUMN current_stage VARCHAR(64) NULL',
    'ALTER TABLE scans ADD COLUMN progress_json JSON NULL',
    "ALTER TABLE scans ADD COLUMN org_id VARCHAR(64) NOT NULL DEFAULT 'org-default'",
    "ALTER TABLE scans ADD COLUMN network_zone VARCHAR(64) NOT NULL DEFAULT 'default'",
    'ALTER TABLE scans ADD COLUMN lease_id VARCHAR(64) NULL',
    "ALTER TABLE scans ADD COLUMN execution_status VARCHAR(32) NOT NULL DEFAULT 'pending'",
    "ALTER TABLE scans ADD COLUMN delivery_status VARCHAR(32) NOT NULL DEFAULT 'pending'",
    "ALTER TABLE scans ADD COLUMN ingestion_status VARCHAR(32) NOT NULL DEFAULT 'pending'",
    'ALTER TABLE scanner_credentials ADD COLUMN last_used_at DATETIME(3) NULL',
    'ALTER TABLE scanner_credentials ADD COLUMN expires_at DATETIME(3) NULL',
    "ALTER TABLE scanner_credentials ADD COLUMN token_type VARCHAR(32) NOT NULL DEFAULT 'enrollment'",
    "ALTER TABLE users ADD COLUMN org_id VARCHAR(64) NOT NULL DEFAULT 'org-default'",
    "ALTER TABLE user_sessions ADD COLUMN org_id VARCHAR(64) NOT NULL DEFAULT 'org-default'",
    "ALTER TABLE tenant_backups ADD COLUMN snapshot_type VARCHAR(64) NOT NULL DEFAULT 'logical_manifest'",
    "ALTER TABLE tenant_backups ADD COLUMN storage_region VARCHAR(64) NOT NULL DEFAULT 'KSA-Riyadh'",
    "ALTER TABLE tenant_backups ADD COLUMN checksum_sha256 CHAR(64) NOT NULL DEFAULT ''",
    "ALTER TABLE tenant_backups ADD COLUMN status VARCHAR(32) NOT NULL DEFAULT 'verified'",
    'ALTER TABLE scans ADD COLUMN lease_expires_at DATETIME(3) NULL',
    // Scan schedules: repeat one Scan History run daily / weekly / monthly (services/scheduleRunner.js)
    'ALTER TABLE scheduled_reassessments ADD COLUMN frequency VARCHAR(16) NULL',
    'ALTER TABLE scheduled_reassessments ADD COLUMN next_run_at DATETIME(3) NULL',
    'ALTER TABLE scheduled_reassessments ADD COLUMN source_run_key VARCHAR(64) NULL',
    'ALTER TABLE scheduled_reassessments ADD COLUMN source_scan_ids_json LONGTEXT NULL',
    'ALTER TABLE scheduled_reassessments ADD COLUMN last_run_group VARCHAR(64) NULL',
    'ALTER TABLE scheduled_reassessments ADD COLUMN last_run_scan_ids_json LONGTEXT NULL',
    'ALTER TABLE scheduled_reassessments ADD COLUMN last_error VARCHAR(512) NULL',
    'ALTER TABLE scheduled_reassessments ADD INDEX idx_sched_due (is_active, next_run_at)',
    "ALTER TABLE scan_scopes ADD COLUMN org_id VARCHAR(64) NOT NULL DEFAULT 'org-default'",
    "ALTER TABLE users ADD COLUMN org_id VARCHAR(64) NOT NULL DEFAULT 'org-default'",
    "ALTER TABLE user_sessions ADD COLUMN org_id VARCHAR(64) NOT NULL DEFAULT 'org-default'",
    "ALTER TABLE workers ADD COLUMN org_id VARCHAR(64) NOT NULL DEFAULT 'org-default'",
    "ALTER TABLE workers ADD COLUMN network_zone VARCHAR(64) NOT NULL DEFAULT 'default'",
    'ALTER TABLE workers ADD COLUMN display_name VARCHAR(255) NULL',
    'ALTER TABLE workers ADD COLUMN location VARCHAR(255) NULL',
    'ALTER TABLE workers ADD COLUMN hosting_provider VARCHAR(128) NULL',
    'ALTER TABLE workers ADD COLUMN authorized_scopes_json JSON NULL',
    'ALTER TABLE workers ADD COLUMN available_engines_json JSON NULL',
    'ALTER TABLE workers ADD COLUMN max_concurrent_jobs INT NOT NULL DEFAULT 2',
    "ALTER TABLE workers ADD COLUMN api_schema_version VARCHAR(32) NOT NULL DEFAULT '2.0'",
    "ALTER TABLE workers ADD COLUMN registration_state VARCHAR(32) NOT NULL DEFAULT 'approved'",
    'ALTER TABLE workers ADD COLUMN is_active BOOLEAN NOT NULL DEFAULT TRUE',
    'ALTER TABLE workers ADD COLUMN approved_by VARCHAR(128) NULL',
    'ALTER TABLE workers ADD COLUMN approved_at DATETIME(3) NULL',
    "ALTER TABLE organizations ADD COLUMN residency_region VARCHAR(64) NOT NULL DEFAULT 'KSA-Riyadh'",
    'ALTER TABLE organizations ADD COLUMN retention_days INT NOT NULL DEFAULT 365',
    'ALTER TABLE organizations ADD COLUMN backup_policy_json JSON NULL',
    'ALTER TABLE scans MODIFY COLUMN id VARCHAR(64) NOT NULL',
    'ALTER TABLE scan_scopes MODIFY COLUMN id VARCHAR(64) NOT NULL',
    'ALTER TABLE assets MODIFY COLUMN latest_scan_id VARCHAR(64) NULL',
    'ALTER TABLE assessments MODIFY COLUMN scan_id VARCHAR(64) NOT NULL',
    'ALTER TABLE worker_logs MODIFY COLUMN scan_id VARCHAR(64) NULL',
    'ALTER TABLE service_instances MODIFY COLUMN scan_id VARCHAR(64) NULL',
    'ALTER TABLE posture_snapshots MODIFY COLUMN scan_id VARCHAR(64) NULL',
    'ALTER TABLE warnings_register MODIFY COLUMN scan_id VARCHAR(64) NULL',
    'ALTER TABLE migration_tasks MODIFY COLUMN last_reassessment_scan_id VARCHAR(64) NULL',
    'ALTER TABLE asset_observations MODIFY COLUMN scan_id VARCHAR(64) NOT NULL',
    'ALTER TABLE protocol_implementations MODIFY COLUMN scan_id VARCHAR(64) NULL',
    'ALTER TABLE crypto_observations MODIFY COLUMN scan_id VARCHAR(64) NOT NULL',
    'ALTER TABLE pqc_observations MODIFY COLUMN scan_id VARCHAR(64) NOT NULL',
    'ALTER TABLE dependency_edges MODIFY COLUMN scan_id VARCHAR(64) NULL',
    'ALTER TABLE coverage_records MODIFY COLUMN scan_id VARCHAR(64) NOT NULL',
    'ALTER TABLE evidence_artifacts MODIFY COLUMN scan_id VARCHAR(64) NULL',
    'ALTER TABLE assessment_limitations MODIFY COLUMN scan_id VARCHAR(64) NULL',
  ];
  for (const alterSql of safeAlters) {
    try {
      await pool.query(alterSql);
    } catch {
      // Column already exists
    }
  }

  const nowInit = toMysqlDate();
  const appliedMigrations = [
    ['v2.4.0', 'Normalized 17 canonical entity tables, org_id/network_zone identity, and idempotency ledger'],
    ['v2.5.0', 'Scanner Fleet enrollment, per-scanner credentials, scopes, capacity, and approval states'],
    ['v2.6.0', 'Job leases/renewal and shared Scanner-SaaS contract v2.0 columns'],
    ['v2.8.0', 'Tenant data residency, retention policy, and signed backup/recovery ledger'],
  ];
  for (const [mVer, mDesc] of appliedMigrations) {
    await pool.execute(
      'INSERT IGNORE INTO schema_migrations (version, description, applied_at) VALUES (?, ?, ?)',
      [mVer, mDesc, nowInit]
    );
  }
  await pool.execute(
    `INSERT IGNORE INTO organizations (id, name, industry, country, residency_region, retention_days, settings_json, created_at)
     VALUES ('org-default', 'Zeno Enterprise Organization', 'Enterprise Technology', 'Kingdom of Saudi Arabia', 'KSA-Riyadh', 365, ?, ?)`,
    [JSON.stringify({ default_baseline: 'NIST-SP800-52R2', expiring_cert_days: 30, data_residency_locked: true }), nowInit]
  );

  const defaultMethodology = {
    version: 'Zeno-QRM-v2.0',
    minimum_evidence_gates: {
      min_assessed_assets: 1,
      min_discovery_coverage_pct: 50,
      require_pqc_probe_for_readiness_score: true,
      require_confidentiality_lifetime_for_hndl_score: true,
    },
    expiring_windows_days: { urgent: 30, warning: 90 },
    quantum_horizon_years_default: 10,
    dimensions: [
      'discovery_coverage',
      'exposure',
      'pqc_capability_negotiation',
      'hybrid_implementation',
      'crypto_agility',
      'vendor_readiness',
      'hndl_risk',
      'migration_execution',
      'governance_compliance',
    ],
  };
  await pool.execute(
    `INSERT IGNORE INTO methodology_configs (version, is_active, name, config_json, created_at)
     VALUES ('Zeno-QRM-v2.0', TRUE, 'Zeno Quantum Readiness & GRC Methodology v2.0', ?, ?)`,
    [JSON.stringify(defaultMethodology), nowInit]
  );

  // Seed configurable CRQC Planning Threat Scenarios (never asserted as fixed date predictions)
  const defaultScenarios = [
    ['scenario-accelerated', 'Accelerated Planning Horizon (7 Years)', 7.0, 'Planning scenario for high-sensitivity assets assuming earlier CRQC breakthroughs.', false],
    ['scenario-baseline', 'Enterprise Baseline Planning Horizon (10 Years)', 10.0, 'Default organizational planning scenario for Mosca X + Y > Z evaluation.', true],
    ['scenario-conservative', 'Extended Planning Horizon (15 Years)', 15.0, 'Extended planning horizon for lower-sensitivity internal workloads.', false],
  ];
  for (const [sid, sname, shorizon, sdesc, sdef] of defaultScenarios) {
    await pool.execute(
      `INSERT IGNORE INTO threat_scenarios (id, name, horizon_years, description, is_default, created_at)
       VALUES (?, ?, ?, ?, ?, ?)`,
      [sid, sname, shorizon, sdesc, sdef, nowInit]
    );
  }

  // Seed Verified Versioned Compliance Baselines (Section 21: require validation & applicability before activation)
  const defaultBaselines = [
    {
      id: 'NIST-SP800-52R2',
      authority: 'NIST',
      framework_code: 'SP 800-52r2 / SP 800-57r5 / SP 800-131Ar2',
      version: 'Rev. 2 (Aug 2019) / Rev. 5 (May 2020)',
      name: 'NIST Classical Transport & Key Management Baseline',
      jurisdiction: 'International / US Federal',
      applicability_notes: 'Applicable to all TLS/HTTPS network services and X.509 PKI deployments. Evaluates classical security independently of quantum exposure.',
      is_validated: true,
      is_active: true,
      validated_by: 'system-seed',
      validated_at: nowInit,
      applicability_scope: { environments: ['ALL'], quantum_independent: true },
      controls: [
        { control_id: 'NIST-52R2-3.1', requirement: 'Enforce TLS 1.2 minimum and TLS 1.3 preferred; disable SSL 2.0, SSL 3.0, TLS 1.0, and TLS 1.1.', check_type: 'no_deprecated_tls' },
        { control_id: 'NIST-52R2-3.3', requirement: 'Prohibit RC4, DES, 3DES, NULL, EXPORT, and anonymous cipher suites; prefer AEAD (AES-GCM / CCM / ChaCha20-Poly1305).', check_type: 'no_broken_or_sweet32_cipher' },
        { control_id: 'NIST-57R5-TBL2', requirement: 'Require >= 2048-bit RSA/DH moduli or >= 224/256-bit elliptic-curve public keys; disallow < 2048-bit RSA and DSA.', check_type: 'min_classical_key_strength' },
        { control_id: 'NIST-131AR2-9', requirement: 'Prohibit MD5 and SHA-1 in digital signatures and X.509 certificates; require SHA-256 or stronger.', check_type: 'no_weak_signature_hash' },
        { control_id: 'RFC5280-4.1.2.5', requirement: 'Maintain valid X.509 certificate lifecycle window with synchronized system clocks.', check_type: 'valid_certificate_window' },
      ],
    },
    {
      id: 'NCA-ECC-2-8',
      authority: 'Saudi National Cybersecurity Authority (NCA)',
      framework_code: 'NCA ECC-1:2018 / ECC-2:2024',
      version: 'ECC Subdomain 2-8 (Cryptography)',
      name: 'NCA Essential Cybersecurity Controls — Subdomain 2-8 Cryptography',
      jurisdiction: 'Kingdom of Saudi Arabia (KSA)',
      applicability_notes: 'Applicable to KSA government and critical national infrastructure entities. Validate organizational applicability and NCA NCS tier before activation.',
      is_validated: false,
      is_active: false,
      validated_by: null,
      validated_at: null,
      applicability_scope: { jurisdiction: 'KSA', requires_tier_confirmation: true, quantum_independent: true },
      controls: [
        { control_id: 'ECC-2-8-1', requirement: 'Define, document, and approve organizational cryptographic requirements and policy aligned with national cryptographic standards.', check_type: 'policy_attestation_required' },
        { control_id: 'ECC-2-8-2', requirement: 'Implement and review approved cryptographic protocols and algorithms for data in transit (TLS 1.2/1.3, no deprecated SSL/TLS or broken ciphers).', check_type: 'no_deprecated_tls_or_cipher' },
        { control_id: 'ECC-2-8-3', requirement: 'Securely manage cryptographic keys, certificates, and validity lifecycles across systems.', check_type: 'valid_certificate_and_key_strength' },
      ],
    },
    {
      id: 'NCA-NCS-1-2020',
      authority: 'Saudi National Cybersecurity Authority (NCA)',
      framework_code: 'NCA NCS-1:2020',
      version: '1.0 (2020)',
      name: 'NCA National Cryptographic Standards (NCS-1:2020)',
      jurisdiction: 'Kingdom of Saudi Arabia (KSA)',
      applicability_notes: 'Defines Moderate / High / Advanced protection-level cryptographic primitives and key lengths for KSA entities. Confirm target protection level before activation.',
      is_validated: false,
      is_active: false,
      validated_by: null,
      validated_at: null,
      applicability_scope: { jurisdiction: 'KSA', protection_level: 'High (Confirm Before Activation)', quantum_independent: true },
      controls: [
        { control_id: 'NCS-SYM-01', requirement: 'Use approved symmetric block/AEAD algorithms (AES-128/256) and prohibit legacy RC4, DES, and 3DES.', check_type: 'no_broken_or_sweet32_cipher' },
        { control_id: 'NCS-ASYM-01', requirement: 'Enforce approved asymmetric key lengths (>= 2048/3072-bit RSA or approved NIST/ prime curves per NCS protection tier).', check_type: 'min_classical_key_strength' },
        { control_id: 'NCS-HASH-01', requirement: 'Use SHA-256 / SHA-384 / SHA-512 or SHA-3 family; prohibit MD5 and SHA-1 for digital signatures.', check_type: 'no_weak_signature_hash' },
      ],
    },
    {
      id: 'SAMA-CSF-3.3.6',
      authority: 'Saudi Central Bank (SAMA)',
      framework_code: 'SAMA Cyber Security Framework',
      version: 'v1.0 (May 2017) — Sec 3.3.6',
      name: 'SAMA Cyber Security Framework — 3.3.6 Cryptographic Controls',
      jurisdiction: 'KSA Financial Sector',
      applicability_notes: 'Applicable ONLY to SAMA-regulated financial institutions, banks, insurance, and payment providers. Validate entity applicability before activation.',
      is_validated: false,
      is_active: false,
      validated_by: null,
      validated_at: null,
      applicability_scope: { sector: 'Financial Services (SAMA Regulated)', quantum_independent: true },
      controls: [
        { control_id: 'SAMA-3.3.6-GOV', requirement: 'Establish formal cryptographic standard and HSM/KMS key-custody governance approved by information security.', check_type: 'policy_attestation_required' },
        { control_id: 'SAMA-3.3.6-NET', requirement: 'Protect network transmissions using strong modern TLS protocols and strong cipher suites without deprecated SSL/TLS or weak ciphers.', check_type: 'no_deprecated_tls_or_cipher' },
        { control_id: 'SAMA-3.3.6-CERT', requirement: 'Enforce trusted, non-expired X.509 certificates with >= 2048-bit RSA / ECDSA P-256+ and SHA-256+ signatures.', check_type: 'valid_certificate_and_key_strength' },
      ],
    },
    {
      id: 'NIST-FIPS-PQC-2024',
      authority: 'NIST',
      framework_code: 'FIPS 203 / FIPS 204 / FIPS 205',
      version: 'August 2024',
      name: 'NIST Post-Quantum Cryptography Target Readiness Baseline',
      jurisdiction: 'International',
      applicability_notes: 'Optional forward-looking PQC target baseline evaluating ML-KEM, ML-DSA, SLH-DSA, and hybrid TLS 1.3 adoption. Kept separate from classical compliance baselines.',
      is_validated: false,
      is_active: false,
      validated_by: null,
      validated_at: null,
      applicability_scope: { quantum_target_baseline: true, quantum_independent: false },
      controls: [
        { control_id: 'FIPS-203-KEM', requirement: 'Negotiate or advertise FIPS 203 ML-KEM (or approved hybrid X25519MLKEM768 / SecP256r1MLKEM768) key establishment on TLS 1.3 services.', check_type: 'pqc_kem_or_hybrid_present' },
        { control_id: 'FIPS-204-205-SIG', requirement: 'Prepare PKI trust anchors and leaf certificates for FIPS 204 ML-DSA or FIPS 205 SLH-DSA signature transition.', check_type: 'pqc_signature_present' },
      ],
    },
  ];

  for (const b of defaultBaselines) {
    await pool.execute(
      `INSERT IGNORE INTO compliance_baselines
       (id, authority, framework_code, version, name, jurisdiction, applicability_notes,
        is_validated, is_active, validated_by, validated_at, applicability_scope_json, controls_json, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        b.id,
        b.authority,
        b.framework_code,
        b.version,
        b.name,
        b.jurisdiction,
        b.applicability_notes,
        b.is_validated,
        b.is_active,
        b.validated_by,
        b.validated_at,
        JSON.stringify(b.applicability_scope),
        JSON.stringify(b.controls),
        nowInit,
      ]
    );
  }

  const adminUser = (process.env.ADMIN_USERNAME || 'admin').trim();
  const adminPass = process.env.ADMIN_PASSWORD || 'admin123';
  const [existingAdmin] = await pool.execute('SELECT id FROM users WHERE username = ?', [adminUser]);
  if (!existingAdmin.length) {
    await pool.execute(
      'INSERT INTO users (username, password_hash, role, is_active, created_at) VALUES (?, ?, ?, TRUE, ?)',
      [adminUser, hashPassword(adminPass), 'admin', toMysqlDate()]
    );
  }
}

export async function recordAudit(actor, action, subject, details, conn = pool) {
  await conn.execute(
    'INSERT INTO audit_logs (created_at, actor, action, subject, details) VALUES (?, ?, ?, ?, ?)',
    [toMysqlDate(), actor, action, subject, typeof details === 'string' ? details : JSON.stringify(details)]
  );
}

export async function recordWorkerLog(
  workerId,
  scanId,
  direction,
  eventType,
  status,
  message,
  payload = null,
  conn = pool
) {
  const nowSql = toMysqlDate();
  const payloadStr = payload === null || payload === undefined
    ? null
    : (typeof payload === 'string' ? payload : JSON.stringify(payload));
  await conn.execute(
    `INSERT INTO worker_logs (worker_id, scan_id, direction, event_type, status, message, payload_json, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    [workerId || 'remote-worker', scanId || null, direction, eventType, status || 'ok', message || '', payloadStr, nowSql]
  );
  await conn.execute(
    `UPDATE workers
     SET last_seen = ?,
         metadata = JSON_SET(
           COALESCE(metadata, JSON_OBJECT()),
           '$.last_event', ?,
           '$.last_direction', ?,
           '$.last_scan_id', ?,
           '$.last_status', ?,
           '$.last_message', ?,
           '$.updated_at', ?
         )
     WHERE id = ?`,
    [nowSql, eventType, direction, scanId || '', status || 'ok', String(message || '').slice(0, 500), nowSql, workerId || 'remote-worker']
  );
}

export default pool;
