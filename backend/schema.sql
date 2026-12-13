CREATE DATABASE IF NOT EXISTS sslscan_discovery
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE sslscan_discovery;

CREATE TABLE IF NOT EXISTS workers (
  id VARCHAR(128) PRIMARY KEY,
  hostname VARCHAR(255) NOT NULL,
  scanner_version VARCHAR(64) NULL,
  docker_available BOOLEAN NOT NULL DEFAULT FALSE,
  status VARCHAR(32) NOT NULL DEFAULT 'online',
  last_seen DATETIME(3) NOT NULL,
  metadata JSON NULL
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS scans (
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
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS assets (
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
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS assessments (
  id BIGINT AUTO_INCREMENT PRIMARY KEY,
  asset_id VARCHAR(265) NOT NULL,
  scan_id VARCHAR(64) NOT NULL,
  rule_version VARCHAR(32) NOT NULL DEFAULT '1.0',
  context_revision INT NOT NULL DEFAULT 0,
  assessed_at DATETIME(3) NOT NULL,
  payload_json LONGTEXT NOT NULL,
  UNIQUE KEY uq_scan_assessment (scan_id, rule_version, context_revision),
  INDEX idx_assessments_asset (asset_id, assessed_at DESC)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS risks (
  id VARCHAR(128) PRIMARY KEY,
  asset_id VARCHAR(265) NOT NULL,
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
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS audit_logs (
  id BIGINT AUTO_INCREMENT PRIMARY KEY,
  created_at DATETIME(3) NOT NULL,
  actor VARCHAR(128) NOT NULL,
  action VARCHAR(64) NOT NULL,
  subject VARCHAR(255) NOT NULL,
  details TEXT NOT NULL,
  INDEX idx_audit_created (created_at DESC)
) ENGINE=InnoDB;
