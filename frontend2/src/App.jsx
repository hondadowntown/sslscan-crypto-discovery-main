import React, { useEffect, useState } from 'react';
import { apiDownload, apiFetch, ensureAutoSession, getAdminToken, setAdminToken } from './api.js';
import { defaultScopesForModel, INITIAL_SCOPE_FORM } from './utils/uiHelpers.js';
import { findNavItem, resolveViewId } from './navigationConfig.js';

import Sidebar from './components/Sidebar.jsx';
import ScanInspectDrawer from './components/ScanInspectDrawer.jsx';

// Preserved Working Discovery & Governance Pages
import StartScansPage from './pages/StartScansPage.jsx';
import ScanHistoryPage from './pages/ScanHistoryPage.jsx';
import ScannerSetupPage from './pages/ScannerSetupPage.jsx';
import RiskRegisterPage from './pages/RiskRegisterPage.jsx';
import MigrationRoadmapPage from './pages/MigrationRoadmapPage.jsx';
import ActionsMilestonesPage from './pages/ActionsMilestonesPage.jsx';
import ProgressReportingPage from './pages/ProgressReportingPage.jsx';

// New Enterprise SaaS Views (Sections 2–15)
import {
  AssessmentCoverageDashboardView,
  ExecutiveDashboardView,
  QuantumReadinessDashboardView,
} from './pages/EnterpriseOverviewDashboards.jsx';
import CreateAssessmentWizard from './pages/CreateAssessmentWizard.jsx';
import {
  ApplicationsCatalogView,
  CloudResourcesView,
  EnvironmentsCatalogView,
  InfrastructureInventoryView,
  ScanComparisonView,
  ServicesProtocolsView,
  SoftwareInventoryView,
} from './pages/AssetManagementViews.jsx';
import {
  AlgorithmInventoryView,
  CbomLifecycleView,
  CertificateInventoryView,
  CryptographicKeysView,
  CryptoRegisterView,
  DependencyGraphView,
} from './pages/CryptographicInventoryViews.jsx';
import {
  AdministrationView,
  AuthoritativeRulesView,
  PqcDiscoveryView,
  QuantumVulnerabilitiesView,
} from './pages/QuantumAndAdminViews.jsx';
import {
  EnterpriseScanComparisonView,
  ScanJobsEnterpriseView,
} from './pages/ScanJobsAndComparisonViews.jsx';
import {
  EnterpriseAgilityAndVendorView,
  EnterpriseComplianceAndBaselinesView,
  EnterpriseHndlView,
  EnterpriseMigrationAndRemediationView,
} from './pages/GovernanceAndReadinessOperationsViews.jsx';
import EnterpriseScannerFleetView from './pages/EnterpriseScannerFleetView.jsx';
import EnterpriseReportsAndExportsView from './pages/EnterpriseReportsAndExportsView.jsx';
import UserGuideView from './pages/UserGuideView.jsx';
import CbomExportDashboardView from './pages/CbomExportDashboardView.jsx';
import ExecutiveDashboardNewView from './pages/ExecutiveDashboardNewView.jsx';
import RegulatoryMappingView from './pages/RegulatoryMappingView.jsx';

export default function App() {
  const [viewId, setViewId] = useState(() => resolveViewId(window.location.hash));
  const [theme, setTheme] = useState(() => localStorage.getItem('zeno_theme') || 'light');
  const [userRole, setUserRole] = useState(() => localStorage.getItem('zeno_role') || 'admin');
  const [mobileNavOpen, setMobileNavOpen] = useState(false);

  const [message, setMessage] = useState(null);
  const [showAccountDrawer, setShowAccountDrawer] = useState(false);
  const [adminTokenInput, setAdminTokenInput] = useState(() => getAdminToken());

  const [enterpriseData, setEnterpriseData] = useState(null);
  const [loadingEnterprise, setLoadingEnterprise] = useState(true);
  const [scans, setScans] = useState([]);
  const [selectedScan, setSelectedScan] = useState(null);
  const [historySearch, setHistorySearch] = useState('');
  const [historyStatusFilter, setHistoryStatusFilter] = useState('ALL');
  const [historyPage, setHistoryPage] = useState(1);
  const [historyPageSize, setHistoryPageSize] = useState(10);
  const [rescanningId, setRescanningId] = useState('');
  const [deletingId, setDeletingId] = useState('');
  const [assets, setAssets] = useState([]);
  const [risks, setRisks] = useState([]);
  const [workers, setWorkers] = useState([]);
  const [audit, setAudit] = useState([]);

  const [scopeForm, setScopeForm] = useState(INITIAL_SCOPE_FORM);
  const [scopes, setScopes] = useState(() => defaultScopesForModel(INITIAL_SCOPE_FORM.deployment_model));
  const [savedScopes, setSavedScopes] = useState([]);
  const [startingScopes, setStartingScopes] = useState(false);

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
    localStorage.setItem('zeno_theme', theme);
  }, [theme]);

  useEffect(() => {
    localStorage.setItem('zeno_role', userRole);
  }, [userRole]);

  const navigate = (nextView) => {
    const resolved = resolveViewId(nextView);
    setViewId(resolved);
    if (window.location.hash !== `#${resolved}`) {
      window.history.replaceState(null, '', `#${resolved}`);
    }
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  async function loadAll() {
    try {
      await ensureAutoSession();
      const [ent, sc, as, rk, wk, au, sp] = await Promise.all([
        apiFetch('/api/enterprise/dashboard').catch(() => null),
        apiFetch('/api/scans').catch(() => []),
        apiFetch('/api/assets').catch(() => []),
        apiFetch('/api/risk/register').catch(() => []),
        apiFetch('/api/workers').catch(() => []),
        apiFetch('/api/audit').catch(() => []),
        apiFetch('/api/scopes').catch(() => []),
      ]);
      if (ent) setEnterpriseData(ent);
      setScans(sc);
      setAssets(as);
      setRisks(rk);
      setWorkers(wk);
      setAudit(au);
      setSavedScopes(sp);
    } catch (err) {
      setMessage({ type: 'error', text: err.message });
    } finally {
      setLoadingEnterprise(false);
    }
  }

  useEffect(() => {
    const onHash = () => setViewId(resolveViewId(window.location.hash));
    window.addEventListener('hashchange', onHash);
    loadAll();
    return () => {
      window.removeEventListener('hashchange', onHash);
    };
  }, []);

  // Smart conditional polling: ONLY poll when an active scan is actually in progress AND tab is visible
  const hasActiveScan = scans.some((s) =>
    ['Request Created', 'Queued', 'Running', 'In Progress', 'Pause Requested', 'Cancel Requested'].includes(s.status)
  );
  useEffect(() => {
    if (!hasActiveScan) return undefined;
    const timer = setInterval(async () => {
      if (document.visibilityState !== 'visible') return;
      try {
        const [sc, wk] = await Promise.all([
          apiFetch('/api/scans').catch(() => null),
          apiFetch('/api/workers').catch(() => null),
        ]);
        if (Array.isArray(sc)) {
          setScans(sc);
          const stillActive = sc.some((s) =>
            ['Request Created', 'Queued', 'Running', 'In Progress', 'Pause Requested', 'Cancel Requested'].includes(s.status)
          );
          if (!stillActive) {
            // Scan just finished — refresh full canonical dashboard once!
            loadAll();
          }
        }
        if (Array.isArray(wk)) setWorkers(wk);
      } catch {
        // ignore transient poll errors
      }
    }, 10000);
    return () => clearInterval(timer);
  }, [hasActiveScan]);

  async function handleStartSavedScopes(scopeIds) {
    setMessage(null);
    setStartingScopes(true);
    try {
      const res = await apiFetch('/api/scopes/start', {
        method: 'POST',
        body: JSON.stringify({ scope_ids: scopeIds }),
      });
      setMessage({
        type: res.error_count ? 'warn' : 'ok',
        text: `Started ${res.queued_count} scan(s)${res.error_count ? ` (${res.error_count} skipped)` : ''}.`,
      });
      await loadAll();
      navigate('scan_history');
    } catch (err) {
      setMessage({ type: 'error', text: err.message });
    } finally {
      setStartingScopes(false);
    }
  }

  async function handleDeleteScope(id) {
    if (!window.confirm(`Delete saved scope ${id}?`)) return;
    setMessage(null);
    try {
      await apiFetch(`/api/scopes/${id}`, { method: 'DELETE' });
      setMessage({ type: 'ok', text: `Deleted saved scope ${id}.` });
      await loadAll();
    } catch (err) {
      setMessage({ type: 'error', text: err.message });
    }
  }

  async function inspectScan(id) {
    try {
      const detail = await apiFetch(`/api/scans/${id}`);
      setSelectedScan(detail);
    } catch (err) {
      setMessage({ type: 'error', text: err.message });
    }
  }

  async function handleRescan(id) {
    setMessage(null);
    setRescanningId(id);
    try {
      const created = await apiFetch(`/api/scans/${id}/rescan`, {
        method: 'POST',
        body: '{}',
      });
      setMessage({
        type: 'ok',
        text: `Queued re-scan (${created.id}) for ${created.host}:${created.port}.`,
      });
      await loadAll();
    } catch (err) {
      setMessage({ type: 'error', text: err.message });
    } finally {
      setRescanningId('');
    }
  }

  function loadScanIntoForm(scan) {
    const meta = scan.asset_metadata || scan.request?.asset_metadata || {};
    setScopeForm({
      ...INITIAL_SCOPE_FORM,
      application_name: meta.application_name || meta.asset_name || '',
      environment: meta.environment || 'Production',
      deployment_model: meta.deployment_type || 'Hybrid',
      authorized: true,
    });
    setSelectedScan(null);
    navigate('create_assessment');
  }

  async function handleDeleteScan(id) {
    if (!window.confirm(`Delete scan ${id}?`)) return;
    setMessage(null);
    setDeletingId(id);
    try {
      await apiFetch(`/api/scans/${id}`, { method: 'DELETE' });
      if (selectedScan?.id === id) setSelectedScan(null);
      setMessage({ type: 'ok', text: `Scan ${id} deleted.` });
      await loadAll();
    } catch (err) {
      setMessage({ type: 'error', text: err.message });
    } finally {
      setDeletingId('');
    }
  }

  async function updateTreatment(riskId, state) {
    try {
      await apiFetch('/api/risk/treatment', {
        method: 'POST',
        body: JSON.stringify({ risk_id: riskId, state }),
      });
      setMessage({ type: 'ok', text: `Updated risk ${riskId} state to ${state}.` });
      await loadAll();
    } catch (err) {
      setMessage({ type: 'error', text: err.message });
    }
  }

  const navItem = findNavItem(viewId);
  const onlineWorkers = workers.filter((w) =>
    typeof w.connected === 'boolean' ? w.connected : String(w.status || '').toLowerCase() === 'online'
  ).length;

  return (
    <div className="shell">
      <Sidebar
        activeView={viewId}
        userRole={userRole}
        onSelect={navigate}
        mobileOpen={mobileNavOpen}
        onCloseMobile={() => setMobileNavOpen(false)}
      />

      <main style={{ minWidth: 0 }}>
        <header className="ent-topbar">
          <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
            <button
              type="button"
              className="ent-btn-secondary"
              style={{ padding: '4px 8px' }}
              aria-label="Toggle Navigation"
              onClick={() => setMobileNavOpen((v) => !v)}
            >
              ☰
            </button>
            <nav className="ent-breadcrumbs" aria-label="Breadcrumb">
              <span>Zeno Quantum Clarity</span>
              <span aria-hidden="true">/</span>
              <span>{navItem.groupTitle}</span>
              <span aria-hidden="true">/</span>
              <strong>{navItem.label}</strong>
            </nav>
          </div>

          <div className="ent-topbar-controls">
            <span
              className={`sem-badge ${onlineWorkers > 0 ? 'sem-green' : 'sem-gray'}`}
              style={{ cursor: 'pointer' }}
              onClick={() => navigate('scanner_fleet')}
              title="Independent Outbound Scanner Fleet Status"
            >
              ● {onlineWorkers > 0 ? `${onlineWorkers} Independent Scanner Online` : 'No Scanner Online'}
            </span>

            <select
              className="ent-filter-select"
              aria-label="Active Role View"
              value={userRole}
              onChange={(e) => setUserRole(e.target.value)}
              title="Role-Aware Navigation Filter"
            >
              <option value="admin">Role: Admin</option>
              <option value="architect">Role: Architect</option>
              <option value="analyst">Role: Analyst</option>
              <option value="auditor">Role: Auditor</option>
              <option value="executive">Role: Executive</option>
            </select>

            <button
              type="button"
              className="ent-btn-secondary"
              onClick={() => setTheme((t) => (t === 'dark' ? 'light' : 'dark'))}
              title="Toggle Light / Dark Theme"
            >
              {theme === 'dark' ? '☀ Light' : '☾ Dark'}
            </button>

            <button
              type="button"
              className="ent-btn-secondary"
              onClick={() =>
                apiDownload('/api/reports/export', 'zeno-quantum-posture-report.json').catch((err) =>
                  setMessage({ type: 'error', text: err.message })
                )
              }
            >
              ↓ Export Report
            </button>

            <button type="button" className="ent-btn-primary" onClick={() => navigate('create_assessment')}>
              + Create Assessment
            </button>
          </div>
        </header>

        {message && (
          <div id="message" className={message.type === 'error' ? 'error' : ''} style={{ margin: '12px 24px 0' }}>
            {message.text}
          </div>
        )}

        {/* 1. OVERVIEW GROUP (4 Views) */}
        {viewId === 'executive_dashboard' && (
          <ExecutiveDashboardNewView
            enterpriseData={enterpriseData}
            workers={workers}
            scans={scans}
            userRole={userRole}
            loading={loadingEnterprise}
            onNavigate={navigate}
          />
        )}
        {viewId === 'quantum_readiness' && (
          <QuantumReadinessDashboardView enterpriseData={enterpriseData} loading={loadingEnterprise} onNavigate={navigate} mode="dashboard" />
        )}
        {viewId === 'assessment_coverage' && (
          <AssessmentCoverageDashboardView enterpriseData={enterpriseData} loading={loadingEnterprise} onNavigate={navigate} />
        )}
        {viewId === 'user_guide' && <UserGuideView onNavigate={navigate} />}

        {/* 2. ASSET MANAGEMENT GROUP (6 Views) */}
        {viewId === 'applications' && <ApplicationsCatalogView enterpriseData={enterpriseData} onNavigate={navigate} />}
        {viewId === 'environments' && <EnvironmentsCatalogView enterpriseData={enterpriseData} />}
        {viewId === 'infrastructure_inventory' && (
          <InfrastructureInventoryView enterpriseData={enterpriseData} loading={loadingEnterprise} onRefresh={loadAll} onNavigate={navigate} />
        )}
        {viewId === 'services_protocols' && <ServicesProtocolsView enterpriseData={enterpriseData} loading={loadingEnterprise} />}
        {viewId === 'cloud_resources' && <CloudResourcesView enterpriseData={enterpriseData} />}
        {viewId === 'software_inventory' && <SoftwareInventoryView enterpriseData={enterpriseData} />}

        {/* 3. DISCOVERY MANAGEMENT GROUP (5 Views) */}
        {viewId === 'create_assessment' && (
          <CreateAssessmentWizard workers={workers} savedScopes={savedScopes} onCompleted={loadAll} onNavigate={navigate} />
        )}
        {viewId === 'scan_jobs' && (
          <ScanJobsEnterpriseView
            savedScopes={savedScopes}
            startingScopes={startingScopes}
            onStartScopes={handleStartSavedScopes}
            onDeleteScope={handleDeleteScope}
            onInspectScan={inspectScan}
            onNavigate={navigate}
            refreshTrigger={scans}
          />
        )}
        {viewId === 'scanner_fleet' && (
          <EnterpriseScannerFleetView workers={workers} onRefresh={loadAll} setMessage={setMessage} />
        )}
        {viewId === 'scan_history' && (
          <ScanHistoryPage
            scans={scans}
            historySearch={historySearch}
            setHistorySearch={setHistorySearch}
            historyStatusFilter={historyStatusFilter}
            setHistoryStatusFilter={setHistoryStatusFilter}
            historyPage={historyPage}
            setHistoryPage={setHistoryPage}
            historyPageSize={historyPageSize}
            setHistoryPageSize={setHistoryPageSize}
            rescanningId={rescanningId}
            deletingId={deletingId}
            inspectScan={inspectScan}
            handleRescan={handleRescan}
            loadScanIntoForm={loadScanIntoForm}
            handleDeleteScan={handleDeleteScan}
          />
        )}
        {viewId === 'scan_comparison' && <EnterpriseScanComparisonView scans={scans} />}

        {/* 4. CRYPTOGRAPHIC INVENTORY GROUP (6 Views) */}
        {viewId === 'crypto_register' && <CryptoRegisterView enterpriseData={enterpriseData} loading={loadingEnterprise} />}
        {viewId === 'algorithm_inventory' && <AlgorithmInventoryView enterpriseData={enterpriseData} loading={loadingEnterprise} />}
        {viewId === 'certificate_inventory' && <CertificateInventoryView enterpriseData={enterpriseData} loading={loadingEnterprise} />}
        {viewId === 'cryptographic_keys' && <CryptographicKeysView enterpriseData={enterpriseData} loading={loadingEnterprise} />}
        {viewId === 'dependencies' && <DependencyGraphView enterpriseData={enterpriseData} />}
        {viewId === 'cbom' && (
          <CbomExportDashboardView
            enterpriseData={enterpriseData}
            workers={workers}
            scans={scans}
            onNavigate={navigate}
          />
        )}

        {/* 5. QUANTUM READINESS GROUP (6 Views) */}
        {viewId === 'quantum_vulnerabilities' && <QuantumVulnerabilitiesView enterpriseData={enterpriseData} loading={loadingEnterprise} />}
        {viewId === 'pqc_discovery' && <PqcDiscoveryView enterpriseData={enterpriseData} loading={loadingEnterprise} />}
        {viewId === 'hndl_assessment' && <EnterpriseHndlView enterpriseData={enterpriseData} onRefresh={loadAll} />}
        {viewId === 'crypto_agility' && <EnterpriseAgilityAndVendorView mode="agility" enterpriseData={enterpriseData} />}
        {viewId === 'vendor_pqc_readiness' && <EnterpriseAgilityAndVendorView mode="vendor" enterpriseData={enterpriseData} />}
        {viewId === 'readiness_assessment' && (
          <QuantumReadinessDashboardView enterpriseData={enterpriseData} loading={loadingEnterprise} onNavigate={navigate} mode="assessment" />
        )}

        {/* 6. GOVERNANCE AND MIGRATION GROUP (5 Views) */}
        {viewId === 'compliance' && (
          <RegulatoryMappingView enterpriseData={enterpriseData} scans={scans} onNavigate={navigate} />
        )}
        {viewId === 'risk_register' && <RiskRegisterPage risks={risks} updateTreatment={updateTreatment} />}
        {viewId === 'migration_roadmap' && (
          <EnterpriseMigrationAndRemediationView enterpriseData={enterpriseData} defaultDisplay="roadmap" />
        )}
        {viewId === 'remediation' && (
          <EnterpriseMigrationAndRemediationView enterpriseData={enterpriseData} defaultDisplay="kanban" />
        )}
        {viewId === 'reports_exports' && (
          <EnterpriseReportsAndExportsView setMessage={setMessage} />
        )}

        {/* 7. ADMINISTRATION GROUP (10 Views) */}
        {viewId === 'rules' && <AuthoritativeRulesView />}
        {viewId === 'baselines' && <EnterpriseComplianceAndBaselinesView enterpriseData={enterpriseData} viewMode="baselines" onRefresh={loadAll} />}
        {[
          'organizations',
          'users',
          'roles_permissions',
          'notifications',
          'api_integrations',
          'subscription_usage',
          'audit_logs',
          'settings',
        ].includes(viewId) && (
          <AdministrationView
            viewId={viewId}
            enterpriseData={enterpriseData}
            audit={audit}
            workers={workers}
            theme={theme}
            onToggleTheme={() => setTheme((t) => (t === 'dark' ? 'light' : 'dark'))}
            userRole={userRole}
            onChangeRole={setUserRole}
            onRefresh={loadAll}
          />
        )}
      </main>

      {selectedScan && (
        <ScanInspectDrawer
          selectedScan={selectedScan}
          onClose={() => setSelectedScan(null)}
          deletingId={deletingId}
          handleDeleteScan={handleDeleteScan}
          apiDownload={apiDownload}
          setMessage={setMessage}
        />
      )}

      {showAccountDrawer && (
        <div className="drawer-backdrop" onClick={() => setShowAccountDrawer(false)}>
          <div className="drawer" onClick={(e) => e.stopPropagation()}>
            <div className="dialog-top">
              <h2>Session Token & Settings</h2>
              <button onClick={() => setShowAccountDrawer(false)}>Close</button>
            </div>
            <div className="form">
              <label className="wide">
                Bearer Token
                <input
                  type="password"
                  value={adminTokenInput}
                  onChange={(e) => setAdminTokenInput(e.target.value)}
                />
              </label>
              <div className="inline wide">
                <button
                  className="primary"
                  onClick={() => {
                    setAdminToken(adminTokenInput.trim());
                    setShowAccountDrawer(false);
                    loadAll();
                  }}
                >
                  Save Token
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
