import React from 'react';
import OrganizationSettings from '../components/OrganizationSettings.jsx';
import UsersSettings from '../components/UsersSettings.jsx';
import GroupsSettings from '../components/GroupsSettings.jsx';
import PoliciesBrowser from '../components/PoliciesBrowser.jsx';
import MethodologySettings from '../components/MethodologySettings.jsx';
import RiskSettings from '../components/RiskSettings.jsx';
import RemediationCatalogue from '../components/RemediationCatalogue.jsx';
import ComplianceFrameworks from '../components/ComplianceFrameworks.jsx';
import IntegrationsOverview from '../components/IntegrationsOverview.jsx';
import SensorPackages from '../components/SensorPackages.jsx';
import NotificationSettings from '../components/NotificationSettings.jsx';
import AuditLog from '../components/AuditLog.jsx';
import SystemSettings from '../components/SystemSettings.jsx';

export const ADMIN_SECTIONS = [
  { id: 'admin_org', label: 'Organization', about: 'Who this workspace belongs to and what it holds.' },
  { id: 'users', label: 'Users & Permissions', about: 'People who can sign in, and what each role may do.' },
  { id: 'admin_groups', label: 'Groups & Owners', about: 'The team and people responsible for each application.' },
  { id: 'admin_policies', label: 'Cryptographic Policies', about: 'The rules every scan result is checked against.' },
  { id: 'admin_methodology', label: 'Assessment Methodology', about: 'How readiness is scored, and when a score is shown.' },
  { id: 'admin_risk', label: 'Risk Management Settings', about: 'Values used when risks are rated.' },
  { id: 'admin_remediation', label: 'Remediation Catalogue', about: 'The fix for each finding, and how many are open.' },
  { id: 'admin_compliance', label: 'Compliance Frameworks', about: 'Standards your results are mapped to.' },
  { id: 'admin_integrations', label: 'Integrations', about: 'Ways data gets in and out of this app.' },
  { id: 'admin_sensors', label: 'Sensor Packages', about: 'The scanner package and the tools inside it.' },
  { id: 'admin_notifications', label: 'Notifications', about: 'Pop-up messages shown in this browser.' },
  { id: 'audit_logs', label: 'Audit Logs', about: 'Every change and scan event, newest first.' },
  { id: 'settings', label: 'System Settings', about: 'Appearance and the state of the server.' },
];

// Roles, permissions and the matrix live in utils/usersView.js (PAGE-027).

/* ------------------------------------------------------------------ */
/* 1. Organization                                                    */
/* ------------------------------------------------------------------ */
// PAGE-026: profile and data governance live in components/OrganizationSettings.jsx.
function OrganizationSection({ ctx }) {
  return <OrganizationSettings ctx={ctx} />;
}

/* ------------------------------------------------------------------ */
/* 2. Users & Permissions                                             */
/* ------------------------------------------------------------------ */
// PAGE-027: create account and change role live in components/UsersSettings.jsx.
function UsersSection({ ctx }) {
  return <UsersSettings ctx={ctx} />;
}

/* ------------------------------------------------------------------ */
/* 3. Groups & Owners                                                  */
/* ------------------------------------------------------------------ */
// PAGE-028: owners per application live in components/GroupsSettings.jsx.
function GroupsSection({ ctx }) {
  return <GroupsSettings ctx={ctx} />;
}

/* ------------------------------------------------------------------ */
/* 4. Cryptographic Policies                                           */
/* ------------------------------------------------------------------ */
// PAGE-029: the read-only rule browser lives in components/PoliciesBrowser.jsx.
function PoliciesSection({ ctx }) {
  return <PoliciesBrowser ctx={ctx} />;
}

/* ------------------------------------------------------------------ */
/* 5. Assessment Methodology & 6. Risk settings (share one config)     */
/* ------------------------------------------------------------------ */
// PAGE-030: active version, draft, impact preview and versions live in components/MethodologySettings.jsx.
function MethodologySection({ ctx }) {
  return <MethodologySettings ctx={ctx} />;
}

// PAGE-031: the two risk values, impact preview and rating scale live in components/RiskSettings.jsx.
function RiskSettingsSection({ ctx }) {
  return <RiskSettings ctx={ctx} />;
}

/* ------------------------------------------------------------------ */
/* 7. Remediation Catalogue                                            */
/* ------------------------------------------------------------------ */
// PAGE-032: the read-only catalogue (type, applicability, evidence, source, limits) lives in components/RemediationCatalogue.jsx.
function RemediationSection({ ctx }) {
  return <RemediationCatalogue ctx={ctx} />;
}

/* ------------------------------------------------------------------ */
/* 8. Compliance Frameworks                                            */
/* ------------------------------------------------------------------ */
// PAGE-033: measuring on/off, control results with evidence, and the guarded change live in components/ComplianceFrameworks.jsx.
function ComplianceSection({ ctx }) {
  return <ComplianceFrameworks ctx={ctx} />;
}

/* ------------------------------------------------------------------ */
/* 9. Integrations                                                     */
/* ------------------------------------------------------------------ */
// PAGE-034: available pathways, API-only and not-built lists live in components/IntegrationsOverview.jsx.
function IntegrationsSection({ ctx }) {
  return <IntegrationsOverview ctx={ctx} />;
}

/* ------------------------------------------------------------------ */
/* 10. Sensor Packages                                                 */
/* ------------------------------------------------------------------ */
// PAGE-035: package catalogue and observed scanner installations live in components/SensorPackages.jsx.
function SensorsSection({ ctx }) {
  return <SensorPackages ctx={ctx} />;
}

/* ------------------------------------------------------------------ */
/* 11. Notifications                                                   */
/* ------------------------------------------------------------------ */
// PAGE-036: pop-up settings (explicit Save) and recorded scan events live in components/NotificationSettings.jsx.
function NotificationsSection({ ctx }) {
  return <NotificationSettings ctx={ctx} />;
}

/* ------------------------------------------------------------------ */
/* 12. Audit Logs                                                      */
/* ------------------------------------------------------------------ */
// PAGE-037: the read-only audit log lives in components/AuditLog.jsx.
function AuditSection() {
  return <AuditLog />;
}

/* ------------------------------------------------------------------ */
/* 13. System Settings                                                 */
/* ------------------------------------------------------------------ */
// PAGE-038: theme, server check and database update history live in components/SystemSettings.jsx.
function SystemSection({ ctx }) {
  return <SystemSettings ctx={ctx} />;
}

const RENDER = {
  admin_org: OrganizationSection,
  users: UsersSection,
  admin_groups: GroupsSection,
  admin_policies: PoliciesSection,
  admin_methodology: MethodologySection,
  admin_risk: RiskSettingsSection,
  admin_remediation: RemediationSection,
  admin_compliance: ComplianceSection,
  admin_integrations: IntegrationsSection,
  admin_sensors: SensorsSection,
  admin_notifications: NotificationsSection,
  audit_logs: AuditSection,
  settings: SystemSection,
};

export default function AdminConsolePage({ section, ...ctx }) {
  const meta = ADMIN_SECTIONS.find((s) => s.id === section) || ADMIN_SECTIONS[0];
  const Body = RENDER[meta.id];
  return (
    <div className="esx adx">
      <Body key={meta.id} ctx={ctx} />
    </div>
  );
}
