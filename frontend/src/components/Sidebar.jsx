import React, { useEffect, useState } from 'react';

function Icon({ name, className = 'nav-icon' }) {
  const props = {
    className,
    width: 16,
    height: 16,
    viewBox: '0 0 24 24',
    fill: 'none',
    stroke: 'currentColor',
    strokeWidth: 1.8,
    strokeLinecap: 'round',
    strokeLinejoin: 'round',
    'aria-hidden': 'true',
  };

  switch (name) {
    case 'home':
      return <svg {...props}><path d="M3 10.5L12 3l9 7.5" /><path d="M5 9.5V20h14V9.5" /><path d="M9 20v-6h6v6" /></svg>;
    case 'target':
      return <svg {...props}><circle cx="12" cy="12" r="9" /><circle cx="12" cy="12" r="5" /><circle cx="12" cy="12" r="1.5" /></svg>;
    case 'search':
      return <svg {...props}><circle cx="11" cy="11" r="7" /><path d="M20 20l-3.5-3.5" /></svg>;
    case 'pulse':
      return <svg {...props}><path d="M3 12h4l2.5-6 4 12 2.5-6H21" /></svg>;
    case 'layers':
      return <svg {...props}><polygon points="12 2 2 7 12 12 22 7 12 2" /><polyline points="2 12 12 17 22 12" /><polyline points="2 17 12 22 22 17" /></svg>;
    case 'bars':
      return <svg {...props}><rect x="4" y="13" width="3.5" height="7" rx="0.5" /><rect x="10.25" y="9" width="3.5" height="11" rx="0.5" /><rect x="16.5" y="4" width="3.5" height="16" rx="0.5" /></svg>;
    case 'flag':
      return <svg {...props}><path d="M5 21V4" /><path d="M5 4h12l-2.5 4.5L17 13H5" /></svg>;
    case 'network':
      return <svg {...props}><circle cx="12" cy="5" r="2.5" /><circle cx="5" cy="19" r="2.5" /><circle cx="19" cy="19" r="2.5" /><path d="M12 7.5V12m0 0l-5.5 5m5.5-5l5.5 5" /></svg>;
    case 'database':
      return <svg {...props}><ellipse cx="12" cy="5" rx="8" ry="3" /><path d="M4 5v14c0 1.66 3.58 3 8 3s8-1.34 8-3V5" /><path d="M4 12c0 1.66 3.58 3 8 3s8-1.34 8-3" /></svg>;
    case 'upload':
      return <svg {...props}><path d="M12 16V4" /><polyline points="7 9 12 4 17 9" /><path d="M4 17v2a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-2" /></svg>;
    case 'clock':
      return <svg {...props}><circle cx="12" cy="12" r="9" /><polyline points="12 7 12 12 15.5 14" /></svg>;
    case 'key':
      return <svg {...props}><circle cx="8" cy="15" r="4" /><path d="M11 12l9-9" /><path d="M16 7l3 3" /><path d="M19 4l2 2" /></svg>;
    case 'shield-check':
      return <svg {...props}><path d="M12 3l7 3v6c0 4.5-3 7.8-7 9-4-1.2-7-4.5-7-9V6l7-3z" /><polyline points="9 12 11 14 15.5 9.5" /></svg>;
    case 'file':
      return <svg {...props}><path d="M6 3h9l4 4v14H6z" /><polyline points="15 3 15 7 19 7" /><line x1="9" y1="12" x2="16" y2="12" /><line x1="9" y1="16" x2="14" y2="16" /></svg>;
    case 'alert':
      return <svg {...props}><path d="M10.3 3.6L2.2 18a2 2 0 0 0 1.7 3h16.2a2 2 0 0 0 1.7-3L13.7 3.6a2 2 0 0 0-3.4 0z" /><line x1="12" y1="9" x2="12" y2="13" /><line x1="12" y1="17" x2="12.01" y2="17" /></svg>;
    case 'map':
      return <svg {...props}><polygon points="3 6 9 3 15 6 21 3 21 18 15 21 9 18 3 21" /><line x1="9" y1="3" x2="9" y2="18" /><line x1="15" y1="6" x2="15" y2="21" /></svg>;
    case 'flask':
      return <svg {...props}><path d="M9 3h6" /><path d="M10 3v6l-5 9a2 2 0 0 0 1.7 3h10.6a2 2 0 0 0 1.7-3l-5-9V3" /></svg>;
    case 'check-circle':
      return <svg {...props}><circle cx="12" cy="12" r="9" /><polyline points="8.5 12.5 11 15 16 9.5" /></svg>;
    case 'refresh':
      return <svg {...props}><polyline points="23 4 23 10 17 10" /><path d="M20.5 15a9 9 0 1 1-2.1-9.4L23 10" /></svg>;
    case 'gear':
      return <svg {...props}><circle cx="12" cy="12" r="3" /><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09a1.65 1.65 0 0 0-1-1.51 1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09a1.65 1.65 0 0 0 1.51-1 1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33h.08a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82v.08a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z" /></svg>;
    case 'help':
      return <svg {...props}><circle cx="12" cy="12" r="9" /><path d="M9.5 9.5a2.5 2.5 0 1 1 3.5 2.3c-.6.3-1 .9-1 1.6v.6" /><line x1="12" y1="17" x2="12.01" y2="17" /></svg>;
    case 'book':
      return <svg {...props}><path d="M4 4.5A1.5 1.5 0 0 1 5.5 3H20v16H5.5A1.5 1.5 0 0 0 4 20.5z" /><path d="M4 20.5A1.5 1.5 0 0 0 5.5 22H20" /></svg>;
    case 'users':
      return <svg {...props}><path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2" /><circle cx="9" cy="7" r="4" /><path d="M23 21v-2a4 4 0 0 0-3-3.87" /><path d="M16 3.13a4 4 0 0 1 0 7.75" /></svg>;
    default:
      return <svg {...props}><circle cx="12" cy="12" r="4" /></svg>;
  }
}

const SIDEBAR_GROUPS = [
  {
    id: 'overview',
    title: 'Overview',
    icon: 'home',
    items: [
      { key: 'ov-exec', tab: 'overview', label: 'Executive Dashboard', icon: 'home' },
      { key: 'ov-intel', tab: 'ov_executive_intelligence', label: 'Executive Intelligence', icon: 'pulse' },
      { key: 'ov-qreadiness', tab: 'ov_quantum_readiness', label: 'Quantum Readiness Dashboard', icon: 'shield-check' },
      { key: 'ov-coverage', tab: 'ov_assessment_coverage', label: 'Assessment Coverage Dashboard', icon: 'bars' },
    ],
  },
  {
    id: 'define',
    title: '01 Define',
    icon: 'target',
    items: [
      { key: 'define-scope', tab: 'new', label: 'Engagement & Scope', icon: 'layers' },
      { key: 'define-priorities', tab: 'priorities', label: 'Business Priorities', icon: 'flag' },
      { key: 'define-arch', tab: 'architecture', label: 'Architecture & DIWs', icon: 'network' },
    ],
  },
  {
    id: 'discover',
    title: '02 Discover',
    icon: 'search',
    items: [
      { key: 'disc-setup', tab: 'setup', label: 'Collection Setup', icon: 'database' },
      { key: 'disc-run', tab: 'start', label: 'Run Scan / Import', icon: 'upload' },
      { key: 'disc-history', tab: 'history', label: 'Scan History', icon: 'clock' },
      { key: 'disc-cbom', tab: 'assets', label: 'CBOM Library', icon: 'layers' },
      // One menu item for the whole inventory; its six views are switched by the links at the top of
      // each inventory page (InventorySubnav), so there is one way to move between them.
      { key: 'disc-inv', tab: 'inventory', label: 'Cryptographic Inventory', icon: 'key', tabs: ['inventory', 'crypto_register', 'algorithm_inventory', 'certificate_inventory', 'cryptographic_keys', 'dependencies'] },
      { key: 'disc-cov', tab: 'analytics', label: 'Coverage & Evidence', icon: 'shield-check' },
    ],
  },
  {
    id: 'diagnose',
    title: '03 Diagnose',
    icon: 'pulse',
    items: [
      { key: 'diag-pqc', tab: 'readiness', label: 'PQC Readiness', icon: 'shield-check' },
      { key: 'diag-compat', tab: 'compatibility', label: 'Compatibility Assessment', icon: 'bars' },
      { key: 'diag-risk', tab: 'register', label: 'Quantum Risk Register', icon: 'file' },
      { key: 'diag-gaps', tab: 'analytics', label: 'Coverage Gaps', icon: 'alert' },
    ],
  },
  {
    id: 'design',
    title: '04 Design',
    icon: 'layers',
    items: [
      { key: 'des-req', tab: 'requirements', label: 'Target Requirements', icon: 'target' },
      { key: 'des-road', tab: 'roadmap', label: 'Migration Roadmap', icon: 'map' },
      { key: 'des-val', tab: 'validation', label: 'Validation Plan', icon: 'flask' },
    ],
  },
  {
    id: 'drive',
    title: '05 Drive',
    icon: 'bars',
    items: [
      { key: 'drv-act', tab: 'treatment', label: 'Actions & Milestones', icon: 'check-circle' },
      { key: 'drv-ref', tab: 'refresh', label: 'Inventory Refresh', icon: 'refresh' },
      { key: 'drv-prog', tab: 'reporting', label: 'Progress & Reporting', icon: 'bars' },
    ],
  },
  {
    id: 'admin',
    title: '06 Administration',
    icon: 'gear',
    items: [
      { key: 'admin-org', tab: 'admin_org', label: 'Organization', icon: 'home' },
      { key: 'admin-users', tab: 'users', label: 'Users & Permissions', icon: 'users' },
      { key: 'admin-groups', tab: 'admin_groups', label: 'Groups & Owners', icon: 'network' },
      { key: 'admin-policies', tab: 'admin_policies', label: 'Cryptographic Policies', icon: 'key' },
      { key: 'admin-method', tab: 'admin_methodology', label: 'Assessment Methodology', icon: 'flask' },
      { key: 'admin-risk', tab: 'admin_risk', label: 'Risk Management Settings', icon: 'alert' },
      { key: 'admin-remed', tab: 'admin_remediation', label: 'Remediation Catalogue', icon: 'check-circle' },
      { key: 'admin-comp', tab: 'admin_compliance', label: 'Compliance Frameworks', icon: 'shield-check' },
      { key: 'admin-integ', tab: 'admin_integrations', label: 'Integrations', icon: 'layers' },
      { key: 'admin-sensors', tab: 'admin_sensors', label: 'Sensor Packages', icon: 'upload' },
      { key: 'admin-notify', tab: 'admin_notifications', label: 'Notifications', icon: 'pulse' },
      { key: 'admin-audit', tab: 'audit_logs', label: 'Audit Logs', icon: 'file' },
      { key: 'admin-settings', tab: 'settings', label: 'System Settings', icon: 'gear' },
    ],
  },
  {
    id: 'help',
    title: 'Help & Support',
    icon: 'help',
    items: [
      { key: 'help-guide', tab: 'user_guide', label: 'User Guide', icon: 'file' },
      { key: 'help-method', tab: 'methodology', label: 'Methodology', icon: 'flask' },
      { key: 'help-docs', tab: 'documentation', label: 'Documentation', icon: 'book' },
      { key: 'help-support', tab: 'support', label: 'Support', icon: 'help' },
    ],
  },
];

function itemMatches(item, tab, activeKey) {
  const selfMatch = activeKey ? item.key === activeKey : (item.tab === tab || Boolean(item.tabs?.includes(tab)));
  if (selfMatch) return true;
  if (Array.isArray(item.children)) {
    return item.children.some((c) => (activeKey ? c.key === activeKey : c.tab === tab));
  }
  return false;
}

// Two menu items can open one page (Coverage Gaps opens Coverage & Evidence). Without a clicked key
// (a reload, a typed URL, back/forward) or with a key from another page, only the first item for the
// page is current, so one item is marked at a time.
function allItems() {
  return SIDEBAR_GROUPS.flatMap((g) => g.items.flatMap((it) => [it, ...(it.children || [])]));
}
export function resolveActiveKey(tab, activeKey) {
  const items = allItems();
  const clicked = activeKey && items.find((it) => it.key === activeKey);
  if (clicked && clicked.tab === tab) return activeKey;
  return items.find((it) => it.tab === tab && !it.children)?.key || items.find((it) => it.tabs?.includes(tab))?.key || '';
}

export default function Sidebar({ tab, activeKey: clickedKey, onSelect, onChangePassword, onSignOut }) {
  const activeKey = resolveActiveKey(tab, clickedKey);
  const [openGroups, setOpenGroups] = useState(() => {
    const init = {};
    SIDEBAR_GROUPS.forEach((g, i) => {
      init[g.id] = i === 0;
    });
    return init;
  });
  const [openSubMenus, setOpenSubMenus] = useState({});

  // Automatically open the group (and nested submenu) containing the currently active tab
  useEffect(() => {
    const match = SIDEBAR_GROUPS.find((g) => g.items.some((it) => itemMatches(it, tab, activeKey)));
    if (match) {
      setOpenGroups((prev) => (prev[match.id] ? prev : { ...prev, [match.id]: true }));
      match.items.forEach((it) => {
        if (Array.isArray(it.children) && it.children.some((c) => (activeKey ? c.key === activeKey : c.tab === tab))) {
          setOpenSubMenus((prev) => (prev[it.key] ? prev : { ...prev, [it.key]: true }));
        }
      });
    }
  }, [tab, activeKey]);

  const toggleGroup = (id) => {
    setOpenGroups((prev) => {
      const nextOpen = !prev[id];
      const next = {};
      SIDEBAR_GROUPS.forEach((g) => {
        next[g.id] = g.id === id ? nextOpen : false;
      });
      return next;
    });
  };

  return (
    <aside className="sidebar">
      <div className="brand" onClick={() => onSelect('overview', 'ov-exec')}>
        <img src="/zeno-logo.png" alt="ZENO Post Quantum Clarity" className="brand-logo" />
      </div>

      <div className="sidebar-nav-scroll">
        {SIDEBAR_GROUPS.map((group, gIdx) => {
          const isOpen = Boolean(openGroups[group.id]);
          const hasActiveChild = group.items.some((it) => itemMatches(it, tab, activeKey));
          return (
            <div key={group.id} className="sidebar-group">
              <hr className="sidebar-divider" style={gIdx === 0 ? { marginTop: 0 } : undefined} />
              <button
                type="button"
                className={`nav-stage-head nav-stage-toggle ${hasActiveChild ? 'has-active' : ''}`}
                onClick={() => toggleGroup(group.id)}
                aria-expanded={isOpen}
              >
                <span className="nav-stage-label">
                  <Icon name={group.icon} className="nav-stage-icon" />
                  <span>{group.title}</span>
                </span>
                <svg
                  className={`nav-stage-chevron ${isOpen ? 'open' : ''}`}
                  width="14"
                  height="14"
                  viewBox="0 0 24 24"
                  fill="none"
                  stroke="currentColor"
                  strokeWidth="2.2"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                  aria-hidden="true"
                >
                  <polyline points="9 18 15 12 9 6" />
                </svg>
              </button>
              {isOpen && (
                <nav className="nav-sublist" aria-label={group.title}>
                  {group.items.map((item) => {
                    const isCurrent = activeKey ? activeKey === item.key : tab === item.tab;
                    const hasChildren = Array.isArray(item.children) && item.children.length > 0;
                    const subOpen = Boolean(openSubMenus[item.key]);
                    return (
                      <div key={item.key} className="nav-sub-wrap">
                        {/* A parent with pages below it: its name opens its overview page; the chevron
                            only shows or hides the pages below. Neither does the other's job. */}
                        <div className={hasChildren ? 'nav-sub-row' : undefined}>
                          <button
                            type="button"
                            className="nav-sub-btn"
                            aria-current={isCurrent ? 'page' : undefined}
                            onClick={() => onSelect(item.tab, item.key)}
                          >
                            <Icon name={item.icon} className="nav-sub-icon" />
                            <span style={{ flex: 1 }}>{item.label}</span>
                          </button>
                          {hasChildren && (
                            <button
                              type="button"
                              className="nav-sub-disclosure"
                              aria-expanded={subOpen}
                              aria-controls={`nav-children-${item.key}`}
                              aria-label={`${item.label} pages`}
                              title={subOpen ? `Hide ${item.label} pages` : `Show ${item.label} pages`}
                              onClick={() => setOpenSubMenus((prev) => ({ ...prev, [item.key]: !prev[item.key] }))}
                            >
                              <svg
                                className={`nav-stage-chevron ${subOpen ? 'open' : ''}`}
                                width="12"
                                height="12"
                                viewBox="0 0 24 24"
                                fill="none"
                                stroke="currentColor"
                                strokeWidth="2.2"
                                strokeLinecap="round"
                                strokeLinejoin="round"
                                aria-hidden="true"
                              >
                                <polyline points="9 18 15 12 9 6" />
                              </svg>
                            </button>
                          )}
                        </div>
                        {hasChildren && subOpen && (
                          <div className="nav-nested-list" id={`nav-children-${item.key}`} role="group" aria-label={`${item.label} pages`}>
                            {item.children.map((child) => {
                              const isChildCurrent = activeKey ? activeKey === child.key : tab === child.tab;
                              return (
                                <button
                                  key={child.key}
                                  type="button"
                                  className="nav-nested-btn"
                                  aria-current={isChildCurrent ? 'page' : undefined}
                                  onClick={() => onSelect(child.tab, child.key)}
                                >
                                  <Icon name={child.icon} className="nav-sub-icon" />
                                  <span>{child.label}</span>
                                </button>
                              );
                            })}
                          </div>
                        )}
                      </div>
                    );
                  })}
                </nav>
              )}
            </div>
          );
        })}
      </div>
      {/* Prompt 25: account actions at the bottom of the menu. */}
      {(onChangePassword || onSignOut) && (
        <nav className="sidebar-account" aria-label="Account">
          <hr className="sidebar-divider" />
          {onChangePassword && (
            <button type="button" className="nav-stage-head sidebar-account-btn" aria-haspopup="dialog" onClick={onChangePassword}>
              <span className="nav-stage-label">
                <svg className="nav-stage-icon" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><rect x="4" y="11" width="16" height="10" rx="2" /><path d="M8 11V7a4 4 0 0 1 8 0v4" /></svg>
                <span>Change password</span>
              </span>
            </button>
          )}
          {onSignOut && (
            <button type="button" className="nav-stage-head sidebar-account-btn sidebar-signout" onClick={onSignOut}>
              <span className="nav-stage-label">
                <svg className="nav-stage-icon" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d="M15 3h4a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2h-4" /><path d="M10 17l-5-5 5-5" /><path d="M5 12h11" /></svg>
                <span>Sign out</span>
              </span>
            </button>
          )}
        </nav>
      )}
    </aside>
  );
}
