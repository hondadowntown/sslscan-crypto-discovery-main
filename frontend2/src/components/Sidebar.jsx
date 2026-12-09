import React, { useEffect, useMemo, useState } from 'react';
import { NAVIGATION_GROUPS } from '../navigationConfig.js';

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
    default:
      return <svg {...props}><circle cx="12" cy="12" r="4" /></svg>;
  }
}

export default function Sidebar({ activeView, userRole = 'admin', onSelect, mobileOpen = false, onCloseMobile }) {
  const [navFilter, setNavFilter] = useState('');
  const [openGroups, setOpenGroups] = useState(() => {
    try {
      const saved = JSON.parse(localStorage.getItem('zeno_nav_groups') || 'null');
      if (saved && typeof saved === 'object') return saved;
    } catch {
      // ignore
    }
    return {
      grp_overview: true,
      grp_assets: true,
      grp_discovery: true,
      grp_crypto: true,
      grp_quantum: true,
      grp_governance: false,
      grp_admin: false,
    };
  });

  // Ensure the group containing activeView is expanded
  useEffect(() => {
    const grp = NAVIGATION_GROUPS.find((g) => g.items.some((i) => i.id === activeView));
    if (grp && !openGroups[grp.id]) {
      setOpenGroups((prev) => ({ ...prev, [grp.id]: true }));
    }
  }, [activeView]);

  const toggleGroup = (grpId) => {
    setOpenGroups((prev) => {
      const next = { ...prev, [grpId]: !prev[grpId] };
      try {
        localStorage.setItem('zeno_nav_groups', JSON.stringify(next));
      } catch {
        // ignore
      }
      return next;
    });
  };

  const visibleGroups = useMemo(() => {
    const roleNorm = String(userRole || 'admin').toLowerCase();
    const q = navFilter.trim().toLowerCase();
    return NAVIGATION_GROUPS.filter((g) => g.roles.includes(roleNorm) || roleNorm === 'admin')
      .map((g) => ({
        ...g,
        items: q ? g.items.filter((i) => i.label.toLowerCase().includes(q) || g.title.toLowerCase().includes(q)) : g.items,
      }))
      .filter((g) => g.items.length > 0);
  }, [userRole, navFilter]);

  return (
    <aside className={`sidebar ${mobileOpen ? 'sidebar-mobile-open' : ''}`} aria-label="Primary Enterprise Navigation">
      <div className="brand" onClick={() => onSelect('executive_dashboard')} role="button" tabIndex={0} onKeyDown={(e) => e.key === 'Enter' && onSelect('executive_dashboard')}>
        <img src="/zeno-logo.png" alt="ZENO Quantum Clarity" className="brand-logo" />
      </div>

      <div className="sidebar-search-wrap">
        <input
          type="search"
          className="sidebar-search-input"
          placeholder="Filter navigation..."
          aria-label="Filter navigation menu"
          value={navFilter}
          onChange={(e) => setNavFilter(e.target.value)}
        />
      </div>

      <div className="sidebar-scroll-area">
        {visibleGroups.map((group) => {
          const isExpanded = navFilter.trim() ? true : Boolean(openGroups[group.id]);
          const hasActive = group.items.some((i) => i.id === activeView);
          return (
            <div key={group.id} className="sidebar-group">
              <button
                type="button"
                className={`nav-group-toggle ${hasActive ? 'nav-group-active' : ''}`}
                aria-expanded={isExpanded}
                onClick={() => toggleGroup(group.id)}
              >
                <span className="nav-group-title-wrap">
                  <Icon name={group.icon} className="nav-stage-icon" />
                  <span>{group.title}</span>
                </span>
                <span className="nav-group-chevron" aria-hidden="true">
                  {isExpanded ? '▾' : '▸'}
                </span>
              </button>

              {isExpanded && (
                <nav className="nav-sublist" aria-label={group.title}>
                  {group.items.map((item) => {
                    const isCurrent = activeView === item.id;
                    return (
                      <button
                        key={item.id}
                        type="button"
                        className={`nav-sub-btn ${isCurrent ? 'nav-sub-active' : ''}`}
                        aria-current={isCurrent ? 'page' : undefined}
                        onClick={() => {
                          onSelect(item.id);
                          if (onCloseMobile) onCloseMobile();
                        }}
                      >
                        <Icon name={item.icon} className="nav-sub-icon" />
                        <span>{item.label}</span>
                      </button>
                    );
                  })}
                </nav>
              )}
            </div>
          );
        })}
      </div>
    </aside>
  );
}
