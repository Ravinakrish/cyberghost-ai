import { NavLink } from 'react-router-dom';
import {
  FileBarChart2,
  Ghost,
  LayoutDashboard,
  Link2,
  MessageSquareWarning,
  Network,
  UserCheck,
  X,
} from 'lucide-react';

interface SidebarProps {
  isOpen: boolean;
  onClose: () => void;
}

const NAV_ITEMS = [
  { to: '/', label: 'Dashboard', icon: LayoutDashboard, end: true },
  { to: '/phishing', label: 'Phishing URL Detection', icon: Link2 },
  { to: '/spam-sms', label: 'Spam SMS Detection', icon: MessageSquareWarning },
  { to: '/fake-profile', label: 'Fake Profile Similarity', icon: UserCheck },
  { to: '/threat-map', label: 'Threat Network Map', icon: Network },
  { to: '/reports', label: 'Reports', icon: FileBarChart2 },
];

export function Sidebar({ isOpen, onClose }: SidebarProps) {
  return (
    <>
      <div
        className={`sidebar-backdrop ${isOpen ? 'open' : ''}`}
        onClick={onClose}
        aria-hidden="true"
      />
      <aside className={`sidebar ${isOpen ? 'open' : ''}`} aria-label="Main navigation">
        <div className="sidebar-brand">
          <NavLink to="/" className="brand-link" onClick={onClose}>
            <div className="brand-logo">
              <Ghost size={22} />
            </div>
            <div className="brand-text">
              <span className="brand-name">
                CyberGhost <span>AI</span>
              </span>
              <span className="brand-tagline">Threat Intelligence Suite</span>
            </div>
          </NavLink>
          <button
            type="button"
            className="sidebar-close-btn"
            onClick={onClose}
            aria-label="Close navigation menu"
          >
            <X size={20} />
          </button>
        </div>

        <div className="sidebar-section-label">Security Modules</div>
        <nav className="sidebar-nav">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            return (
              <NavLink
                key={item.to}
                to={item.to}
                end={item.end}
                onClick={onClose}
                className={({ isActive }) => `nav-item ${isActive ? 'active' : ''}`}
              >
                <Icon className="nav-icon" />
                <span className="truncate">{item.label}</span>
              </NavLink>
            );
          })}
        </nav>

        <div className="sidebar-footer">
          <div className="status-pill">
            <span className="status-dot" />
            Sample Data Mode
          </div>
          <p>
            Running local simulated detectors. No backend APIs or external data
            calls are connected yet.
          </p>
        </div>
      </aside>
    </>
  );
}
