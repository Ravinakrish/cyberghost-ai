import { useState } from 'react';
import { useLocation } from 'react-router-dom';
import { Bell, Menu, Search } from 'lucide-react';

interface TopbarProps {
  onOpenSidebar: () => void;
}

const PAGE_META: Record<string, { title: string; subtitle: string }> = {
  '/': {
    title: 'Security Dashboard',
    subtitle: 'Overview of phishing, smishing, impersonation & network threats',
  },
  '/phishing': {
    title: 'Phishing URL Detection',
    subtitle: 'Analyze suspicious links with simulated URL heuristics',
  },
  '/spam-sms': {
    title: 'Spam SMS Detection',
    subtitle: 'Detect smishing keywords, OTP lures & fraud messages',
  },
  '/fake-profile': {
    title: 'Fake Profile Similarity',
    subtitle: 'Compare official accounts against suspected impersonators',
  },
  '/threat-map': {
    title: 'Digital Threat Network Map',
    subtitle: 'Explore linked actors, phishing domains, relays & brands',
  },
  '/reports': {
    title: 'Threat Intelligence Reports',
    subtitle: 'Review findings, generate snapshots & export JSON/CSV',
  },
};

export function Topbar({ onOpenSidebar }: TopbarProps) {
  const { pathname } = useLocation();
  const [notifOpen, setNotifOpen] = useState(false);
  const [query, setQuery] = useState('');

  const meta = PAGE_META[pathname] ?? PAGE_META['/'];

  return (
    <header className="topbar">
      <div className="topbar-left">
        <button
          type="button"
          className="menu-btn"
          onClick={onOpenSidebar}
          aria-label="Open navigation menu"
        >
          <Menu size={20} />
        </button>
        <div>
          <h1 className="topbar-title truncate">{meta.title}</h1>
          <p className="topbar-subtitle truncate">{meta.subtitle}</p>
        </div>
      </div>

      <div className="topbar-right">
        <div className="topbar-search">
          <Search size={15} className="topbar-search-icon" />
          <input
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Quick filter (demo)..."
            aria-label="Quick search"
          />
        </div>

        <div className="notif-wrapper">
          <button
            type="button"
            className="icon-btn"
            onClick={() => setNotifOpen((prev) => !prev)}
            aria-label="Toggle alerts"
          >
            <Bell size={18} />
            <span className="notif-dot" />
          </button>

          {notifOpen && (
            <div className="notif-popover">
              <h4>Recent Threat Alerts (Demo)</h4>
              <div className="notif-item">
                <strong>Critical Phishing Domain</strong>
                <span>paypa1-verify-account.xyz flagged 4m ago</span>
              </div>
              <div className="notif-item">
                <strong>Smishing Spike Detected</strong>
                <span>+21.4% increase in bank OTP lures</span>
              </div>
              <div className="notif-item">
                <strong>Impersonation Clone</strong>
                <span>@novabank_supp0rt scored 83% match</span>
              </div>
            </div>
          )}
        </div>

        <div className="analyst-chip">
          <div className="analyst-avatar">CG</div>
          <div className="analyst-info">
            <div className="analyst-name">Security Analyst</div>
            <div className="analyst-role">Workspace Preview</div>
          </div>
        </div>
      </div>
    </header>
  );
}
