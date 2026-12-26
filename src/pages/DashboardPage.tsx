import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  Activity,
  ChevronRight,
  Link2,
  MessageSquareWarning,
  Network,
  ShieldAlert,
  ShieldCheck,
  UserCheck,
  Wifi,
  WifiOff,
} from 'lucide-react';
import {
  Area,
  AreaChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { Card, CardHeader } from '../components/common/Card';
import { RiskBadge } from '../components/common/RiskBadge';
import { StatCard } from '../components/common/StatCard';
import {
  DASHBOARD_METRICS,
  HIGH_RISK_ALERTS,
  THREAT_ACTIVITY_BY_RANGE,
  THREAT_DISTRIBUTION,
} from '../data/dashboardData';
import { checkBackendHealth } from '../services/api';

const METRIC_ICONS: Record<string, JSX.Element> = {
  'total-scans': <Activity size={20} />,
  'phishing-blocked': <Link2 size={20} />,
  'sms-flagged': <MessageSquareWarning size={20} />,
  'threat-clusters': <ShieldAlert size={20} />,
};

const QUICK_ACTIONS = [
  {
    title: 'Scan a Suspicious URL',
    desc: 'Check domains for typosquatting & risk signals',
    to: '/phishing',
    icon: <Link2 size={18} />,
  },
  {
    title: 'Analyze Spam SMS',
    desc: 'Detect OTP lures & scam trigger phrases',
    to: '/spam-sms',
    icon: <MessageSquareWarning size={18} />,
  },
  {
    title: 'Compare Fake Profiles',
    desc: 'Score handle & bio impersonation similarity',
    to: '/fake-profile',
    icon: <UserCheck size={18} />,
  },
  {
    title: 'Explore Threat Map',
    desc: 'Inspect linked actors, domains & relays',
    to: '/threat-map',
    icon: <Network size={18} />,
  },
];

export function DashboardPage() {
  const [range, setRange] = useState<'7d' | '30d' | '90d'>('7d');
  const [backendStatus, setBackendStatus] = useState<'checking' | 'connected' | 'disconnected'>('checking');
  const [backendMessage, setBackendMessage] = useState<string>('Checking backend...');
  const activityData = THREAT_ACTIVITY_BY_RANGE[range];

  useEffect(() => {
    let isMounted = true;

    async function verifyBackend() {
      try {
        const data = await checkBackendHealth();
        if (!isMounted) return;
        if (data.status === 'success') {
          setBackendStatus('connected');
          setBackendMessage(data.message);
        } else {
          setBackendStatus('disconnected');
          setBackendMessage('Unexpected backend response');
        }
      } catch (err) {
        if (!isMounted) return;
        setBackendStatus('disconnected');
        setBackendMessage(
          err instanceof Error ? err.message : 'Unable to reach backend'
        );
      }
    }

    verifyBackend();
    return () => {
      isMounted = false;
    };
  }, []);

  return (
    <div className="page-stack">
      {/* Welcome Banner */}
      <section className="hero-banner">
        <div>
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, marginBottom: 10 }}>
            <span className="badge badge-info">
              <ShieldCheck size={13} />
              CyberGhost AI Monitor · Demo Telemetry
            </span>
            {backendStatus === 'connected' ? (
              <span className="badge badge-safe" title={backendMessage}>
                <Wifi size={13} />
                Backend: Connected
              </span>
            ) : backendStatus === 'disconnected' ? (
              <span className="badge badge-high" title={backendMessage}>
                <WifiOff size={13} />
                Backend: Disconnected
              </span>
            ) : (
              <span className="badge badge-info">Backend: Checking...</span>
            )}
          </div>
          <h2>Unified Digital Threat Overview</h2>
          <p>
            Track simulated phishing URLs, smishing campaigns, brand impersonation
            profiles, and correlated threat clusters from a single dark command center.
          </p>
        </div>
        <div className="hero-actions">
          <Link to="/phishing" className="btn btn-primary">
            <Link2 size={16} />
            Scan URL
          </Link>
          <Link to="/reports" className="btn btn-secondary">
            View Reports
          </Link>
        </div>
      </section>

      {/* KPI Cards */}
      <section className="stat-grid">
        {DASHBOARD_METRICS.map((metric) => (
          <StatCard
            key={metric.id}
            label={metric.label}
            value={metric.value}
            delta={metric.delta}
            trend={metric.trend}
            note={metric.note}
            accent={metric.accent}
            icon={METRIC_ICONS[metric.id]}
          />
        ))}
      </section>

      {/* Charts Row */}
      <section className="dashboard-charts-grid">
        <Card>
          <CardHeader
            title="Threat Activity Over Time"
            subtitle="Simulated detections across URL, SMS, and profile monitors"
            action={
              <div className="chip-group">
                {(['7d', '30d', '90d'] as const).map((option) => (
                  <button
                    key={option}
                    type="button"
                    className={`chip ${range === option ? 'active' : ''}`}
                    onClick={() => setRange(option)}
                  >
                    {option.toUpperCase()}
                  </button>
                ))}
              </div>
            }
          />
          <div className="chart-container">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart
                data={activityData}
                margin={{ top: 10, right: 12, left: -16, bottom: 0 }}
              >
                <defs>
                  <linearGradient id="phishingGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#3b82f6" stopOpacity={0.38} />
                    <stop offset="95%" stopColor="#3b82f6" stopOpacity={0} />
                  </linearGradient>
                  <linearGradient id="smsGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#8b5cf6" stopOpacity={0.38} />
                    <stop offset="95%" stopColor="#8b5cf6" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.12)" />
                <XAxis dataKey="date" stroke="#64748b" fontSize={12} />
                <YAxis stroke="#64748b" fontSize={12} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#0f172a',
                    border: '1px solid rgba(148,163,184,0.25)',
                    borderRadius: 10,
                    fontSize: 12,
                  }}
                />
                <Area
                  type="monotone"
                  dataKey="sms"
                  name="Spam SMS"
                  stroke="#8b5cf6"
                  strokeWidth={2.2}
                  fill="url(#smsGrad)"
                />
                <Area
                  type="monotone"
                  dataKey="phishing"
                  name="Phishing URLs"
                  stroke="#3b82f6"
                  strokeWidth={2.2}
                  fill="url(#phishingGrad)"
                />
                <Area
                  type="monotone"
                  dataKey="profiles"
                  name="Fake Profiles"
                  stroke="#22d3ee"
                  strokeWidth={2}
                  fill="transparent"
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </Card>

        <Card>
          <CardHeader
            title="Threat Distribution"
            subtitle="Share of flagged events by category"
          />
          <div className="chart-container-sm">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={THREAT_DISTRIBUTION}
                  dataKey="value"
                  nameKey="name"
                  cx="50%"
                  cy="50%"
                  innerRadius={62}
                  outerRadius={92}
                  paddingAngle={4}
                  stroke="none"
                >
                  {THREAT_DISTRIBUTION.map((entry) => (
                    <Cell key={entry.name} fill={entry.color} />
                  ))}
                </Pie>
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#0f172a',
                    border: '1px solid rgba(148,163,184,0.25)',
                    borderRadius: 10,
                    fontSize: 12,
                  }}
                />
              </PieChart>
            </ResponsiveContainer>
          </div>
          <div className="donut-legend">
            {THREAT_DISTRIBUTION.map((item) => (
              <div className="legend-item" key={item.name}>
                <span className="legend-label">
                  <span
                    className="legend-dot"
                    style={{ backgroundColor: item.color }}
                  />
                  {item.name}
                </span>
                <strong className="mono">{item.value}%</strong>
              </div>
            ))}
          </div>
        </Card>
      </section>

      {/* Bottom Row: High-Risk Alerts & Quick Actions */}
      <section className="dashboard-bottom-grid">
        <Card>
          <CardHeader
            title="High-Risk Alerts"
            subtitle="Latest prioritized detections across sample modules"
            action={
              <Link to="/reports" className="btn btn-ghost btn-sm">
                See all <ChevronRight size={14} />
              </Link>
            }
          />
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Alert</th>
                  <th>Module</th>
                  <th>Risk</th>
                  <th>Score</th>
                  <th>Time</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {HIGH_RISK_ALERTS.map((alert) => (
                  <tr key={alert.id}>
                    <td>
                      <div style={{ fontWeight: 600 }}>{alert.title}</div>
                      <div className="mono text-subtle" style={{ fontSize: '0.74rem' }}>
                        {alert.indicator}
                      </div>
                    </td>
                    <td className="text-muted">{alert.module}</td>
                    <td>
                      <RiskBadge risk={alert.risk} />
                    </td>
                    <td className="mono">{alert.score}/100</td>
                    <td className="text-muted">{alert.detectedAt}</td>
                    <td>
                      <Link to={alert.route} className="btn btn-secondary btn-sm">
                        Inspect
                      </Link>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>

        <Card>
          <CardHeader
            title="Quick Launch Modules"
            subtitle="Jump directly into any simulated analyzer"
          />
          <div className="quick-actions-list">
            {QUICK_ACTIONS.map((action) => (
              <Link key={action.to} to={action.to} className="quick-action-card">
                <div className="quick-action-info">
                  <div className="quick-action-icon">{action.icon}</div>
                  <div>
                    <h4>{action.title}</h4>
                    <p>{action.desc}</p>
                  </div>
                </div>
                <ChevronRight size={17} className="text-muted" />
              </Link>
            ))}
          </div>
        </Card>
      </section>
    </div>
  );
}
