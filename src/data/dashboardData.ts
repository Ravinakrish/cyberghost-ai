import {
  DashboardAlert,
  ThreatActivityPoint,
  ThreatDistributionItem,
} from '../types/threat';

export const DASHBOARD_METRICS = [
  {
    id: 'total-scans',
    label: 'Total Threat Scans',
    value: '18,492',
    delta: '+14.2%',
    trend: 'up' as const,
    note: 'vs. last 30 days',
    accent: 'blue' as const,
  },
  {
    id: 'phishing-blocked',
    label: 'Phishing URLs Blocked',
    value: '1,284',
    delta: '+8.6%',
    trend: 'up' as const,
    note: '98.4% detection rate',
    accent: 'purple' as const,
  },
  {
    id: 'sms-flagged',
    label: 'Spam SMS Flagged',
    value: '3,417',
    delta: '+21.4%',
    trend: 'down' as const,
    note: 'spike in OTP lures',
    accent: 'danger' as const,
  },
  {
    id: 'threat-clusters',
    label: 'Active Threat Clusters',
    value: '12',
    delta: '-3 resolved',
    trend: 'neutral' as const,
    note: '4 critical hubs tracked',
    accent: 'safe' as const,
  },
];

export const THREAT_ACTIVITY_BY_RANGE: Record<
  '7d' | '30d' | '90d',
  ThreatActivityPoint[]
> = {
  '7d': [
    { date: 'Mon', phishing: 42, sms: 88, profiles: 14 },
    { date: 'Tue', phishing: 58, sms: 102, profiles: 19 },
    { date: 'Wed', phishing: 51, sms: 95, profiles: 22 },
    { date: 'Thu', phishing: 74, sms: 134, profiles: 27 },
    { date: 'Fri', phishing: 86, sms: 148, profiles: 31 },
    { date: 'Sat', phishing: 63, sms: 112, profiles: 18 },
    { date: 'Sun', phishing: 49, sms: 91, profiles: 16 },
  ],
  '30d': [
    { date: 'Wk 1', phishing: 290, sms: 640, profiles: 92 },
    { date: 'Wk 2', phishing: 342, sms: 790, profiles: 118 },
    { date: 'Wk 3', phishing: 318, sms: 865, profiles: 134 },
    { date: 'Wk 4', phishing: 412, sms: 1042, profiles: 161 },
  ],
  '90d': [
    { date: 'Oct', phishing: 980, sms: 2150, profiles: 310 },
    { date: 'Nov', phishing: 1140, sms: 2780, profiles: 386 },
    { date: 'Dec', phishing: 1284, sms: 3417, profiles: 448 },
  ],
};

export const THREAT_DISTRIBUTION: ThreatDistributionItem[] = [
  { name: 'Spam SMS', value: 44, color: '#8b5cf6' },
  { name: 'Phishing URLs', value: 31, color: '#3b82f6' },
  { name: 'Fake Profiles', value: 16, color: '#22d3ee' },
  { name: 'Bot Networks', value: 9, color: '#f43f5e' },
];

export const HIGH_RISK_ALERTS: DashboardAlert[] = [
  {
    id: 'alt-101',
    title: 'Credential-Harvest Lookalike Domain',
    module: 'Phishing URL',
    indicator: 'https://paypa1-verify-account.xyz/login',
    risk: 'critical',
    score: 94,
    detectedAt: '4 mins ago',
    route: '/phishing',
  },
  {
    id: 'alt-102',
    title: 'Bank OTP Phishing Wave',
    module: 'Spam SMS',
    indicator: 'URGENT: Share OTP to prevent card lock',
    risk: 'high',
    score: 88,
    detectedAt: '18 mins ago',
    route: '/spam-sms',
  },
  {
    id: 'alt-103',
    title: 'CEO Brand Impersonation Clone',
    module: 'Fake Profile',
    indicator: '@nova_bank_supp0rt',
    risk: 'high',
    score: 83,
    detectedAt: '42 mins ago',
    route: '/fake-profile',
  },
  {
    id: 'alt-104',
    title: 'Coordinated Smishing Relay Hub',
    module: 'Threat Network',
    indicator: 'Cluster: PhantomRelay-EU',
    risk: 'critical',
    score: 91,
    detectedAt: '1 hr ago',
    route: '/threat-map',
  },
  {
    id: 'alt-105',
    title: 'Customs Fee Delivery Lure',
    module: 'Spam SMS',
    indicator: 'Parcel held: pay $2.40 via bit.ly/3x9K',
    risk: 'medium',
    score: 62,
    detectedAt: '2 hrs ago',
    route: '/spam-sms',
  },
];
