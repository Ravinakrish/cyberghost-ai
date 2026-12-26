import { ThreatReport } from '../types/threat';

export const INITIAL_REPORTS: ThreatReport[] = [
  {
    id: 'RPT-2026-041',
    title: 'Weekly Phishing & Credential Lure Summary',
    module: 'Phishing URL',
    severity: 'critical',
    status: 'Critical',
    createdAt: '2026-12-23',
    findingsCount: 142,
    blockedCount: 139,
    summary:
      'Detected a 24% rise in lookalike financial domains registered on .xyz and .click TLDs using free TLS certificates to evade basic trust checks.',
    findings: [
      '41 domains impersonated major payment processors using character substitutions (e.g., paypa1).',
      '18 raw-IP login pages hosted on offshore proxy networks.',
      'Average domain age at first phishing campaign launch dropped to 11 days.',
    ],
    breakdown: [
      { label: 'Lookalike Domains', count: 41 },
      { label: 'Raw IP Hosts', count: 18 },
      { label: 'Redirect Chains', count: 52 },
      { label: 'Keyword Lures', count: 31 },
    ],
  },
  {
    id: 'RPT-2026-040',
    title: 'Q4 Smishing & OTP Fraud Assessment',
    module: 'Spam SMS',
    severity: 'high',
    status: 'Generated',
    createdAt: '2026-12-20',
    findingsCount: 318,
    blockedCount: 304,
    summary:
      'Analysis of 3,417 flagged SMS payloads revealed banking OTP lures and parcel customs fee scams accounted for 70% of total malicious volume.',
    findings: [
      'Shortened redirect URLs appeared in 62% of delivery fraud texts.',
      'Peak smishing bursts occurred on Thursday and Friday mornings.',
      'Alphanumeric sender ID spoofing increased by 17% month-over-month.',
    ],
    breakdown: [
      { label: 'Financial Scams', count: 142 },
      { label: 'Delivery Fraud', count: 98 },
      { label: 'Prize / Crypto', count: 46 },
      { label: 'Impersonation', count: 32 },
    ],
  },
  {
    id: 'RPT-2026-039',
    title: 'Brand Impersonation & Fake Profile Audit',
    module: 'Fake Profile',
    severity: 'medium',
    status: 'Generated',
    createdAt: '2026-12-16',
    findingsCount: 29,
    blockedCount: 24,
    summary:
      'Automated handle similarity scanning identified 29 lookalike social accounts targeting NovaBank and CloudVault customer support channels.',
    findings: [
      'Average handle Levenshtein similarity across flagged fakes was 86%.',
      '21 suspect accounts were younger than 30 days with high following ratios.',
      '5 accounts remained under analyst review pending avatar verification.',
    ],
    breakdown: [
      { label: 'Confirmed Fakes', count: 19 },
      { label: 'Under Review', count: 5 },
      { label: 'Low Risk Fan', count: 5 },
    ],
  },
  {
    id: 'RPT-2026-038',
    title: 'Executive Cyber Threat Posture Snapshot',
    module: 'All Modules',
    severity: 'low',
    status: 'Scheduled',
    createdAt: '2026-12-15',
    findingsCount: 489,
    blockedCount: 467,
    summary:
      'Consolidated monthly overview spanning phishing URLs, SMS scams, fake profile clones, and correlated infrastructure clusters.',
    findings: [
      'Overall mock detection coverage maintained at 95.5% across modules.',
      'PhantomRelay remains the highest-centrality actor cluster in the threat graph.',
      'Recommended next step: integrate real backend webhooks and SIEM alerts.',
    ],
    breakdown: [
      { label: 'Phishing URLs', count: 142 },
      { label: 'Spam SMS', count: 248 },
      { label: 'Fake Profiles', count: 64 },
      { label: 'Network Links', count: 35 },
    ],
  },
];
