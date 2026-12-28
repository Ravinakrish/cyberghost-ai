/* =========================================================
   CyberGhost AI — Shared TypeScript Interfaces
   ========================================================= */

export type RiskLevel = 'safe' | 'low' | 'medium' | 'high' | 'critical';

export type ThreatModule =
  | 'Phishing URL'
  | 'Spam SMS'
  | 'Fake Profile'
  | 'Threat Network';

export interface ThreatActivityPoint {
  date: string;
  phishing: number;
  sms: number;
  profiles: number;
}

export interface ThreatDistributionItem {
  name: string;
  value: number;
  color: string;
}

export interface DashboardAlert {
  id: string;
  title: string;
  module: ThreatModule;
  indicator: string;
  risk: RiskLevel;
  score: number;
  detectedAt: string;
  route: string;
}

/* Phishing URL Detection */
export interface UrlCheckSignal {
  label: string;
  status: 'pass' | 'warn' | 'fail';
  detail: string;
}

export interface PhishingScanResult {
  id: string;
  url: string;
  score: number;
  verdict: 'Safe' | 'Suspicious' | 'High Risk';
  risk: RiskLevel;
  scannedAt: string;
  domainAgeDays: number | null;
  registrar: string;
  redirects: number | null;
  hasSsl: boolean;
  sslIssuer?: string | null;
  sslValidUntil?: string | null;
  dnsResolved?: boolean;
  signals: UrlCheckSignal[];
}

/* Spam SMS Detection */
export type SmsCategory =
  | 'Financial Scam'
  | 'Delivery Fraud'
  | 'Prize / Crypto Lure'
  | 'Impersonation'
  | 'Legitimate';

export interface SmsScanResult {
  id: string;
  sender: string;
  message: string;
  verdict: 'Safe' | 'Spam' | 'Phishing';
  risk: RiskLevel;
  confidence: number;
  category: SmsCategory;
  triggers: string[];
  advice: string;
  scannedAt: string;
}

/* Fake Profile Similarity */
export interface ProfileSnapshot {
  platform: string;
  handle: string;
  displayName: string;
  bio: string;
  followers: number;
  following: number;
  accountAgeDays: number;
}

export interface ProfileSimilarityPair {
  id: string;
  official: ProfileSnapshot;
  suspect: ProfileSnapshot;
  detectedAt: string;
  avatarSimilarity: number;
  status: 'Confirmed Fake' | 'Under Review' | 'Low Risk';
}

export interface ProfileComparisonResult {
  overallScore: number;
  risk: RiskLevel;
  verdict: 'Likely Authentic' | 'Needs Review' | 'High Impersonation Risk';
  handleSimilarity: number;
  nameSimilarity: number;
  bioSimilarity: number;
  avatarSimilarity: number | null;
  behaviorRisk: number;
  platformMismatch?: boolean;
  notes: string[];
}

/* Digital Threat Network Map */
export type NetworkNodeType =
  | 'actor'
  | 'domain'
  | 'sms'
  | 'profile'
  | 'brand';

export interface NetworkNode {
  id: string;
  label: string;
  type: NetworkNodeType;
  risk: RiskLevel;
  score: number;
  x: number;
  y: number;
  firstSeen: string;
  identifier: string;
  location: string;
  description: string;
}

export interface NetworkEdge {
  id: string;
  source: string;
  target: string;
  relation: string;
}

/* Reports */
export type ReportStatus = 'Generated' | 'Scheduled' | 'Critical';

export interface ThreatReport {
  id: string;
  title: string;
  module: ThreatModule | 'All Modules';
  severity: RiskLevel;
  status: ReportStatus;
  createdAt: string;
  findingsCount: number;
  blockedCount: number;
  summary: string;
  findings: string[];
  breakdown: { label: string; count: number }[];
}
