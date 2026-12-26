import {
  PhishingScanResult,
  ProfileComparisonResult,
  ProfileSnapshot,
  SmsCategory,
  SmsScanResult,
  UrlCheckSignal,
} from '../types/threat';
import { scoreToRisk } from './formatters';

/* ---------------------------------------------------------
   1. Simulated Phishing URL Analyzer (Client-side heuristics)
   --------------------------------------------------------- */

const SUSPICIOUS_TLDS = ['.xyz', '.top', '.click', '.tk', '.gq', '.zip', '.support', '.live'];
const PHISHING_KEYWORDS = [
  'login',
  'verify',
  'secure',
  'account',
  'update',
  'banking',
  'wallet',
  'suspended',
  'confirm',
  'password',
  'reset',
];

export function analyzeUrlMock(rawInput: string): PhishingScanResult {
  const normalized = rawInput.trim().startsWith('http')
    ? rawInput.trim()
    : `https://${rawInput.trim()}`;

  let hostname = normalized.toLowerCase();
  let hasSsl = normalized.toLowerCase().startsWith('https://');
  let pathPart = '';

  try {
    const parsed = new URL(normalized);
    hostname = parsed.hostname.toLowerCase();
    pathPart = parsed.pathname.toLowerCase() + parsed.search.toLowerCase();
    hasSsl = parsed.protocol === 'https:';
  } catch {
    // Keep fallback string checks for malformed URLs
  }

  let score = 8;
  const signals: UrlCheckSignal[] = [];

  // 1. HTTPS / SSL
  if (!hasSsl) {
    score += 24;
    signals.push({
      label: 'Transport Security (HTTPS)',
      status: 'fail',
      detail: 'Unencrypted HTTP connection detected.',
    });
  } else {
    signals.push({
      label: 'Transport Security (HTTPS)',
      status: 'pass',
      detail: 'Uses HTTPS encryption (note: scammers can also enable free SSL).',
    });
  }

  // 2. IP Address as Host
  const isIpHost = /^(\d{1,3}\.){3}\d{1,3}$/.test(hostname);
  if (isIpHost) {
    score += 38;
    signals.push({
      label: 'Raw IP Hostname',
      status: 'fail',
      detail: 'Uses a numeric IP address instead of a verified domain name.',
    });
  } else {
    signals.push({
      label: 'Raw IP Hostname',
      status: 'pass',
      detail: 'Uses a standard domain name rather than a raw IP.',
    });
  }

  // 3. Suspicious TLD
  const matchedTld = SUSPICIOUS_TLDS.find((tld) => hostname.endsWith(tld));
  if (matchedTld) {
    score += 22;
    signals.push({
      label: 'Top-Level Domain Reputation',
      status: 'warn',
      detail: `High-abuse TLD detected (${matchedTld}).`,
    });
  } else {
    signals.push({
      label: 'Top-Level Domain Reputation',
      status: 'pass',
      detail: 'Domain extension is not flagged in our mock watch list.',
    });
  }

  // 4. Typosquatting / Brand Lure Patterns
  const hasTyposquat =
    /(paypa1|micr0soft|app1e|amaz0n|g00gle|netf1ix|bank-secure|verify-id|wallet-sync)/.test(
      hostname
    ) || hostname.includes('--');

  if (hasTyposquat) {
    score += 34;
    signals.push({
      label: 'Typosquatting / Lookalike Pattern',
      status: 'fail',
      detail: 'Hostname resembles a spoofed brand or contains character substitutions.',
    });
  } else {
    signals.push({
      label: 'Typosquatting / Lookalike Pattern',
      status: 'pass',
      detail: 'No obvious brand spoofing substitutions found.',
    });
  }

  // 5. Urgency / Credential Keywords
  const combined = `${hostname}${pathPart}`;
  const foundKeywords = PHISHING_KEYWORDS.filter((kw) => combined.includes(kw));
  if (foundKeywords.length >= 2) {
    score += 20;
    signals.push({
      label: 'Credential-Harvest Keywords',
      status: 'warn',
      detail: `Multiple sensitive keywords found: ${foundKeywords.slice(0, 4).join(', ')}.`,
    });
  } else if (foundKeywords.length === 1) {
    score += 8;
    signals.push({
      label: 'Credential-Harvest Keywords',
      status: 'warn',
      detail: `Sensitive keyword detected: "${foundKeywords[0]}".`,
    });
  } else {
    signals.push({
      label: 'Credential-Harvest Keywords',
      status: 'pass',
      detail: 'No high-risk credential keywords detected.',
    });
  }

  // 6. Excessive Subdomains / Length
  const dotCount = (hostname.match(/\./g) || []).length;
  if (dotCount >= 3 || normalized.length > 72) {
    score += 14;
    signals.push({
      label: 'URL Structure & Depth',
      status: 'warn',
      detail: 'Long URL or deeply nested subdomains can obscure the real domain.',
    });
  } else {
    signals.push({
      label: 'URL Structure & Depth',
      status: 'pass',
      detail: 'Hostname depth and URL length look normal.',
    });
  }

  const finalScore = Math.min(99, Math.max(4, score));
  const risk = scoreToRisk(finalScore);
  const verdict: PhishingScanResult['verdict'] =
    finalScore >= 65 ? 'High Risk' : finalScore >= 35 ? 'Suspicious' : 'Safe';

  return {
    id: `url-${Date.now()}`,
    url: normalized,
    score: finalScore,
    verdict,
    risk,
    scannedAt: 'Just now',
    domainAgeDays: finalScore >= 65 ? 11 : finalScore >= 35 ? 148 : 2940,
    registrar:
      finalScore >= 65
        ? 'PrivacyGuard Offshore Ltd.'
        : finalScore >= 35
          ? 'CloudName Registry'
          : 'MarkMonitor Inc.',
    redirects: finalScore >= 65 ? 3 : finalScore >= 35 ? 1 : 0,
    hasSsl,
    signals,
  };
}

/* ---------------------------------------------------------
   2. Simulated Spam SMS Analyzer
   --------------------------------------------------------- */

const SMS_RULES: { phrase: string; weight: number; category: SmsCategory }[] = [
  { phrase: 'urgent', weight: 16, category: 'Impersonation' },
  { phrase: 'suspended', weight: 22, category: 'Financial Scam' },
  { phrase: 'verify immediately', weight: 26, category: 'Financial Scam' },
  { phrase: 'otp', weight: 24, category: 'Financial Scam' },
  { phrase: 'bank account', weight: 20, category: 'Financial Scam' },
  { phrase: 'pin', weight: 18, category: 'Financial Scam' },
  { phrase: 'parcel', weight: 18, category: 'Delivery Fraud' },
  { phrase: 'delivery failed', weight: 24, category: 'Delivery Fraud' },
  { phrase: 'customs fee', weight: 26, category: 'Delivery Fraud' },
  { phrase: 'redelivery', weight: 20, category: 'Delivery Fraud' },
  { phrase: 'won', weight: 18, category: 'Prize / Crypto Lure' },
  { phrase: 'claim prize', weight: 28, category: 'Prize / Crypto Lure' },
  { phrase: 'free gift', weight: 22, category: 'Prize / Crypto Lure' },
  { phrase: 'crypto', weight: 16, category: 'Prize / Crypto Lure' },
  { phrase: 'bit.ly', weight: 20, category: 'Impersonation' },
  { phrase: 'tinyurl', weight: 20, category: 'Impersonation' },
  { phrase: 'click here', weight: 18, category: 'Impersonation' },
  { phrase: 'act now', weight: 18, category: 'Impersonation' },
  { phrase: '24 hours', weight: 15, category: 'Impersonation' },
];

export function analyzeSmsMock(sender: string, message: string): SmsScanResult {
  const lower = message.toLowerCase();
  const triggers: string[] = [];
  const categoryScores: Record<SmsCategory, number> = {
    'Financial Scam': 0,
    'Delivery Fraud': 0,
    'Prize / Crypto Lure': 0,
    Impersonation: 0,
    Legitimate: 0,
  };

  let rawScore = 6;
  for (const rule of SMS_RULES) {
    if (lower.includes(rule.phrase)) {
      triggers.push(rule.phrase);
      rawScore += rule.weight;
      categoryScores[rule.category] += rule.weight;
    }
  }

  // Flag suspicious embedded URLs
  if (/https?:\/\/|www\.|\.xyz|\.top|\.click/.test(lower)) {
    rawScore += 18;
    triggers.push('embedded link');
  }

  const confidence = Math.min(99, Math.max(12, rawScore));
  const verdict: SmsScanResult['verdict'] =
    confidence >= 68 ? 'Phishing' : confidence >= 36 ? 'Spam' : 'Safe';

  let topCategory: SmsCategory = 'Legitimate';
  let bestCatScore = 0;
  (Object.keys(categoryScores) as SmsCategory[]).forEach((cat) => {
    if (categoryScores[cat] > bestCatScore) {
      bestCatScore = categoryScores[cat];
      topCategory = cat;
    }
  });

  if (verdict === 'Safe') {
    topCategory = 'Legitimate';
  }

  const advice =
    verdict === 'Phishing'
      ? 'Do not tap any links or share OTPs/credentials. Block this sender and verify directly through the official app.'
      : verdict === 'Spam'
        ? 'Treat this message with caution. Avoid replying and mark it as spam in your messaging app.'
        : 'No common scam indicators were found. Still confirm unexpected requests through trusted channels.';

  return {
    id: `sms-${Date.now()}`,
    sender: sender.trim() || 'Unknown Sender',
    message: message.trim(),
    verdict,
    risk: scoreToRisk(verdict === 'Safe' ? 8 : confidence),
    confidence,
    category: topCategory,
    triggers: Array.from(new Set(triggers)),
    advice,
    scannedAt: 'Just now',
  };
}

/* ---------------------------------------------------------
   3. Fake Profile Similarity Comparator (Levenshtein + Overlap)
   --------------------------------------------------------- */

function levenshteinSimilarity(a: string, b: string): number {
  const s1 = a.toLowerCase().replace(/^@/, '').trim();
  const s2 = b.toLowerCase().replace(/^@/, '').trim();
  if (!s1 && !s2) return 0;
  if (s1 === s2) return 100;

  const matrix: number[][] = Array.from({ length: s1.length + 1 }, () =>
    Array(s2.length + 1).fill(0)
  );

  for (let i = 0; i <= s1.length; i++) matrix[i][0] = i;
  for (let j = 0; j <= s2.length; j++) matrix[0][j] = j;

  for (let i = 1; i <= s1.length; i++) {
    for (let j = 1; j <= s2.length; j++) {
      const cost = s1[i - 1] === s2[j - 1] ? 0 : 1;
      matrix[i][j] = Math.min(
        matrix[i - 1][j] + 1,
        matrix[i][j - 1] + 1,
        matrix[i - 1][j - 1] + cost
      );
    }
  }

  const maxLen = Math.max(s1.length, s2.length);
  return Math.round(((maxLen - matrix[s1.length][s2.length]) / maxLen) * 100);
}

function tokenOverlap(a: string, b: string): number {
  const clean = (txt: string) =>
    new Set(
      txt
        .toLowerCase()
        .replace(/[^a-z0-9\s]/g, ' ')
        .split(/\s+/)
        .filter((w) => w.length > 2)
    );

  const setA = clean(a);
  const setB = clean(b);
  if (setA.size === 0 || setB.size === 0) return 0;

  let shared = 0;
  setA.forEach((word) => {
    if (setB.has(word)) shared += 1;
  });

  const union = new Set([...setA, ...setB]).size;
  return Math.round((shared / union) * 100);
}

export function compareProfilesMock(
  official: ProfileSnapshot,
  suspect: ProfileSnapshot,
  avatarSimilarity: number
): ProfileComparisonResult {
  const handleSimilarity = levenshteinSimilarity(official.handle, suspect.handle);
  const nameSimilarity = levenshteinSimilarity(official.displayName, suspect.displayName);
  const bioSimilarity = tokenOverlap(official.bio, suspect.bio);

  let behaviorRisk = 12;
  const notes: string[] = [];

  if (suspect.accountAgeDays < 45 && official.accountAgeDays > 365) {
    behaviorRisk += 38;
    notes.push(
      `Suspect account is only ${suspect.accountAgeDays} days old compared to ${official.accountAgeDays} days for the official profile.`
    );
  }

  const suspectRatio = suspect.following / Math.max(1, suspect.followers);
  if (suspectRatio > 2.5) {
    behaviorRisk += 28;
    notes.push(
      `High following-to-follower ratio (${suspectRatio.toFixed(1)}x) suggests automated outreach or impersonation.`
    );
  }

  if (suspect.followers < official.followers * 0.05 && handleSimilarity >= 70) {
    behaviorRisk += 18;
    notes.push(
      'Significantly smaller audience paired with a near-identical handle indicates a lookalike clone.'
    );
  }

  if (bioSimilarity >= 45) {
    notes.push(`Bio text shares ${bioSimilarity}% keyword overlap with the verified profile.`);
  }

  if (avatarSimilarity >= 75) {
    notes.push(`Avatar visual similarity is very high (${avatarSimilarity}%).`);
  }

  behaviorRisk = Math.min(100, behaviorRisk);

  const overallScore = Math.min(
    99,
    Math.round(
      handleSimilarity * 0.3 +
        nameSimilarity * 0.2 +
        bioSimilarity * 0.15 +
        avatarSimilarity * 0.2 +
        behaviorRisk * 0.15
    )
  );

  const risk = scoreToRisk(overallScore);
  const verdict: ProfileComparisonResult['verdict'] =
    overallScore >= 65
      ? 'High Impersonation Risk'
      : overallScore >= 38
        ? 'Needs Review'
        : 'Likely Authentic';

  if (notes.length === 0) {
    notes.push('Profile metadata and behavioral patterns differ substantially from the official account.');
  }

  return {
    overallScore,
    risk,
    verdict,
    handleSimilarity,
    nameSimilarity,
    bioSimilarity,
    avatarSimilarity,
    behaviorRisk,
    notes,
  };
}
