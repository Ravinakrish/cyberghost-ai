import { PhishingScanResult } from '../types/threat';

export const PHISHING_PRESETS = [
  {
    label: 'PayPal Lookalike',
    url: 'https://paypa1-verify-account.xyz/secure/login',
  },
  {
    label: 'Raw IP Login Page',
    url: 'http://185.220.101.44/banking/update-password',
  },
  {
    label: 'Suspicious Subdomains',
    url: 'https://account.verify.cloud-support.click/confirm',
  },
  {
    label: 'Official Safe Site',
    url: 'https://github.com/security',
  },
];

export const INITIAL_PHISHING_HISTORY: PhishingScanResult[] = [
  {
    id: 'url-1',
    url: 'https://paypa1-verify-account.xyz/secure/login',
    score: 94,
    verdict: 'High Risk',
    risk: 'critical',
    scannedAt: '4 mins ago',
    domainAgeDays: 9,
    registrar: 'PrivacyGuard Offshore Ltd.',
    redirects: 3,
    hasSsl: true,
    signals: [
      {
        label: 'Transport Security (HTTPS)',
        status: 'pass',
        detail: 'Uses HTTPS encryption (note: scammers can also enable free SSL).',
      },
      {
        label: 'Top-Level Domain Reputation',
        status: 'warn',
        detail: 'High-abuse TLD detected (.xyz).',
      },
      {
        label: 'Typosquatting / Lookalike Pattern',
        status: 'fail',
        detail: 'Hostname substitutes "1" for "l" to spoof a major payment brand.',
      },
      {
        label: 'Credential-Harvest Keywords',
        status: 'warn',
        detail: 'Multiple sensitive keywords found: verify, account, secure, login.',
      },
    ],
  },
  {
    id: 'url-2',
    url: 'http://185.220.101.44/banking/update-password',
    score: 88,
    verdict: 'High Risk',
    risk: 'high',
    scannedAt: '27 mins ago',
    domainAgeDays: 14,
    registrar: 'Unassigned IP Block',
    redirects: 2,
    hasSsl: false,
    signals: [
      {
        label: 'Transport Security (HTTPS)',
        status: 'fail',
        detail: 'Unencrypted HTTP connection detected.',
      },
      {
        label: 'Raw IP Hostname',
        status: 'fail',
        detail: 'Uses a numeric IP address instead of a verified domain name.',
      },
      {
        label: 'Credential-Harvest Keywords',
        status: 'warn',
        detail: 'Multiple sensitive keywords found: banking, update, password.',
      },
    ],
  },
  {
    id: 'url-3',
    url: 'https://secure-parcel-tracking.click/redelivery',
    score: 52,
    verdict: 'Suspicious',
    risk: 'medium',
    scannedAt: '1 hr ago',
    domainAgeDays: 112,
    registrar: 'CloudName Registry',
    redirects: 1,
    hasSsl: true,
    signals: [
      {
        label: 'Top-Level Domain Reputation',
        status: 'warn',
        detail: 'High-abuse TLD detected (.click).',
      },
      {
        label: 'Credential-Harvest Keywords',
        status: 'warn',
        detail: 'Sensitive keyword detected: "secure".',
      },
    ],
  },
  {
    id: 'url-4',
    url: 'https://docs.python.org/3/library/',
    score: 6,
    verdict: 'Safe',
    risk: 'safe',
    scannedAt: '3 hrs ago',
    domainAgeDays: 4210,
    registrar: 'Python Software Foundation',
    redirects: 0,
    hasSsl: true,
    signals: [
      {
        label: 'Transport Security (HTTPS)',
        status: 'pass',
        detail: 'Valid HTTPS certificate active.',
      },
      {
        label: 'Typosquatting / Lookalike Pattern',
        status: 'pass',
        detail: 'Verified authentic domain structure.',
      },
    ],
  },
];
