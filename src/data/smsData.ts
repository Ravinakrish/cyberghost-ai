import { SmsScanResult } from '../types/threat';

export const SMS_PRESETS = [
  {
    label: 'Bank OTP Scam',
    sender: '+1-844-555-0192',
    message:
      'URGENT: Your bank account has been suspended. Verify immediately within 24 hours and confirm your OTP at https://secure-bank-check.xyz',
  },
  {
    label: 'Delivery Fee Lure',
    sender: 'POST-INFO',
    message:
      'Delivery failed! Your parcel requires a $1.99 customs fee for redelivery. Click here: bit.ly/3parcel-fix',
  },
  {
    label: 'Prize / Crypto Bait',
    sender: '+44-7700-900412',
    message:
      'Congratulations! You won a free gift of 0.5 crypto BTC. Act now to claim prize before it expires!',
  },
  {
    label: 'Safe Reminder',
    sender: 'DentalClinic',
    message:
      'Hi Alex, this is a friendly reminder about your appointment tomorrow at 10:30 AM. Reply YES to confirm.',
  },
];

export const SMS_CATEGORY_STATS = [
  { category: 'Financial Scam', count: 1420, color: '#f43f5e' },
  { category: 'Delivery Fraud', count: 980, color: '#8b5cf6' },
  { category: 'Prize / Crypto', count: 615, color: '#3b82f6' },
  { category: 'Impersonation', count: 402, color: '#22d3ee' },
];

export const INITIAL_SMS_HISTORY: SmsScanResult[] = [
  {
    id: 'sms-1',
    sender: '+1-844-555-0192',
    message:
      'URGENT: Your bank account has been suspended. Verify immediately within 24 hours and confirm your OTP at https://secure-bank-check.xyz',
    verdict: 'Phishing',
    risk: 'critical',
    confidence: 96,
    category: 'Financial Scam',
    triggers: ['urgent', 'bank account', 'suspended', 'verify immediately', 'otp', '24 hours'],
    advice:
      'Do not tap any links or share OTPs/credentials. Block this sender and verify directly through the official app.',
    scannedAt: '12 mins ago',
  },
  {
    id: 'sms-2',
    sender: 'POST-INFO',
    message:
      'Delivery failed! Your parcel requires a $1.99 customs fee for redelivery. Click here: bit.ly/3parcel-fix',
    verdict: 'Phishing',
    risk: 'high',
    confidence: 89,
    category: 'Delivery Fraud',
    triggers: ['delivery failed', 'parcel', 'customs fee', 'redelivery', 'click here', 'bit.ly'],
    advice:
      'Check tracking numbers directly on the carrier website instead of clicking shortened SMS links.',
    scannedAt: '48 mins ago',
  },
  {
    id: 'sms-3',
    sender: '+44-7700-900412',
    message:
      'Congratulations! You won a free gift of 0.5 crypto BTC. Act now to claim prize!',
    verdict: 'Spam',
    risk: 'high',
    confidence: 78,
    category: 'Prize / Crypto Lure',
    triggers: ['won', 'free gift', 'crypto', 'act now', 'claim prize'],
    advice:
      'Unsolicited prize and cryptocurrency giveaways are nearly always fraudulent. Ignore and report as spam.',
    scannedAt: '2 hrs ago',
  },
  {
    id: 'sms-4',
    sender: 'DentalClinic',
    message:
      'Hi Alex, this is a friendly reminder about your appointment tomorrow at 10:30 AM. Reply YES to confirm.',
    verdict: 'Safe',
    risk: 'safe',
    confidence: 14,
    category: 'Legitimate',
    triggers: [],
    advice:
      'No common scam indicators were found. Still confirm unexpected requests through trusted channels.',
    scannedAt: '5 hrs ago',
  },
];
