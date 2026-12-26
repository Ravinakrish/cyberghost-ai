import { NetworkNodeType, RiskLevel } from '../types/threat';

export function getRiskLabel(risk: RiskLevel): string {
  switch (risk) {
    case 'safe':
      return 'Safe';
    case 'low':
      return 'Low';
    case 'medium':
      return 'Medium';
    case 'high':
      return 'High';
    case 'critical':
      return 'Critical';
  }
}

export function getRiskColor(risk: RiskLevel): string {
  switch (risk) {
    case 'safe':
      return '#10b981';
    case 'low':
      return '#38bdf8';
    case 'medium':
      return '#f59e0b';
    case 'high':
      return '#ef4444';
    case 'critical':
      return '#f43f5e';
  }
}

export function scoreToRisk(score: number): RiskLevel {
  if (score >= 85) return 'critical';
  if (score >= 65) return 'high';
  if (score >= 38) return 'medium';
  if (score >= 18) return 'low';
  return 'safe';
}

export function formatNumber(value: number): string {
  return new Intl.NumberFormat('en-US').format(value);
}

export function getNodeTypeLabel(type: NetworkNodeType): string {
  switch (type) {
    case 'actor':
      return 'Threat Actor';
    case 'domain':
      return 'Phishing Domain';
    case 'sms':
      return 'SMS Gateway';
    case 'profile':
      return 'Fake Profile';
    case 'brand':
      return 'Targeted Brand';
  }
}

export function getNodeTypeColor(type: NetworkNodeType): string {
  switch (type) {
    case 'actor':
      return '#f43f5e';
    case 'domain':
      return '#f59e0b';
    case 'sms':
      return '#8b5cf6';
    case 'profile':
      return '#22d3ee';
    case 'brand':
      return '#3b82f6';
  }
}
