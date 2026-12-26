import { RiskLevel } from '../../types/threat';
import { getRiskLabel } from '../../utils/formatters';

interface RiskBadgeProps {
  risk: RiskLevel;
  label?: string;
}

export function RiskBadge({ risk, label }: RiskBadgeProps) {
  return <span className={`badge badge-${risk}`}>{label ?? getRiskLabel(risk)}</span>;
}
