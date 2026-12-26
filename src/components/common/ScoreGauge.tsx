import { getRiskColor, scoreToRisk } from '../../utils/formatters';

interface ScoreGaugeProps {
  score: number;
  label?: string;
}

export function ScoreGauge({ score, label = 'Risk Score' }: ScoreGaugeProps) {
  const clamped = Math.max(0, Math.min(100, score));
  const radius = 60;
  const circumference = 2 * Math.PI * radius;
  const strokeDashoffset = circumference - (clamped / 100) * circumference;
  const color = getRiskColor(scoreToRisk(clamped));

  return (
    <div className="gauge-wrap" aria-label={`${label}: ${clamped} out of 100`}>
      <svg className="gauge-svg" viewBox="0 0 144 144">
        <circle
          cx="72"
          cy="72"
          r={radius}
          fill="none"
          stroke="rgba(148, 163, 184, 0.16)"
          strokeWidth="12"
        />
        <circle
          cx="72"
          cy="72"
          r={radius}
          fill="none"
          stroke={color}
          strokeWidth="12"
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={strokeDashoffset}
          style={{
            transition: 'stroke-dashoffset 450ms ease, stroke 250ms ease',
            filter: `drop-shadow(0 0 6px ${color}66)`,
          }}
        />
      </svg>
      <div className="gauge-center">
        <span className="gauge-score" style={{ color }}>
          {clamped}
        </span>
        <span className="gauge-label">{label}</span>
      </div>
    </div>
  );
}
