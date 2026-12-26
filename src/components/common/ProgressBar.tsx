interface ProgressBarProps {
  label: string;
  value: number;
  color?: string;
  suffix?: string;
}

export function ProgressBar({
  label,
  value,
  color = 'linear-gradient(90deg, #3b82f6, #8b5cf6)',
  suffix = '%',
}: ProgressBarProps) {
  const clamped = Math.max(0, Math.min(100, value));

  return (
    <div className="progress-block">
      <div className="progress-header">
        <span className="text-muted">{label}</span>
        <strong className="mono">
          {clamped}
          {suffix}
        </strong>
      </div>
      <div className="progress-track">
        <div
          className="progress-fill"
          style={{
            width: `${clamped}%`,
            background: color,
          }}
        />
      </div>
    </div>
  );
}
