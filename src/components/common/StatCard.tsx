import React from 'react';
import { ArrowDownRight, ArrowUpRight, Minus } from 'lucide-react';

interface StatCardProps {
  label: string;
  value: string;
  delta: string;
  trend: 'up' | 'down' | 'neutral';
  note: string;
  accent: 'blue' | 'purple' | 'danger' | 'safe';
  icon: React.ReactNode;
}

export function StatCard({
  label,
  value,
  delta,
  trend,
  note,
  accent,
  icon,
}: StatCardProps) {
  const TrendIcon =
    trend === 'up' ? ArrowUpRight : trend === 'down' ? ArrowDownRight : Minus;

  return (
    <div className={`stat-card accent-${accent}`}>
      <div className="stat-top">
        <span className="stat-label">{label}</span>
        <div className="stat-icon">{icon}</div>
      </div>
      <div className="stat-value">{value}</div>
      <div className="stat-meta">
        <span className={`stat-trend ${trend}`}>
          <TrendIcon size={13} />
          {delta}
        </span>
        <span>{note}</span>
      </div>
    </div>
  );
}
