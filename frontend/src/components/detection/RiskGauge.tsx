import React from 'react';

interface RiskGaugeProps {
  score: number; // 0 - 100
  size?: number;
  showLabel?: boolean;
}

export const RiskGauge: React.FC<RiskGaugeProps> = ({ score, size = 120, showLabel = true }) => {
  const clampedScore = Math.max(0, Math.min(100, score));
  const strokeWidth = size * 0.08;
  const radius = (size - strokeWidth) / 2;
  const circumference = 2 * Math.PI * radius;
  const strokeDashoffset = circumference - (clampedScore / 100) * circumference;

  let color = '#10b981'; // emerald
  let glow = 'rgba(16, 185, 129, 0.3)';
  let label = 'SAFE';

  if (clampedScore >= 70) {
    color = '#ef4444'; // red
    glow = 'rgba(239, 68, 68, 0.4)';
    label = 'MALICIOUS';
  } else if (clampedScore >= 35) {
    color = '#f59e0b'; // amber
    glow = 'rgba(245, 158, 11, 0.35)';
    label = 'SUSPICIOUS';
  }

  return (
    <div className="flex flex-col items-center justify-center">
      <div className="relative flex items-center justify-center" style={{ width: size, height: size }}>
        <svg width={size} height={size} className="transform -rotate-90">
          {/* Background Track */}
          <circle
            cx={size / 2}
            cy={size / 2}
            r={radius}
            stroke="#DCE6F1"
            strokeWidth={strokeWidth}
            fill="transparent"
          />
          {/* Animated Gauge Arc */}
          <circle
            cx={size / 2}
            cy={size / 2}
            r={radius}
            stroke={color}
            strokeWidth={strokeWidth}
            strokeDasharray={circumference}
            strokeDashoffset={strokeDashoffset}
            strokeLinecap="round"
            fill="transparent"
            style={{
              transition: 'stroke-dashoffset 0.8s ease-in-out',
            }}
          />
        </svg>

        {/* Center Score */}
        <div className="absolute flex flex-col items-center justify-center text-center">
          <span className="font-mono font-bold text-[#163B70] tracking-tight leading-none" style={{ fontSize: size * 0.24 }}>
            {clampedScore.toFixed(0)}
          </span>
          <span className="text-[10px] uppercase font-mono tracking-wider text-[#64748B] mt-0.5">
            /100
          </span>
        </div>
      </div>

      {showLabel && (
        <span
          className="mt-2 text-xs font-mono font-bold tracking-wider px-2.5 py-0.5 rounded-full border uppercase"
          style={{
            color,
            borderColor: `${color}40`,
            backgroundColor: `${color}15`,
          }}
        >
          {label}
        </span>
      )}
    </div>
  );
};

