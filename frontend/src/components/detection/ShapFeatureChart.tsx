import React from 'react';
import {
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  Cell,
  ReferenceLine,
} from 'recharts';
import { FeatureContributionItem } from '../../types/detection';

interface ShapFeatureChartProps {
  contributions: FeatureContributionItem[];
  title?: string;
}

export const ShapFeatureChart: React.FC<ShapFeatureChartProps> = ({
  contributions,
  title = 'Local Feature Attribution',
}) => {
  if (!contributions || contributions.length === 0) {
    return (
      <div className="p-6 text-center text-[#64748B] font-mono text-sm bg-white rounded-xl border border-[#DCE6F1]">
        No feature attribution data available for this prediction.
      </div>
    );
  }

  // Format data for chart (sorted by absolute contribution descending, up to top 10)
  const chartData = contributions.slice(0, 10).map((item) => ({
    name: item.display_name.length > 24 ? item.display_name.substring(0, 22) + '...' : item.display_name,
    rawName: item.display_name,
    value: Number(item.contribution.toFixed(4)),
    direction: item.direction,
    featureVal: item.value,
  }));

  return (
    <div className="w-full bg-white border border-[#DCE6F1] rounded-xl p-4 shadow-sm">
      <div className="flex items-center justify-between mb-4 pb-2 border-b border-[#DCE6F1]">
        <h4 className="text-sm font-semibold font-mono tracking-wider text-[#163B70] uppercase flex items-center gap-2">
          <span className="w-2 h-2 rounded-full bg-[#2563EB]" />
          {title}
        </h4>
        <div className="flex items-center gap-4 text-xs font-mono">
          <span className="flex items-center gap-1.5 text-red-600 font-semibold">
            <span className="w-2.5 h-2.5 rounded bg-red-500" /> + Risk Contribution
          </span>
          <span className="flex items-center gap-1.5 text-emerald-600 font-semibold">
            <span className="w-2.5 h-2.5 rounded bg-emerald-500" /> - Risk (Benign)
          </span>
        </div>
      </div>

      <div className="h-72 w-full">
        <ResponsiveContainer width="100%" height="100%">
          <BarChart
            data={chartData}
            layout="vertical"
            margin={{ top: 5, right: 30, left: 20, bottom: 5 }}
          >
            <XAxis
              type="number"
              stroke="#94A3B8"
              tick={{ fill: '#64748B', fontSize: 11, fontFamily: 'monospace' }}
            />
            <YAxis
              type="category"
              dataKey="name"
              stroke="#94A3B8"
              width={140}
              tick={{ fill: '#64748B', fontSize: 11, fontFamily: 'monospace' }}
            />
            <Tooltip
              content={({ active, payload }) => {
                if (active && payload && payload.length) {
                  const data = payload[0].payload;
                  return (
                    <div className="bg-white border border-[#DCE6F1] p-3 rounded-lg shadow-md font-mono text-xs">
                      <p className="font-bold text-[#163B70] mb-1">{data.rawName}</p>
                      <p className={data.value >= 0 ? 'text-red-600 font-semibold' : 'text-emerald-600 font-semibold'}>
                        Contribution: {data.value >= 0 ? `+${data.value}` : data.value}
                      </p>
                      {data.featureVal !== undefined && (
                        <p className="text-[#64748B] text-[11px] mt-1">
                          Extracted Value: {String(data.featureVal)}
                        </p>
                      )}
                    </div>
                  );
                }
                return null;
              }}
            />
            <ReferenceLine x={0} stroke="#DCE6F1" strokeDasharray="3 3" />
            <Bar dataKey="value" radius={[0, 4, 4, 0]}>
              {chartData.map((entry, index) => (
                <Cell
                  key={`cell-${index}`}
                  fill={entry.value >= 0 ? '#ef4444' : '#10b981'}
                  fillOpacity={0.85}
                />
              ))}
            </Bar>
          </BarChart>
        </ResponsiveContainer>
      </div>
    </div>
  );
};

