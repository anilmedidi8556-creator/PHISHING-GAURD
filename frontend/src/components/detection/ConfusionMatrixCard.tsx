import React from 'react';
import { ConfusionMatrix } from '../../types/detection';

interface ConfusionMatrixCardProps {
  matrix: ConfusionMatrix;
  title?: string;
}

export const ConfusionMatrixCard: React.FC<ConfusionMatrixCardProps> = ({
  matrix,
  title = 'Evaluation Confusion Matrix',
}) => {
  const { tn, fp, fn, tp } = matrix;
  const total = tn + fp + fn + tp;
  const accuracy = total > 0 ? ((tp + tn) / total) * 100 : 0;
  const fpr = tn + fp > 0 ? (fp / (fp + tn)) * 100 : 0;
  const fnr = tp + fn > 0 ? (fn / (fn + tp)) * 100 : 0;

  return (
    <div className="bg-white border border-[#DCE6F1] rounded-xl p-5 shadow-sm">
      <div className="flex items-center justify-between mb-4 pb-2 border-b border-[#DCE6F1]">
        <h4 className="text-sm font-semibold font-mono tracking-wider text-[#163B70] uppercase flex items-center gap-2">
          <span className="w-2 h-2 rounded-full bg-[#2563EB]" />
          {title}
        </h4>
        <span className="text-xs font-mono text-[#64748B]">Total Samples: {total}</span>
      </div>

      <div className="grid grid-cols-2 gap-3 mb-4">
        {/* True Negatives */}
        <div className="bg-emerald-50/50 border border-emerald-200 rounded-lg p-3 text-center">
          <span className="text-[11px] font-mono uppercase text-emerald-700 font-semibold tracking-wider">
            True Negatives (TN)
          </span>
          <div className="text-2xl font-mono font-bold text-[#163B70] mt-1">{tn}</div>
          <span className="text-[10px] text-[#64748B] font-mono">Correct Legitimate</span>
        </div>

        {/* False Positives */}
        <div className="bg-amber-50/50 border border-amber-200 rounded-lg p-3 text-center">
          <span className="text-[11px] font-mono uppercase text-amber-800 font-semibold tracking-wider">
            False Positives (FP)
          </span>
          <div className="text-2xl font-mono font-bold text-amber-800 mt-1">{fp}</div>
          <span className="text-[10px] text-[#64748B] font-mono">Type I Error</span>
        </div>

        {/* False Negatives */}
        <div className="bg-red-50/50 border border-red-200 rounded-lg p-3 text-center">
          <span className="text-[11px] font-mono uppercase text-red-700 font-semibold tracking-wider">
            False Negatives (FN)
          </span>
          <div className="text-2xl font-mono font-bold text-red-700 mt-1">{fn}</div>
          <span className="text-[10px] text-[#64748B] font-mono">Type II Error (Missed)</span>
        </div>

        {/* True Positives */}
        <div className="bg-[#EFF6FF] border border-[#BFDBFE] rounded-lg p-3 text-center">
          <span className="text-[11px] font-mono uppercase text-[#2563EB] font-semibold tracking-wider">
            True Positives (TP)
          </span>
          <div className="text-2xl font-mono font-bold text-[#163B70] mt-1">{tp}</div>
          <span className="text-[10px] text-[#64748B] font-mono">Correct Threat Block</span>
        </div>
      </div>

      {/* Ratios summary */}
      <div className="grid grid-cols-3 gap-2 pt-3 border-t border-[#DCE6F1] text-center font-mono text-xs">
        <div>
          <span className="text-[#64748B] text-[10px]">Accuracy:</span>
          <p className="font-semibold text-emerald-700">{accuracy.toFixed(1)}%</p>
        </div>
        <div>
          <span className="text-[#64748B] text-[10px]">FPR:</span>
          <p className="font-semibold text-amber-800">{fpr.toFixed(2)}%</p>
        </div>
        <div>
          <span className="text-[#64748B] text-[10px]">FNR:</span>
          <p className="font-semibold text-red-700">{fnr.toFixed(2)}%</p>
        </div>
      </div>
    </div>
  );
};

