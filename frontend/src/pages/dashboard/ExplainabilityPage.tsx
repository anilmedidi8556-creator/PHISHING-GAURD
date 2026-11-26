import React, { useState, useEffect } from 'react';
import { useSearchParams } from 'react-router-dom';
import {
  Sparkles,
  Search,
  CheckCircle,
  AlertTriangle,
  ShieldAlert,
  HelpCircle,
  TrendingUp,
  TrendingDown,
  Info,
  RefreshCw,
} from 'lucide-react';
import { TopNav } from '../../components/layout/TopNav';
import { Sidebar } from '../../components/layout/Sidebar';
import { ShapFeatureChart } from '../../components/detection/ShapFeatureChart';
import { Button } from '../../components/ui/Button';
import { detectionApi } from '../../api/detection';
import { PredictionExplanationResponse } from '../../types/detection';

export const ExplainabilityPage: React.FC = () => {
  const [searchParams] = useSearchParams();
  const initialScanId = searchParams.get('scan_id') || '';
  const initialType = (searchParams.get('type') as 'email' | 'url') || 'email';

  const [scanId, setScanId] = useState(initialScanId);
  const [targetType, setTargetType] = useState<'email' | 'url'>(initialType);
  const [isLoading, setIsLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [explanation, setExplanation] = useState<PredictionExplanationResponse | null>(null);

  const fetchExplanation = async (id: string, type: 'email' | 'url') => {
    if (!id.trim()) {
      setError('Please provide a valid Scan ID to inspect.');
      return;
    }
    setIsLoading(true);
    setError(null);

    try {
      let res: PredictionExplanationResponse;
      if (type === 'email') {
        res = await detectionApi.getEmailExplanation(id.trim());
      } else {
        res = await detectionApi.getUrlExplanation(id.trim());
      }
      setExplanation(res);
    } catch (err: any) {
      setError(
        err?.response?.data?.detail ||
          'Could not retrieve explainability record for this scan ID. Please verify the ID or execute a new scan.'
      );
    } finally {
      setIsLoading(false);
    }
  };

  useEffect(() => {
    if (initialScanId) {
      fetchExplanation(initialScanId, initialType);
    }
  }, [initialScanId, initialType]);

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    fetchExplanation(scanId, targetType);
  };

  return (
    <div className="flex min-h-screen bg-[#F4F8FF] text-[#172B4D]">
      <Sidebar />
      <div className="flex-1 flex flex-col min-w-0">
        <TopNav title="Explainable AI & Feature Attribution" subtitle="SHAP Values & Local Contribution Decompositions" />
        <main className="flex-1 p-6 md:p-8 space-y-6 overflow-y-auto">
          {/* Header */}
          <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-[#DCE6F1] pb-6">
            <div className="flex items-center gap-3">
              <div className="p-2.5 rounded-xl bg-[#EFF6FF] border border-[#BFDBFE] text-[#2563EB]">
                <Sparkles className="w-6 h-6" />
              </div>
              <div>
                <h1 className="text-2xl font-bold font-mono tracking-tight text-[#163B70]">
                  Explainable AI & Feature Attribution
                </h1>
                <p className="text-sm text-[#64748B]">
                  SHAP attributions and exact mathematical local contributions for model predictions
                </p>
              </div>
            </div>

            <div className="flex items-center gap-2">
              <span className="text-xs font-mono px-3 py-1.5 rounded-lg bg-[#EFF6FF] border border-[#BFDBFE] text-[#64748B]">
                Methodology: <strong className="text-[#2563EB]">SHAP / Exact Additive Attribution</strong>
              </span>
            </div>
          </div>

          {/* Lookup Bar */}
          <div className="bg-white border border-[#DCE6F1] rounded-2xl p-5 shadow-sm">
            <form onSubmit={handleSubmit} className="flex flex-col md:flex-row gap-3">
              <div className="w-full md:w-48">
                <select
                  value={targetType}
                  onChange={(e) => setTargetType(e.target.value as 'email' | 'url')}
                  className="w-full px-3 py-2.5 bg-white border border-[#DCE6F1] rounded-lg text-sm text-[#172B4D] focus:outline-none focus:border-[#2563EB] focus:ring-1 focus:ring-[#2563EB] font-mono"
                >
                  <option value="email">Email Scan ID</option>
                  <option value="url">URL Scan ID</option>
                </select>
              </div>

              <div className="flex-1">
                <input
                  type="text"
                  value={scanId}
                  onChange={(e) => setScanId(e.target.value)}
                  placeholder="Paste UUID Scan ID (e.g. 4f5256ab-31e9-4363-ac21-e5c75f425ae9)"
                  className="w-full px-3 py-2.5 bg-white border border-[#DCE6F1] rounded-lg text-sm text-[#172B4D] placeholder-slate-400 focus:outline-none focus:border-[#2563EB] focus:ring-1 focus:ring-[#2563EB] font-mono"
                />
              </div>

              <Button
                type="submit"
                disabled={isLoading}
                className="py-2.5 px-6 bg-[#2563EB] hover:bg-[#1D4ED8] text-white font-bold font-mono rounded-lg flex items-center justify-center gap-2 cursor-pointer shadow-sm"
              >
                {isLoading ? (
                  <>
                    <RefreshCw className="w-4 h-4 animate-spin" /> Fetching...
                  </>
                ) : (
                  <>
                    <Search className="w-4 h-4" /> Load Attribution
                  </>
                )}
              </Button>
            </form>
          </div>

          {/* Error Banner */}
          {error && (
            <div className="p-4 rounded-xl bg-red-50 border border-red-200 text-red-700 text-sm flex items-center gap-3 font-mono shadow-sm">
              <AlertTriangle className="w-5 h-5 text-red-600 shrink-0" />
              <span>{error}</span>
            </div>
          )}

          {/* Explanation Content */}
          {explanation ? (
            <div className="space-y-6 animate-in fade-in duration-300">
              {/* Summary Card */}
              <div className="bg-white border border-[#DCE6F1] rounded-2xl p-6 shadow-sm space-y-4">
                <div className="flex items-center justify-between pb-3 border-b border-[#DCE6F1]">
                  <div className="flex items-center gap-2 font-mono text-xs">
                    <span className="text-[#64748B]">Target Type:</span>
                    <span className="font-bold text-[#163B70] uppercase">{explanation.target_type}</span>
                    <span className="text-[#CBD5E1]">|</span>
                    <span className="text-[#64748B]">Method:</span>
                    <span className="text-[#2563EB] font-bold">{explanation.method}</span>
                  </div>
                  <div className="flex items-center gap-2 font-mono text-xs">
                    <span className="text-[#64748B]">Predicted Class:</span>
                    <span
                      className={`px-2 py-0.5 rounded font-bold uppercase ${
                        explanation.predicted_class === 'malicious'
                          ? 'bg-red-50 text-red-700 border border-red-200'
                          : explanation.predicted_class === 'suspicious'
                          ? 'bg-amber-50 text-amber-800 border border-amber-200'
                          : 'bg-emerald-50 text-emerald-700 border border-emerald-200'
                      }`}
                    >
                      {explanation.predicted_class}
                    </span>
                    <span className="text-[#64748B]">Score:</span>
                    <span className="font-bold text-[#163B70]">{explanation.overall_risk_score}/100</span>
                  </div>
                </div>

                <div className="p-4 rounded-xl bg-[#F4F8FF] border border-[#DCE6F1] text-sm font-mono text-[#172B4D] leading-relaxed">
                  <span className="text-xs uppercase text-[#163B70] block mb-1 font-bold">Natural Language Summary</span>
                  {explanation.explanation_summary}
                </div>
              </div>

              {/* SHAP Chart */}
              <ShapFeatureChart
                contributions={explanation.all_contributions}
                title={`Top Feature Contributions (${explanation.method})`}
              />

              {/* Drivers Breakdown: Positive vs Negative Contributors */}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-6 font-mono">
                {/* Positive Contributors (Risk Drivers) */}
                <div className="bg-white border border-red-200 rounded-2xl p-5 shadow-sm space-y-3">
                  <h4 className="text-sm font-semibold tracking-wider text-red-700 uppercase flex items-center gap-2 border-b border-red-100 pb-2">
                    <TrendingUp className="w-4 h-4 text-red-600" /> Positive Threat Drivers (Pushes to Malicious)
                  </h4>
                  {explanation.top_positive_contributors.length > 0 ? (
                    <div className="space-y-2">
                      {explanation.top_positive_contributors.map((item, idx) => (
                        <div
                          key={idx}
                          className="bg-[#F4F8FF] p-3 rounded-xl border border-[#DCE6F1] flex items-center justify-between text-xs"
                        >
                          <div>
                            <span className="font-bold text-[#163B70] block">{item.display_name}</span>
                            {item.value !== undefined && (
                              <span className="text-[11px] text-[#64748B]">Observed: {String(item.value)}</span>
                            )}
                          </div>
                          <span className="text-red-700 font-bold bg-red-50 px-2 py-1 rounded border border-red-200">
                            +{item.contribution.toFixed(4)}
                          </span>
                        </div>
                      ))}
                    </div>
                  ) : (
                    <p className="text-xs text-[#64748B] text-center py-4">No positive risk drivers flagged.</p>
                  )}
                </div>

                {/* Negative Contributors (Benign Evidence) */}
                <div className="bg-white border border-emerald-200 rounded-2xl p-5 shadow-sm space-y-3">
                  <h4 className="text-sm font-semibold tracking-wider text-emerald-700 uppercase flex items-center gap-2 border-b border-emerald-100 pb-2">
                    <TrendingDown className="w-4 h-4 text-emerald-600" /> Benign Evidence (Pushes to Safe)
                  </h4>
                  {explanation.top_negative_contributors.length > 0 ? (
                    <div className="space-y-2">
                      {explanation.top_negative_contributors.map((item, idx) => (
                        <div
                          key={idx}
                          className="bg-[#F4F8FF] p-3 rounded-xl border border-[#DCE6F1] flex items-center justify-between text-xs"
                        >
                          <div>
                            <span className="font-bold text-[#163B70] block">{item.display_name}</span>
                            {item.value !== undefined && (
                              <span className="text-[11px] text-[#64748B]">Observed: {String(item.value)}</span>
                            )}
                          </div>
                          <span className="text-emerald-700 font-bold bg-emerald-50 px-2 py-1 rounded border border-emerald-200">
                            {item.contribution.toFixed(4)}
                          </span>
                        </div>
                      ))}
                    </div>
                  ) : (
                    <p className="text-xs text-[#64748B] text-center py-4">No significant negative drivers identified.</p>
                  )}
                </div>
              </div>
            </div>
          ) : (
            <div className="min-h-[300px] bg-white border border-dashed border-[#DCE6F1] rounded-2xl flex flex-col items-center justify-center text-center p-6 text-[#64748B]">
              <Sparkles className="w-12 h-12 text-[#94A3B8] mb-3" />
              <p className="font-mono text-sm text-[#163B70] font-semibold">No Scan Selected</p>
              <p className="text-xs text-[#64748B] mt-1 max-w-sm">
                Enter a Scan ID from Email or URL scanner above, or click 'View Explainable AI Chart' directly from a scan result.
              </p>
            </div>
          )}
        </main>
      </div>
    </div>
  );
};
