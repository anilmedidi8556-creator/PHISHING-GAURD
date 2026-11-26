import React, { useState, useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Link as LinkIcon,
  Globe,
  Layers,
  ShieldAlert,
  AlertTriangle,
  Clock,
  Sparkles,
  ArrowRight,
  RefreshCw,
} from 'lucide-react';
import { TopNav } from '../../components/layout/TopNav';
import { Sidebar } from '../../components/layout/Sidebar';
import { RiskGauge } from '../../components/detection/RiskGauge';
import { Button } from '../../components/ui/Button';
import { detectionApi } from '../../api/detection';
import {
  URLScanResponse,
  URLBatchScanResponse,
  URLHistoryItem,
} from '../../types/detection';

export const UrlScannerPage: React.FC = () => {
  const navigate = useNavigate();
  const [mode, setMode] = useState<'single' | 'batch'>('single');

  // Input states
  const [urlInput, setUrlInput] = useState('');
  const [batchInput, setBatchInput] = useState('');

  // Scanning states
  const [isScanning, setIsScanning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [singleResult, setSingleResult] = useState<URLScanResponse | null>(null);
  const [batchResult, setBatchResult] = useState<URLBatchScanResponse | null>(null);
  const [history, setHistory] = useState<URLHistoryItem[]>([]);
  const [historyLoading, setHistoryLoading] = useState(false);

  const fetchHistory = async () => {
    try {
      setHistoryLoading(true);
      const items = await detectionApi.getUrlHistory(10);
      setHistory(items);
    } catch (err) {
      console.error('Failed to load URL scan history', err);
    } finally {
      setHistoryLoading(false);
    }
  };

  useEffect(() => {
    fetchHistory();
  }, []);

  const handleScan = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setIsScanning(true);

    try {
      if (mode === 'single') {
        if (!urlInput.trim()) {
          setError('Please enter a valid URL or domain to scan.');
          setIsScanning(false);
          return;
        }
        const res = await detectionApi.scanUrl({ url: urlInput.trim() });
        setSingleResult(res);
      } else {
        const urls = batchInput
          .split(/[\n,]+/)
          .map((u) => u.trim())
          .filter(Boolean);

        if (urls.length === 0) {
          setError('Please provide at least one URL for batch analysis.');
          setIsScanning(false);
          return;
        }
        const res = await detectionApi.scanUrlBatch({ urls });
        setBatchResult(res);
      }
      fetchHistory();
    } catch (err: any) {
      setError(err?.response?.data?.detail || 'Failed to scan URL. Please verify input.');
    } finally {
      setIsScanning(false);
    }
  };

  return (
    <div className="flex min-h-screen bg-[#F4F8FF] text-[#172B4D]">
      <Sidebar />
      <div className="flex-1 flex flex-col min-w-0">
        <TopNav title="URL & Domain Scanner" subtitle="Lexical & Structural Threat Detection" />
        <main className="flex-1 p-6 md:p-8 space-y-6 overflow-y-auto">
          {/* Header */}
          <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-[#DCE6F1] pb-6">
            <div className="flex items-center gap-3">
              <div className="p-2.5 rounded-xl bg-[#EFF6FF] border border-[#BFDBFE] text-[#2563EB]">
                <LinkIcon className="w-6 h-6" />
              </div>
              <div>
                <h1 className="text-2xl font-bold font-mono tracking-tight text-[#163B70]">
                  Malicious URL & Domain Scanner
                </h1>
                <p className="text-sm text-[#64748B]">
                  Safe static lexical feature extraction, Punycode inspection, and ML threat prediction
                </p>
              </div>
            </div>

            {/* Presets */}
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => {
                  setMode('single');
                  setUrlInput('http://paypal-security-update.xyz/login/verify.php');
                }}
                className="px-3 py-1.5 rounded-lg text-xs font-mono bg-red-50 border border-red-200 text-red-700 hover:bg-red-100 transition-colors cursor-pointer font-semibold"
              >
                Sample Phishing URL
              </button>
              <button
                type="button"
                onClick={() => {
                  setMode('single');
                  setUrlInput('http://192.168.1.100/admin/update.php');
                }}
                className="px-3 py-1.5 rounded-lg text-xs font-mono bg-amber-50 border border-amber-200 text-amber-800 hover:bg-amber-100 transition-colors cursor-pointer font-semibold"
              >
                Sample IP URL
              </button>
              <button
                type="button"
                onClick={() => {
                  setMode('single');
                  setUrlInput('https://en.wikipedia.org/wiki/Computer_security');
                }}
                className="px-3 py-1.5 rounded-lg text-xs font-mono bg-emerald-50 border border-emerald-200 text-emerald-700 hover:bg-emerald-100 transition-colors cursor-pointer font-semibold"
              >
                Sample Benign URL
              </button>
            </div>
          </div>

          {/* Error Banner */}
          {error && (
            <div className="p-4 rounded-xl bg-red-50 border border-red-200 text-red-700 text-sm flex items-center gap-3">
              <AlertTriangle className="w-5 h-5 shrink-0 text-red-600" />
              <span>{error}</span>
            </div>
          )}

          {/* Form Card */}
          <div className="bg-white border border-[#DCE6F1] rounded-2xl p-6 shadow-sm">
            {/* Tabs */}
            <div className="flex border-b border-[#DCE6F1] mb-5">
              <button
                type="button"
                onClick={() => setMode('single')}
                className={`pb-3 px-4 text-sm font-mono font-medium transition-colors border-b-2 -mb-[2px] flex items-center gap-2 cursor-pointer ${
                  mode === 'single'
                    ? 'border-[#2563EB] text-[#2563EB] font-bold'
                    : 'border-transparent text-[#64748B] hover:text-[#163B70]'
                }`}
              >
                <Globe className="w-4 h-4" /> Single URL / Domain
              </button>
              <button
                type="button"
                onClick={() => setMode('batch')}
                className={`pb-3 px-4 text-sm font-mono font-medium transition-colors border-b-2 -mb-[2px] flex items-center gap-2 cursor-pointer ${
                  mode === 'batch'
                    ? 'border-[#2563EB] text-[#2563EB] font-bold'
                    : 'border-transparent text-[#64748B] hover:text-[#163B70]'
                }`}
              >
                <Layers className="w-4 h-4" /> Batch Scan (Multiple URLs)
              </button>
            </div>

            <form onSubmit={handleScan} className="space-y-4">
              {mode === 'single' ? (
                <div>
                  <label className="block text-xs font-mono text-[#163B70] font-semibold mb-1">
                    Target URL or Domain Name
                  </label>
                  <input
                    type="text"
                    value={urlInput}
                    onChange={(e) => setUrlInput(e.target.value)}
                    placeholder="e.g. http://login.verify-paypal.xyz/account/login.php"
                    className="w-full px-3 py-2.5 bg-white border border-[#DCE6F1] rounded-lg text-sm text-[#172B4D] placeholder-slate-400 focus:outline-none focus:border-[#2563EB] focus:ring-1 focus:ring-[#2563EB] font-mono"
                  />
                  <p className="text-[11px] text-[#64748B] font-mono mt-1">
                    URLs are safely parsed statically without connecting or initiating web requests.
                  </p>
                </div>
              ) : (
                <div>
                  <label className="block text-xs font-mono text-[#163B70] font-semibold mb-1">
                    Paste Multiple URLs (One per line or comma-separated)
                  </label>
                  <textarea
                    rows={6}
                    value={batchInput}
                    onChange={(e) => setBatchInput(e.target.value)}
                    placeholder="https://google.com&#10;http://chase-update.top/login&#10;http://185.220.101.5/bank"
                    className="w-full px-3 py-2 bg-white border border-[#DCE6F1] rounded-lg text-sm text-[#172B4D] placeholder-slate-400 focus:outline-none focus:border-[#2563EB] focus:ring-1 focus:ring-[#2563EB] font-mono"
                  />
                </div>
              )}

              <Button
                type="submit"
                disabled={isScanning}
                className="w-full py-3 bg-[#2563EB] hover:bg-[#1D4ED8] text-white font-bold font-mono tracking-wide rounded-xl shadow-sm flex items-center justify-center gap-2 cursor-pointer"
              >
                {isScanning ? (
                  <>
                    <RefreshCw className="w-4 h-4 animate-spin" />
                    Extracting Features & Analyzing Threats...
                  </>
                ) : (
                  <>
                    <Sparkles className="w-4 h-4" />
                    {mode === 'single' ? 'Execute URL Threat Scan' : 'Run Batch Analysis'}
                  </>
                )}
              </Button>
            </form>
          </div>

          {/* Single Scan Result */}
          {singleResult && mode === 'single' && (
            <div className="bg-white border border-[#DCE6F1] rounded-2xl p-6 shadow-sm space-y-5 animate-in fade-in duration-300">
              <div className="flex items-center justify-between pb-3 border-b border-[#DCE6F1]">
                <span className="text-xs font-mono uppercase text-[#64748B]">Scan Evaluation</span>
                <span className="text-xs font-mono text-[#2563EB] font-bold">Model v{singleResult.model_version}</span>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-12 gap-6">
                {/* Risk Gauge */}
                <div className="md:col-span-4 flex flex-col items-center justify-center p-4 bg-[#F4F8FF] rounded-xl border border-[#DCE6F1]">
                  <RiskGauge score={singleResult.risk_score} size={140} />
                  <div className="mt-4 font-mono text-xs text-center space-y-1">
                    <div>
                      <span className="text-[#64748B]">Confidence: </span>
                      <span className="text-[#2563EB] font-bold">{(singleResult.confidence * 100).toFixed(1)}%</span>
                    </div>
                    <div>
                      <span className="text-[#64748B]">Scan Latency: </span>
                      <span className="text-[#172B4D]">{singleResult.scan_duration_ms} ms</span>
                    </div>
                  </div>
                </div>

                {/* Detailed Findings */}
                <div className="md:col-span-8 space-y-4">
                  <div>
                    <span className="text-xs font-mono text-[#64748B] uppercase">Normalized URL</span>
                    <p className="text-sm font-mono text-[#2563EB] font-semibold break-all bg-[#F4F8FF] px-3 py-2 rounded-lg border border-[#DCE6F1] mt-1">
                      {singleResult.url}
                    </p>
                  </div>

                  <div>
                    <span className="text-xs font-mono text-[#64748B] uppercase">Detection Explanation</span>
                    <p className="text-xs font-mono text-[#172B4D] bg-[#F4F8FF] p-3 rounded-lg border border-[#DCE6F1] mt-1">
                      {singleResult.detection_explanation}
                    </p>
                  </div>

                  {/* Suspicious Indicators */}
                  {singleResult.suspicious_indicators.length > 0 && (
                    <div>
                      <span className="text-xs font-mono text-[#64748B] uppercase block mb-1.5">
                        Detected Indicators
                      </span>
                      <ul className="space-y-1">
                        {singleResult.suspicious_indicators.map((ind, i) => (
                          <li
                            key={i}
                            className="text-xs font-mono text-amber-800 flex items-start gap-2 bg-amber-50 border border-amber-200 px-2.5 py-1 rounded"
                          >
                            <ShieldAlert className="w-3.5 h-3.5 text-amber-600 shrink-0 mt-0.5" />
                            <span>{ind}</span>
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}

                  {/* Features Grid */}
                  <div>
                    <span className="text-xs font-mono text-[#64748B] uppercase block mb-1.5">
                      Extracted Feature Snapshot
                    </span>
                    <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-[11px] font-mono">
                      <div className="bg-[#F4F8FF] p-2 rounded border border-[#DCE6F1]">
                        <span className="text-[#64748B] block">Length:</span>
                        <span className="text-[#163B70] font-bold">{singleResult.features.url_length} chars</span>
                      </div>
                      <div className="bg-[#F4F8FF] p-2 rounded border border-[#DCE6F1]">
                        <span className="text-[#64748B] block">Subdomains:</span>
                        <span className="text-[#163B70] font-bold">{singleResult.features.num_subdomains}</span>
                      </div>
                      <div className="bg-[#F4F8FF] p-2 rounded border border-[#DCE6F1]">
                        <span className="text-[#64748B] block">HTTPS:</span>
                        <span className={singleResult.features.is_https ? 'text-emerald-700 font-bold' : 'text-red-700 font-bold'}>
                          {singleResult.features.is_https ? 'Yes' : 'No'}
                        </span>
                      </div>
                      <div className="bg-[#F4F8FF] p-2 rounded border border-[#DCE6F1]">
                        <span className="text-[#64748B] block">IP Hostname:</span>
                        <span className={singleResult.features.is_ip_address ? 'text-red-700 font-bold' : 'text-[#172B4D]'}>
                          {singleResult.features.is_ip_address ? 'Yes' : 'No'}
                        </span>
                      </div>
                      <div className="bg-[#F4F8FF] p-2 rounded border border-[#DCE6F1]">
                        <span className="text-[#64748B] block">Punycode (IDN):</span>
                        <span className={singleResult.features.is_punycode ? 'text-red-700 font-bold' : 'text-[#172B4D]'}>
                          {singleResult.features.is_punycode ? 'Yes' : 'No'}
                        </span>
                      </div>
                      <div className="bg-[#F4F8FF] p-2 rounded border border-[#DCE6F1]">
                        <span className="text-[#64748B] block">Shortener:</span>
                        <span className={singleResult.features.is_shortened ? 'text-amber-800 font-bold' : 'text-[#172B4D]'}>
                          {singleResult.features.is_shortened ? 'Yes' : 'No'}
                        </span>
                      </div>
                      <div className="bg-[#F4F8FF] p-2 rounded border border-[#DCE6F1]">
                        <span className="text-[#64748B] block">Abuse TLD:</span>
                        <span className={singleResult.features.has_suspicious_tld ? 'text-red-700 font-bold' : 'text-[#172B4D]'}>
                          {singleResult.features.has_suspicious_tld ? 'Yes' : 'No'}
                        </span>
                      </div>
                      <div className="bg-[#F4F8FF] p-2 rounded border border-[#DCE6F1]">
                        <span className="text-[#64748B] block">Keywords:</span>
                        <span className="text-[#163B70] font-bold">{singleResult.features.suspicious_keywords_count}</span>
                      </div>
                    </div>
                  </div>

                  {/* Explainability Shortcut */}
                  <button
                    onClick={() => navigate(`/explainability?scan_id=${singleResult.scan_id}&type=url`)}
                    className="py-2 px-4 bg-[#EFF6FF] hover:bg-[#DBEAFE] text-[#2563EB] text-xs font-mono font-medium rounded-lg border border-[#BFDBFE] flex items-center gap-2 transition-colors cursor-pointer"
                  >
                    <span>Inspect Local Feature Attributions</span>
                    <ArrowRight className="w-3.5 h-3.5" />
                  </button>
                </div>
              </div>
            </div>
          )}

          {/* Batch Scan Results */}
          {batchResult && mode === 'batch' && (
            <div className="bg-white border border-[#DCE6F1] rounded-2xl p-6 shadow-sm space-y-4">
              <div className="flex items-center justify-between border-b border-[#DCE6F1] pb-3">
                <h3 className="text-sm font-semibold font-mono tracking-wider text-[#163B70] uppercase">
                  Batch Scan Summary ({batchResult.total_scanned} URLs)
                </h3>
                <span className="text-xs font-mono text-[#64748B]">
                  Avg Risk: <strong className="text-[#163B70]">{batchResult.average_risk_score}/100</strong>
                </span>
              </div>

              {/* Metric counters */}
              <div className="grid grid-cols-4 gap-3 text-center font-mono">
                <div className="bg-[#F4F8FF] p-3 rounded-lg border border-[#DCE6F1]">
                  <span className="text-xs text-[#64748B]">Total</span>
                  <div className="text-xl font-bold text-[#163B70] mt-0.5">{batchResult.total_scanned}</div>
                </div>
                <div className="bg-red-50 p-3 rounded-lg border border-red-200">
                  <span className="text-xs text-red-700">Malicious</span>
                  <div className="text-xl font-bold text-red-700 mt-0.5">{batchResult.malicious_count}</div>
                </div>
                <div className="bg-amber-50 p-3 rounded-lg border border-amber-200">
                  <span className="text-xs text-amber-800">Suspicious</span>
                  <div className="text-xl font-bold text-amber-800 mt-0.5">{batchResult.suspicious_count}</div>
                </div>
                <div className="bg-emerald-50 p-3 rounded-lg border border-emerald-200">
                  <span className="text-xs text-emerald-700">Safe</span>
                  <div className="text-xl font-bold text-emerald-700 mt-0.5">{batchResult.safe_count}</div>
                </div>
              </div>

              {/* Batch Table */}
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs font-mono">
                  <thead className="bg-[#F4F8FF] text-[#163B70] border-b border-[#DCE6F1]">
                    <tr>
                      <th className="py-2.5 px-3">URL</th>
                      <th className="py-2.5 px-3">Classification</th>
                      <th className="py-2.5 px-3">Risk Score</th>
                      <th className="py-2.5 px-3">Confidence</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#DCE6F1]">
                    {batchResult.results.map((r, i) => (
                      <tr key={i} className="hover:bg-[#F4F8FF]">
                        <td className="py-2 px-3 text-[#172B4D] truncate max-w-[280px]" title={r.url}>
                          {r.url}
                        </td>
                        <td className="py-2 px-3">
                          <span
                            className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase ${
                              r.predicted_class === 'malicious'
                                ? 'bg-red-50 text-red-700 border border-red-200'
                                : r.predicted_class === 'suspicious'
                                ? 'bg-amber-50 text-amber-800 border border-amber-200'
                                : 'bg-emerald-50 text-emerald-700 border border-emerald-200'
                            }`}
                          >
                            {r.predicted_class}
                          </span>
                        </td>
                        <td className="py-2 px-3 font-bold text-[#163B70]">{r.risk_score}/100</td>
                        <td className="py-2 px-3 text-[#2563EB] font-semibold">{(r.confidence * 100).toFixed(1)}%</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* History Section */}
          <div className="bg-white border border-[#DCE6F1] rounded-2xl p-6 shadow-sm">
            <div className="flex items-center justify-between mb-4">
              <h3 className="text-sm font-semibold font-mono tracking-wider text-[#163B70] uppercase flex items-center gap-2">
                <Clock className="w-4 h-4 text-[#2563EB]" /> Recent URL Scan History
              </h3>
              <button
                onClick={fetchHistory}
                disabled={historyLoading}
                className="text-xs font-mono text-[#64748B] hover:text-[#163B70] flex items-center gap-1 cursor-pointer font-semibold"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${historyLoading ? 'animate-spin' : ''}`} /> Refresh
              </button>
            </div>

            {history.length > 0 ? (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs font-mono">
                  <thead className="bg-[#F4F8FF] text-[#163B70] border-b border-[#DCE6F1]">
                    <tr>
                      <th className="py-2.5 px-3">Timestamp</th>
                      <th className="py-2.5 px-3">URL</th>
                      <th className="py-2.5 px-3">Domain</th>
                      <th className="py-2.5 px-3">Classification</th>
                      <th className="py-2.5 px-3">Risk Score</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#DCE6F1]">
                    {history.map((item) => (
                      <tr key={item.scan_id} className="hover:bg-[#F4F8FF] transition-colors">
                        <td className="py-2.5 px-3 text-[#64748B]">
                          {new Date(item.scan_timestamp).toLocaleString()}
                        </td>
                        <td className="py-2.5 px-3 text-[#163B70] font-semibold truncate max-w-[260px]" title={item.url}>
                          {item.url}
                        </td>
                        <td className="py-2.5 px-3 text-[#172B4D]">{item.domain}</td>
                        <td className="py-2.5 px-3">
                          <span
                            className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase ${
                              item.predicted_class === 'malicious'
                                ? 'bg-red-50 text-red-700 border border-red-200'
                                : item.predicted_class === 'suspicious'
                                ? 'bg-amber-50 text-amber-800 border border-amber-200'
                                : 'bg-emerald-50 text-emerald-700 border border-emerald-200'
                            }`}
                          >
                            {item.predicted_class}
                          </span>
                        </td>
                        <td className="py-2.5 px-3 font-bold text-[#163B70]">{item.risk_score}/100</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <p className="text-xs text-[#64748B] font-mono text-center py-4">No URL scan history recorded yet.</p>
            )}
          </div>
        </main>
      </div>
    </div>
  );
};
