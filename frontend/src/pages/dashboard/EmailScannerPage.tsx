import React, { useState, useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Mail,
  Upload,
  AlertTriangle,
  CheckCircle,
  ShieldAlert,
  Link as LinkIcon,
  Paperclip,
  FileText,
  Clock,
  Sparkles,
  ArrowRight,
  RefreshCw,
} from 'lucide-react';
import { TopNav } from '../../components/layout/TopNav';
import { Sidebar } from '../../components/layout/Sidebar';
import { RiskGauge } from '../../components/detection/RiskGauge';
import { Badge } from '../../components/ui/Badge';
import { Button } from '../../components/ui/Button';
import { detectionApi } from '../../api/detection';
import { EmailScanResponse, EmailHistoryItem } from '../../types/detection';

export const EmailScannerPage: React.FC = () => {
  const navigate = useNavigate();
  const [activeTab, setActiveTab] = useState<'form' | 'upload'>('form');

  // Form State
  const [sender, setSender] = useState('');
  const [recipient, setRecipient] = useState('');
  const [replyTo, setReplyTo] = useState('');
  const [subject, setSubject] = useState('');
  const [body, setBody] = useState('');
  const [rawFile, setRawFile] = useState<File | null>(null);

  // Loading & Result States
  const [isScanning, setIsScanning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<EmailScanResponse | null>(null);
  const [history, setHistory] = useState<EmailHistoryItem[]>([]);
  const [historyLoading, setHistoryLoading] = useState(false);

  const fetchHistory = async () => {
    try {
      setHistoryLoading(true);
      const items = await detectionApi.getEmailHistory(10);
      setHistory(items);
    } catch (err) {
      console.error('Failed to load email scan history', err);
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
      if (activeTab === 'form') {
        if (!body.trim() && !subject.trim()) {
          setError('Please provide at least a subject or email body to analyze.');
          setIsScanning(false);
          return;
        }
        const res = await detectionApi.scanEmail({
          sender: sender || undefined,
          recipient: recipient || undefined,
          reply_to: replyTo || undefined,
          subject: subject || undefined,
          body: body || undefined,
        });
        setResult(res);
      } else {
        if (!rawFile) {
          setError('Please choose an .eml email file to upload.');
          setIsScanning(false);
          return;
        }
        const res = await detectionApi.uploadEmailFile(rawFile);
        setResult(res);
      }
      fetchHistory();
    } catch (err: any) {
      setError(err?.response?.data?.detail || 'Failed to scan email. Please try again.');
    } finally {
      setIsScanning(false);
    }
  };

  const handlePresetPhish = () => {
    setActiveTab('form');
    setSender('support@paypa1-update.com');
    setReplyTo('attacker@evil-domain.xyz');
    setSubject('URGENT: Your PayPal Account Has Been Suspended');
    setBody(
      'Dear Customer,\n\nWe detected unauthorized login attempts from IP 185.220.101.5.\nTo prevent permanent account termination, please verify your credentials and billing information immediately at http://paypa1-verify-account.com/login within 24 hours.\n\nThank you,\nPayPal Support Team'
    );
  };

  const handlePresetLegit = () => {
    setActiveTab('form');
    setSender('alice@company.com');
    setReplyTo('alice@company.com');
    setSubject('Sprint Sync & Architecture Meeting Notes');
    setBody(
      'Hi Team,\n\nHere are the notes from our sprint architecture discussion today. We finalized the database migration plans and scheduled code reviews for Wednesday.\n\nLet me know if you have any questions.\n\nBest regards,\nAlice'
    );
  };

  return (
    <div className="flex min-h-screen bg-[#F4F8FF] text-[#172B4D]">
      <Sidebar />
      <div className="flex-1 flex flex-col min-w-0">
        <TopNav title="Email Phishing Scanner" subtitle="Gateway Inbound Threat Filtering" />
        <main className="flex-1 p-6 md:p-8 space-y-6 overflow-y-auto">
          {/* Header */}
          <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-[#DCE6F1] pb-6">
            <div>
              <div className="flex items-center gap-3">
                <div className="p-2.5 rounded-xl bg-[#EFF6FF] border border-[#BFDBFE] text-[#2563EB]">
                  <Mail className="w-6 h-6" />
                </div>
                <div>
                  <h1 className="text-2xl font-bold font-mono tracking-tight text-[#163B70]">
                    Email Phishing Scanner
                  </h1>
                  <p className="text-sm text-[#64748B]">
                    Dual ML text classification with header spoofing & heuristic inspection
                  </p>
                </div>
              </div>
            </div>

            {/* Quick Presets */}
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={handlePresetPhish}
                className="px-3 py-1.5 rounded-lg text-xs font-mono bg-red-50 border border-red-200 text-red-700 hover:bg-red-100 transition-colors cursor-pointer font-semibold"
              >
                Load Phishing Sample
              </button>
              <button
                type="button"
                onClick={handlePresetLegit}
                className="px-3 py-1.5 rounded-lg text-xs font-mono bg-emerald-50 border border-emerald-200 text-emerald-700 hover:bg-emerald-100 transition-colors cursor-pointer font-semibold"
              >
                Load Benign Sample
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

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
            {/* Left Column: Input Form / Upload */}
            <div className="lg:col-span-7 space-y-4">
              <div className="bg-white border border-[#DCE6F1] rounded-2xl p-6 shadow-sm">
                {/* Tabs */}
                <div className="flex border-b border-[#DCE6F1] mb-5">
                  <button
                    type="button"
                    onClick={() => setActiveTab('form')}
                    className={`pb-3 px-4 text-sm font-mono font-medium transition-colors border-b-2 -mb-[2px] cursor-pointer ${
                      activeTab === 'form'
                        ? 'border-[#2563EB] text-[#2563EB] font-bold'
                        : 'border-transparent text-[#64748B] hover:text-[#163B70]'
                    }`}
                  >
                    Structured Fields
                  </button>
                  <button
                    type="button"
                    onClick={() => setActiveTab('upload')}
                    className={`pb-3 px-4 text-sm font-mono font-medium transition-colors border-b-2 -mb-[2px] cursor-pointer ${
                      activeTab === 'upload'
                        ? 'border-[#2563EB] text-[#2563EB] font-bold'
                        : 'border-transparent text-[#64748B] hover:text-[#163B70]'
                    }`}
                  >
                    Upload .EML File
                  </button>
                </div>

                <form onSubmit={handleScan} className="space-y-4">
                  {activeTab === 'form' ? (
                    <>
                      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                        <div>
                          <label className="block text-xs font-mono text-[#163B70] font-semibold mb-1">
                            Sender Address (From)
                          </label>
                          <input
                            type="text"
                            value={sender}
                            onChange={(e) => setSender(e.target.value)}
                            placeholder="e.g. support@service.com"
                            className="w-full px-3 py-2 bg-white border border-[#DCE6F1] rounded-lg text-sm text-[#172B4D] placeholder-slate-400 focus:outline-none focus:border-[#2563EB] focus:ring-1 focus:ring-[#2563EB] font-mono"
                          />
                        </div>
                        <div>
                          <label className="block text-xs font-mono text-[#163B70] font-semibold mb-1">
                            Reply-To Address
                          </label>
                          <input
                            type="text"
                            value={replyTo}
                            onChange={(e) => setReplyTo(e.target.value)}
                            placeholder="e.g. return@service.com"
                            className="w-full px-3 py-2 bg-white border border-[#DCE6F1] rounded-lg text-sm text-[#172B4D] placeholder-slate-400 focus:outline-none focus:border-[#2563EB] focus:ring-1 focus:ring-[#2563EB] font-mono"
                          />
                        </div>
                      </div>

                      <div>
                        <label className="block text-xs font-mono text-[#163B70] font-semibold mb-1">
                          Subject Line
                        </label>
                        <input
                          type="text"
                          value={subject}
                          onChange={(e) => setSubject(e.target.value)}
                          placeholder="e.g. Immediate Account Action Required"
                          className="w-full px-3 py-2 bg-white border border-[#DCE6F1] rounded-lg text-sm text-[#172B4D] placeholder-slate-400 focus:outline-none focus:border-[#2563EB] focus:ring-1 focus:ring-[#2563EB] font-mono"
                        />
                      </div>

                      <div>
                        <label className="block text-xs font-mono text-[#163B70] font-semibold mb-1">
                          Email Body (Plain Text or HTML)
                        </label>
                        <textarea
                          rows={8}
                          value={body}
                          onChange={(e) => setBody(e.target.value)}
                          placeholder="Paste the email message body or raw text here..."
                          className="w-full px-3 py-2 bg-white border border-[#DCE6F1] rounded-lg text-sm text-[#172B4D] placeholder-slate-400 focus:outline-none focus:border-[#2563EB] focus:ring-1 focus:ring-[#2563EB] font-mono"
                        />
                      </div>
                    </>
                  ) : (
                    <div className="border-2 border-dashed border-[#DCE6F1] rounded-xl p-8 text-center bg-[#F4F8FF] hover:border-[#2563EB] transition-colors">
                      <input
                        type="file"
                        id="eml-file"
                        accept=".eml,.msg,message/rfc822"
                        className="hidden"
                        onChange={(e) => {
                          if (e.target.files && e.target.files[0]) {
                            setRawFile(e.target.files[0]);
                          }
                        }}
                      />
                      <label htmlFor="eml-file" className="cursor-pointer flex flex-col items-center">
                        <Upload className="w-10 h-10 text-[#2563EB] mb-3 animate-bounce" />
                        <span className="text-sm font-medium text-[#163B70]">
                          {rawFile ? rawFile.name : 'Click to select or drag .EML file here'}
                        </span>
                        <span className="text-xs text-[#64748B] mt-1">
                          RFC 822 format (.eml, .txt) up to 25 MB
                        </span>
                      </label>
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
                        Analyzing Email Content & Threats...
                      </>
                    ) : (
                      <>
                        <Sparkles className="w-4 h-4" />
                        Execute Threat Analysis
                      </>
                    )}
                  </Button>
                </form>
              </div>
            </div>

            {/* Right Column: Scan Result Card */}
            <div className="lg:col-span-5">
              {result ? (
                <div className="bg-white border border-[#DCE6F1] rounded-2xl p-6 shadow-sm space-y-5 animate-in fade-in duration-300">
                  <div className="flex items-center justify-between pb-3 border-b border-[#DCE6F1]">
                    <span className="text-xs font-mono uppercase text-[#64748B]">Analysis Result</span>
                    <span className="text-xs font-mono text-[#2563EB] font-bold">v{result.model_version}</span>
                  </div>

                  {/* Risk Gauge & Status */}
                  <div className="flex items-center justify-around py-2">
                    <RiskGauge score={result.overall_risk_score} size={130} />
                    <div className="space-y-1.5 font-mono text-xs">
                      <div>
                        <span className="text-[#64748B]">Class: </span>
                        <span className="font-bold text-[#163B70] uppercase">{result.predicted_class}</span>
                      </div>
                      <div>
                        <span className="text-[#64748B]">Confidence: </span>
                        <span className="text-[#2563EB] font-bold">{(result.ml_confidence * 100).toFixed(1)}%</span>
                      </div>
                      <div>
                        <span className="text-[#64748B]">ML Prob: </span>
                        <span className="text-[#172B4D]">{(result.calibrated_probability * 100).toFixed(1)}%</span>
                      </div>
                      <div>
                        <span className="text-[#64748B]">Heuristics: </span>
                        <span className="text-[#172B4D]">{result.heuristic_score.toFixed(0)}/100</span>
                      </div>
                    </div>
                  </div>

                  {/* Sender Analysis */}
                  <div className="bg-[#F4F8FF] p-3 rounded-xl border border-[#DCE6F1] font-mono text-xs space-y-1">
                    <div className="flex items-center justify-between">
                      <span className="text-[#64748B]">Sender Domain:</span>
                      <span className="text-[#163B70] font-semibold">{result.sender_analysis.sender_domain}</span>
                    </div>
                    {result.sender_analysis.reply_to_domain && (
                      <div className="flex items-center justify-between">
                        <span className="text-[#64748B]">Reply-To Domain:</span>
                        <span className="text-[#163B70] font-semibold">{result.sender_analysis.reply_to_domain}</span>
                      </div>
                    )}
                    <div className="flex items-center justify-between">
                      <span className="text-[#64748B]">Domain Mismatch:</span>
                      <span className={result.sender_analysis.domain_mismatch ? 'text-red-700 font-bold' : 'text-emerald-700 font-semibold'}>
                        {result.sender_analysis.domain_mismatch ? 'DETECTED (Spoofing Alert)' : 'None'}
                      </span>
                    </div>
                  </div>

                  {/* Detection Reasons */}
                  <div>
                    <span className="text-xs font-mono uppercase text-[#64748B] block mb-2">
                      Detection Evidence
                    </span>
                    <ul className="space-y-1.5">
                      {result.detection_reasons.map((r, i) => (
                        <li key={i} className="text-xs text-[#172B4D] flex items-start gap-2 bg-[#F4F8FF] p-2 rounded-lg border border-[#DCE6F1]">
                          <ShieldAlert className="w-3.5 h-3.5 text-amber-600 shrink-0 mt-0.5" />
                          <span>{r}</span>
                        </li>
                      ))}
                    </ul>
                  </div>

                  {/* Suspicious Keywords */}
                  {result.suspicious_keywords.length > 0 && (
                    <div>
                      <span className="text-xs font-mono uppercase text-[#64748B] block mb-1.5">
                        Matched Suspicious Keywords
                      </span>
                      <div className="flex flex-wrap gap-1.5">
                        {result.suspicious_keywords.map((kw, idx) => (
                          <span
                            key={idx}
                            className="text-[11px] font-mono px-2 py-0.5 rounded bg-red-50 text-red-700 border border-red-200 font-semibold"
                          >
                            {kw}
                          </span>
                        ))}
                      </div>
                    </div>
                  )}

                  {/* Extracted URLs */}
                  {result.extracted_urls.length > 0 && (
                    <div>
                      <span className="text-xs font-mono uppercase text-[#64748B] block mb-1.5 flex items-center gap-1.5">
                        <LinkIcon className="w-3 h-3 text-[#2563EB]" /> Extracted URLs ({result.extracted_urls.length})
                      </span>
                      <div className="space-y-1 max-h-24 overflow-y-auto pr-1">
                        {result.extracted_urls.map((u, i) => (
                          <div
                            key={i}
                            className="text-xs font-mono text-[#2563EB] truncate bg-[#F4F8FF] px-2 py-1 rounded border border-[#DCE6F1]"
                            title={u}
                          >
                            {u}
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  {/* Explainable AI Shortcut */}
                  <button
                    onClick={() => navigate(`/explainability?scan_id=${result.scan_id}&type=email`)}
                    className="w-full py-2 bg-[#EFF6FF] hover:bg-[#DBEAFE] text-[#2563EB] text-xs font-mono font-medium rounded-lg border border-[#BFDBFE] flex items-center justify-center gap-2 transition-colors cursor-pointer"
                  >
                    <span>View Explainable AI (SHAP) Chart</span>
                    <ArrowRight className="w-3.5 h-3.5" />
                  </button>
                </div>
              ) : (
                <div className="h-full min-h-[360px] bg-white border border-dashed border-[#DCE6F1] rounded-2xl flex flex-col items-center justify-center text-center p-6 text-[#64748B]">
                  <Mail className="w-12 h-12 text-[#94A3B8] mb-3" />
                  <p className="font-mono text-sm text-[#163B70] font-semibold">Awaiting Email Submission</p>
                  <p className="text-xs text-[#64748B] mt-1 max-w-xs">
                    Fill the form or upload an .EML file to trigger machine learning classification.
                  </p>
                </div>
              )}
            </div>
          </div>

          {/* Bottom Section: Scan History */}
          <div className="bg-white border border-[#DCE6F1] rounded-2xl p-6 shadow-sm">
            <div className="flex items-center justify-between mb-4">
              <h3 className="text-sm font-semibold font-mono tracking-wider text-[#163B70] uppercase flex items-center gap-2">
                <Clock className="w-4 h-4 text-[#2563EB]" /> Recent Email Scan History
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
                      <th className="py-2.5 px-3">Sender</th>
                      <th className="py-2.5 px-3">Subject</th>
                      <th className="py-2.5 px-3">Classification</th>
                      <th className="py-2.5 px-3">Risk Score</th>
                      <th className="py-2.5 px-3">URLs</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#DCE6F1]">
                    {history.map((item) => (
                      <tr key={item.scan_id} className="hover:bg-[#F4F8FF] transition-colors">
                        <td className="py-2.5 px-3 text-[#64748B]">
                          {new Date(item.scan_timestamp).toLocaleString()}
                        </td>
                        <td className="py-2.5 px-3 text-[#163B70] font-semibold truncate max-w-[160px]" title={item.sender}>
                          {item.sender}
                        </td>
                        <td className="py-2.5 px-3 text-[#172B4D] truncate max-w-[200px]" title={item.subject}>
                          {item.subject}
                        </td>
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
                        <td className="py-2.5 px-3 font-bold text-[#163B70]">{item.overall_risk_score}/100</td>
                        <td className="py-2.5 px-3 text-[#64748B]">{item.urls_count}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <p className="text-xs text-[#64748B] font-mono text-center py-4">No scan history recorded yet.</p>
            )}
          </div>
        </main>
      </div>
    </div>
  );
};
