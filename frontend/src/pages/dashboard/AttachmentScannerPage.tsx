import React, { useState, useEffect } from 'react';
import {
  Paperclip,
  Upload,
  FileText,
  ShieldAlert,
  CheckCircle,
  AlertTriangle,
  Copy,
  Clock,
  RefreshCw,
  Sparkles,
  FileCheck,
  FileWarning,
} from 'lucide-react';
import { TopNav } from '../../components/layout/TopNav';
import { Sidebar } from '../../components/layout/Sidebar';
import { RiskGauge } from '../../components/detection/RiskGauge';
import { Button } from '../../components/ui/Button';
import { detectionApi } from '../../api/detection';
import {
  AttachmentScanResponse,
  AttachmentHistoryItem,
} from '../../types/detection';

export const AttachmentScannerPage: React.FC = () => {
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [isScanning, setIsScanning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<AttachmentScanResponse | null>(null);
  const [copiedHash, setCopiedHash] = useState(false);
  const [history, setHistory] = useState<AttachmentHistoryItem[]>([]);
  const [historyLoading, setHistoryLoading] = useState(false);

  const fetchHistory = async () => {
    try {
      setHistoryLoading(true);
      const items = await detectionApi.getAttachmentHistory(10);
      setHistory(items);
    } catch (err) {
      console.error('Failed to load attachment history', err);
    } finally {
      setHistoryLoading(false);
    }
  };

  useEffect(() => {
    fetchHistory();
  }, []);

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    if (e.target.files && e.target.files[0]) {
      setSelectedFile(e.target.files[0]);
      setError(null);
      setResult(null);
    }
  };

  const handleScan = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedFile) {
      setError('Please select a file to inspect.');
      return;
    }

    setError(null);
    setIsScanning(true);

    try {
      const res = await detectionApi.scanAttachment(selectedFile);
      setResult(res);
      fetchHistory();
    } catch (err: any) {
      setError(err?.response?.data?.detail || 'Failed to scan attachment. Please verify file integrity.');
    } finally {
      setIsScanning(false);
    }
  };

  const handleCopyHash = () => {
    if (result?.sha256_hash) {
      navigator.clipboard.writeText(result.sha256_hash);
      setCopiedHash(true);
      setTimeout(() => setCopiedHash(false), 2000);
    }
  };

  return (
    <div className="flex min-h-screen bg-[#F4F8FF] text-[#172B4D]">
      <Sidebar />
      <div className="flex-1 flex flex-col min-w-0">
        <TopNav title="Attachment Security Scanner" subtitle="Safe Static Payload & Signature Analysis" />
        <main className="flex-1 p-6 md:p-8 space-y-6 overflow-y-auto">
          {/* Header */}
          <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-[#DCE6F1] pb-6">
            <div className="flex items-center gap-3">
              <div className="p-2.5 rounded-xl bg-[#EFF6FF] border border-[#BFDBFE] text-[#2563EB]">
                <Paperclip className="w-6 h-6" />
              </div>
              <div>
                <h1 className="text-2xl font-bold font-mono tracking-tight text-[#163B70]">
                  Malicious Attachment Security Scanner
                </h1>
                <p className="text-sm text-[#64748B]">
                  Safe static inspection of PDFs, Office macros, archives, double extensions, and file signatures
                </p>
              </div>
            </div>
            <div className="flex items-center gap-2">
              <span className="text-xs font-mono px-3 py-1.5 rounded-lg bg-[#EFF6FF] border border-[#BFDBFE] text-[#64748B]">
                Max Upload Limit: <strong className="text-[#2563EB]">25 MB</strong>
              </span>
            </div>
          </div>

          {/* Error Banner */}
          {error && (
            <div className="p-4 rounded-xl bg-red-50 border border-red-200 text-red-700 text-sm flex items-center gap-3">
              <AlertTriangle className="w-5 h-5 shrink-0 text-red-600" />
              <span>{error}</span>
            </div>
          )}

          {/* Upload and Result Grid */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
            {/* Left: Upload Zone */}
            <div className="lg:col-span-6 space-y-4">
              <div className="bg-white border border-[#DCE6F1] rounded-2xl p-6 shadow-sm">
                <h3 className="text-sm font-semibold font-mono tracking-wider text-[#163B70] uppercase mb-4 flex items-center gap-2">
                  <Upload className="w-4 h-4 text-[#2563EB]" /> Static File Upload
                </h3>

                <form onSubmit={handleScan} className="space-y-4">
                  <div className="border-2 border-dashed border-[#DCE6F1] rounded-xl p-8 text-center bg-[#F4F8FF] hover:border-[#2563EB] transition-colors">
                    <input
                      type="file"
                      id="attachment-file"
                      className="hidden"
                      onChange={handleFileChange}
                    />
                    <label htmlFor="attachment-file" className="cursor-pointer flex flex-col items-center">
                      <Upload className="w-12 h-12 text-[#2563EB] mb-3 animate-pulse" />
                      <span className="text-sm font-medium text-[#163B70]">
                        {selectedFile ? selectedFile.name : 'Choose File or Drag & Drop'}
                      </span>
                      <span className="text-xs text-[#64748B] mt-1 max-w-xs">
                        Supports PDF, DOCX, XLSX, DOC, XLS, ZIP, TXT, and common image formats
                      </span>
                      {selectedFile && (
                        <span className="text-xs font-mono text-[#2563EB] mt-2 px-2 py-0.5 rounded bg-[#EFF6FF] border border-[#BFDBFE] font-bold">
                          {(selectedFile.size / 1024).toFixed(1)} KB
                        </span>
                      )}
                    </label>
                  </div>

                  <div className="p-3 bg-[#F4F8FF] rounded-lg border border-[#DCE6F1] text-xs font-mono text-[#64748B] space-y-1">
                    <p className="flex items-center gap-1.5 text-[#163B70] font-semibold">
                      <CheckCircle className="w-3.5 h-3.5 text-emerald-600" /> Safe Sandbox Guarantee:
                    </p>
                    <p>• Files are analyzed using static stream parsing only.</p>
                    <p>• Binaries are never executed. Macros are never run.</p>
                    <p>• Uploaded byte buffers are sanitized and cleaned immediately.</p>
                  </div>

                  <Button
                    type="submit"
                    disabled={isScanning || !selectedFile}
                    className="w-full py-3 bg-[#2563EB] hover:bg-[#1D4ED8] text-white font-bold font-mono tracking-wide rounded-xl shadow-sm flex items-center justify-center gap-2 cursor-pointer"
                  >
                    {isScanning ? (
                      <>
                        <RefreshCw className="w-4 h-4 animate-spin" />
                        Performing Static Analysis...
                      </>
                    ) : (
                      <>
                        <Sparkles className="w-4 h-4" />
                        Execute File Inspection
                      </>
                    )}
                  </Button>
                </form>
              </div>
            </div>

            {/* Right: Results Card */}
            <div className="lg:col-span-6">
              {result ? (
                <div className="bg-white border border-[#DCE6F1] rounded-2xl p-6 shadow-sm space-y-5 animate-in fade-in duration-300">
                  <div className="flex items-center justify-between pb-3 border-b border-[#DCE6F1]">
                    <span className="text-xs font-mono uppercase text-[#64748B]">Inspection Report</span>
                    <span className="text-xs font-mono text-[#2563EB] font-bold">{(result.file_size_bytes / 1024).toFixed(1)} KB</span>
                  </div>

                  {/* Gauge & Key Indicators */}
                  <div className="flex items-center justify-around py-1">
                    <RiskGauge score={result.risk_score} size={130} />
                    <div className="space-y-1.5 font-mono text-xs">
                      <div>
                        <span className="text-[#64748B]">Detected Type: </span>
                        <span className="font-bold text-[#163B70] uppercase">{result.detected_file_type}</span>
                      </div>
                      <div>
                        <span className="text-[#64748B]">Signature Match: </span>
                        <span className={result.signature_matched ? 'text-emerald-700 font-bold' : 'text-red-700 font-bold'}>
                          {result.signature_matched ? 'VALID' : 'MISMATCH'}
                        </span>
                      </div>
                      <div>
                        <span className="text-[#64748B]">Double Ext: </span>
                        <span className={result.double_extension_detected ? 'text-red-700 font-bold' : 'text-[#64748B]'}>
                          {result.double_extension_detected ? 'DETECTED' : 'None'}
                        </span>
                      </div>
                      <div>
                        <span className="text-[#64748B]">Macro Present: </span>
                        <span className={result.macro_detected ? 'text-red-700 font-bold' : 'text-[#64748B]'}>
                          {result.macro_detected ? 'YES (VBA)' : 'None'}
                        </span>
                      </div>
                      <div>
                        <span className="text-[#64748B]">PDF JS: </span>
                        <span className={result.pdf_javascript_detected ? 'text-red-700 font-bold' : 'text-[#64748B]'}>
                          {result.pdf_javascript_detected ? 'YES' : 'None'}
                        </span>
                      </div>
                    </div>
                  </div>

                  {/* SHA-256 Display */}
                  <div>
                    <div className="flex items-center justify-between text-xs font-mono text-[#64748B] mb-1">
                      <span>SHA-256 Hash</span>
                      <button
                        onClick={handleCopyHash}
                        className="text-[#2563EB] hover:underline flex items-center gap-1 text-[11px] font-semibold cursor-pointer"
                      >
                        <Copy className="w-3 h-3" /> {copiedHash ? 'Copied!' : 'Copy'}
                      </button>
                    </div>
                    <p className="text-[11px] font-mono text-[#163B70] font-semibold bg-[#F4F8FF] px-3 py-2 rounded-lg border border-[#DCE6F1] break-all select-all">
                      {result.sha256_hash}
                    </p>
                  </div>

                  {/* MIME Types comparison */}
                  <div className="grid grid-cols-2 gap-3 text-xs font-mono bg-[#F4F8FF] p-3 rounded-xl border border-[#DCE6F1]">
                    <div>
                      <span className="text-[#64748B] block text-[10px]">Claimed Extension:</span>
                      <span className="text-[#163B70] font-semibold">.{result.claimed_extension}</span>
                    </div>
                    <div>
                      <span className="text-[#64748B] block text-[10px]">Detected MIME:</span>
                      <span className="text-[#2563EB] font-semibold truncate block" title={result.detected_mime_type}>
                        {result.detected_mime_type}
                      </span>
                    </div>
                  </div>

                  {/* Detection Reasons */}
                  <div>
                    <span className="text-xs font-mono uppercase text-[#64748B] block mb-1.5">
                      Detection Findings & Safety Analysis
                    </span>
                    <ul className="space-y-1.5">
                      {result.detection_reasons.map((r, i) => (
                        <li
                          key={i}
                          className="text-xs font-mono text-[#172B4D] flex items-start gap-2 bg-[#F4F8FF] p-2.5 rounded-lg border border-[#DCE6F1]"
                        >
                          {r.includes('Note:') ? (
                            <FileCheck className="w-3.5 h-3.5 text-[#2563EB] shrink-0 mt-0.5" />
                          ) : (
                            <FileWarning className="w-3.5 h-3.5 text-amber-600 shrink-0 mt-0.5" />
                          )}
                          <span>{r}</span>
                        </li>
                      ))}
                    </ul>
                  </div>
                </div>
              ) : (
                <div className="h-full min-h-[380px] bg-white border border-dashed border-[#DCE6F1] rounded-2xl flex flex-col items-center justify-center text-center p-6 text-[#64748B]">
                  <Paperclip className="w-12 h-12 text-[#94A3B8] mb-3" />
                  <p className="font-mono text-sm text-[#163B70] font-semibold">Awaiting File Upload</p>
                  <p className="text-xs text-[#64748B] mt-1 max-w-xs">
                    Choose a document or archive on the left to extract magic byte signatures, macro streams, and threat scores.
                  </p>
                </div>
              )}
            </div>
          </div>

          {/* History Section */}
          <div className="bg-white border border-[#DCE6F1] rounded-2xl p-6 shadow-sm">
            <div className="flex items-center justify-between mb-4">
              <h3 className="text-sm font-semibold font-mono tracking-wider text-[#163B70] uppercase flex items-center gap-2">
                <Clock className="w-4 h-4 text-[#2563EB]" /> Recent Attachment Scan History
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
                      <th className="py-2.5 px-3">Filename</th>
                      <th className="py-2.5 px-3">File Type</th>
                      <th className="py-2.5 px-3">Classification</th>
                      <th className="py-2.5 px-3">Risk Score</th>
                      <th className="py-2.5 px-3">SHA-256 Hash</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#DCE6F1]">
                    {history.map((item) => (
                      <tr key={item.scan_id} className="hover:bg-[#F4F8FF] transition-colors">
                        <td className="py-2.5 px-3 text-[#64748B]">
                          {new Date(item.scan_timestamp).toLocaleString()}
                        </td>
                        <td className="py-2.5 px-3 text-[#163B70] font-semibold truncate max-w-[200px]" title={item.filename}>
                          {item.filename}
                        </td>
                        <td className="py-2.5 px-3 uppercase text-[#2563EB] font-semibold">{item.detected_file_type}</td>
                        <td className="py-2.5 px-3">
                          <span
                            className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase ${
                              item.classification === 'malicious'
                                ? 'bg-red-50 text-red-700 border border-red-200'
                                : item.classification === 'suspicious'
                                ? 'bg-amber-50 text-amber-800 border border-amber-200'
                                : 'bg-emerald-50 text-emerald-700 border border-emerald-200'
                            }`}
                          >
                            {item.classification}
                          </span>
                        </td>
                        <td className="py-2.5 px-3 font-bold text-[#163B70]">{item.risk_score}/100</td>
                        <td className="py-2.5 px-3 text-[#64748B] font-mono text-[10px] truncate max-w-[140px]" title={item.sha256_hash}>
                          {item.sha256_hash.substring(0, 16)}...
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <p className="text-xs text-[#64748B] font-mono text-center py-4">No attachment scans recorded yet.</p>
            )}
          </div>
        </main>
      </div>
    </div>
  );
};
