import React, { useState, useEffect, useCallback } from 'react';
import {
  Shield,
  Mail,
  Send,
  Upload,
  RefreshCw,
  CheckCircle,
  AlertTriangle,
  XCircle,
  ArrowRight,
  ExternalLink,
  Info,
  Clock,
  Layers,
  FileText,
  Paperclip,
  Globe,
  Sliders,
  Eye,
  X,
} from 'lucide-react';
import { ResponsiveContainer, BarChart, Bar, XAxis, YAxis, Tooltip } from 'recharts';
import { Sidebar } from '../../components/layout/Sidebar';
import { TopNav } from '../../components/layout/TopNav';
import { Card, CardContent, CardHeader, CardTitle } from '../../components/ui/Card';
import { Badge } from '../../components/ui/Badge';
import { RiskGauge } from '../../components/detection/RiskGauge';
import { gatewayApi } from '../../api/gateway';
import {
  GatewayDashboardStats,
  GatewayEmailSummary,
  GatewayEmailAnalysisResponse,
  IngestResponse,
} from '../../types/gateway';

export const EmailGatewayPage: React.FC = () => {
  const [isMobileMenuOpen, setIsMobileMenuOpen] = useState(false);
  const [activeTab, setActiveTab] = useState<'feed' | 'test' | 'about'>('feed');

  // Dashboard Stats
  const [stats, setStats] = useState<GatewayDashboardStats | null>(null);
  const [statsLoading, setStatsLoading] = useState(false);

  // Email Feed
  const [emails, setEmails] = useState<GatewayEmailSummary[]>([]);
  const [emailsLoading, setEmailsLoading] = useState(false);
  const [filterAction, setFilterAction] = useState<string>('all');
  const [filterClass, setFilterClass] = useState<string>('all');

  // Test Ingestion Form
  const [sender, setSender] = useState('security-alerts@paypal-service.com');
  const [recipient, setRecipient] = useState('employee@enterprise.corp');
  const [replyTo, setReplyTo] = useState('collector@evil-harvest.xyz');
  const [subject, setSubject] = useState('URGENT: Verify Your Enterprise Account Security Token');
  const [body, setBody] = useState(
    'Attention Employee,\n\nYour session token has expired. Failure to verify credentials within 24 hours will result in termination of network access.\n\nPlease immediately log in and authenticate your password: http://paypa1-token-verify.xyz/auth\n\nSecurity Operations Center'
  );
  const [sendToMailpit, setSendToMailpit] = useState(true);
  const [ingestLoading, setIngestLoading] = useState(false);
  const [ingestResult, setIngestResult] = useState<IngestResponse | null>(null);

  // EML File Upload
  const [emlFile, setEmlFile] = useState<File | null>(null);
  const [uploadLoading, setUploadLoading] = useState(false);
  const [syncingMailpit, setSyncingMailpit] = useState(false);
  const [syncNotice, setSyncNotice] = useState<string | null>(null);

  const handleSyncMailpit = async () => {
    try {
      setSyncingMailpit(true);
      setSyncNotice(null);
      const res = await gatewayApi.syncMailpitEmails();
      if (res.new_ingested > 0) {
        setSyncNotice(`Ingested ${res.new_ingested} new email(s) from Mailpit (${res.threats_detected} threats flagged).`);
      } else {
        setSyncNotice(`Mailpit scan complete: ${res.duplicates_skipped || 0} duplicate(s) prevented, 0 new.`);
      }
      await loadData();
    } catch (err: any) {
      console.error('Mailpit sync failed', err);
      setSyncNotice('Failed to scan Mailpit: ensure Mailpit is reachable.');
    } finally {
      setSyncingMailpit(false);
    }
  };

  // Analysis Modal
  const [selectedEmailId, setSelectedEmailId] = useState<string | null>(null);
  const [analysis, setAnalysis] = useState<GatewayEmailAnalysisResponse | null>(null);
  const [analysisLoading, setAnalysisLoading] = useState(false);

  // Load telemetry stats & recent emails
  const loadData = useCallback(async () => {
    setStatsLoading(true);
    setEmailsLoading(true);
    try {
      const [statsData, emailsData] = await Promise.all([
        gatewayApi.getDashboardStats(),
        gatewayApi.getEmails({
          limit: 30,
          action: filterAction !== 'all' ? filterAction : undefined,
          classification: filterClass !== 'all' ? filterClass : undefined,
        }),
      ]);
      setStats(statsData);
      setEmails(emailsData.emails);
    } catch (err) {
      console.error('Failed to load gateway data:', err);
    } finally {
      setStatsLoading(false);
      setEmailsLoading(false);
    }
  }, [filterAction, filterClass]);

  useEffect(() => {
    loadData();
  }, [loadData]);

  // Handle Test Email Send
  const handleTestSend = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!sender || !recipient || !subject || !body) return;
    setIngestLoading(true);
    setIngestResult(null);
    try {
      const res = await gatewayApi.testSend({
        sender,
        recipient,
        subject,
        body,
        reply_to: replyTo || undefined,
        send_to_mailpit: sendToMailpit,
      });
      setIngestResult(res);
      await loadData();
    } catch (err) {
      console.error('Test send failed:', err);
    } finally {
      setIngestLoading(false);
    }
  };

  // Handle EML file upload
  const handleFileUpload = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!emlFile) return;
    setUploadLoading(true);
    setIngestResult(null);
    try {
      const res = await gatewayApi.uploadEml(emlFile);
      setIngestResult(res);
      setEmlFile(null);
      await loadData();
    } catch (err) {
      console.error('EML upload failed:', err);
    } finally {
      setUploadLoading(false);
    }
  };

  // Open Analysis modal
  const openAnalysis = async (emailId: string) => {
    setSelectedEmailId(emailId);
    setAnalysisLoading(true);
    try {
      const data = await gatewayApi.getEmailAnalysis(emailId);
      setAnalysis(data);
    } catch (err) {
      console.error('Failed to fetch analysis:', err);
    } finally {
      setAnalysisLoading(false);
    }
  };

  const getActionBadge = (action: string) => {
    switch (action) {
      case 'allow':
        return <Badge variant="success">ALLOWED</Badge>;
      case 'quarantine':
        return <Badge variant="warning">QUARANTINED</Badge>;
      case 'block':
        return <Badge variant="danger">BLOCKED</Badge>;
      default:
        return <Badge variant="muted">{action.toUpperCase()}</Badge>;
    }
  };

  const getClassificationBadge = (cls: string) => {
    switch (cls) {
      case 'safe':
        return <Badge variant="success">SAFE</Badge>;
      case 'suspicious':
        return <Badge variant="warning">SUSPICIOUS</Badge>;
      case 'malicious':
        return <Badge variant="danger">MALICIOUS</Badge>;
      default:
        return <Badge variant="muted">{cls.toUpperCase()}</Badge>;
    }
  };

  const actionChartData = [
    { name: 'Allow', count: stats?.actions.allow || 0, fill: '#10b981' },
    { name: 'Quarantine', count: stats?.actions.quarantine || 0, fill: '#f59e0b' },
    { name: 'Block', count: stats?.actions.block || 0, fill: '#ef4444' },
  ];

  return (
    <div className="flex min-h-screen bg-[#F4F8FF] text-[#172B4D]">
      <Sidebar isMobileOpen={isMobileMenuOpen} onMobileClose={() => setIsMobileMenuOpen(false)} />
      <div className="flex-1 flex flex-col min-w-0">
        <TopNav
          title="Email Gateway & Threat Quarantine"
          subtitle="Real-Time Automated Filtering, Policy Decisions & Forensic Analysis"
          onMobileMenuToggle={() => setIsMobileMenuOpen(!isMobileMenuOpen)}
        />
        <main className="flex-1 p-6 md:p-8 space-y-6 overflow-y-auto">

          {/* Mailpit Info & Environment Notice */}
          <div className="flex flex-col md:flex-row items-start md:items-center justify-between gap-4 p-4 rounded-xl bg-white border border-[#DCE6F1] shadow-sm">
            <div className="flex items-start gap-3">
              <div className="p-2 rounded-lg bg-[#EFF6FF] border border-[#BFDBFE] text-[#2563EB] mt-0.5">
                <Mail className="w-5 h-5" />
              </div>
              <div>
                <div className="flex items-center gap-2">
                  <h2 className="text-sm font-mono font-bold text-[#163B70]">Mailpit Gateway Environment</h2>
                  <span className="text-[10px] font-mono font-bold px-2 py-0.5 rounded bg-emerald-50 text-emerald-700 border border-emerald-200">
                    SMTP SINK ACTIVE
                  </span>
                </div>
                <p className="text-xs text-[#64748B] font-mono mt-0.5">
                  Local SMTP Sink: <code className="text-[#2563EB] font-bold">localhost:1025</code> · Web Mailbox:{' '}
                  <a
                    href="http://localhost:8025"
                    target="_blank"
                    rel="noopener noreferrer"
                    className="text-[#2563EB] hover:underline inline-flex items-center gap-1 font-semibold"
                  >
                    http://localhost:8025 <ExternalLink className="w-3 h-3" />
                  </a>
                </p>
              </div>
            </div>
            <div className="flex items-center gap-2 self-end md:self-auto">
              <button
                onClick={handleSyncMailpit}
                disabled={syncingMailpit}
                className="px-3.5 py-1.5 rounded-lg bg-[#2563EB] hover:bg-[#1D4ED8] text-white font-bold text-xs font-mono flex items-center gap-1.5 transition-colors cursor-pointer disabled:opacity-50"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${syncingMailpit ? 'animate-spin' : ''}`} />
                {syncingMailpit ? 'Scanning...' : 'Scan Mailpit Emails'}
              </button>
              <button
                onClick={loadData}
                disabled={statsLoading}
                className="px-3.5 py-1.5 rounded-lg bg-[#EFF6FF] hover:bg-[#DBEAFE] border border-[#BFDBFE] text-[#2563EB] text-xs font-mono flex items-center gap-1.5 transition-colors cursor-pointer font-semibold"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${statsLoading ? 'animate-spin' : ''}`} /> Refresh
              </button>
            </div>
          </div>

          {syncNotice && (
            <div className="p-3 rounded-xl bg-[#EFF6FF] border border-[#BFDBFE] text-[#2563EB] font-mono text-xs flex items-center justify-between">
              <span>{syncNotice}</span>
              <button onClick={() => setSyncNotice(null)} className="text-[#64748B] hover:text-[#163B70] font-bold ml-2 cursor-pointer">✕</button>
            </div>
          )}

          {/* Metric Summary Cards */}
          <div className="grid grid-cols-2 md:grid-cols-4 lg:grid-cols-6 gap-3">
            <div className="bg-white border border-[#DCE6F1] rounded-xl p-4 shadow-sm">
              <span className="text-[11px] font-mono text-[#64748B] uppercase">Processed</span>
              <div className="text-2xl font-bold font-mono text-[#163B70] mt-1">
                {stats?.total_emails_processed ?? '—'}
              </div>
              <span className="text-[10px] font-mono text-[#64748B]">Total Intake</span>
            </div>

            <div className="bg-white border border-emerald-200 rounded-xl p-4 shadow-sm">
              <span className="text-[11px] font-mono text-emerald-700 font-semibold uppercase">Allowed</span>
              <div className="text-2xl font-bold font-mono text-emerald-700 mt-1">
                {stats?.actions.allow ?? '—'}
              </div>
              <span className="text-[10px] font-mono text-[#64748B]">Passed Policy</span>
            </div>

            <div className="bg-white border border-amber-200 rounded-xl p-4 shadow-sm">
              <span className="text-[11px] font-mono text-amber-800 font-semibold uppercase">Quarantined</span>
              <div className="text-2xl font-bold font-mono text-amber-800 mt-1">
                {stats?.actions.quarantine ?? '—'}
              </div>
              <span className="text-[10px] font-mono text-[#64748B]">Awaiting Review</span>
            </div>

            <div className="bg-white border border-red-200 rounded-xl p-4 shadow-sm">
              <span className="text-[11px] font-mono text-red-700 font-semibold uppercase">Blocked</span>
              <div className="text-2xl font-bold font-mono text-red-700 mt-1">
                {stats?.actions.block ?? '—'}
              </div>
              <span className="text-[10px] font-mono text-[#64748B]">Confirmed Malicious</span>
            </div>

            <div className="bg-white border border-[#DCE6F1] rounded-xl p-4 shadow-sm">
              <span className="text-[11px] font-mono text-[#64748B] uppercase">Avg Risk</span>
              <div className="text-2xl font-bold font-mono text-[#2563EB] mt-1">
                {stats?.avg_risk_score ?? '0.0'}
              </div>
              <span className="text-[10px] font-mono text-[#64748B]">Scale 0 - 100</span>
            </div>

            <div className="bg-white border border-[#DCE6F1] rounded-xl p-4 shadow-sm">
              <span className="text-[11px] font-mono text-[#64748B] uppercase">Latency</span>
              <div className="text-2xl font-bold font-mono text-[#172B4D] mt-1">
                {stats?.avg_processing_time_ms ? `${stats.avg_processing_time_ms} ms` : '—'}
              </div>
              <span className="text-[10px] font-mono text-[#64748B]">Avg Analysis</span>
            </div>
          </div>

          {/* Navigation Tabs */}
          <div className="flex border-b border-[#DCE6F1]">
            <button
              onClick={() => setActiveTab('feed')}
              className={`px-4 py-2 font-mono text-xs border-b-2 font-medium transition-colors cursor-pointer ${
                activeTab === 'feed'
                  ? 'border-[#2563EB] text-[#2563EB] font-bold'
                  : 'border-transparent text-[#64748B] hover:text-[#163B70]'
              }`}
            >
              Gateway Live Feed
            </button>
            <button
              onClick={() => setActiveTab('test')}
              className={`px-4 py-2 font-mono text-xs border-b-2 font-medium transition-colors cursor-pointer ${
                activeTab === 'test'
                  ? 'border-[#2563EB] text-[#2563EB] font-bold'
                  : 'border-transparent text-[#64748B] hover:text-[#163B70]'
              }`}
            >
              Test Ingestion &amp; EML Upload
            </button>
            <button
              onClick={() => setActiveTab('about')}
              className={`px-4 py-2 font-mono text-xs border-b-2 font-medium transition-colors cursor-pointer ${
                activeTab === 'about'
                  ? 'border-[#2563EB] text-[#2563EB] font-bold'
                  : 'border-transparent text-[#64748B] hover:text-[#163B70]'
              }`}
            >
              Gateway Architecture &amp; Policy
            </button>
          </div>

          {/* TAB 1: Live Feed */}
          {activeTab === 'feed' && (
            <div className="space-y-4">
              {/* Filter controls */}
              <div className="flex flex-wrap items-center justify-between gap-3 bg-white p-3 rounded-xl border border-[#DCE6F1] font-mono text-xs shadow-sm">
                <div className="flex items-center gap-3">
                  <span className="text-[#64748B] font-semibold">Filter Action:</span>
                  {['all', 'allow', 'quarantine', 'block'].map((act) => (
                    <button
                      key={act}
                      onClick={() => setFilterAction(act)}
                      className={`px-2.5 py-1 rounded capitalize transition-colors cursor-pointer ${
                        filterAction === act
                          ? 'bg-[#2563EB] text-white font-bold'
                          : 'text-[#64748B] hover:text-[#163B70]'
                      }`}
                    >
                      {act}
                    </button>
                  ))}
                </div>

                <div className="flex items-center gap-3">
                  <span className="text-[#64748B] font-semibold">Classification:</span>
                  {['all', 'safe', 'suspicious', 'malicious'].map((cls) => (
                    <button
                      key={cls}
                      onClick={() => setFilterClass(cls)}
                      className={`px-2.5 py-1 rounded capitalize transition-colors cursor-pointer ${
                        filterClass === cls
                          ? 'bg-[#2563EB] text-white font-bold'
                          : 'text-[#64748B] hover:text-[#163B70]'
                      }`}
                    >
                      {cls}
                    </button>
                  ))}
                </div>
              </div>

              {/* Emails Table */}
              <div className="bg-white border border-[#DCE6F1] rounded-2xl overflow-hidden shadow-sm">
                <div className="overflow-x-auto">
                  <table className="w-full text-left font-mono text-xs">
                    <thead className="bg-[#F4F8FF] text-[#163B70] uppercase tracking-wider border-b border-[#DCE6F1]">
                      <tr>
                        <th className="p-3.5">Subject &amp; Sender</th>
                        <th className="p-3.5">Recipient</th>
                        <th className="p-3.5">Risk Score</th>
                        <th className="p-3.5">Classification</th>
                        <th className="p-3.5">Gateway Action</th>
                        <th className="p-3.5">Indicators</th>
                        <th className="p-3.5 text-right">Actions</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#DCE6F1]">
                      {emailsLoading ? (
                        <tr>
                          <td colSpan={7} className="p-6 text-center text-[#64748B]">
                            Loading gateway stream...
                          </td>
                        </tr>
                      ) : emails.length === 0 ? (
                        <tr>
                          <td colSpan={7} className="p-8 text-center text-[#64748B]">
                            No emails found matching filters. Send a test email from the 'Test Ingestion' tab!
                          </td>
                        </tr>
                      ) : (
                        emails.map((e) => (
                          <tr key={e.id} className="hover:bg-[#F4F8FF] transition-colors">
                            <td className="p-3.5 max-w-xs">
                              <p className="font-semibold text-[#163B70] truncate" title={e.subject}>
                                {e.subject}
                              </p>
                              <p className="text-[11px] text-[#64748B] truncate mt-0.5">
                                {e.sender}
                              </p>
                            </td>
                            <td className="p-3.5 text-[#172B4D] truncate max-w-[180px]">
                              {e.recipient || '—'}
                            </td>
                            <td className="p-3.5 font-bold">
                              <span
                                className={`px-2 py-0.5 rounded font-bold ${
                                  e.risk_score < 35
                                    ? 'bg-emerald-50 text-emerald-700 border border-emerald-200'
                                    : e.risk_score < 70
                                    ? 'bg-amber-50 text-amber-800 border border-amber-200'
                                    : 'bg-red-50 text-red-700 border border-red-200'
                                }`}
                              >
                                {e.risk_score.toFixed(1)}
                              </span>
                            </td>
                            <td className="p-3.5">{getClassificationBadge(e.classification)}</td>
                            <td className="p-3.5">{getActionBadge(e.action)}</td>
                            <td className="p-3.5 space-x-1">
                              {e.domain_mismatch && (
                                <span className="px-1.5 py-0.5 rounded bg-amber-50 text-amber-800 border border-amber-200 text-[10px] font-semibold">
                                  Domain Mismatch
                                </span>
                              )}
                              {e.has_attachments && (
                                <span className="px-1.5 py-0.5 rounded bg-[#EFF6FF] text-[#2563EB] border border-[#BFDBFE] text-[10px] font-semibold">
                                  {e.attachment_count} File(s)
                                </span>
                              )}
                              {e.duplicate && (
                                <span className="px-1.5 py-0.5 rounded bg-purple-50 text-purple-700 border border-purple-200 text-[10px] font-semibold">
                                  Duplicate
                                </span>
                              )}
                            </td>
                            <td className="p-3.5 text-right">
                              <button
                                onClick={() => openAnalysis(e.id)}
                                className="px-3 py-1 rounded-lg bg-[#EFF6FF] hover:bg-[#DBEAFE] border border-[#BFDBFE] text-[#2563EB] font-semibold text-xs inline-flex items-center gap-1 transition-colors cursor-pointer"
                              >
                                <Eye className="w-3.5 h-3.5" /> Analyze
                              </button>
                            </td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          )}

          {/* TAB 2: Test Email & Ingestion */}
          {activeTab === 'test' && (
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
              {/* Form 1: Compose Test Email */}
              <Card>
                <CardHeader>
                  <CardTitle className="text-sm font-mono uppercase text-[#163B70] flex items-center gap-2">
                    <Send className="w-4 h-4 text-[#2563EB]" /> Compose &amp; Process Test Email
                  </CardTitle>
                </CardHeader>
                <CardContent>
                  <form onSubmit={handleTestSend} className="space-y-3 font-mono text-xs">
                    <div>
                      <label className="block text-[#163B70] font-semibold mb-1">Sender Address (From:)</label>
                      <input
                        type="email"
                        value={sender}
                        onChange={(e) => setSender(e.target.value)}
                        required
                        className="w-full px-3 py-2 rounded-xl bg-white border border-[#DCE6F1] text-[#172B4D] focus:outline-none focus:border-[#2563EB] focus:ring-1 focus:ring-[#2563EB]"
                      />
                    </div>
                    <div>
                      <label className="block text-[#163B70] font-semibold mb-1">Reply-To Address (Optional Mismatch):</label>
                      <input
                        type="email"
                        value={replyTo}
                        onChange={(e) => setReplyTo(e.target.value)}
                        placeholder="e.g. attacker@malicious-harvest.xyz"
                        className="w-full px-3 py-2 rounded-xl bg-white border border-[#DCE6F1] text-[#172B4D] focus:outline-none focus:border-[#2563EB] focus:ring-1 focus:ring-[#2563EB]"
                      />
                    </div>
                    <div>
                      <label className="block text-[#163B70] font-semibold mb-1">Recipient Address (To:)</label>
                      <input
                        type="email"
                        value={recipient}
                        onChange={(e) => setRecipient(e.target.value)}
                        required
                        className="w-full px-3 py-2 rounded-xl bg-white border border-[#DCE6F1] text-[#172B4D] focus:outline-none focus:border-[#2563EB] focus:ring-1 focus:ring-[#2563EB]"
                      />
                    </div>
                    <div>
                      <label className="block text-[#163B70] font-semibold mb-1">Subject Line:</label>
                      <input
                        type="text"
                        value={subject}
                        onChange={(e) => setSubject(e.target.value)}
                        required
                        className="w-full px-3 py-2 rounded-xl bg-white border border-[#DCE6F1] text-[#172B4D] focus:outline-none focus:border-[#2563EB] focus:ring-1 focus:ring-[#2563EB]"
                      />
                    </div>
                    <div>
                      <label className="block text-[#163B70] font-semibold mb-1">Email Body (Plain Text):</label>
                      <textarea
                        rows={6}
                        value={body}
                        onChange={(e) => setBody(e.target.value)}
                        required
                        className="w-full px-3 py-2 rounded-xl bg-white border border-[#DCE6F1] text-[#172B4D] focus:outline-none focus:border-[#2563EB] focus:ring-1 focus:ring-[#2563EB]"
                      />
                    </div>
                    <div className="flex items-center gap-2 pt-1">
                      <input
                        type="checkbox"
                        id="mailpit-sync"
                        checked={sendToMailpit}
                        onChange={(e) => setSendToMailpit(e.target.checked)}
                        className="rounded border-[#DCE6F1] accent-[#2563EB]"
                      />
                      <label htmlFor="mailpit-sync" className="text-[#172B4D]">
                        Relay to Mailpit SMTP (<code className="text-[#2563EB] font-bold">localhost:1025</code>) for web UI inspection
                      </label>
                    </div>
                    <button
                      type="submit"
                      disabled={ingestLoading}
                      className="w-full py-2.5 rounded-xl bg-[#2563EB] hover:bg-[#1D4ED8] text-white font-bold flex items-center justify-center gap-2 transition-colors cursor-pointer disabled:opacity-50"
                    >
                      {ingestLoading ? (
                        <>
                          <RefreshCw className="w-4 h-4 animate-spin" /> Ingesting &amp; Evaluating...
                        </>
                      ) : (
                        <>
                          <Send className="w-4 h-4" /> Send Through Gateway Pipeline
                        </>
                      )}
                    </button>
                  </form>
                </CardContent>
              </Card>

              {/* Form 2: Upload .EML File */}
              <div className="space-y-6">
                <Card>
                  <CardHeader>
                    <CardTitle className="text-sm font-mono uppercase text-[#163B70] flex items-center gap-2">
                      <Upload className="w-4 h-4 text-[#2563EB]" /> Upload Raw RFC 5322 (.eml) File
                    </CardTitle>
                  </CardHeader>
                  <CardContent>
                    <form onSubmit={handleFileUpload} className="space-y-4 font-mono text-xs">
                      <div className="border-2 border-dashed border-[#DCE6F1] hover:border-[#2563EB] bg-[#F4F8FF] rounded-xl p-6 text-center transition-colors">
                        <Upload className="w-8 h-8 text-[#2563EB] mx-auto mb-2" />
                        <p className="text-[#163B70] font-semibold">Select or Drop .eml Email File</p>
                        <p className="text-[11px] text-[#64748B] mt-1">
                          Max 10 MB RFC 5322 MIME email with headers and attachments
                        </p>
                        <input
                          type="file"
                          accept=".eml,message/rfc822"
                          onChange={(e) => setEmlFile(e.target.files?.[0] || null)}
                          className="mt-4 block w-full text-[#64748B] file:mr-4 file:py-2 file:px-4 file:rounded-lg file:border-0 file:text-xs file:font-mono file:bg-[#EFF6FF] file:text-[#2563EB] hover:file:bg-[#DBEAFE] cursor-pointer"
                        />
                      </div>
                      <button
                        type="submit"
                        disabled={uploadLoading || !emlFile}
                        className="w-full py-2.5 rounded-xl bg-[#2563EB] hover:bg-[#1D4ED8] text-white font-bold flex items-center justify-center gap-2 transition-colors cursor-pointer disabled:opacity-50"
                      >
                        {uploadLoading ? (
                          <>
                            <RefreshCw className="w-4 h-4 animate-spin" /> Ingesting .EML...
                          </>
                        ) : (
                          <>
                            <Upload className="w-4 h-4" /> Ingest &amp; Parse .EML
                          </>
                        )}
                      </button>
                    </form>
                  </CardContent>
                </Card>

                {/* Real-time Ingestion Result Card */}
                {ingestResult && (
                  <Card className="border-[#DCE6F1] bg-white shadow-sm">
                    <CardHeader>
                      <CardTitle className="text-sm font-mono uppercase text-[#163B70] flex items-center justify-between">
                        <span>Latest Gateway Intake Result</span>
                        <Badge variant={ingestResult.status === 'duplicate' ? 'warning' : 'success'}>
                          {ingestResult.status.toUpperCase()}
                        </Badge>
                      </CardTitle>
                    </CardHeader>
                    <CardContent className="space-y-3 font-mono text-xs">
                      {ingestResult.status === 'duplicate' ? (
                        <p className="text-amber-800">
                          Duplicate email detected with content hash {ingestResult.content_hash?.slice(0, 16)}...
                          Prevented redundant processing.
                        </p>
                      ) : (
                        <>
                          <div className="flex justify-between items-center border-b border-[#DCE6F1] pb-2">
                            <span className="text-[#64748B]">Decision Action:</span>
                            <span>{getActionBadge(ingestResult.action || 'allow')}</span>
                          </div>
                          <div className="flex justify-between items-center border-b border-[#DCE6F1] pb-2">
                            <span className="text-[#64748B]">Risk Score:</span>
                            <span className="text-[#163B70] font-bold text-sm">
                              {ingestResult.overall_risk_score?.toFixed(1)} / 100
                            </span>
                          </div>
                          <div className="flex justify-between items-center border-b border-[#DCE6F1] pb-2">
                            <span className="text-[#64748B]">Classification:</span>
                            <span>{getClassificationBadge(ingestResult.classification || 'safe')}</span>
                          </div>
                          <div className="flex justify-between items-center border-b border-[#DCE6F1] pb-2">
                            <span className="text-[#64748B]">Processing Latency:</span>
                            <span className="text-[#2563EB] font-bold">{ingestResult.processing_time_ms} ms</span>
                          </div>
                          <div>
                            <span className="text-[#64748B] block mb-1">Applied Policy Rule:</span>
                            <p className="p-2 rounded bg-[#F4F8FF] border border-[#DCE6F1] text-[#172B4D]">
                              {ingestResult.policy_rule}
                            </p>
                          </div>
                          {ingestResult.detection_reasons && ingestResult.detection_reasons.length > 0 && (
                            <div>
                              <span className="text-[#64748B] block mb-1">Detection Reasons:</span>
                              <ul className="list-disc list-inside space-y-0.5 text-amber-800">
                                {ingestResult.detection_reasons.map((r, i) => (
                                  <li key={i}>{r}</li>
                                ))}
                              </ul>
                            </div>
                          )}
                          {ingestResult.mailpit_note && (
                            <p className="text-[11px] text-[#64748B] pt-2 border-t border-[#DCE6F1] italic">
                              {ingestResult.mailpit_note}
                            </p>
                          )}
                        </>
                      )}
                    </CardContent>
                  </Card>
                )}
              </div>
            </div>
          )}

          {/* TAB 3: About Gateway Architecture */}
          {activeTab === 'about' && (
            <div className="space-y-6">
              <Card>
                <CardHeader>
                  <CardTitle className="text-sm font-mono uppercase text-[#163B70] flex items-center gap-2">
                    <Info className="w-4 h-4 text-[#2563EB]" /> Architecture: 12-Step Automated Threat Pipeline
                  </CardTitle>
                </CardHeader>
                <CardContent className="font-mono text-xs space-y-4 text-[#172B4D]">
                  <p>
                    PhishGuard Gateway sits between incoming SMTP streams and internal enterprise mailboxes. Every message undergoes an isolated, multi-layered threat evaluation:
                  </p>
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-3 pt-2">
                    <div className="p-3 rounded-xl bg-[#F4F8FF] border border-[#DCE6F1] space-y-1">
                      <span className="font-bold text-[#163B70]">1. Ingestion &amp; De-duplication</span>
                      <p className="text-[#64748B] text-[11px]">
                        Computes SHA-256 content hashes and enforces a 10 MB maximum payload cap.
                      </p>
                    </div>
                    <div className="p-3 rounded-xl bg-[#F4F8FF] border border-[#DCE6F1] space-y-1">
                      <span className="font-bold text-[#163B70]">2. RFC 5322 Safe Parsing</span>
                      <p className="text-[#64748B] text-[11px]">
                        Extracts headers, reply-to discrepancy, sanitized HTML preview, and attachment streams.
                      </p>
                    </div>
                    <div className="p-3 rounded-xl bg-[#F4F8FF] border border-[#BFDBFE] space-y-1">
                      <span className="font-bold text-[#2563EB]">3. Phase 2 Email Phishing ML</span>
                      <p className="text-[#64748B] text-[11px]">
                        TF-IDF &amp; engineered heuristic model predicts probability of social engineering.
                      </p>
                    </div>
                    <div className="p-3 rounded-xl bg-[#F4F8FF] border border-[#BFDBFE] space-y-1">
                      <span className="font-bold text-[#2563EB]">4. Phase 2 URL &amp; Domain ML</span>
                      <p className="text-[#64748B] text-[11px]">
                        Extracts 23 lexical features, entropy, and punycode without dereferencing links.
                      </p>
                    </div>
                    <div className="p-3 rounded-xl bg-[#F4F8FF] border border-[#BFDBFE] space-y-1">
                      <span className="font-bold text-[#2563EB]">5. Phase 2 Static Attachment Analysis</span>
                      <p className="text-[#64748B] text-[11px]">
                        Magic-byte signature verification, PDF JS detection, and zip bomb decompression limits.
                      </p>
                    </div>
                    <div className="p-3 rounded-xl bg-[#F4F8FF] border border-emerald-200 space-y-1">
                      <span className="font-bold text-emerald-700">6. Unified Risk Scoring</span>
                      <p className="text-[#64748B] text-[11px]">
                        Weighted synthesis (ML 35%, Sender 20%, URL 25%, Attachment 20%) with critical escalation.
                      </p>
                    </div>
                  </div>

                  <div className="p-4 rounded-xl bg-[#EFF6FF] border border-[#BFDBFE] text-[#163B70]">
                    <p className="font-bold mb-1">Mailpit Testing Environment Note:</p>
                    <p className="text-[11px] text-[#64748B]">
                      Mailpit is a developer SMTP sink used for capture and visual verification. It captures test messages locally on port 1025. It does not forward emails to real internet domains, ensuring 100% containment of simulated phishing lures during testing.
                    </p>
                  </div>
                </CardContent>
              </Card>
            </div>
          )}

          {/* Analysis Modal */}
          {selectedEmailId && (
            <div className="fixed inset-0 z-50 bg-slate-900/40 backdrop-blur-sm flex items-center justify-center p-4">
              <div className="bg-white border border-[#DCE6F1] rounded-2xl w-full max-w-4xl max-h-[90vh] flex flex-col shadow-2xl overflow-hidden font-mono text-[#172B4D]">
                <div className="flex items-center justify-between p-4 border-b border-[#DCE6F1] bg-[#F4F8FF]">
                  <div className="flex items-center gap-2">
                    <Shield className="w-5 h-5 text-[#2563EB]" />
                    <h3 className="font-mono font-bold text-[#163B70] text-sm">
                      Forensic Threat Intelligence Analysis
                    </h3>
                  </div>
                  <button
                    onClick={() => {
                      setSelectedEmailId(null);
                      setAnalysis(null);
                    }}
                    className="p-1 rounded-lg text-[#64748B] hover:text-[#163B70] hover:bg-[#E2E8F0] cursor-pointer"
                  >
                    <X className="w-5 h-5" />
                  </button>
                </div>

                <div className="p-6 overflow-y-auto space-y-6 font-mono text-xs">
                  {analysisLoading ? (
                    <div className="py-12 text-center text-[#64748B]">
                      <RefreshCw className="w-6 h-6 animate-spin mx-auto mb-2 text-[#2563EB]" />
                      Loading deep forensic report...
                    </div>
                  ) : analysis ? (
                    <>
                      {/* Overall Risk Banner */}
                      <div className="grid grid-cols-1 md:grid-cols-4 gap-4 p-4 rounded-xl bg-[#F4F8FF] border border-[#DCE6F1]">
                        <div className="flex flex-col items-center justify-center">
                          <RiskGauge score={analysis.risk_assessment.overall_risk_score} size={110} />
                          <span className="text-[11px] font-bold text-[#64748B] mt-1">Overall Risk</span>
                        </div>
                        <div className="space-y-1 col-span-3">
                          <div className="flex items-center gap-2">
                            <span className="text-[#64748B]">Classification:</span>
                            {getClassificationBadge(analysis.risk_assessment.classification)}
                          </div>
                          <div className="flex items-center gap-2">
                            <span className="text-[#64748B]">Analysis Latency:</span>
                            <span className="text-[#2563EB] font-bold">{analysis.processing_time_ms} ms</span>
                          </div>
                          <div>
                            <span className="text-[#64748B] block mb-1">Critical Triggers:</span>
                            {analysis.risk_assessment.critical_triggers.length > 0 ? (
                              <ul className="list-disc list-inside text-red-700 font-semibold">
                                {analysis.risk_assessment.critical_triggers.map((t, idx) => (
                                  <li key={idx}>{t}</li>
                                ))}
                              </ul>
                            ) : (
                              <span className="text-emerald-700 font-semibold">None detected</span>
                            )}
                          </div>
                        </div>
                      </div>

                      {/* Component Breakdown */}
                      <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
                        <div className="p-3 rounded-lg bg-[#F4F8FF] border border-[#DCE6F1]">
                          <span className="text-[#64748B] block mb-1">Email Phishing ML</span>
                          <span className="text-base font-bold text-[#163B70]">
                            {(analysis.email_phishing.ml_prob * 100).toFixed(1)}%
                          </span>
                          <p className="text-[10px] text-[#64748B]">
                            Confidence: {(analysis.email_phishing.ml_confidence * 100).toFixed(0)}%
                          </p>
                        </div>

                        <div className="p-3 rounded-lg bg-[#F4F8FF] border border-[#DCE6F1]">
                          <span className="text-[#64748B] block mb-1">Sender Heuristic</span>
                          <span className="text-base font-bold text-[#163B70]">
                            {analysis.risk_assessment.sender_heuristic_score.toFixed(1)}
                          </span>
                          <p className="text-[10px] text-[#64748B]">Header Spoof Check</p>
                        </div>

                        <div className="p-3 rounded-lg bg-[#F4F8FF] border border-[#DCE6F1]">
                          <span className="text-[#64748B] block mb-1">URL Threat Score</span>
                          <span className="text-base font-bold text-[#163B70]">
                            {analysis.url_analysis.threat_score.toFixed(1)}
                          </span>
                          <p className="text-[10px] text-[#64748B]">
                            {analysis.url_analysis.malicious_count} Malicious Link(s)
                          </p>
                        </div>

                        <div className="p-3 rounded-lg bg-[#F4F8FF] border border-[#DCE6F1]">
                          <span className="text-[#64748B] block mb-1">Attachment Score</span>
                          <span className="text-base font-bold text-[#163B70]">
                            {analysis.attachment_analysis.threat_score.toFixed(1)}
                          </span>
                          <p className="text-[10px] text-[#64748B]">
                            {analysis.attachment_analysis.malicious_count} Weaponized
                          </p>
                        </div>
                      </div>

                      {/* Extracted URLs List */}
                      {analysis.url_analysis.scan_results.length > 0 && (
                        <div>
                          <h4 className="font-bold text-[#163B70] mb-2 flex items-center gap-1.5">
                            <Globe className="w-4 h-4 text-[#2563EB]" /> Extracted URL Security Evaluations
                          </h4>
                          <div className="space-y-2">
                            {analysis.url_analysis.scan_results.map((u, i) => (
                              <div
                                key={i}
                                className="p-2.5 rounded-lg bg-[#F4F8FF] border border-[#DCE6F1] flex items-center justify-between"
                              >
                                <span className="text-[#172B4D] truncate max-w-lg">{u.url}</span>
                                <div className="flex items-center gap-2">
                                  <span className="text-[#64748B]">Risk: {u.risk_score}</span>
                                  {getClassificationBadge(u.predicted_class || 'safe')}
                                </div>
                              </div>
                            ))}
                          </div>
                        </div>
                      )}

                      {/* Attachments List */}
                      {analysis.attachments.length > 0 && (
                        <div>
                          <h4 className="font-bold text-[#163B70] mb-2 flex items-center gap-1.5">
                            <Paperclip className="w-4 h-4 text-[#2563EB]" /> Static Attachment Inspections
                          </h4>
                          <div className="space-y-2">
                            {analysis.attachments.map((att) => (
                              <div key={att.id} className="p-3 rounded-lg bg-[#F4F8FF] border border-[#DCE6F1] space-y-1">
                                <div className="flex justify-between items-center">
                                  <span className="font-bold text-[#163B70]">{att.filename}</span>
                                  {getClassificationBadge(att.classification)}
                                </div>
                                <p className="text-[11px] text-[#64748B]">
                                  Type: {att.detected_type || 'unknown'} · Size: {att.size_bytes} bytes · SHA-256:{' '}
                                  <code className="text-[#2563EB] font-bold">{att.sha256?.slice(0, 24)}...</code>
                                </p>
                              </div>
                            ))}
                          </div>
                        </div>
                      )}
                    </>
                  ) : (
                    <p className="text-[#64748B]">Analysis report not available.</p>
                  )}
                </div>
              </div>
            </div>
          )}
        </main>
      </div>
    </div>
  );
};
