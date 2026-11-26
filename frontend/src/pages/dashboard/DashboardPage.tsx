import React, { useState, useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Link as LinkIcon,
  ShieldAlert,
  Mail,
  Cpu,
  Paperclip,
  ArrowRight,
  RefreshCw,
  Activity,
  CheckCircle2,
  ExternalLink,
  Inbox,
  AlertTriangle,
  AlertOctagon,
  ShieldCheck,
  Radio,
  FileText,
  X,
  LogOut,
  Eye,
  Clock,
  User,
  CheckCircle,
} from 'lucide-react';
import {
  ResponsiveContainer,
  PieChart,
  Pie,
  Cell,
  Tooltip,
  BarChart,
  Bar,
  XAxis,
  YAxis,
} from 'recharts';
import axios from 'axios';
import { emailScannerApi } from '../../api/emailScanner';
import { detectionApi } from '../../api/detection';
import { gatewayApi } from '../../api/gateway';
import { GatewayEmailSummary, MailpitStatusResponse } from '../../types/gateway';
import { MailboxMessage } from '../../types/integration';
import { DashboardStats } from '../../types/detection';
import { useAuth } from '../../hooks/useAuth';
import { Sidebar } from '../../components/layout/Sidebar';
import { TopNav } from '../../components/layout/TopNav';
import { formatDate } from '../../utils/helpers';

interface DetailedEmailView {
  id: string;
  sender: string;
  sender_name?: string | null;
  recipient: string;
  subject: string;
  received_at: string | null;
  body: string;
  body_text?: string | null;
  urls: string[];
  url_details?: any[];
  attachments: any[];
  risk_score: number | null;
  classification: string;
  display_classification: string;
  detection_reasons: string[];
  source: string;
  folder?: string | null;
  labels?: string[] | null;
}

export const DashboardPage: React.FC = () => {
  const { user } = useAuth();
  const navigate = useNavigate();
  const [isMobileMenuOpen, setIsMobileMenuOpen] = useState(false);

  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [loading, setLoading] = useState(false);
  const [statsLoading, setStatsLoading] = useState(true);
  const [statsError, setStatsError] = useState<string | null>(null);
  const [gmailStatus, setGmailStatus] = useState<any>(null);
  const [gmailLoading, setGmailLoading] = useState(false);
  const [gmailMessages, setGmailMessages] = useState<MailboxMessage[]>([]);
  const [gatewayEmails, setGatewayEmails] = useState<GatewayEmailSummary[]>([]);
  const [mailpitStatus, setMailpitStatus] = useState<MailpitStatusResponse | null>(null);
  const [mailpitFetching, setMailpitFetching] = useState(false);
  const [emailsLoading, setEmailsLoading] = useState(false);
  const [emailsError, setEmailsError] = useState<string | null>(null);
  const [syncMessage, setSyncMessage] = useState<{ text: string; isError?: boolean } | null>(null);
  const [emailSourceFilter, setEmailSourceFilter] = useState<'all' | 'gmail' | 'spam' | 'mailpit'>('all');
  const [selectedEmail, setSelectedEmail] = useState<DetailedEmailView | null>(null);

  const todayStr = formatDate(new Date().toISOString());

  const loadData = async (isBackground = false) => {
    try {
      if (!isBackground) {
        setLoading(true);
        setStatsLoading(true);
        setEmailsLoading(true);
      }
      const [statsRes, gmailRes, gmailMsgsRes, mailpitEmailsRes, mailpitRes] = await Promise.allSettled([
        detectionApi.getDashboardStats(),
        emailScannerApi.getGmailStatus(),
        emailScannerApi.listGmailMessages({ limit: 30 }),
        gatewayApi.getMailpitEmails({ auto_fetch: true, limit: 30 }),
        gatewayApi.getMailpitStatus(),
      ]);

      if (statsRes.status === 'fulfilled') {
        setStats(statsRes.value);
        setStatsError(null);
      } else {
        console.error('Failed to load telemetry stats:', statsRes.reason);
        const errDetail =
          statsRes.reason?.response?.data?.detail ||
          statsRes.reason?.message ||
          'Failed to load telemetry counters from backend';
        setStatsError(errDetail);
      }

      if (gmailRes.status === 'fulfilled') {
        setGmailStatus(gmailRes.value);
        if (!gmailRes.value?.is_connected) {
          setGmailMessages([]);
        }
      }

      if (gmailMsgsRes.status === 'fulfilled' && Array.isArray(gmailMsgsRes.value)) {
        if (gmailRes.status === 'fulfilled' && !gmailRes.value?.is_connected) {
          setGmailMessages([]);
        } else {
          setGmailMessages(gmailMsgsRes.value);
        }
      }

      if (mailpitEmailsRes.status === 'fulfilled') {
        setGatewayEmails(mailpitEmailsRes.value.emails || []);
        setEmailsError(null);
      } else {
        console.warn('Mailpit emails endpoint failed, attempting fallback to /gateway/emails', mailpitEmailsRes.reason);
        try {
          const fallbackRes = await gatewayApi.getEmails({ limit: 30, auto_fetch: true });
          setGatewayEmails(fallbackRes.emails || []);
          setEmailsError(null);
        } catch (fallbackErr: any) {
          setEmailsError(fallbackErr.response?.data?.detail || 'Failed to load gateway emails.');
        }
      }

      if (mailpitRes.status === 'fulfilled') {
        setMailpitStatus(mailpitRes.value);
      }
    } catch (err: any) {
      console.error('Failed to load dashboard data', err);
      setEmailsError(err.message || 'Error communicating with backend API.');
    } finally {
      setLoading(false);
      setStatsLoading(false);
      setEmailsLoading(false);
    }
  };

  const handleConnectGmail = async () => {
    try {
      setGmailLoading(true);
      const res = await emailScannerApi.initGmailOAuth();
      if (res.auth_url) {
        window.location.href = res.auth_url;
      }
    } catch (err: any) {
      alert(err.response?.data?.detail || 'Could not initiate Google OAuth flow.');
    } finally {
      setGmailLoading(false);
    }
  };

  const handleSyncGmail = async (accountId?: string) => {
    try {
      setGmailLoading(true);
      setSyncMessage(null);
      const log = await emailScannerApi.syncGmail(accountId);
      const [updatedStatus, updatedMsgs] = await Promise.all([
        emailScannerApi.getGmailStatus(),
        emailScannerApi.listGmailMessages({ limit: 30 }),
      ]);
      setGmailStatus(updatedStatus);
      if (Array.isArray(updatedMsgs)) {
        setGmailMessages(updatedMsgs);
      }
      setSyncMessage({
        text: `Gmail sync complete: ${log.messages_inspected ?? 0} inspected, ${log.messages_ingested ?? 0} new retrieved. ${
          (log.threats_detected ?? 0) > 0 ? `⚠️ ${log.threats_detected} threat(s) flagged!` : 'No threats detected.'
        }`,
      });
      await loadData(false);
    } catch (err: any) {
      const errMsg = err.response?.data?.detail || 'Failed to sync Gmail inbox.';
      setSyncMessage({ text: errMsg, isError: true });
    } finally {
      setGmailLoading(false);
    }
  };

  const handleDisconnectGmail = async (accountId?: string) => {
    const targetEmail = accountId && gmailStatus?.accounts?.find((a: any) => a.id === accountId)?.mailbox_email;
    const confirmMsg = targetEmail
      ? `Are you sure you want to disconnect ${targetEmail} from PhishGuard?`
      : 'Are you sure you want to disconnect all connected Gmail accounts from PhishGuard?';
    if (!window.confirm(confirmMsg)) {
      return;
    }
    try {
      setGmailLoading(true);
      await emailScannerApi.disconnectGmail(accountId);
      const [updatedStatus, updatedMsgs] = await Promise.all([
        emailScannerApi.getGmailStatus(),
        emailScannerApi.listGmailMessages({ limit: 30 }),
      ]);
      setGmailStatus(updatedStatus);
      if (!updatedStatus?.is_connected) {
        setGmailMessages([]);
      } else if (Array.isArray(updatedMsgs)) {
        setGmailMessages(updatedMsgs);
      }
      setSyncMessage({
        text: targetEmail
          ? `Gmail account ${targetEmail} disconnected.`
          : 'Gmail account(s) disconnected and tokens revoked.',
      });
    } catch (err: any) {
      alert(err.response?.data?.detail || 'Failed to disconnect Gmail account.');
    } finally {
      setGmailLoading(false);
    }
  };

  const handleFetchEmails = async () => {
    try {
      setMailpitFetching(true);
      setEmailsError(null);
      setSyncMessage(null);
      const res = await gatewayApi.fetchMailpitEmails(50);
      if (res.emails && res.emails.length >= 0) {
        setGatewayEmails(res.emails);
      }
      const newIngested = res.new_ingested ?? 0;
      if (newIngested > 0) {
        setSyncMessage({
          text: `Fetch complete: ${newIngested} new email(s) ingested from Mailpit sink. ${
            res.threats_detected > 0 ? `⚠️ ${res.threats_detected} threat(s) flagged!` : 'No threats detected.'
          }`,
        });
      } else if (res.total_mailpit_messages === 0) {
        setSyncMessage({
          text: 'Mailpit inbox is currently empty. Run `python test_mailpit.py` or send emails to localhost:1025.',
        });
      } else {
        setSyncMessage({
          text: `Mailpit checked: all ${res.total_mailpit_messages} message(s) are already ingested. Duplicate prevention active.`,
        });
      }
      await loadData(false);
    } catch (err: any) {
      console.error('Failed to fetch Mailpit emails', err);
      const errMsg = err.response?.data?.detail || 'Failed to connect to Mailpit REST API. Ensure Mailpit container is running.';
      setEmailsError(errMsg);
      setSyncMessage({
        text: errMsg,
        isError: true,
      });
    } finally {
      setMailpitFetching(false);
    }
  };

  useEffect(() => {
    loadData();

    // Check if redirected from OAuth callback
    const params = new URLSearchParams(window.location.search);
    const statusParam = params.get('status');
    const providerParam = params.get('provider');
    const errorParam = params.get('error');

    if (providerParam === 'gmail' && statusParam === 'connected') {
      setSyncMessage({
        text: 'Gmail mailbox successfully connected! Background synchronization and threat scanning active.',
      });
      window.history.replaceState({}, document.title, window.location.pathname);
      loadData(false);
    } else if (errorParam) {
      setSyncMessage({
        text: `OAuth connection notice: ${errorParam}`,
        isError: true,
      });
      window.history.replaceState({}, document.title, window.location.pathname);
    }

    // Requirement 3 & 6: Automatic refresh every 30 seconds
    const interval = setInterval(() => {
      loadData(true);
    }, 30000);
    return () => clearInterval(interval);
  }, []);

  const totalScans = stats?.total_scans ?? 0;
  const maliciousCount = stats?.threats_flagged ?? 0;
  const suspiciousCount = (stats?.email.suspicious ?? 0) + (stats?.url.suspicious ?? 0) + (stats?.attachment.suspicious ?? 0);
  const safeCount = Math.max(0, totalScans - maliciousCount - suspiciousCount);

  const distributionData = [
    { name: 'Safe', value: Math.max(1, safeCount), color: '#10b981' },
    { name: 'Suspicious', value: Math.max(0, suspiciousCount), color: '#f59e0b' },
    { name: 'Malicious', value: Math.max(0, maliciousCount), color: '#ef4444' },
  ];

  const engineVolumeData = [
    { name: 'Email Gateway', count: stats?.email.total ?? 0 },
    { name: 'URL Scanner', count: stats?.url.total ?? 0 },
    { name: 'Attachment Scanner', count: stats?.attachment.total ?? 0 },
  ];

  // Standardize Gmail messages into unified view
  const formattedGmailEmails: DetailedEmailView[] = gmailMessages.map((gm) => {
    const scan = gm.scan_result;
    const isPending = !scan || scan.scan_status === 'Scanning' || scan.classification === 'Pending';
    const riskScore = scan?.overall_risk_score ?? null;
    const cls = scan?.classification?.toLowerCase() || 'pending';
    const displayCls =
      cls === 'malicious' || cls === 'phishing'
        ? 'Phishing'
        : cls === 'suspicious'
        ? 'Suspicious'
        : cls === 'safe'
        ? 'Safe'
        : 'Unanalyzed';

    return {
      id: String(gm.id),
      sender: gm.sender_email,
      sender_name: gm.sender_name || null,
      recipient: gm.recipient || '',
      subject: gm.subject || '(no subject)',
      received_at: gm.received_at,
      body: gm.snippet || gm.body_text || '',
      body_text: gm.body_text || '',
      urls: scan?.suspicious_urls?.map((u: any) => u.url) || [],
      url_details: scan?.suspicious_urls || [],
      attachments: (gm.attachments || []).map((att) => ({
        filename: att.filename,
        content_type: att.content_type,
        size_bytes: att.file_size,
        sha256_hash: att.sha256_hash,
        risk_score: att.is_malicious ? 95 : 0,
        classification: att.is_malicious ? 'malicious' : 'clean',
        clamav_status: att.clamav_status,
      })),
      risk_score: riskScore,
      classification: cls,
      display_classification: displayCls,
      detection_reasons: scan?.detection_reasons || (isPending ? ['Pending detection scan'] : ['Clean: no phishing indicators']),
      source: 'gmail',
      folder: gm.folder || (gm.raw_headers_json?.folder as string) || 'INBOX',
      labels: gm.labels || (gm.raw_headers_json?.labels as string[]) || [],
    };
  });

  // Standardize Gateway/Mailpit emails into unified view
  const formattedGatewayEmails: DetailedEmailView[] = gatewayEmails.map((ge) => {
    const isMalicious = ge.classification === 'malicious' || ge.display_classification === 'Phishing';
    const isSuspicious = ge.classification === 'suspicious' || ge.display_classification === 'Suspicious';
    const isSafe = ge.classification === 'safe' || ge.display_classification === 'Safe';

    const displayCls =
      ge.display_classification ||
      (isMalicious ? 'Phishing' : isSuspicious ? 'Suspicious' : isSafe ? 'Safe' : 'Unanalyzed');

    return {
      id: String(ge.id),
      sender: ge.sender,
      sender_name: ge.sender_name || null,
      recipient: ge.recipient || '',
      subject: ge.subject || '(no subject)',
      received_at: ge.received_at,
      body: ge.body || ge.body_text || '',
      body_text: ge.body_text || '',
      urls: ge.urls || [],
      attachments: ge.attachments || [],
      risk_score: ge.risk_score ?? null,
      classification: ge.classification || (isMalicious ? 'malicious' : isSuspicious ? 'suspicious' : isSafe ? 'safe' : 'pending'),
      display_classification: displayCls,
      detection_reasons: ge.detection_reasons && ge.detection_reasons.length > 0 ? ge.detection_reasons : [ge.detection_reason || 'ML scan completed'],
      source: 'mailpit',
      folder: 'INBOX',
      labels: ['INBOX'],
    };
  });

  // Spam Gmail messages
  const spamGmailEmails = formattedGmailEmails.filter(
    (e) => e.folder?.toUpperCase() === 'SPAM' || e.labels?.some((l) => l.toUpperCase() === 'SPAM')
  );

  // Combined list for alerts and filtered list for display
  const allMonitoredEmails: DetailedEmailView[] = [...formattedGmailEmails, ...formattedGatewayEmails];

  const displayedEmails: DetailedEmailView[] =
    emailSourceFilter === 'gmail'
      ? formattedGmailEmails
      : emailSourceFilter === 'spam'
      ? spamGmailEmails
      : emailSourceFilter === 'mailpit'
      ? formattedGatewayEmails
      : allMonitoredEmails;

  // Real-time threat alerts from all monitored sources
  const threatAlerts = allMonitoredEmails.filter(
    (e) =>
      e.classification === 'malicious' ||
      e.classification === 'phishing' ||
      e.classification === 'suspicious' ||
      (e.risk_score !== null && e.risk_score >= 50)
  );

  return (
    <div className="flex min-h-screen bg-[#F4F8FF] text-[#172B4D]">
      <Sidebar isMobileOpen={isMobileMenuOpen} onMobileClose={() => setIsMobileMenuOpen(false)} />
      <div className="flex-1 flex flex-col min-w-0">
        <TopNav
          title="Threat Intelligence Dashboard"
          subtitle="Real-Time Detection Platform Telemetry"
          onMobileMenuToggle={() => setIsMobileMenuOpen(!isMobileMenuOpen)}
        />
        <main className="flex-1 p-6 md:p-8 space-y-6 overflow-y-auto">
          {/* Welcome Banner */}
          <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 p-6 rounded-2xl bg-white border border-[#DCE6F1] shadow-sm">
            <div className="space-y-1">
              <div className="flex items-center gap-2">
                <span className="text-xs font-mono font-bold tracking-wider text-[#2563EB] uppercase px-2.5 py-0.5 rounded-full bg-[#EFF6FF] border border-[#BFDBFE]">
                  PhishGuard Defense Active
                </span>
                <span className="text-xs text-[#64748B] font-mono">{todayStr}</span>
              </div>
              <h1 className="text-2xl font-bold font-mono text-[#163B70] tracking-tight">
                Welcome back, {user?.full_name || 'Security Analyst'}
              </h1>
              <p className="text-sm text-[#475569] font-mono">
                Threat Defense Platform: All detection engines, Gmail OAuth integration & ML pipelines active.
              </p>
            </div>
            <button
              onClick={() => loadData()}
              disabled={loading}
              className="self-start md:self-auto px-4 py-2 rounded-xl bg-[#EFF6FF] hover:bg-[#DBEAFE] border border-[#BFDBFE] text-[#2563EB] text-xs font-mono flex items-center gap-2 transition-colors cursor-pointer"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} /> Refresh Telemetry
            </button>
          </div>

          {/* Security Alert Section (Requirement 5 & 6) */}
          {threatAlerts.length > 0 && (
            <div className="space-y-3">
              {threatAlerts.filter(e => e.classification === 'malicious' || e.classification === 'phishing' || (e.risk_score ?? 0) >= 70).length > 0 && (
                <div className="p-5 rounded-2xl bg-red-50 border border-red-200 shadow-sm space-y-3">
                  <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                    <div className="flex items-center gap-3">
                      <div className="p-2.5 rounded-xl bg-red-100 text-red-600 border border-red-200">
                        <AlertOctagon className="w-6 h-6 animate-pulse" />
                      </div>
                      <div>
                        <div className="flex items-center gap-2 flex-wrap">
                          <h3 className="font-mono font-bold text-red-900 text-base">
                            CRITICAL THREAT ALERT: PHISHING DETECTED
                          </h3>
                          <span className="text-[10px] font-mono font-bold uppercase px-2 py-0.5 rounded bg-red-100 text-red-700 border border-red-300">
                            Immediate Action Recommended
                          </span>
                        </div>
                        <p className="text-xs font-mono text-red-700 mt-0.5">
                          PhishGuard AI detection engine flagged high-confidence phishing indicators in incoming email.
                        </p>
                      </div>
                    </div>
                  </div>
                  <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3 pt-1">
                    {threatAlerts
                      .filter(e => e.classification === 'malicious' || e.classification === 'phishing' || (e.risk_score ?? 0) >= 70)
                      .slice(0, 3)
                      .map((item) => (
                        <div
                          key={item.id}
                          onClick={() => setSelectedEmail(item)}
                          className="p-3.5 rounded-xl bg-white border border-red-200 hover:border-red-400 cursor-pointer space-y-2 font-mono text-xs transition-all shadow-sm"
                        >
                          <div className="flex items-center justify-between gap-2">
                            <span className="text-[11px] text-[#475569] truncate font-semibold">
                              From: <span className="text-[#172B4D]">{item.sender}</span>
                            </span>
                            <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-red-100 text-red-700 border border-red-200 shrink-0">
                              Risk: {item.risk_score !== null ? `${Math.round(item.risk_score)}%` : 'HIGH'}
                            </span>
                          </div>
                          <p className="font-bold text-red-700 text-xs line-clamp-1">
                            {item.subject}
                          </p>
                          <div className="text-[11px] text-[#64748B] line-clamp-2">
                            <span className="text-red-600 font-semibold">Reasons: </span>
                            {item.detection_reasons[0] || 'Phishing heuristics and ML indicators'}
                          </div>
                          <div className="flex items-center justify-between text-[10px] text-[#64748B] pt-1.5 border-t border-[#DCE6F1]">
                            <span>{item.received_at ? new Date(item.received_at).toLocaleTimeString() : 'Recent'}</span>
                            <span className="text-[#2563EB] font-semibold uppercase">Source: {item.source === 'gmail' ? 'Gmail API' : 'Gateway Sink'}</span>
                          </div>
                        </div>
                      ))}
                  </div>
                </div>
              )}

              {threatAlerts.filter(e => e.classification === 'suspicious' && (e.risk_score ?? 0) < 70).length > 0 && (
                <div className="p-4 rounded-2xl bg-amber-50 border border-amber-200 shadow-sm space-y-2.5">
                  <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                    <div className="flex items-center gap-2.5">
                      <div className="p-2 rounded-lg bg-amber-100 text-amber-700 border border-amber-200">
                        <AlertTriangle className="w-5 h-5" />
                      </div>
                      <div>
                        <h3 className="font-mono font-bold text-amber-900 text-sm flex items-center gap-2">
                          SUSPICIOUS EMAIL FLAGGED
                          <span className="text-[10px] uppercase px-2 py-0.5 rounded bg-amber-100 text-amber-800 border border-amber-300">
                            Warning
                          </span>
                        </h3>
                        <p className="text-xs font-mono text-amber-700">
                          Emails exhibiting unusual patterns, SPF/DKIM anomalies, or brand impersonation queued for review.
                        </p>
                      </div>
                    </div>
                  </div>
                </div>
              )}
            </div>
          )}

          {/* Telemetry Stat Error Notice */}
          {statsError && (
            <div className="p-3.5 rounded-xl bg-red-50 border border-red-200 text-red-700 text-xs font-mono flex items-center justify-between">
              <div className="flex items-center gap-2">
                <AlertTriangle className="w-4 h-4 text-red-600 shrink-0" />
                <span>
                  <strong>Telemetry Statistics Error:</strong> {statsError}
                </span>
              </div>
              <button
                onClick={() => loadData()}
                className="underline hover:text-red-900 font-bold ml-2 cursor-pointer"
              >
                Retry
              </button>
            </div>
          )}

          {/* Stat Cards */}
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
            <div className="bg-white border border-[#DCE6F1] rounded-2xl p-5 shadow-sm">
              <div className="flex items-center justify-between mb-2">
                <span className="text-xs font-mono uppercase text-[#64748B]">Emails Scanned</span>
                <div className="p-2 rounded-lg bg-[#EFF6FF] border border-[#BFDBFE] text-[#2563EB]">
                  <Mail className="w-4 h-4" />
                </div>
              </div>
              <div className="text-3xl font-bold font-mono text-[#163B70]">
                {statsLoading ? (
                  <span className="inline-block animate-pulse text-[#94A3B8]">...</span>
                ) : statsError && stats === null ? (
                  <span className="text-red-500 text-xl font-normal">Error</span>
                ) : (
                  (stats?.email.total ?? 0).toLocaleString()
                )}
              </div>
              <p className="text-[11px] font-mono text-[#64748B] mt-1">Heuristics & TF-IDF models</p>
            </div>

            <div className="bg-white border border-[#DCE6F1] rounded-2xl p-5 shadow-sm">
              <div className="flex items-center justify-between mb-2">
                <span className="text-xs font-mono uppercase text-[#64748B]">URLs Analyzed</span>
                <div className="p-2 rounded-lg bg-[#EFF6FF] border border-[#BFDBFE] text-[#2563EB]">
                  <LinkIcon className="w-4 h-4" />
                </div>
              </div>
              <div className="text-3xl font-bold font-mono text-[#163B70]">
                {statsLoading ? (
                  <span className="inline-block animate-pulse text-[#94A3B8]">...</span>
                ) : statsError && stats === null ? (
                  <span className="text-red-500 text-xl font-normal">Error</span>
                ) : (
                  (stats?.url.total ?? 0).toLocaleString()
                )}
              </div>
              <p className="text-[11px] font-mono text-[#64748B] mt-1">Lexical & domain ML</p>
            </div>

            <div className="bg-white border border-[#DCE6F1] rounded-2xl p-5 shadow-sm">
              <div className="flex items-center justify-between mb-2">
                <span className="text-xs font-mono uppercase text-[#64748B]">Attachments Inspected</span>
                <div className="p-2 rounded-lg bg-[#EFF6FF] border border-[#BFDBFE] text-[#2563EB]">
                  <Paperclip className="w-4 h-4" />
                </div>
              </div>
              <div className="text-3xl font-bold font-mono text-[#163B70]">
                {statsLoading ? (
                  <span className="inline-block animate-pulse text-[#94A3B8]">...</span>
                ) : statsError && stats === null ? (
                  <span className="text-red-500 text-xl font-normal">Error</span>
                ) : (
                  (stats?.attachment.total ?? 0).toLocaleString()
                )}
              </div>
              <p className="text-[11px] font-mono text-[#64748B] mt-1">Signatures, macros, ZIP bomb checks</p>
            </div>

            <div className="bg-white border border-red-200 rounded-2xl p-5 shadow-sm">
              <div className="flex items-center justify-between mb-2">
                <span className="text-xs font-mono uppercase text-red-600 font-semibold">Threats Flagged</span>
                <div className="p-2 rounded-lg bg-red-50 border border-red-200 text-red-600">
                  <ShieldAlert className="w-4 h-4" />
                </div>
              </div>
              <div className="text-3xl font-bold font-mono text-red-600">
                {statsLoading ? (
                  <span className="inline-block animate-pulse text-red-400">...</span>
                ) : statsError && stats === null ? (
                  <span className="text-red-500 text-xl font-normal">Error</span>
                ) : (
                  maliciousCount.toLocaleString()
                )}
              </div>
              <p className="text-[11px] font-mono text-[#64748B] mt-1">High severity threat vectors</p>
            </div>
          </div>

          {/* Real Gmail Integration Card (Requirement 2 & 5) */}
          <div className="p-6 rounded-2xl bg-white border border-[#DCE6F1] shadow-sm space-y-4">
            <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
              <div className="flex items-start gap-4 flex-1">
                <div className="p-3 rounded-xl bg-red-50 border border-red-200 text-red-600 mt-1 shrink-0">
                  <Mail className="w-6 h-6" />
                </div>
                <div className="flex-1">
                  <div className="flex items-center gap-2 flex-wrap">
                    <h2 className="text-lg font-bold font-mono text-[#163B70]">Gmail Mailbox Integration</h2>
                    <span className="text-[10px] font-mono font-bold tracking-wider uppercase px-2.5 py-0.5 rounded-full bg-[#EFF6FF] border border-[#BFDBFE] text-[#2563EB]">
                      Google OAuth 2.0 (Read-Only)
                    </span>
                    {gmailStatus?.is_connected ? (
                      <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-xs font-mono font-semibold bg-emerald-50 border border-emerald-200 text-emerald-700">
                        <CheckCircle2 className="w-3.5 h-3.5" /> Connected ({gmailStatus.total_connected ?? (gmailStatus.accounts?.length || 1)} {(gmailStatus.total_connected || gmailStatus.accounts?.length) === 1 ? 'Account' : 'Accounts'})
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-xs font-mono font-semibold bg-slate-100 border border-[#DCE6F1] text-[#64748B]">
                        Not Connected
                      </span>
                    )}
                  </div>

                  {gmailStatus?.is_connected ? (
                    <div className="mt-2 space-y-2">
                      <div className="flex flex-wrap gap-2">
                        {gmailStatus.accounts && gmailStatus.accounts.length > 0 ? (
                          gmailStatus.accounts.map((acc: any) => (
                            <div
                              key={acc.id}
                              className="inline-flex items-center gap-2 px-3 py-1.5 rounded-xl bg-[#EFF6FF] border border-[#BFDBFE] text-xs font-mono text-[#163B70]"
                            >
                              <span className="font-bold text-[#2563EB]">{acc.mailbox_email}</span>
                              <span className="text-[10px] text-[#64748B]">
                                ({acc.total_messages_inspected ?? 0} msgs)
                              </span>
                              <button
                                onClick={() => handleSyncGmail(acc.id)}
                                disabled={gmailLoading}
                                title="Sync this mailbox"
                                className="text-[#2563EB] hover:text-[#1D4ED8] p-0.5 cursor-pointer"
                              >
                                <RefreshCw className={`w-3 h-3 ${gmailLoading ? 'animate-spin' : ''}`} />
                              </button>
                              <button
                                onClick={() => handleDisconnectGmail(acc.id)}
                                disabled={gmailLoading}
                                title="Disconnect this mailbox"
                                className="text-red-500 hover:text-red-700 p-0.5 cursor-pointer"
                              >
                                <LogOut className="w-3 h-3" />
                              </button>
                            </div>
                          ))
                        ) : (
                          <div className="inline-flex items-center gap-2 px-3 py-1.5 rounded-xl bg-[#EFF6FF] border border-[#BFDBFE] text-xs font-mono text-[#163B70]">
                            <span className="font-bold text-[#2563EB]">{gmailStatus.mailbox_email}</span>
                            <span className="text-[10px] text-[#64748B]">
                              ({gmailStatus.total_messages_inspected ?? gmailMessages.length} msgs)
                            </span>
                          </div>
                        )}
                      </div>
                      <p className="text-[11px] text-[#64748B] font-mono">
                        Total Inspected: <span className="text-[#163B70] font-bold">{gmailStatus.total_messages_inspected ?? gmailMessages.length} messages</span> • Last Synced: <span className="text-[#64748B]">{gmailStatus.last_synced_at ? new Date(gmailStatus.last_synced_at).toLocaleString() : 'Just now'}</span>
                      </p>
                    </div>
                  ) : (
                    <p className="text-xs text-[#475569] font-mono mt-1">
                      Connect your real Gmail account using Google OAuth 2.0. Incoming messages are retrieved via Gmail API and analyzed for phishing lures.
                    </p>
                  )}
                </div>
              </div>

              {/* Action Buttons (Requirement 5) */}
              <div className="flex items-center gap-2.5 shrink-0 flex-wrap">
                {gmailStatus?.is_connected ? (
                  <>
                    <button
                      onClick={() => handleSyncGmail()}
                      disabled={gmailLoading}
                      className="px-4 py-2 rounded-xl bg-[#EFF6FF] hover:bg-[#DBEAFE] border border-[#BFDBFE] text-[#2563EB] font-mono text-xs font-bold flex items-center gap-2 transition-all cursor-pointer"
                    >
                      <RefreshCw className={`w-3.5 h-3.5 ${gmailLoading ? 'animate-spin' : ''}`} />
                      Sync All
                    </button>
                    <button
                      onClick={handleConnectGmail}
                      disabled={gmailLoading}
                      className="px-3.5 py-2 rounded-xl bg-[#2563EB] hover:bg-[#1D4ED8] text-white font-mono text-xs font-bold flex items-center gap-1.5 transition-all shadow-sm cursor-pointer"
                    >
                      <Mail className="w-3.5 h-3.5" />
                      + Connect Another Gmail
                    </button>
                    <button
                      onClick={() => handleDisconnectGmail()}
                      disabled={gmailLoading}
                      className="px-3.5 py-2 rounded-xl bg-red-50 hover:bg-red-100 border border-red-200 text-red-600 font-mono text-xs font-bold flex items-center gap-1.5 transition-all cursor-pointer"
                    >
                      <LogOut className="w-3.5 h-3.5" />
                      Disconnect All
                    </button>
                    <button
                      onClick={() => navigate('/gateway/integrations')}
                      className="px-3.5 py-2 rounded-xl bg-[#F4F8FF] hover:bg-[#E2E8F0] border border-[#DCE6F1] text-[#163B70] font-mono text-xs flex items-center gap-1.5 transition-all"
                    >
                      <ExternalLink className="w-3.5 h-3.5" />
                      Settings
                    </button>
                  </>
                ) : (
                  <>
                    <button
                      onClick={handleConnectGmail}
                      disabled={gmailLoading}
                      className="px-5 py-2.5 rounded-xl bg-[#2563EB] hover:bg-[#1D4ED8] text-white font-bold font-mono text-xs flex items-center gap-2 transition-all shadow-sm cursor-pointer"
                    >
                      <Mail className="w-4 h-4" />
                      {gmailLoading ? 'Connecting...' : 'Connect Gmail'}
                    </button>
                    <button
                      onClick={() => navigate('/gateway/integrations')}
                      className="px-4 py-2.5 rounded-xl bg-[#F4F8FF] hover:bg-[#E2E8F0] border border-[#DCE6F1] text-[#163B70] font-mono text-xs flex items-center gap-2 transition-all"
                    >
                      Manage Integrations
                      <ExternalLink className="w-3.5 h-3.5" />
                    </button>
                  </>
                )}
              </div>
            </div>
          </div>

          {/* Email Monitoring Table (Requirement 5 & 7) */}
          <div className="p-6 rounded-2xl bg-white border border-[#DCE6F1] shadow-sm space-y-4">
            <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
              <div>
                <div className="flex items-center gap-2 flex-wrap">
                  <h2 className="text-lg font-bold font-mono text-[#163B70]">Email Security Telemetry & Monitoring</h2>
                  <span className="text-[10px] font-mono font-bold tracking-wider uppercase px-2.5 py-0.5 rounded-full bg-[#EFF6FF] border border-[#BFDBFE] text-[#2563EB]">
                    Real-time Inspection Feed
                  </span>
                </div>
                <p className="text-xs text-[#64748B] font-mono mt-1">
                  View incoming emails from your real connected Gmail inbox and local Mailpit test sink.
                </p>
              </div>

              {/* Source Filter Tabs & Action Buttons */}
              <div className="flex items-center gap-2 flex-wrap">
                <div className="inline-flex rounded-xl bg-[#F4F8FF] p-1 border border-[#DCE6F1] font-mono text-xs">
                  <button
                    onClick={() => setEmailSourceFilter('all')}
                    className={`px-3 py-1.5 rounded-lg transition-all ${
                      emailSourceFilter === 'all'
                        ? 'bg-[#2563EB] text-white font-bold shadow-sm'
                        : 'text-[#64748B] hover:text-[#163B70]'
                    }`}
                  >
                    All Emails ({allMonitoredEmails.length})
                  </button>
                  <button
                    onClick={() => setEmailSourceFilter('gmail')}
                    className={`px-3 py-1.5 rounded-lg transition-all ${
                      emailSourceFilter === 'gmail'
                        ? 'bg-[#2563EB] text-white font-bold shadow-sm'
                        : 'text-[#64748B] hover:text-[#163B70]'
                    }`}
                  >
                    Gmail ({formattedGmailEmails.length})
                  </button>
                  <button
                    onClick={() => setEmailSourceFilter('spam')}
                    className={`px-3 py-1.5 rounded-lg transition-all ${
                      emailSourceFilter === 'spam'
                        ? 'bg-amber-600 text-white font-bold shadow-sm'
                        : 'text-amber-700 hover:text-amber-900'
                    }`}
                  >
                    Spam ({spamGmailEmails.length})
                  </button>
                  <button
                    onClick={() => setEmailSourceFilter('mailpit')}
                    className={`px-3 py-1.5 rounded-lg transition-all ${
                      emailSourceFilter === 'mailpit'
                        ? 'bg-[#2563EB] text-white font-bold shadow-sm'
                        : 'text-[#64748B] hover:text-[#163B70]'
                    }`}
                  >
                    Mailpit Sink ({formattedGatewayEmails.length})
                  </button>
                </div>

                <button
                  onClick={handleFetchEmails}
                  disabled={mailpitFetching}
                  className="px-3.5 py-2 rounded-xl bg-[#F4F8FF] hover:bg-[#E2E8F0] border border-[#DCE6F1] text-[#163B70] font-bold font-mono text-xs flex items-center gap-1.5 transition-all cursor-pointer"
                  title="Check local Mailpit sink"
                >
                  <RefreshCw className={`w-3.5 h-3.5 ${mailpitFetching ? 'animate-spin' : ''}`} />
                  Fetch Mailpit
                </button>
              </div>
            </div>

            {/* Error Banner */}
            {emailsError && (
              <div className="p-3.5 rounded-xl bg-red-50 border border-red-200 text-red-700 text-xs font-mono flex items-center justify-between gap-3 shadow-sm">
                <div className="flex items-center gap-2">
                  <AlertTriangle className="w-4 h-4 text-red-600 shrink-0" />
                  <span>{emailsError}</span>
                </div>
                <button
                  onClick={() => loadData()}
                  className="px-3 py-1 rounded-lg bg-red-600 hover:bg-red-700 text-white font-bold text-xs shrink-0 transition-colors cursor-pointer"
                >
                  Retry
                </button>
              </div>
            )}

            {/* Sync Feedback Message */}
            {syncMessage && (
              <div
                className={`p-3 rounded-xl border text-xs font-mono flex items-center justify-between gap-2 ${
                  syncMessage.isError
                    ? 'bg-red-50 border-red-200 text-red-700'
                    : 'bg-[#EFF6FF] border-[#BFDBFE] text-[#2563EB]'
                }`}
              >
                <span>{syncMessage.text}</span>
                <button
                  onClick={() => setSyncMessage(null)}
                  className="text-[#64748B] hover:text-[#163B70] font-bold ml-2 cursor-pointer"
                >
                  ✕
                </button>
              </div>
            )}

            {/* Monitoring Table */}
            <div className="border border-[#DCE6F1] rounded-xl overflow-hidden bg-white shadow-sm">
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs font-mono">
                  <thead className="bg-[#F4F8FF] text-[#163B70] uppercase tracking-wider text-[11px] border-b border-[#DCE6F1]">
                    <tr>
                      <th className="py-3 px-4">Sender</th>
                      <th className="py-3 px-4">Subject</th>
                      <th className="py-3 px-4">Received Date</th>
                      <th className="py-3 px-4 text-center">Source</th>
                      <th className="py-3 px-4 text-center">Risk Score</th>
                      <th className="py-3 px-4 text-center">Status</th>
                      <th className="py-3 px-4">Detection Reason</th>
                      <th className="py-3 px-4 text-right">Action</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#DCE6F1] text-[#172B4D]">
                    {emailsLoading && displayedEmails.length === 0 ? (
                      <tr>
                        <td colSpan={8} className="py-12 text-center text-[#64748B]">
                          <RefreshCw className="w-7 h-7 text-[#2563EB] mx-auto mb-2 animate-spin opacity-80" />
                          <p className="font-semibold text-[#163B70]">Retrieving emails & running ML scans...</p>
                        </td>
                      </tr>
                    ) : displayedEmails.length === 0 ? (
                      <tr>
                        <td colSpan={8} className="py-10 text-center text-[#64748B]">
                          <Inbox className="w-9 h-9 text-[#94A3B8] mx-auto mb-2 opacity-50" />
                          <p className="font-semibold text-[#163B70] text-sm">No emails found in this view</p>
                          <p className="text-[11px] text-[#64748B] mt-1">
                            {emailSourceFilter === 'gmail'
                              ? 'Connect Gmail and click Sync Now, or send an email to your linked Gmail address.'
                              : 'Send a test email to port 1025 (`python test_mailpit.py`) or click Fetch Mailpit above.'}
                          </p>
                        </td>
                      </tr>
                    ) : (
                      displayedEmails.map((email) => {
                        const isMalicious = email.classification === 'malicious' || email.display_classification === 'Phishing';
                        const isSuspicious = email.classification === 'suspicious' || email.display_classification === 'Suspicious';
                        const isSafe = email.classification === 'safe' || email.display_classification === 'Safe';

                        return (
                          <tr
                            key={`${email.source}-${email.id}`}
                            className={`hover:bg-[#F4F8FF] transition-colors ${
                              isMalicious ? 'bg-red-50/50' : isSuspicious ? 'bg-amber-50/50' : ''
                            }`}
                          >
                            <td className="py-3 px-4 font-semibold text-[#163B70] truncate max-w-[200px]" title={email.sender}>
                              <div>{email.sender}</div>
                              {email.sender_name && (
                                <div className="text-[10px] text-[#64748B] font-normal">{email.sender_name}</div>
                              )}
                            </td>
                            <td className="py-3 px-4 font-medium truncate max-w-[240px] text-[#172B4D]" title={email.subject}>
                              {email.subject}
                            </td>
                            <td className="py-3 px-4 text-[#64748B] whitespace-nowrap">
                              {email.received_at ? new Date(email.received_at).toLocaleString() : 'Recent'}
                            </td>
                            <td className="py-3 px-4 text-center whitespace-nowrap">
                              <span
                                className={`inline-block px-2 py-0.5 rounded text-[10px] font-bold uppercase ${
                                  email.source === 'gmail'
                                    ? 'bg-red-50 text-red-700 border border-red-200'
                                    : 'bg-[#EFF6FF] text-[#2563EB] border border-[#BFDBFE]'
                                }`}
                              >
                                {email.source === 'gmail' ? 'Gmail' : 'Mailpit'}
                              </span>
                              {email.source === 'gmail' && (
                                <span
                                  className={`inline-block ml-1 px-1.5 py-0.5 rounded text-[9px] font-bold uppercase ${
                                    email.folder?.toUpperCase() === 'SPAM' || email.labels?.some((l) => l.toUpperCase() === 'SPAM')
                                      ? 'bg-amber-100 text-amber-800 border border-amber-300'
                                      : 'bg-slate-100 text-slate-700 border border-slate-200'
                                  }`}
                                >
                                  {email.folder?.toUpperCase() === 'SPAM' || email.labels?.some((l) => l.toUpperCase() === 'SPAM')
                                    ? 'Spam'
                                    : 'Inbox'}
                                </span>
                              )}
                            </td>
                            <td className="py-3 px-4 text-center">
                              {email.risk_score !== null && email.risk_score !== undefined ? (
                                <span
                                  className={`inline-block px-2 py-0.5 rounded font-bold text-xs ${
                                    isMalicious
                                      ? 'bg-red-50 text-red-700 border border-red-200'
                                      : isSuspicious
                                      ? 'bg-amber-50 text-amber-800 border border-amber-200'
                                      : 'bg-emerald-50 text-emerald-700 border border-emerald-200'
                                  }`}
                                >
                                  {Math.round(email.risk_score)}%
                                </span>
                              ) : (
                                <span className="text-[#94A3B8] text-xs">--</span>
                              )}
                            </td>
                            <td className="py-3 px-4 text-center">
                              <span
                                className={`inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-[11px] font-bold ${
                                  isMalicious
                                    ? 'bg-red-50 text-red-700 border border-red-200'
                                    : isSuspicious
                                    ? 'bg-amber-50 text-amber-800 border border-amber-200'
                                    : isSafe
                                    ? 'bg-emerald-50 text-emerald-700 border border-emerald-200'
                                    : 'bg-slate-100 text-[#475569] border border-[#DCE6F1]'
                                }`}
                              >
                                {isMalicious && <AlertOctagon className="w-3 h-3" />}
                                {isSuspicious && <AlertTriangle className="w-3 h-3" />}
                                {isSafe && <CheckCircle2 className="w-3 h-3" />}
                                {email.display_classification}
                              </span>
                            </td>
                            <td className="py-3 px-4 text-[#475569] text-xs max-w-[280px] truncate" title={email.detection_reasons.join('; ')}>
                              {email.detection_reasons[0] || (isSafe ? 'Legitimate email: no phishing indicators' : 'Standard policy evaluation')}
                            </td>
                            <td className="py-3 px-4 text-right whitespace-nowrap">
                              <button
                                onClick={() => setSelectedEmail(email)}
                                className="px-2.5 py-1 rounded-lg bg-[#EFF6FF] hover:bg-[#DBEAFE] text-[#2563EB] hover:text-[#1D4ED8] border border-[#BFDBFE] text-[11px] font-mono transition-colors cursor-pointer inline-flex items-center gap-1 font-semibold"
                              >
                                <Eye className="w-3 h-3" />
                                View Details
                              </button>
                            </td>
                          </tr>
                        );
                      })
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          </div>

          {/* Quick Engine Actions */}
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div
              onClick={() => navigate('/email-scan')}
              className="p-5 rounded-2xl bg-white border border-[#DCE6F1] hover:border-[#2563EB] hover:shadow-md cursor-pointer transition-all group shadow-sm"
            >
              <div className="flex items-center justify-between mb-3">
                <div className="p-2.5 rounded-xl bg-[#EFF6FF] border border-[#BFDBFE] text-[#2563EB]">
                  <Mail className="w-5 h-5" />
                </div>
                <ArrowRight className="w-4 h-4 text-[#94A3B8] group-hover:text-[#2563EB] group-hover:translate-x-1 transition-all" />
              </div>
              <h3 className="font-mono font-bold text-base text-[#163B70] group-hover:text-[#2563EB] transition-colors">
                Email Phishing Scanner
              </h3>
              <p className="text-xs font-mono text-[#64748B] mt-1">
                Analyze headers, detect sender mismatch, and classify phishing lures.
              </p>
            </div>

            <div
              onClick={() => navigate('/url-scan')}
              className="p-5 rounded-2xl bg-white border border-[#DCE6F1] hover:border-[#2563EB] hover:shadow-md cursor-pointer transition-all group shadow-sm"
            >
              <div className="flex items-center justify-between mb-3">
                <div className="p-2.5 rounded-xl bg-[#EFF6FF] border border-[#BFDBFE] text-[#2563EB]">
                  <LinkIcon className="w-5 h-5" />
                </div>
                <ArrowRight className="w-4 h-4 text-[#94A3B8] group-hover:text-[#2563EB] group-hover:translate-x-1 transition-all" />
              </div>
              <h3 className="font-mono font-bold text-base text-[#163B70] group-hover:text-[#2563EB] transition-colors">
                URL & Domain Threat Scanner
              </h3>
              <p className="text-xs font-mono text-[#64748B] mt-1">
                Static lexical analysis, Punycode detection, and batch scanning.
              </p>
            </div>

            <div
              onClick={() => navigate('/attachment-scan')}
              className="p-5 rounded-2xl bg-white border border-[#DCE6F1] hover:border-[#2563EB] hover:shadow-md cursor-pointer transition-all group shadow-sm"
            >
              <div className="flex items-center justify-between mb-3">
                <div className="p-2.5 rounded-xl bg-[#EFF6FF] border border-[#BFDBFE] text-[#2563EB]">
                  <Paperclip className="w-5 h-5" />
                </div>
                <ArrowRight className="w-4 h-4 text-[#94A3B8] group-hover:text-[#2563EB] group-hover:translate-x-1 transition-all" />
              </div>
              <h3 className="font-mono font-bold text-base text-[#163B70] group-hover:text-[#2563EB] transition-colors">
                Attachment Security Scanner
              </h3>
              <p className="text-xs font-mono text-[#64748B] mt-1">
                Inspect magic byte signatures, double extensions, and macros safely.
              </p>
            </div>
          </div>

          {/* Charts Row */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
            <div className="lg:col-span-5 bg-white border border-[#DCE6F1] rounded-2xl p-6 shadow-sm space-y-4">
              <h3 className="text-sm font-semibold font-mono tracking-wider text-[#163B70] uppercase flex items-center gap-2 border-b border-[#DCE6F1] pb-2">
                <Activity className="w-4 h-4 text-[#2563EB]" /> Threat Severity Breakdown
              </h3>
              <div className="h-56 w-full flex items-center justify-center">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={distributionData}
                      cx="50%"
                      cy="50%"
                      innerRadius={55}
                      outerRadius={80}
                      paddingAngle={5}
                      dataKey="value"
                    >
                      {distributionData.map((entry, index) => (
                        <Cell key={`cell-${index}`} fill={entry.color} />
                      ))}
                    </Pie>
                    <Tooltip
                      content={({ active, payload }) => {
                        if (active && payload && payload.length) {
                          const data = payload[0].payload;
                          return (
                            <div className="bg-white border border-[#DCE6F1] p-2.5 rounded-lg font-mono text-xs shadow-md">
                              <p className="font-bold text-[#163B70]">{data.name}</p>
                              <p className="text-[#2563EB]">Count: {data.value}</p>
                            </div>
                          );
                        }
                        return null;
                      }}
                    />
                  </PieChart>
                </ResponsiveContainer>
              </div>
              <div className="grid grid-cols-3 gap-2 text-center text-xs font-mono border-t border-[#DCE6F1] pt-3">
                <div>
                  <span className="block text-emerald-600 font-bold">{safeCount}</span>
                  <span className="text-[#64748B]">Safe</span>
                </div>
                <div>
                  <span className="block text-amber-600 font-bold">{suspiciousCount}</span>
                  <span className="text-[#64748B]">Suspicious</span>
                </div>
                <div>
                  <span className="block text-red-600 font-bold">{maliciousCount}</span>
                  <span className="text-[#64748B]">Malicious</span>
                </div>
              </div>
            </div>

            <div className="lg:col-span-7 bg-white border border-[#DCE6F1] rounded-2xl p-6 shadow-sm space-y-4">
              <h3 className="text-sm font-semibold font-mono tracking-wider text-[#163B70] uppercase flex items-center gap-2 border-b border-[#DCE6F1] pb-2">
                <Cpu className="w-4 h-4 text-[#2563EB]" /> Scans Across Detection Engines
              </h3>
              <div className="h-56 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={engineVolumeData} margin={{ top: 10, right: 30, left: 0, bottom: 5 }}>
                    <XAxis dataKey="name" stroke="#94A3B8" tick={{ fill: '#64748B', fontSize: 11, fontFamily: 'monospace' }} />
                    <YAxis stroke="#94A3B8" tick={{ fill: '#64748B', fontSize: 11, fontFamily: 'monospace' }} allowDecimals={false} />
                    <Tooltip
                      content={({ active, payload, label }) => {
                        if (active && payload && payload.length) {
                          return (
                            <div className="bg-white border border-[#DCE6F1] p-2.5 rounded-lg font-mono text-xs shadow-md">
                              <p className="font-bold text-[#163B70]">{label}</p>
                              <p className="text-[#2563EB]">Scans: {payload[0].value}</p>
                            </div>
                          );
                        }
                        return null;
                      }}
                    />
                    <Bar dataKey="count" fill="#2563EB" radius={[4, 4, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
              <div className="flex justify-between items-center text-xs font-mono text-[#64748B] border-t border-[#DCE6F1] pt-2">
                <span>Engines Online: 3 / 3</span>
                <button
                  onClick={() => navigate('/models')}
                  className="text-[#2563EB] hover:underline flex items-center gap-1 font-semibold"
                >
                  View Model Performance <ArrowRight className="w-3 h-3" />
                </button>
              </div>
            </div>
          </div>
        </main>
      </div>

      {/* Email Details Forensic Modal (Requirement 5) */}
      {selectedEmail && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-900/40 backdrop-blur-sm animate-in fade-in duration-200">
          <div className="bg-white border border-[#DCE6F1] rounded-2xl w-full max-w-3xl max-h-[90vh] flex flex-col shadow-2xl overflow-hidden font-mono text-[#172B4D]">
            {/* Modal Header */}
            <div className="p-5 border-b border-[#DCE6F1] flex items-center justify-between bg-[#F4F8FF]">
              <div className="flex items-center gap-3">
                <div className={`p-2 rounded-xl ${
                  selectedEmail.display_classification === 'Phishing'
                    ? 'bg-red-100 text-red-600 border border-red-200'
                    : selectedEmail.display_classification === 'Suspicious'
                    ? 'bg-amber-100 text-amber-700 border border-amber-200'
                    : 'bg-emerald-100 text-emerald-700 border border-emerald-200'
                }`}>
                  <Mail className="w-5 h-5" />
                </div>
                <div>
                  <h3 className="text-sm font-bold text-[#163B70] line-clamp-1">{selectedEmail.subject}</h3>
                  <div className="flex items-center gap-2 mt-0.5 text-xs text-[#64748B]">
                    <span className="uppercase text-[#2563EB] font-bold">{selectedEmail.source === 'gmail' ? 'Gmail API' : 'Gateway Sink'}</span>
                    <span>•</span>
                    <span>{selectedEmail.received_at ? new Date(selectedEmail.received_at).toLocaleString() : 'N/A'}</span>
                  </div>
                </div>
              </div>
              <button
                onClick={() => setSelectedEmail(null)}
                className="p-1.5 rounded-lg text-[#64748B] hover:text-[#163B70] hover:bg-[#E2E8F0] transition-colors cursor-pointer"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            {/* Modal Body */}
            <div className="p-6 overflow-y-auto space-y-5 text-xs">
              {/* Telemetry Overview Grid */}
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 p-4 rounded-xl bg-[#F4F8FF] border border-[#DCE6F1]">
                <div>
                  <span className="text-[11px] text-[#64748B] uppercase block">Sender</span>
                  <span className="text-[#163B70] font-semibold break-all">
                    {selectedEmail.sender_name ? `${selectedEmail.sender_name} <${selectedEmail.sender}>` : selectedEmail.sender}
                  </span>
                </div>
                <div>
                  <span className="text-[11px] text-[#64748B] uppercase block">Recipient</span>
                  <span className="text-[#172B4D] break-all">{selectedEmail.recipient || 'Not specified'}</span>
                </div>
                <div>
                  <span className="text-[11px] text-[#64748B] uppercase block">Folder & Labels</span>
                  <div className="flex items-center gap-1.5 flex-wrap mt-0.5">
                    <span className={`inline-block px-2 py-0.5 rounded text-[10px] font-bold uppercase ${
                      selectedEmail.folder?.toUpperCase() === 'SPAM'
                        ? 'bg-amber-100 text-amber-800 border border-amber-300'
                        : 'bg-blue-50 text-blue-700 border border-blue-200'
                    }`}>
                      {selectedEmail.folder || 'INBOX'}
                    </span>
                    {selectedEmail.labels && selectedEmail.labels.map((lbl, idx) => (
                      <span key={idx} className="inline-block px-1.5 py-0.5 rounded text-[9px] font-mono bg-slate-100 text-slate-600 border border-slate-200">
                        {lbl}
                      </span>
                    ))}
                  </div>
                </div>
                <div>
                  <span className="text-[11px] text-[#64748B] uppercase block">Risk Score & Classification</span>
                  <div className="flex items-center gap-2 mt-0.5">
                    <span className="text-lg font-bold text-[#163B70]">
                      {selectedEmail.risk_score !== null ? `${Math.round(selectedEmail.risk_score)}%` : 'Pending'}
                    </span>
                    <span className={`inline-block px-2.5 py-0.5 rounded text-xs font-bold uppercase ${
                      selectedEmail.display_classification === 'Phishing'
                        ? 'bg-red-50 text-red-700 border border-red-200'
                        : selectedEmail.display_classification === 'Suspicious'
                        ? 'bg-amber-50 text-amber-800 border border-amber-200'
                        : 'bg-emerald-50 text-emerald-700 border border-emerald-200'
                    }`}>
                      {selectedEmail.display_classification}
                    </span>
                  </div>
                </div>
              </div>

              {/* Forensic Reasons */}
              <div>
                <h4 className="text-xs uppercase font-bold text-[#163B70] tracking-wider mb-2">Detection Reasons & Findings</h4>
                <div className="space-y-1.5">
                  {selectedEmail.detection_reasons.map((r, i) => (
                    <div key={i} className="p-2.5 rounded-lg bg-[#F4F8FF] border border-[#DCE6F1] text-[#172B4D] flex items-start gap-2">
                      <ShieldAlert className="w-4 h-4 text-[#2563EB] shrink-0 mt-0.5" />
                      <span>{r}</span>
                    </div>
                  ))}
                </div>
              </div>

              {/* URLs Section */}
              {selectedEmail.urls.length > 0 && (
                <div>
                  <h4 className="text-xs uppercase font-bold text-[#163B70] tracking-wider mb-2">
                    Extracted URLs ({selectedEmail.urls.length})
                  </h4>
                  <div className="space-y-1.5 max-h-36 overflow-y-auto">
                    {selectedEmail.urls.map((u, i) => (
                      <div key={i} className="p-2 rounded bg-[#F4F8FF] border border-[#DCE6F1] flex items-center justify-between text-[11px]">
                        <span className="text-[#172B4D] truncate max-w-[450px]" title={u}>{u.replace('http', 'hxxp')}</span>
                        <span className="text-amber-700 font-bold shrink-0">Analyzed</span>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* Attachments Section */}
              {selectedEmail.attachments.length > 0 && (
                <div>
                  <h4 className="text-xs uppercase font-bold text-[#163B70] tracking-wider mb-2">
                    Attachments ({selectedEmail.attachments.length})
                  </h4>
                  <div className="space-y-1.5">
                    {selectedEmail.attachments.map((att, i) => (
                      <div key={i} className="p-2.5 rounded bg-[#F4F8FF] border border-[#DCE6F1] flex items-center justify-between text-[11px]">
                        <div className="flex items-center gap-2">
                          <Paperclip className="w-4 h-4 text-[#2563EB]" />
                          <span className="text-[#163B70] font-semibold">{att.filename}</span>
                          <span className="text-[#64748B]">({Math.round((att.size_bytes || 0) / 1024)} KB)</span>
                        </div>
                        <span className="text-emerald-700 font-bold">Static Verified</span>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* Email Content Preview (Sanitized, no scripts or remote tracking) */}
              <div>
                <h4 className="text-xs uppercase font-bold text-[#163B70] tracking-wider mb-2">
                  Sanitized Email Body Preview (Safe Render)
                </h4>
                <div className="p-4 rounded-xl bg-[#F4F8FF] border border-[#DCE6F1] text-[#172B4D] whitespace-pre-wrap font-mono text-xs max-h-48 overflow-y-auto leading-relaxed">
                  {selectedEmail.body || '(Email body is empty or contains no readable plaintext)'}
                </div>
              </div>
            </div>

            {/* Modal Footer */}
            <div className="p-4 border-t border-[#DCE6F1] bg-[#F4F8FF] flex items-center justify-between">
              <span className="text-[11px] text-[#64748B]">PhishGuard Security Gateway Analysis</span>
              <button
                onClick={() => setSelectedEmail(null)}
                className="px-4 py-2 rounded-xl bg-[#2563EB] hover:bg-[#1D4ED8] text-white font-bold text-xs transition-colors cursor-pointer"
              >
                Close Details
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
