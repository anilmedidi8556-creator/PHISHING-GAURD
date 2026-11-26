import React, { useState, useEffect, useCallback } from 'react';
import { useSearchParams } from 'react-router-dom';
import {
  Mail,
  Shield,
  RefreshCw,
  Sliders,
  CheckCircle,
  AlertTriangle,
  XCircle,
  Trash2,
  ExternalLink,
  Clock,
  Activity,
  Inbox,
  Lock,
  ChevronRight,
  Info,
  KeyRound,
  X,
  Play,
  Search,
  CheckSquare,
  Square,
  FileText,
  Paperclip,
  Check,
  AlertCircle,
  Filter,
  Eye,
  RotateCcw,
} from 'lucide-react';
import { Sidebar } from '../../components/layout/Sidebar';
import { TopNav } from '../../components/layout/TopNav';
import { Card, CardContent, CardHeader, CardTitle } from '../../components/ui/Card';
import { Button } from '../../components/ui/Button';
import { Badge } from '../../components/ui/Badge';
import { integrationsApi } from '../../api/integrations';
import { emailScannerApi } from '../../api/emailScanner';
import {
  EmailIntegration,
  EmailSyncLog,
  IntegrationOverview,
  SettingsUpdatePayload,
  MailboxMessage,
  MailboxScanResult,
  ScannerStatus,
} from '../../types/integration';

export const EmailIntegrationsPage: React.FC = () => {
  const [isMobileMenuOpen, setIsMobileMenuOpen] = useState(false);
  const [searchParams, setSearchParams] = useSearchParams();

  // Tab State: 'accounts' | 'inbox' | 'history'
  const [activeTab, setActiveTab] = useState<'accounts' | 'inbox' | 'history'>('inbox');

  // Overview, Accounts & Telemetry
  const [overview, setOverview] = useState<IntegrationOverview | null>(null);
  const [scannerStatus, setScannerStatus] = useState<ScannerStatus | null>(null);
  const [loading, setLoading] = useState(true);
  const [syncingId, setSyncingId] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<{ type: 'success' | 'error'; message: string } | null>(null);

  // Messages State
  const [messages, setMessages] = useState<MailboxMessage[]>([]);
  const [loadingMessages, setLoadingMessages] = useState(false);
  const [selectedMessageIds, setSelectedMessageIds] = useState<string[]>([]);
  const [searchQuery, setSearchQuery] = useState('');
  const [providerFilter, setProviderFilter] = useState<string>('all');
  const [statusFilter, setStatusFilter] = useState<string>('all');
  const [scanningInProgress, setScanningInProgress] = useState(false);

  // Forensic Result Modal
  const [inspectMessage, setInspectMessage] = useState<MailboxMessage | null>(null);
  const [inspectResult, setInspectResult] = useState<MailboxScanResult | null>(null);
  const [loadingInspect, setLoadingInspect] = useState(false);

  // Settings Modal State
  const [selectedAccount, setSelectedAccount] = useState<EmailIntegration | null>(null);
  const [settingsForm, setSettingsForm] = useState<SettingsUpdatePayload>({});
  const [savingSettings, setSavingSettings] = useState(false);

  // Logs Modal State
  const [logsAccount, setLogsAccount] = useState<EmailIntegration | null>(null);
  const [accountLogs, setAccountLogs] = useState<EmailSyncLog[]>([]);
  const [loadingLogs, setLoadingLogs] = useState(false);

  // Demo Modal State
  const [connectModalProvider, setConnectModalProvider] = useState<'gmail' | 'outlook' | null>(null);
  const [demoEmail, setDemoEmail] = useState('');
  const [connectingDemo, setConnectingDemo] = useState(false);

  // Load Overview & Scanner Telemetry
  const loadData = useCallback(async () => {
    try {
      setLoading(true);
      const [ovData, statData] = await Promise.all([
        integrationsApi.getOverview(),
        emailScannerApi.getStatus(),
      ]);
      setOverview(ovData);
      setScannerStatus(statData);
    } catch (err) {
      console.error('Failed to load mailbox telemetry:', err);
      setFeedback({ type: 'error', message: 'Failed to load mailbox telemetry.' });
    } finally {
      setLoading(false);
    }
  }, []);

  // Load Messages
  const loadMessages = useCallback(async () => {
    try {
      setLoadingMessages(true);
      const data = await emailScannerApi.listMessages({
        provider: providerFilter !== 'all' ? providerFilter : undefined,
        scan_status: statusFilter !== 'all' ? statusFilter : undefined,
        search: searchQuery.trim() || undefined,
        limit: 50,
      });
      setMessages(data);
    } catch (err) {
      console.error('Failed to load mailbox messages:', err);
    } finally {
      setLoadingMessages(false);
    }
  }, [providerFilter, statusFilter, searchQuery]);

  useEffect(() => {
    loadData();
    loadMessages();
  }, [loadData, loadMessages]);

  // Handle incoming OAuth redirect query parameters
  useEffect(() => {
    const oauthCode = searchParams.get('oauth_code') || searchParams.get('code');
    const provider = searchParams.get('provider') as 'gmail' | 'outlook' | null;
    const error = searchParams.get('error');
    const statusParam = searchParams.get('status');

    if (error) {
      setFeedback({ type: 'error', message: `OAuth authorization error: ${error}` });
      setSearchParams({});
    } else if (statusParam === 'connected' && provider) {
      setFeedback({ type: 'success', message: `Successfully connected ${provider.toUpperCase()} mailbox!` });
      loadData();
      loadMessages();
      setSearchParams({});
    } else if (oauthCode && provider) {
      const finishOAuth = async () => {
        try {
          setLoading(true);
          await integrationsApi.submitCallback(provider, oauthCode);
          setFeedback({ type: 'success', message: `Successfully connected ${provider.toUpperCase()} mailbox!` });
          await loadData();
          await loadMessages();
        } catch (err: any) {
          setFeedback({
            type: 'error',
            message: err.response?.data?.detail || `Failed to complete ${provider} authorization.`,
          });
        } finally {
          setSearchParams({});
          setLoading(false);
        }
      };
      finishOAuth();
    }
  }, [searchParams, setSearchParams, loadData, loadMessages]);

  // OAuth Initiation Actions
  const handleConnect = async (provider: 'gmail' | 'outlook') => {
    try {
      const res = provider === 'gmail' 
        ? await emailScannerApi.initGmailOAuth()
        : await emailScannerApi.initOutlookOAuth();
      window.location.href = res.auth_url;
    } catch (err: any) {
      setFeedback({
        type: 'error',
        message: err.response?.data?.detail || `Failed to initiate ${provider} OAuth consent.`,
      });
    }
  };

  // Disconnect Action
  const handleDisconnect = async (acc: EmailIntegration) => {
    if (!window.confirm(`Disconnect ${acc.provider.toUpperCase()} mailbox (${acc.mailbox_email})? Tokens will be revoked.`)) return;
    try {
      setLoading(true);
      if (acc.provider === 'gmail') {
        await emailScannerApi.disconnectGmail(acc.id);
      } else {
        await emailScannerApi.disconnectOutlook(acc.id);
      }
      setFeedback({ type: 'success', message: `Disconnected ${acc.mailbox_email}.` });
      await loadData();
      await loadMessages();
    } catch (err: any) {
      setFeedback({
        type: 'error',
        message: err.response?.data?.detail || 'Failed to disconnect account.',
      });
    } finally {
      setLoading(false);
    }
  };

  // Manual Sync Action
  const handleSyncAccount = async (acc: EmailIntegration) => {
    try {
      setSyncingId(acc.id);
      const log = acc.provider === 'gmail'
        ? await emailScannerApi.syncGmail(acc.id, 20)
        : await emailScannerApi.syncOutlook(acc.id, 20);
      setFeedback({
        type: 'success',
        message: `Sync completed: ${log.messages_inspected} inspected, ${log.threats_detected} threats flagged.`,
      });
      await loadData();
      await loadMessages();
    } catch (err: any) {
      setFeedback({
        type: 'error',
        message: err.response?.data?.detail || 'Failed to synchronize mailbox.',
      });
    } finally {
      setSyncingId(null);
    }
  };

  // Scan Actions
  const handleScanSingle = async (messageId: string) => {
    try {
      setScanningInProgress(true);
      const res = await emailScannerApi.scanSingleMessage(messageId);
      setFeedback({
        type: 'success',
        message: `Analysis completed: Classified as ${res.classification} (Risk Score: ${res.overall_risk_score}/100)`,
      });
      await loadMessages();
      await loadData();
    } catch (err: any) {
      setFeedback({ type: 'error', message: err.response?.data?.detail || 'Failed to scan message.' });
    } finally {
      setScanningInProgress(false);
    }
  };

  const handleRescanSingle = async (messageId: string) => {
    try {
      setScanningInProgress(true);
      const res = await emailScannerApi.rescanMessage(messageId);
      setFeedback({
        type: 'success',
        message: `Rescan completed: Classified as ${res.classification} (Risk Score: ${res.overall_risk_score}/100)`,
      });
      await loadMessages();
      await loadData();
    } catch (err: any) {
      setFeedback({ type: 'error', message: err.response?.data?.detail || 'Failed to rescan message.' });
    } finally {
      setScanningInProgress(false);
    }
  };

  const handleScanSelected = async () => {
    if (selectedMessageIds.length === 0) return;
    try {
      setScanningInProgress(true);
      const res = await emailScannerApi.scanSelectedMessages(selectedMessageIds, true);
      setFeedback({
        type: 'success',
        message: `Bulk scanning finished for ${res.length} messages.`,
      });
      setSelectedMessageIds([]);
      await loadMessages();
      await loadData();
    } catch (err: any) {
      setFeedback({ type: 'error', message: err.response?.data?.detail || 'Failed to scan selected messages.' });
    } finally {
      setScanningInProgress(false);
    }
  };

  // Selection Toggles
  const handleToggleSelectAll = () => {
    if (selectedMessageIds.length === messages.length) {
      setSelectedMessageIds([]);
    } else {
      setSelectedMessageIds(messages.map((m) => m.id));
    }
  };

  const handleToggleSelectOne = (id: string) => {
    if (selectedMessageIds.includes(id)) {
      setSelectedMessageIds(selectedMessageIds.filter((item) => item !== id));
    } else {
      setSelectedMessageIds([...selectedMessageIds, id]);
    }
  };

  // Open Forensic Details
  const handleInspect = async (msg: MailboxMessage) => {
    setInspectMessage(msg);
    setInspectResult(msg.scan_result || null);
    if (!msg.scan_result) {
      try {
        setLoadingInspect(true);
        const detailed = await emailScannerApi.getMessageDetail(msg.id);
        setInspectMessage(detailed);
        setInspectResult(detailed.scan_result || null);
      } catch (err) {
        console.error('Failed to load message forensic detail:', err);
      } finally {
        setLoadingInspect(false);
      }
    }
  };

  // Settings Modal Actions
  const handleOpenSettings = (acc: EmailIntegration) => {
    setSelectedAccount(acc);
    setSettingsForm({
      display_name: acc.display_name || '',
      sync_interval_seconds: acc.sync_interval_seconds || 60,
      auto_sync_enabled: acc.auto_sync_enabled,
      action_on_threat: acc.action_on_threat,
      apply_provider_label: acc.apply_provider_label,
      provider_label_name: acc.provider_label_name,
    });
  };

  const handleSaveSettings = async () => {
    if (!selectedAccount) return;
    try {
      setSavingSettings(true);
      await emailScannerApi.updateAccountSettings(selectedAccount.id, settingsForm);
      setFeedback({ type: 'success', message: 'Settings saved successfully.' });
      setSelectedAccount(null);
      await loadData();
    } catch (err: any) {
      setFeedback({
        type: 'error',
        message: err.response?.data?.detail || 'Failed to update settings.',
      });
    } finally {
      setSavingSettings(false);
    }
  };

  // Logs Modal Actions
  const handleOpenLogs = async (acc: EmailIntegration) => {
    setLogsAccount(acc);
    try {
      setLoadingLogs(true);
      const logs = await integrationsApi.getLogs(acc.id);
      setAccountLogs(logs);
    } catch (err) {
      console.error('Failed to fetch sync telemetry logs:', err);
    } finally {
      setLoadingLogs(false);
    }
  };

  // Demo Direct Connect
  const handleDemoConnect = async () => {
    if (!connectModalProvider || !demoEmail.trim()) return;
    try {
      setConnectingDemo(true);
      const code = `demo-${connectModalProvider}-${Date.now()}`;
      await integrationsApi.submitCallback(connectModalProvider, code);
      setFeedback({
        type: 'success',
        message: `Linked ${connectModalProvider.toUpperCase()} demo mailbox: ${demoEmail}`,
      });
      setConnectModalProvider(null);
      setDemoEmail('');
      await loadData();
      await loadMessages();
    } catch (err: any) {
      setFeedback({
        type: 'error',
        message: err.response?.data?.detail || 'Failed to link demo mailbox.',
      });
    } finally {
      setConnectingDemo(false);
    }
  };

  const accounts = overview?.accounts || [];
  const gmailAccount = accounts.find((a) => a.provider === 'gmail' && a.status === 'connected');
  const outlookAccount = accounts.find((a) => a.provider === 'outlook' && a.status === 'connected');

  return (
    <div className="flex h-screen bg-[#F4F8FF] text-[#172B4D] overflow-hidden font-sans">
      <Sidebar isMobileOpen={isMobileMenuOpen} onMobileClose={() => setIsMobileMenuOpen(false)} />

      <div className="flex-1 flex flex-col min-w-0 overflow-y-auto">
        <TopNav
          title="Mailbox Integrations & Automated Threat Scanner"
          subtitle="Enterprise Google Workspace & Microsoft 365 Ingestion, Real-Time In-Box Monitoring, and Forensic Multi-Vector Scanning"
          onMobileMenuToggle={() => setIsMobileMenuOpen(!isMobileMenuOpen)}
        />

        <main className="p-6 max-w-7xl mx-auto w-full space-y-6">
          {/* Feedback Banner */}
          {feedback && (
            <div
              className={`p-4 rounded-xl border flex items-center justify-between shadow-sm animate-in fade-in duration-200 ${
                feedback.type === 'success'
                  ? 'bg-emerald-50 border-emerald-200 text-emerald-800'
                  : 'bg-rose-50 border-rose-200 text-rose-800'
              }`}
            >
              <div className="flex items-center space-x-3">
                {feedback.type === 'success' ? (
                  <CheckCircle className="w-5 h-5 text-emerald-600 flex-shrink-0" />
                ) : (
                  <AlertTriangle className="w-5 h-5 text-rose-600 flex-shrink-0" />
                )}
                <span className="text-sm font-medium">{feedback.message}</span>
              </div>
              <button
                onClick={() => setFeedback(null)}
                className="text-slate-400 hover:text-slate-600 transition"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
          )}

          {/* KPI Statistics Ribbon */}
          <div className="grid grid-cols-2 md:grid-cols-4 lg:grid-cols-7 gap-3">
            {/* Gmail Status */}
            <Card className="border border-[#DCE6F1] bg-white shadow-sm p-3">
              <div className="text-xs font-semibold text-slate-500 uppercase tracking-wider">Gmail Status</div>
              <div className="mt-1 flex items-center space-x-2">
                <span
                  className={`w-2.5 h-2.5 rounded-full ${
                    scannerStatus?.connected_gmail_status === 'connected' ? 'bg-emerald-500' : 'bg-slate-300'
                  }`}
                />
                <span className="text-sm font-semibold capitalize text-[#163B70]">
                  {scannerStatus?.connected_gmail_status || 'Disconnected'}
                </span>
              </div>
            </Card>

            {/* Outlook Status */}
            <Card className="border border-[#DCE6F1] bg-white shadow-sm p-3">
              <div className="text-xs font-semibold text-slate-500 uppercase tracking-wider">Outlook Status</div>
              <div className="mt-1 flex items-center space-x-2">
                <span
                  className={`w-2.5 h-2.5 rounded-full ${
                    scannerStatus?.connected_outlook_status === 'connected' ? 'bg-emerald-500' : 'bg-slate-300'
                  }`}
                />
                <span className="text-sm font-semibold capitalize text-[#163B70]">
                  {scannerStatus?.connected_outlook_status || 'Disconnected'}
                </span>
              </div>
            </Card>

            {/* Total Ingested */}
            <Card className="border border-[#DCE6F1] bg-white shadow-sm p-3">
              <div className="text-xs font-semibold text-slate-500 uppercase tracking-wider">Total Ingested</div>
              <div className="mt-1 text-xl font-bold text-[#163B70]">
                {scannerStatus?.total_received ?? 0}
              </div>
            </Card>

            {/* Total Scanned */}
            <Card className="border border-[#DCE6F1] bg-white shadow-sm p-3">
              <div className="text-xs font-semibold text-slate-500 uppercase tracking-wider">Total Scanned</div>
              <div className="mt-1 text-xl font-bold text-[#2563EB]">
                {scannerStatus?.total_scanned ?? 0}
              </div>
            </Card>

            {/* Safe Emails */}
            <Card className="border border-[#DCE6F1] bg-white shadow-sm p-3">
              <div className="text-xs font-semibold text-slate-500 uppercase tracking-wider">Safe Emails</div>
              <div className="mt-1 text-xl font-bold text-emerald-600">
                {scannerStatus?.safe_emails ?? 0}
              </div>
            </Card>

            {/* Suspicious Emails */}
            <Card className="border border-[#DCE6F1] bg-white shadow-sm p-3">
              <div className="text-xs font-semibold text-slate-500 uppercase tracking-wider">Suspicious</div>
              <div className="mt-1 text-xl font-bold text-amber-600">
                {scannerStatus?.suspicious_emails ?? 0}
              </div>
            </Card>

            {/* Malicious Emails */}
            <Card className="border border-[#DCE6F1] bg-white shadow-sm p-3">
              <div className="text-xs font-semibold text-slate-500 uppercase tracking-wider">Malicious Blocked</div>
              <div className="mt-1 text-xl font-bold text-rose-600">
                {scannerStatus?.malicious_emails ?? 0}
              </div>
            </Card>
          </div>

          {/* Navigation Tabs Header */}
          <div className="border-b border-[#DCE6F1] flex items-center justify-between">
            <div className="flex space-x-8">
              <button
                onClick={() => setActiveTab('inbox')}
                className={`py-3 px-1 border-b-2 font-medium text-sm flex items-center space-x-2 transition ${
                  activeTab === 'inbox'
                    ? 'border-[#2563EB] text-[#2563EB] font-semibold'
                    : 'border-transparent text-slate-500 hover:text-slate-700 hover:border-slate-300'
                }`}
              >
                <Inbox className="w-4 h-4" />
                <span>Inbox Monitoring & Manual Scanner</span>
                {messages.length > 0 && (
                  <span className="bg-[#EFF6FF] text-[#2563EB] py-0.5 px-2 rounded-full text-xs font-semibold">
                    {messages.length}
                  </span>
                )}
              </button>

              <button
                onClick={() => setActiveTab('accounts')}
                className={`py-3 px-1 border-b-2 font-medium text-sm flex items-center space-x-2 transition ${
                  activeTab === 'accounts'
                    ? 'border-[#2563EB] text-[#2563EB] font-semibold'
                    : 'border-transparent text-slate-500 hover:text-slate-700 hover:border-slate-300'
                }`}
              >
                <KeyRound className="w-4 h-4" />
                <span>Connected Accounts</span>
                <span className="bg-[#EFF6FF] text-[#2563EB] py-0.5 px-2 rounded-full text-xs font-semibold">
                  {accounts.length}
                </span>
              </button>

              <button
                onClick={() => setActiveTab('history')}
                className={`py-3 px-1 border-b-2 font-medium text-sm flex items-center space-x-2 transition ${
                  activeTab === 'history'
                    ? 'border-[#2563EB] text-[#2563EB] font-semibold'
                    : 'border-transparent text-slate-500 hover:text-slate-700 hover:border-slate-300'
                }`}
              >
                <Activity className="w-4 h-4" />
                <span>Sync History & Telemetry</span>
              </button>
            </div>

            <div className="flex items-center space-x-2">
              <Button
                variant="outline"
                size="sm"
                onClick={() => {
                  loadData();
                  loadMessages();
                }}
                disabled={loading || loadingMessages}
                className="flex items-center space-x-1.5 text-xs text-slate-600"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${loading || loadingMessages ? 'animate-spin' : ''}`} />
                <span>Refresh Data</span>
              </Button>
            </div>
          </div>

          {/* TAB 1: INBOX MONITORING & MANUAL SCANNER */}
          {activeTab === 'inbox' && (
            <div className="space-y-4">
              {/* Filter and Action Toolbar */}
              <div className="bg-white p-4 rounded-xl border border-slate-200 shadow-sm flex flex-col sm:flex-row gap-3 sm:items-center sm:justify-between">
                {/* Search & Select Filters */}
                <div className="flex flex-1 items-center space-x-3">
                  <div className="relative flex-1 max-w-sm">
                    <Search className="w-4 h-4 text-slate-400 absolute left-3 top-3" />
                    <input
                      type="text"
                      placeholder="Search subject or sender..."
                      value={searchQuery}
                      onChange={(e) => setSearchQuery(e.target.value)}
                      className="w-full pl-9 pr-3 py-2 text-sm border border-slate-200 rounded-lg focus:outline-none focus:ring-2 focus:ring-indigo-500 bg-slate-50"
                    />
                  </div>

                  <select
                    value={providerFilter}
                    onChange={(e) => setProviderFilter(e.target.value)}
                    className="border border-slate-200 rounded-lg text-sm py-2 px-3 bg-slate-50 text-slate-700 focus:outline-none"
                  >
                    <option value="all">All Providers</option>
                    <option value="gmail">Google (Gmail)</option>
                    <option value="outlook">Microsoft (Outlook)</option>
                  </select>

                  <select
                    value={statusFilter}
                    onChange={(e) => setStatusFilter(e.target.value)}
                    className="border border-slate-200 rounded-lg text-sm py-2 px-3 bg-slate-50 text-slate-700 focus:outline-none"
                  >
                    <option value="all">All Classifications</option>
                    <option value="Safe">Safe</option>
                    <option value="Suspicious">Suspicious</option>
                    <option value="Malicious">Malicious</option>
                    <option value="Pending">Pending</option>
                  </select>
                </div>

                {/* Bulk Actions */}
                <div className="flex items-center space-x-2">
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={handleToggleSelectAll}
                    className="text-xs flex items-center space-x-1.5"
                  >
                    {selectedMessageIds.length === messages.length && messages.length > 0 ? (
                      <>
                        <CheckSquare className="w-3.5 h-3.5 text-indigo-600" />
                        <span>Deselect All</span>
                      </>
                    ) : (
                      <>
                        <Square className="w-3.5 h-3.5 text-slate-400" />
                        <span>Select All</span>
                      </>
                    )}
                  </Button>

                  <Button
                    variant="primary"
                    size="sm"
                    onClick={handleScanSelected}
                    disabled={selectedMessageIds.length === 0 || scanningInProgress}
                    className="text-xs flex items-center space-x-1.5 bg-indigo-600 hover:bg-indigo-700 text-white"
                  >
                    <Play className={`w-3.5 h-3.5 ${scanningInProgress ? 'animate-spin' : ''}`} />
                    <span>Scan Selected ({selectedMessageIds.length})</span>
                  </Button>
                </div>
              </div>

              {/* Messages Table */}
              <div className="bg-white rounded-xl border border-slate-200 shadow-sm overflow-hidden">
                {loadingMessages ? (
                  <div className="p-12 text-center text-slate-500 flex flex-col items-center justify-center space-y-3">
                    <RefreshCw className="w-8 h-8 animate-spin text-indigo-500" />
                    <p className="text-sm font-medium">Scanning connected mailboxes for incoming messages...</p>
                  </div>
                ) : messages.length === 0 ? (
                  <div className="p-12 text-center text-slate-500 flex flex-col items-center justify-center space-y-3">
                    <Inbox className="w-12 h-12 text-slate-300 stroke-[1.5]" />
                    <p className="text-base font-semibold text-slate-700">No Mailbox Messages Available</p>
                    <p className="text-xs text-slate-400 max-w-sm">
                      Connect a Google or Microsoft mailbox or trigger an on-demand sync from the "Connected Accounts" tab.
                    </p>
                    <Button
                      variant="outline"
                      size="sm"
                      onClick={() => setActiveTab('accounts')}
                      className="mt-2 text-xs text-indigo-600 border-indigo-200"
                    >
                      Connect Mailbox Now
                    </Button>
                  </div>
                ) : (
                  <div className="overflow-x-auto">
                    <table className="w-full text-left text-sm border-collapse">
                      <thead>
                        <tr className="bg-slate-50/75 border-b border-slate-200 text-xs font-semibold text-slate-500 uppercase tracking-wider">
                          <th className="py-3 px-4 w-10">
                            <input
                              type="checkbox"
                              checked={selectedMessageIds.length === messages.length && messages.length > 0}
                              onChange={handleToggleSelectAll}
                              className="rounded border-slate-300 text-indigo-600 focus:ring-indigo-500 cursor-pointer"
                            />
                          </th>
                          <th className="py-3 px-4">Provider</th>
                          <th className="py-3 px-4">Sender</th>
                          <th className="py-3 px-4">Subject & Preview</th>
                          <th className="py-3 px-4">Received</th>
                          <th className="py-3 px-4">Scan Status</th>
                          <th className="py-3 px-4">Risk Score</th>
                          <th className="py-3 px-4 text-right">Actions</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-100">
                        {messages.map((msg) => {
                          const isSelected = selectedMessageIds.includes(msg.id);
                          const classification = msg.scan_result?.classification || 'Pending';
                          const riskScore = msg.scan_result?.overall_risk_score ?? null;

                          return (
                            <tr
                              key={msg.id}
                              className={`hover:bg-slate-50/80 transition cursor-pointer ${
                                isSelected ? 'bg-indigo-50/40' : ''
                              }`}
                            >
                              <td className="py-3.5 px-4" onClick={(e) => e.stopPropagation()}>
                                <input
                                  type="checkbox"
                                  checked={isSelected}
                                  onChange={() => handleToggleSelectOne(msg.id)}
                                  className="rounded border-slate-300 text-indigo-600 focus:ring-indigo-500 cursor-pointer"
                                />
                              </td>

                              {/* Provider Badge */}
                              <td className="py-3.5 px-4 whitespace-nowrap">
                                {msg.provider === 'gmail' ? (
                                  <span className="inline-flex items-center px-2 py-0.5 rounded text-xs font-medium bg-red-50 text-red-700 border border-red-200">
                                    Google
                                  </span>
                                ) : (
                                  <span className="inline-flex items-center px-2 py-0.5 rounded text-xs font-medium bg-sky-50 text-sky-700 border border-sky-200">
                                    Outlook
                                  </span>
                                )}
                              </td>

                              {/* Sender */}
                              <td className="py-3.5 px-4">
                                <div className="font-medium text-slate-800 truncate max-w-[180px]">
                                  {msg.sender_name || msg.sender_email.split('@')[0]}
                                </div>
                                <div className="text-xs text-slate-400 truncate max-w-[180px]">
                                  {msg.sender_email}
                                </div>
                              </td>

                              {/* Subject & Preview */}
                              <td className="py-3.5 px-4 max-w-md">
                                <div className="flex items-center space-x-1.5 font-medium text-slate-800 truncate">
                                  <span>{msg.subject || '(no subject)'}</span>
                                  {msg.has_attachments && (
                                    <span
                                      title={`${msg.attachment_count} attachment(s)`}
                                      className="text-slate-400 inline-flex items-center text-xs"
                                    >
                                      <Paperclip className="w-3.5 h-3.5" />
                                    </span>
                                  )}
                                </div>
                                <div className="text-xs text-slate-400 truncate mt-0.5">
                                  {msg.snippet || 'No plain-text preview available.'}
                                </div>
                              </td>

                              {/* Received Date */}
                              <td className="py-3.5 px-4 whitespace-nowrap text-xs text-slate-500">
                                {new Date(msg.received_at).toLocaleString([], {
                                  month: 'short',
                                  day: 'numeric',
                                  hour: '2-digit',
                                  minute: '2-digit',
                                })}
                              </td>

                              {/* Scan Status Badge */}
                              <td className="py-3.5 px-4 whitespace-nowrap">
                                {classification === 'Safe' ? (
                                  <span className="inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-semibold bg-emerald-100 text-emerald-800">
                                    Safe
                                  </span>
                                ) : classification === 'Suspicious' ? (
                                  <span className="inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-semibold bg-amber-100 text-amber-800">
                                    Suspicious
                                  </span>
                                ) : classification === 'Malicious' ? (
                                  <span className="inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-semibold bg-rose-100 text-rose-800">
                                    Malicious
                                  </span>
                                ) : (
                                  <span className="inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-semibold bg-slate-100 text-slate-600">
                                    Pending
                                  </span>
                                )}
                              </td>

                              {/* Risk Score */}
                              <td className="py-3.5 px-4 whitespace-nowrap">
                                {riskScore !== null ? (
                                  <div className="flex items-center space-x-1.5">
                                    <span
                                      className={`text-xs font-bold ${
                                        riskScore >= 70
                                          ? 'text-rose-600'
                                          : riskScore >= 35
                                          ? 'text-amber-600'
                                          : 'text-emerald-600'
                                      }`}
                                    >
                                      {riskScore.toFixed(1)}
                                    </span>
                                    <span className="text-[10px] text-slate-400">/100</span>
                                  </div>
                                ) : (
                                  <span className="text-xs text-slate-400">—</span>
                                )}
                              </td>

                              {/* Action Buttons */}
                              <td className="py-3.5 px-4 text-right whitespace-nowrap" onClick={(e) => e.stopPropagation()}>
                                <div className="flex items-center justify-end space-x-1">
                                  {classification === 'Pending' ? (
                                    <Button
                                      variant="outline"
                                      size="sm"
                                      onClick={() => handleScanSingle(msg.id)}
                                      disabled={scanningInProgress}
                                      className="text-xs py-1 px-2.5 bg-indigo-50 hover:bg-indigo-100 text-indigo-700 border-indigo-200"
                                    >
                                      <Play className="w-3 h-3 mr-1" />
                                      Scan
                                    </Button>
                                  ) : (
                                    <Button
                                      variant="ghost"
                                      size="sm"
                                      onClick={() => handleRescanSingle(msg.id)}
                                      disabled={scanningInProgress}
                                      title="Rescan Message"
                                      className="text-xs p-1.5 text-slate-500 hover:text-slate-800"
                                    >
                                      <RotateCcw className="w-3.5 h-3.5" />
                                    </Button>
                                  )}

                                  <Button
                                    variant="ghost"
                                    size="sm"
                                    onClick={() => handleInspect(msg)}
                                    title="View Forensic Report"
                                    className="text-xs p-1.5 text-slate-500 hover:text-slate-800"
                                  >
                                    <Eye className="w-3.5 h-3.5 text-slate-600" />
                                  </Button>
                                </div>
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            </div>
          )}

          {/* TAB 2: CONNECTED ACCOUNTS */}
          {activeTab === 'accounts' && (
            <div className="space-y-6">
              {/* Account Cards */}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
                {/* Google Workspace / Gmail Card */}
                <Card className="border border-slate-200 shadow-sm bg-white overflow-hidden flex flex-col justify-between">
                  <CardHeader className="pb-4 border-b border-slate-100">
                    <div className="flex items-center justify-between">
                      <div className="flex items-center space-x-3">
                        <div className="w-10 h-10 rounded-xl bg-red-50 border border-red-100 flex items-center justify-center text-red-600 font-bold text-lg">
                          G
                        </div>
                        <div>
                          <CardTitle className="text-base font-semibold text-slate-900">
                            Google Workspace (Gmail)
                          </CardTitle>
                          <p className="text-xs text-slate-500">Official Gmail REST API v1 & OAuth 2.0</p>
                        </div>
                      </div>
                      <Badge
                        variant={gmailAccount ? 'success' : 'muted'}
                        className="text-xs font-semibold px-2.5 py-0.5"
                      >
                        {gmailAccount ? 'Connected' : 'Not Connected'}
                      </Badge>
                    </div>
                  </CardHeader>

                  <CardContent className="pt-4 space-y-4">
                    {gmailAccount ? (
                      <div className="space-y-3">
                        <div className="p-3 bg-slate-50 rounded-lg text-xs space-y-1.5 border border-slate-100">
                          <div className="flex justify-between">
                            <span className="text-slate-500">Mailbox Address:</span>
                            <span className="font-semibold text-slate-800">{gmailAccount.mailbox_email}</span>
                          </div>
                          <div className="flex justify-between">
                            <span className="text-slate-500">Auto-Scan Frequency:</span>
                            <span className="font-semibold text-slate-800">
                              Every {gmailAccount.sync_interval_seconds || 60} seconds
                            </span>
                          </div>
                          <div className="flex justify-between">
                            <span className="text-slate-500">Threat Mitigation:</span>
                            <span className="font-semibold text-slate-800 capitalize">
                              {gmailAccount.action_on_threat} (Tag: {gmailAccount.provider_label_name})
                            </span>
                          </div>
                          <div className="flex justify-between">
                            <span className="text-slate-500">Last Synced:</span>
                            <span className="font-semibold text-slate-800">
                              {gmailAccount.last_synced_at
                                ? new Date(gmailAccount.last_synced_at).toLocaleTimeString()
                                : 'Pending'}
                            </span>
                          </div>
                        </div>

                        <div className="flex items-center space-x-2 pt-2">
                          <Button
                            variant="outline"
                            size="sm"
                            onClick={() => handleSyncAccount(gmailAccount)}
                            disabled={syncingId === gmailAccount.id}
                            className="flex-1 text-xs"
                          >
                            <RefreshCw className={`w-3.5 h-3.5 mr-1.5 ${syncingId === gmailAccount.id ? 'animate-spin' : ''}`} />
                            Sync Now
                          </Button>
                          <Button
                            variant="outline"
                            size="sm"
                            onClick={() => handleOpenSettings(gmailAccount)}
                            className="text-xs px-2.5"
                            title="Configure Settings"
                          >
                            <Sliders className="w-3.5 h-3.5 text-slate-600" />
                          </Button>
                          <Button
                            variant="outline"
                            size="sm"
                            onClick={() => handleOpenLogs(gmailAccount)}
                            className="text-xs px-2.5"
                            title="View Sync History"
                          >
                            <Clock className="w-3.5 h-3.5 text-slate-600" />
                          </Button>
                          <Button
                            variant="ghost"
                            size="sm"
                            onClick={() => handleDisconnect(gmailAccount)}
                            className="text-xs text-rose-600 hover:bg-rose-50 px-2.5"
                            title="Disconnect Account"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </Button>
                        </div>
                      </div>
                    ) : (
                      <div className="space-y-4">
                        <p className="text-xs text-slate-600 leading-relaxed">
                          Connect your corporate or personal Google account. PhishGuard requests minimum read-only permissions (
                          <code className="text-[11px] bg-slate-100 px-1 py-0.5 rounded text-slate-700">gmail.readonly</code>
                          ) to inspect inbound lure messages without storing your Google password.
                        </p>
                        <div className="flex items-center space-x-2">
                          <Button
                            variant="primary"
                            size="sm"
                            onClick={() => handleConnect('gmail')}
                            className="flex-1 bg-red-600 hover:bg-red-700 text-white text-xs font-semibold py-2"
                          >
                            <KeyRound className="w-3.5 h-3.5 mr-1.5" />
                            Connect Google Account
                          </Button>
                          <Button
                            variant="outline"
                            size="sm"
                            onClick={() => {
                              setConnectModalProvider('gmail');
                              setDemoEmail('soc-lead@cyberdefense.corp');
                            }}
                            className="text-xs text-slate-600"
                          >
                            Demo Connect
                          </Button>
                        </div>
                      </div>
                    )}
                  </CardContent>
                </Card>

                {/* Microsoft 365 / Outlook Card */}
                <Card className="border border-slate-200 shadow-sm bg-white overflow-hidden flex flex-col justify-between">
                  <CardHeader className="pb-4 border-b border-slate-100">
                    <div className="flex items-center justify-between">
                      <div className="flex items-center space-x-3">
                        <div className="w-10 h-10 rounded-xl bg-sky-50 border border-sky-100 flex items-center justify-center text-sky-600 font-bold text-lg">
                          M
                        </div>
                        <div>
                          <CardTitle className="text-base font-semibold text-slate-900">
                            Microsoft 365 (Outlook)
                          </CardTitle>
                          <p className="text-xs text-slate-500">Microsoft Graph API v1.0 & Entra ID OAuth 2.0</p>
                        </div>
                      </div>
                      <Badge
                        variant={outlookAccount ? 'success' : 'muted'}
                        className="text-xs font-semibold px-2.5 py-0.5"
                      >
                        {outlookAccount ? 'Connected' : 'Not Connected'}
                      </Badge>
                    </div>
                  </CardHeader>

                  <CardContent className="pt-4 space-y-4">
                    {outlookAccount ? (
                      <div className="space-y-3">
                        <div className="p-3 bg-slate-50 rounded-lg text-xs space-y-1.5 border border-slate-100">
                          <div className="flex justify-between">
                            <span className="text-slate-500">Mailbox Address:</span>
                            <span className="font-semibold text-slate-800">{outlookAccount.mailbox_email}</span>
                          </div>
                          <div className="flex justify-between">
                            <span className="text-slate-500">Auto-Scan Frequency:</span>
                            <span className="font-semibold text-slate-800">
                              Every {outlookAccount.sync_interval_seconds || 60} seconds
                            </span>
                          </div>
                          <div className="flex justify-between">
                            <span className="text-slate-500">Threat Mitigation:</span>
                            <span className="font-semibold text-slate-800 capitalize">
                              {outlookAccount.action_on_threat} (Folder: Junk Email)
                            </span>
                          </div>
                          <div className="flex justify-between">
                            <span className="text-slate-500">Last Synced:</span>
                            <span className="font-semibold text-slate-800">
                              {outlookAccount.last_synced_at
                                ? new Date(outlookAccount.last_synced_at).toLocaleTimeString()
                                : 'Pending'}
                            </span>
                          </div>
                        </div>

                        <div className="flex items-center space-x-2 pt-2">
                          <Button
                            variant="outline"
                            size="sm"
                            onClick={() => handleSyncAccount(outlookAccount)}
                            disabled={syncingId === outlookAccount.id}
                            className="flex-1 text-xs"
                          >
                            <RefreshCw className={`w-3.5 h-3.5 mr-1.5 ${syncingId === outlookAccount.id ? 'animate-spin' : ''}`} />
                            Sync Now
                          </Button>
                          <Button
                            variant="outline"
                            size="sm"
                            onClick={() => handleOpenSettings(outlookAccount)}
                            className="text-xs px-2.5"
                            title="Configure Settings"
                          >
                            <Sliders className="w-3.5 h-3.5 text-slate-600" />
                          </Button>
                          <Button
                            variant="outline"
                            size="sm"
                            onClick={() => handleOpenLogs(outlookAccount)}
                            className="text-xs px-2.5"
                            title="View Sync History"
                          >
                            <Clock className="w-3.5 h-3.5 text-slate-600" />
                          </Button>
                          <Button
                            variant="ghost"
                            size="sm"
                            onClick={() => handleDisconnect(outlookAccount)}
                            className="text-xs text-rose-600 hover:bg-rose-50 px-2.5"
                            title="Disconnect Account"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </Button>
                        </div>
                      </div>
                    ) : (
                      <div className="space-y-4">
                        <p className="text-xs text-slate-600 leading-relaxed">
                          Connect your enterprise Microsoft 365 or Outlook.com account. Scans incoming emails using delegated permissions (
                          <code className="text-[11px] bg-slate-100 px-1 py-0.5 rounded text-slate-700">Mail.Read</code>
                          ) and encrypts OAuth access/refresh tokens at rest via AES-256-GCM.
                        </p>
                        <div className="flex items-center space-x-2">
                          <Button
                            variant="primary"
                            size="sm"
                            onClick={() => handleConnect('outlook')}
                            className="flex-1 bg-sky-600 hover:bg-sky-700 text-white text-xs font-semibold py-2"
                          >
                            <KeyRound className="w-3.5 h-3.5 mr-1.5" />
                            Connect Microsoft Account
                          </Button>
                          <Button
                            variant="outline"
                            size="sm"
                            onClick={() => {
                              setConnectModalProvider('outlook');
                              setDemoEmail('soc-lead@cyberdefense.corp');
                            }}
                            className="text-xs text-slate-600"
                          >
                            Demo Connect
                          </Button>
                        </div>
                      </div>
                    )}
                  </CardContent>
                </Card>
              </div>

              {/* Zero-Trust Security Callout */}
              <div className="bg-slate-100/75 rounded-xl p-4 border border-slate-200 text-xs text-slate-600 space-y-2">
                <div className="flex items-center space-x-2 font-semibold text-slate-800">
                  <Shield className="w-4 h-4 text-indigo-600" />
                  <span>Enterprise Privacy & Encryption Guarantees</span>
                </div>
                <p>
                  1. <strong>Zero-Password Storage:</strong> PhishGuard never asks for or stores user mailbox passwords. Authentication is handled exclusively through Google and Microsoft OAuth 2.0 consent portals.
                </p>
                <p>
                  2. <strong>AES-256-GCM Token Encryption:</strong> Access tokens and refresh tokens are encrypted at rest with authenticated 96-bit nonces derived cryptographically from your server environment secret key.
                </p>
                <p>
                  3. <strong>Isolated Attachment Inspection:</strong> File attachments are scanned in memory and temporary sandbox directories with path sanitization, double-extension detection, and SHA-256 hashing without ever executing code on host.
                </p>
              </div>
            </div>
          )}

          {/* TAB 3: SYNC HISTORY & TELEMETRY */}
          {activeTab === 'history' && (
            <Card className="border border-slate-200 shadow-sm bg-white overflow-hidden">
              <CardHeader className="border-b border-slate-100 pb-3">
                <CardTitle className="text-base font-semibold text-slate-900">
                  Mailbox Telemetry & Sync Audit Logs
                </CardTitle>
                <p className="text-xs text-slate-500">
                  Comprehensive audit history of background polling, incremental syncs, and flagged lures.
                </p>
              </CardHeader>
              <CardContent className="p-0">
                {accounts.length === 0 ? (
                  <div className="p-8 text-center text-slate-400 text-xs">
                    No connected accounts available.
                  </div>
                ) : (
                  <div className="divide-y divide-slate-100">
                    {accounts.map((acc) => (
                      <div key={acc.id} className="p-4 flex items-center justify-between hover:bg-slate-50 transition">
                        <div>
                          <div className="flex items-center space-x-2">
                            <span className="font-semibold text-sm text-slate-800">
                              {acc.display_name || acc.mailbox_email}
                            </span>
                            <span className="text-xs text-slate-400">({acc.provider.toUpperCase()})</span>
                            <Badge variant={acc.status === 'connected' ? 'success' : 'muted'} className="text-[10px]">
                              {acc.status}
                            </Badge>
                          </div>
                          <div className="text-xs text-slate-500 mt-1 flex items-center space-x-4">
                            <span>Inspected: {acc.total_messages_inspected}</span>
                            <span>Threats Blocked: {acc.total_threats_blocked}</span>
                            <span>
                              Last Sync: {acc.last_synced_at ? new Date(acc.last_synced_at).toLocaleString() : 'Never'}
                            </span>
                          </div>
                        </div>
                        <Button
                          variant="outline"
                          size="sm"
                          onClick={() => handleOpenLogs(acc)}
                          className="text-xs flex items-center space-x-1"
                        >
                          <Clock className="w-3.5 h-3.5 text-slate-500" />
                          <span>View Logs</span>
                        </Button>
                      </div>
                    ))}
                  </div>
                )}
              </CardContent>
            </Card>
          )}

          {/* FORENSIC SCAN RESULT MODAL */}
          {inspectMessage && (
            <div className="fixed inset-0 z-50 bg-slate-900/40 backdrop-blur-sm flex items-center justify-center p-4">
              <div className="bg-white rounded-2xl max-w-2xl w-full border border-slate-200 shadow-2xl overflow-hidden flex flex-col max-h-[90vh]">
                <div className="p-4 border-b border-slate-100 flex items-center justify-between bg-slate-50">
                  <div className="flex items-center space-x-2">
                    <Shield className="w-5 h-5 text-indigo-600" />
                    <h3 className="font-semibold text-base text-slate-800">Forensic Threat Analysis Report</h3>
                  </div>
                  <button
                    onClick={() => {
                      setInspectMessage(null);
                      setInspectResult(null);
                    }}
                    className="text-slate-400 hover:text-slate-600"
                  >
                    <X className="w-5 h-5" />
                  </button>
                </div>

                <div className="p-6 overflow-y-auto space-y-5 text-sm">
                  {/* Overview Ribbon */}
                  <div className="flex items-center justify-between p-4 rounded-xl bg-slate-50 border border-slate-200">
                    <div>
                      <div className="text-xs text-slate-500 uppercase font-semibold">Classification</div>
                      <div className="mt-1 flex items-center space-x-2">
                        {inspectResult?.classification === 'Safe' ? (
                          <span className="text-base font-bold text-emerald-600 flex items-center">
                            <CheckCircle className="w-5 h-5 mr-1" /> Safe
                          </span>
                        ) : inspectResult?.classification === 'Suspicious' ? (
                          <span className="text-base font-bold text-amber-600 flex items-center">
                            <AlertTriangle className="w-5 h-5 mr-1" /> Suspicious
                          </span>
                        ) : inspectResult?.classification === 'Malicious' ? (
                          <span className="text-base font-bold text-rose-600 flex items-center">
                            <XCircle className="w-5 h-5 mr-1" /> Malicious
                          </span>
                        ) : (
                          <span className="text-base font-bold text-slate-500">Pending Evaluation</span>
                        )}
                      </div>
                    </div>

                    <div className="text-right">
                      <div className="text-xs text-slate-500 uppercase font-semibold">Overall Risk Score</div>
                      <div className="mt-1 text-2xl font-black text-slate-900">
                        {inspectResult?.overall_risk_score !== undefined
                          ? inspectResult.overall_risk_score.toFixed(1)
                          : '—'}
                        <span className="text-xs text-slate-400 font-normal"> / 100</span>
                      </div>
                    </div>
                  </div>

                  {/* Message Metadata */}
                  <div className="space-y-2 text-xs border-b border-slate-100 pb-4">
                    <div className="flex justify-between">
                      <span className="text-slate-500">Subject:</span>
                      <span className="font-semibold text-slate-800 text-right">{inspectMessage.subject}</span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-slate-500">Sender:</span>
                      <span className="font-mono text-slate-800">{inspectMessage.sender_email}</span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-slate-500">Date Received:</span>
                      <span className="text-slate-700">{new Date(inspectMessage.received_at).toLocaleString()}</span>
                    </div>
                  </div>

                  {/* Authentication Badges */}
                  <div>
                    <h4 className="text-xs font-semibold text-slate-700 uppercase tracking-wider mb-2">
                      Header Security & Authentication
                    </h4>
                    <div className="grid grid-cols-3 gap-2">
                      <div className="p-2.5 rounded-lg border border-slate-200 bg-slate-50 text-center">
                        <div className="text-[10px] text-slate-500 uppercase font-semibold">SPF Record</div>
                        <div className="font-bold text-xs mt-0.5 capitalize text-slate-800">
                          {inspectResult?.sender_reputation?.spf || inspectMessage.auth_spf || 'Neutral'}
                        </div>
                      </div>
                      <div className="p-2.5 rounded-lg border border-slate-200 bg-slate-50 text-center">
                        <div className="text-[10px] text-slate-500 uppercase font-semibold">DKIM Signature</div>
                        <div className="font-bold text-xs mt-0.5 capitalize text-slate-800">
                          {inspectResult?.sender_reputation?.dkim || inspectMessage.auth_dkim || 'Pass'}
                        </div>
                      </div>
                      <div className="p-2.5 rounded-lg border border-slate-200 bg-slate-50 text-center">
                        <div className="text-[10px] text-slate-500 uppercase font-semibold">DMARC Policy</div>
                        <div className="font-bold text-xs mt-0.5 capitalize text-slate-800">
                          {inspectResult?.sender_reputation?.dmarc || inspectMessage.auth_dmarc || 'Pass'}
                        </div>
                      </div>
                    </div>
                  </div>

                  {/* Detection Reasons */}
                  {inspectResult?.detection_reasons && inspectResult.detection_reasons.length > 0 && (
                    <div>
                      <h4 className="text-xs font-semibold text-slate-700 uppercase tracking-wider mb-2">
                        Flagged Risk Indicators
                      </h4>
                      <ul className="space-y-1.5 text-xs">
                        {inspectResult.detection_reasons.map((reason, idx) => (
                          <li
                            key={idx}
                            className="p-2 rounded-lg bg-rose-50/75 border border-rose-100 text-rose-800 flex items-start space-x-2"
                          >
                            <AlertCircle className="w-4 h-4 text-rose-600 flex-shrink-0 mt-0.5" />
                            <span>{reason}</span>
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}

                  {/* Extracted URLs */}
                  {inspectResult?.suspicious_urls && inspectResult.suspicious_urls.length > 0 && (
                    <div>
                      <h4 className="text-xs font-semibold text-slate-700 uppercase tracking-wider mb-2">
                        Extracted Link Threat Scores
                      </h4>
                      <div className="border border-slate-200 rounded-lg overflow-hidden text-xs">
                        <table className="w-full text-left">
                          <thead className="bg-slate-50 text-slate-500">
                            <tr>
                              <th className="p-2">URL Target</th>
                              <th className="p-2 text-right">Risk Score</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-slate-100">
                            {inspectResult.suspicious_urls.map((u, i) => (
                              <tr key={i}>
                                <td className="p-2 font-mono truncate max-w-[320px]">{u.url}</td>
                                <td className="p-2 text-right font-bold text-rose-600">{u.risk_score}/100</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </div>
                  )}

                  {/* Attachments */}
                  {inspectMessage.attachments && inspectMessage.attachments.length > 0 && (
                    <div>
                      <h4 className="text-xs font-semibold text-slate-700 uppercase tracking-wider mb-2">
                        Attachment Inspection & Integrity
                      </h4>
                      <div className="space-y-2 text-xs">
                        {inspectMessage.attachments.map((att) => (
                          <div key={att.id} className="p-2.5 rounded-lg border border-slate-200 bg-slate-50 space-y-1">
                            <div className="flex justify-between font-medium">
                              <span className="text-slate-800">{att.filename}</span>
                              <span className="text-slate-500">{(att.file_size / 1024).toFixed(1)} KB</span>
                            </div>
                            <div className="text-[11px] font-mono text-slate-400 truncate">
                              SHA256: {att.sha256_hash}
                            </div>
                            <div className="text-[11px] text-slate-600">
                              Antivirus: <strong className="capitalize">{att.clamav_status}</strong> ({att.scan_notes || 'Clean'})
                            </div>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </div>

                <div className="p-4 border-t border-slate-100 bg-slate-50 flex justify-end">
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() => {
                      setInspectMessage(null);
                      setInspectResult(null);
                    }}
                    className="text-xs"
                  >
                    Close Report
                  </Button>
                </div>
              </div>
            </div>
          )}

          {/* SETTINGS MODAL */}
          {selectedAccount && (
            <div className="fixed inset-0 z-50 bg-slate-900/40 backdrop-blur-sm flex items-center justify-center p-4">
              <div className="bg-white rounded-2xl max-w-md w-full border border-slate-200 shadow-2xl p-6 space-y-5">
                <div className="flex items-center justify-between border-b border-slate-100 pb-3">
                  <div className="flex items-center space-x-2">
                    <Sliders className="w-5 h-5 text-indigo-600" />
                    <h3 className="font-semibold text-slate-900">Configure Mailbox Sync</h3>
                  </div>
                  <button onClick={() => setSelectedAccount(null)} className="text-slate-400 hover:text-slate-600">
                    <X className="w-5 h-5" />
                  </button>
                </div>

                <div className="space-y-4 text-xs">
                  <div>
                    <label className="block font-medium text-slate-700 mb-1">Display Label</label>
                    <input
                      type="text"
                      value={settingsForm.display_name || ''}
                      onChange={(e) => setSettingsForm({ ...settingsForm, display_name: e.target.value })}
                      className="w-full p-2 border border-slate-200 rounded-lg text-xs"
                    />
                  </div>

                  <div>
                    <label className="block font-medium text-slate-700 mb-1">
                      Background Polling Interval (Seconds)
                    </label>
                    <input
                      type="number"
                      min={10}
                      max={86400}
                      value={settingsForm.sync_interval_seconds || 60}
                      onChange={(e) =>
                        setSettingsForm({ ...settingsForm, sync_interval_seconds: parseInt(e.target.value, 10) || 60 })
                      }
                      className="w-full p-2 border border-slate-200 rounded-lg text-xs"
                    />
                    <p className="text-[11px] text-slate-400 mt-1">Default: 60 seconds.</p>
                  </div>

                  <div>
                    <label className="block font-medium text-slate-700 mb-1">Automated Action on Threat</label>
                    <select
                      value={settingsForm.action_on_threat || 'quarantine'}
                      onChange={(e) =>
                        setSettingsForm({ ...settingsForm, action_on_threat: e.target.value as any })
                      }
                      className="w-full p-2 border border-slate-200 rounded-lg text-xs bg-slate-50"
                    >
                      <option value="quarantine">Quarantine (Mark as Spam / Move to Junk)</option>
                      <option value="tag_only">Tag Only (Apply Label without Moving)</option>
                      <option value="none">Observe & Alert Only</option>
                    </select>
                  </div>

                  <div className="flex items-center justify-between pt-2">
                    <span className="font-medium text-slate-700">Enable Automated Background Scanning</span>
                    <input
                      type="checkbox"
                      checked={settingsForm.auto_sync_enabled !== false}
                      onChange={(e) => setSettingsForm({ ...settingsForm, auto_sync_enabled: e.target.checked })}
                      className="rounded border-slate-300 text-indigo-600 focus:ring-indigo-500 cursor-pointer"
                    />
                  </div>
                </div>

                <div className="pt-3 border-t border-slate-100 flex justify-end space-x-2">
                  <Button variant="outline" size="sm" onClick={() => setSelectedAccount(null)} className="text-xs">
                    Cancel
                  </Button>
                  <Button
                    variant="primary"
                    size="sm"
                    onClick={handleSaveSettings}
                    disabled={savingSettings}
                    className="text-xs bg-indigo-600 hover:bg-indigo-700 text-white"
                  >
                    {savingSettings ? 'Saving...' : 'Save Settings'}
                  </Button>
                </div>
              </div>
            </div>
          )}

          {/* TELEMETRY LOGS MODAL */}
          {logsAccount && (
            <div className="fixed inset-0 z-50 bg-slate-900/40 backdrop-blur-sm flex items-center justify-center p-4">
              <div className="bg-white rounded-2xl max-w-2xl w-full border border-slate-200 shadow-2xl p-6 space-y-4 max-h-[85vh] flex flex-col">
                <div className="flex items-center justify-between border-b border-slate-100 pb-3">
                  <div className="flex items-center space-x-2">
                    <Clock className="w-5 h-5 text-indigo-600" />
                    <h3 className="font-semibold text-slate-900">
                      Sync Telemetry — {logsAccount.mailbox_email}
                    </h3>
                  </div>
                  <button onClick={() => setLogsAccount(null)} className="text-slate-400 hover:text-slate-600">
                    <X className="w-5 h-5" />
                  </button>
                </div>

                <div className="overflow-y-auto flex-1 divide-y divide-slate-100 text-xs">
                  {loadingLogs ? (
                    <div className="p-8 text-center text-slate-500">Loading telemetry runs...</div>
                  ) : accountLogs.length === 0 ? (
                    <div className="p-8 text-center text-slate-400">No sync telemetry recorded yet.</div>
                  ) : (
                    accountLogs.map((log) => (
                      <div key={log.id} className="py-2.5 flex items-center justify-between">
                        <div>
                          <div className="font-semibold text-slate-800">
                            Trigger: <span className="capitalize">{log.sync_trigger}</span> ({log.duration_ms} ms)
                          </div>
                          <div className="text-[11px] text-slate-500 mt-0.5">
                            {new Date(log.started_at).toLocaleString()} • Inspected: {log.messages_inspected} • Threats: {log.threats_detected}
                          </div>
                        </div>
                        <Badge variant={log.status === 'success' ? 'success' : 'danger'} className="text-[10px]">
                          {log.status}
                        </Badge>
                      </div>
                    ))
                  )}
                </div>

                <div className="pt-3 border-t border-slate-100 flex justify-end">
                  <Button variant="outline" size="sm" onClick={() => setLogsAccount(null)} className="text-xs">
                    Close
                  </Button>
                </div>
              </div>
            </div>
          )}

          {/* DEMO CONNECT MODAL */}
          {connectModalProvider && (
            <div className="fixed inset-0 z-50 bg-slate-900/40 backdrop-blur-sm flex items-center justify-center p-4">
              <div className="bg-white rounded-2xl max-w-sm w-full border border-slate-200 shadow-2xl p-6 space-y-4">
                <div className="flex items-center justify-between border-b border-slate-100 pb-2">
                  <h3 className="font-semibold text-sm text-slate-900">
                    Link {connectModalProvider.toUpperCase()} Demo Account
                  </h3>
                  <button onClick={() => setConnectModalProvider(null)} className="text-slate-400 hover:text-slate-600">
                    <X className="w-4 h-4" />
                  </button>
                </div>

                <div className="space-y-3 text-xs">
                  <p className="text-slate-600">
                    Simulate active OAuth connectivity for local evaluation without needing live Google or Microsoft client secrets.
                  </p>
                  <div>
                    <label className="block font-medium text-slate-700 mb-1">Corporate Email Address</label>
                    <input
                      type="email"
                      value={demoEmail}
                      onChange={(e) => setDemoEmail(e.target.value)}
                      placeholder="analyst@cyberdefense.corp"
                      className="w-full p-2 border border-slate-200 rounded-lg text-xs"
                    />
                  </div>
                </div>

                <div className="pt-2 flex justify-end space-x-2">
                  <Button variant="outline" size="sm" onClick={() => setConnectModalProvider(null)} className="text-xs">
                    Cancel
                  </Button>
                  <Button
                    variant="primary"
                    size="sm"
                    onClick={handleDemoConnect}
                    disabled={connectingDemo || !demoEmail.trim()}
                    className="text-xs bg-indigo-600 hover:bg-indigo-700 text-white"
                  >
                    {connectingDemo ? 'Connecting...' : 'Authorize Demo'}
                  </Button>
                </div>
              </div>
            </div>
          )}
        </main>
      </div>
    </div>
  );
};
