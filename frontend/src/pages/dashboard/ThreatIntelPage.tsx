import React, { useState, useEffect, useCallback } from 'react';
import {
  Shield,
  Search,
  Plus,
  AlertTriangle,
  CheckCircle,
  Activity,
  RefreshCw,
  Info,
  Share2,
  Download,
  Upload,
  Globe,
  FileText,
  Sliders,
  History,
  Lock,
  ExternalLink,
  Copy,
  Check,
  X,
  Radio,
  FileCode,
  Users,
  Eye,
  AlertOctagon,
  Calendar,
} from 'lucide-react';
import { Sidebar } from '../../components/layout/Sidebar';
import { TopNav } from '../../components/layout/TopNav';
import { Card, CardContent, CardHeader, CardTitle } from '../../components/ui/Card';
import { Badge } from '../../components/ui/Badge';
import { Button } from '../../components/ui/Button';
import { Input } from '../../components/ui/Input';
import { ctiApi } from '../../api/cti';
import {
  CTIIndicator,
  CTIStatistics,
  OrganisationInfo,
  CTIOrganisationPolicy,
  CTIAuditLog,
  IndicatorType,
  ThreatCategory,
  SeverityLevel,
  IndicatorCheckResult,
} from '../../types/cti';

export const ThreatIntelPage: React.FC = () => {
  const [isMobileMenuOpen, setIsMobileMenuOpen] = useState(false);
  const [activeTab, setActiveTab] = useState<'registry' | 'sharing' | 'stix' | 'policies' | 'audit'>('registry');

  // Core Data
  const [statistics, setStatistics] = useState<CTIStatistics | null>(null);
  const [indicators, setIndicators] = useState<CTIIndicator[]>([]);
  const [sharedFeed, setSharedFeed] = useState<CTIIndicator[]>([]);
  const [receivedFeed, setReceivedFeed] = useState<CTIIndicator[]>([]);
  const [organisations, setOrganisations] = useState<OrganisationInfo[]>([]);
  const [policy, setPolicy] = useState<CTIOrganisationPolicy | null>(null);
  const [auditLogs, setAuditLogs] = useState<CTIAuditLog[]>([]);
  const [loading, setLoading] = useState<boolean>(false);
  const [statusMessage, setStatusMessage] = useState<string>('');

  // Filtering
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [typeFilter, setTypeFilter] = useState<string>('all');
  const [classFilter, setClassFilter] = useState<string>('all');
  const [severityFilter, setSeverityFilter] = useState<string>('all');

  // Modals & Panels
  const [showAddModal, setShowAddModal] = useState<boolean>(false);
  const [showDetailModal, setShowDetailModal] = useState<boolean>(false);
  const [showImportModal, setShowImportModal] = useState<boolean>(false);
  const [selectedIndicator, setSelectedIndicator] = useState<CTIIndicator | null>(null);

  // Quick Reputation Check
  const [checkValue, setCheckValue] = useState<string>('');
  const [checkType, setCheckType] = useState<string>('url');
  const [checkLoading, setCheckLoading] = useState<boolean>(false);
  const [checkResult, setCheckResult] = useState<IndicatorCheckResult | null>(null);

  // Add Indicator Form
  const [newType, setNewType] = useState<IndicatorType>('url');
  const [newValue, setNewValue] = useState<string>('');
  const [newCategory, setNewCategory] = useState<ThreatCategory>('phishing');
  const [newSeverity, setNewSeverity] = useState<SeverityLevel>('high');
  const [newConfidence, setNewConfidence] = useState<number>(85);
  const [newDescription, setNewDescription] = useState<string>('');
  const [newShareImmediately, setNewShareImmediately] = useState<boolean>(true);
  const [newTlp, setNewTlp] = useState<string>('amber');
  const [newExpirationDays, setNewExpirationDays] = useState<number>(90);
  const [addError, setAddError] = useState<string>('');
  const [addLoading, setAddLoading] = useState<boolean>(false);

  // Revocation State
  const [revocationReason, setRevocationReason] = useState<string>('');
  const [revokeLoading, setRevokeLoading] = useState<boolean>(false);

  // STIX Import State
  const [stixInput, setStixInput] = useState<string>('');
  const [stixImportLoading, setStixImportLoading] = useState<boolean>(false);
  const [stixImportResult, setStixImportResult] = useState<{ imported: number; rejected: number; errors: string[] } | null>(null);

  // Copy helper
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const handleCopy = (text: string, id: string) => {
    navigator.clipboard.writeText(text);
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 2000);
  };

  // Fetch all initial data
  const fetchData = useCallback(async () => {
    setLoading(true);
    setStatusMessage('');
    try {
      const [statsRes, indsRes, orgsRes, polRes] = await Promise.all([
        ctiApi.getStatistics().catch(() => null),
        ctiApi.getIndicators({ limit: 100 }).catch(() => []),
        ctiApi.getOrganisations().catch(() => []),
        ctiApi.getPolicy().catch(() => null),
      ]);

      if (statsRes) setStatistics(statsRes);
      if (indsRes) setIndicators(indsRes);
      if (orgsRes) setOrganisations(orgsRes);
      if (polRes) setPolicy(polRes);
    } catch (err: any) {
      console.error('Failed to load CTI data', err);
      setStatusMessage('Error loading threat intelligence data. Ensure the backend is running.');
    } finally {
      setLoading(false);
    }
  }, []);

  const fetchFeeds = useCallback(async () => {
    try {
      const [shared, received] = await Promise.all([
        ctiApi.getSharedFeed(50).catch(() => []),
        ctiApi.getReceivedFeed(50).catch(() => []),
      ]);
      setSharedFeed(shared);
      setReceivedFeed(received);
    } catch (err) {
      console.error('Failed to load feeds', err);
    }
  }, []);

  const fetchAuditLogs = useCallback(async () => {
    try {
      const logs = await ctiApi.getAuditLogs(50);
      setAuditLogs(logs);
    } catch (err) {
      console.error('Failed to load audit logs', err);
    }
  }, []);

  useEffect(() => {
    fetchData();
  }, [fetchData]);

  useEffect(() => {
    if (activeTab === 'sharing') {
      fetchFeeds();
    } else if (activeTab === 'audit') {
      fetchAuditLogs();
    }
  }, [activeTab, fetchFeeds, fetchAuditLogs]);

  // Handle Quick Check
  const handleQuickCheck = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!checkValue.trim()) return;
    setCheckLoading(true);
    setCheckResult(null);
    try {
      const res = await ctiApi.checkIndicator({
        value: checkValue.trim(),
        indicator_type: checkType as IndicatorType,
      });
      setCheckResult(res);
    } catch (err: any) {
      console.error('Quick check failed', err);
    } finally {
      setCheckLoading(false);
    }
  };

  // Handle Add Indicator Form Submit
  const handleAddIndicator = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newValue.trim()) {
      setAddError('Indicator value is required.');
      return;
    }
    setAddLoading(true);
    setAddError('');
    try {
      await ctiApi.createIndicator({
        indicator_type: newType,
        indicator_value: newValue.trim(),
        threat_category: newCategory,
        severity: newSeverity,
        confidence_score: newConfidence,
        description: newDescription.trim() || undefined,
        share_with_collaborators: newShareImmediately,
        expiration_days: newExpirationDays,
        tlp_marking: newTlp,
      });

      setShowAddModal(false);
      setNewValue('');
      setNewDescription('');
      setStatusMessage('Threat indicator successfully registered.');
      await fetchData();
    } catch (err: any) {
      const detail = err.response?.data?.detail || err.message || 'Submission failed.';
      setAddError(typeof detail === 'string' ? detail : JSON.stringify(detail));
    } finally {
      setAddLoading(false);
    }
  };

  // Handle Publish Indicator
  const handlePublishIndicator = async (id: string) => {
    try {
      await ctiApi.publishIndicator(id);
      setStatusMessage('Indicator published to collaborative pool.');
      await fetchData();
    } catch (err: any) {
      alert(err.response?.data?.detail || 'Failed to publish indicator');
    }
  };

  // Handle Revoke Indicator
  const handleRevokeIndicator = async () => {
    if (!selectedIndicator) return;
    if (!revocationReason.trim()) {
      alert('Please provide a reason for revoking this indicator.');
      return;
    }
    setRevokeLoading(true);
    try {
      await ctiApi.revokeIndicator(selectedIndicator.id, { reason: revocationReason.trim() });
      setShowDetailModal(false);
      setRevocationReason('');
      setStatusMessage('Indicator revoked.');
      await fetchData();
    } catch (err: any) {
      alert(err.response?.data?.detail || 'Revocation failed');
    } finally {
      setRevokeLoading(false);
    }
  };

  // Handle STIX Export Download
  const handleExportSTIX = async () => {
    try {
      const bundle = await ctiApi.exportSTIX({ limit: 200 });
      const dataStr = 'data:text/json;charset=utf-8,' + encodeURIComponent(JSON.stringify(bundle, null, 2));
      const downloadAnchor = document.createElement('a');
      downloadAnchor.setAttribute('href', dataStr);
      downloadAnchor.setAttribute('download', `stix-bundle-${new Date().toISOString().slice(0, 10)}.json`);
      document.body.appendChild(downloadAnchor);
      downloadAnchor.click();
      downloadAnchor.remove();
      setStatusMessage('STIX 2.1 bundle exported successfully.');
    } catch (err: any) {
      alert('STIX export failed: ' + (err.response?.data?.detail || err.message));
    }
  };

  // Handle STIX Import
  const handleImportSTIX = async () => {
    if (!stixInput.trim()) return;
    setStixImportLoading(true);
    setStixImportResult(null);
    try {
      const parsed = JSON.parse(stixInput);
      const res = await ctiApi.importSTIX(parsed);
      setStixImportResult({
        imported: res.imported_count,
        rejected: res.rejected_count,
        errors: res.errors,
      });
      await fetchData();
    } catch (err: any) {
      setStixImportResult({
        imported: 0,
        rejected: 1,
        errors: ['Invalid JSON format or STIX validation error: ' + (err.message || 'unknown error')],
      });
    } finally {
      setStixImportLoading(false);
    }
  };

  // Handle Populate Sample Data
  const handlePopulateSampleData = async () => {
    setLoading(true);
    try {
      const res = await ctiApi.populateSampleData();
      setStatusMessage(res.message);
      await fetchData();
    } catch (err: any) {
      alert('Failed to populate sample data: ' + (err.response?.data?.detail || err.message));
    } finally {
      setLoading(false);
    }
  };

  // Handle Policy Update
  const handleTogglePolicySharing = async () => {
    if (!policy) return;
    try {
      const updated = await ctiApi.updatePolicy({
        sharing_enabled: !policy.sharing_enabled,
      });
      setPolicy(updated);
      setStatusMessage(`Sharing policy ${updated.sharing_enabled ? 'enabled' : 'disabled'}.`);
    } catch (err: any) {
      alert('Failed to update policy: ' + (err.response?.data?.detail || err.message));
    }
  };

  // Filtered indicators
  const filteredIndicators = indicators.filter((ind) => {
    if (typeFilter !== 'all' && ind.indicator_type !== typeFilter) return false;
    if (classFilter !== 'all' && ind.classification !== classFilter) return false;
    if (severityFilter !== 'all' && ind.severity !== severityFilter) return false;
    if (searchQuery.trim()) {
      const q = searchQuery.toLowerCase();
      return (
        ind.indicator_value.toLowerCase().includes(q) ||
        ind.normalized_value.toLowerCase().includes(q) ||
        ind.threat_category.toLowerCase().includes(q) ||
        ind.source_organisation.toLowerCase().includes(q) ||
        (ind.description && ind.description.toLowerCase().includes(q))
      );
    }
    return true;
  });

  const getClassificationBadge = (classification: string) => {
    switch (classification) {
      case 'malicious':
        return <Badge variant="danger" dot>Malicious</Badge>;
      case 'suspicious':
        return <Badge variant="warning" dot>Suspicious</Badge>;
      case 'benign':
        return <Badge variant="success">Benign</Badge>;
      default:
        return <Badge variant="muted">Unknown</Badge>;
    }
  };

  const getSeverityBadge = (severity: string) => {
    switch (severity) {
      case 'critical':
        return <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-red-100 text-red-700 border border-red-200 uppercase">Critical</span>;
      case 'high':
        return <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-orange-100 text-orange-700 border border-orange-200 uppercase">High</span>;
      case 'medium':
        return <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-amber-100 text-amber-700 border border-amber-200 uppercase">Medium</span>;
      case 'low':
        return <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-blue-100 text-blue-700 border border-blue-200 uppercase">Low</span>;
      default:
        return <span className="px-2 py-0.5 rounded text-[10px] font-medium bg-slate-100 text-slate-600 border border-slate-200 uppercase">Info</span>;
    }
  };

  const getSharingBadge = (status: string) => {
    switch (status) {
      case 'published':
        return <span className="px-2 py-0.5 rounded-full text-[11px] font-semibold bg-blue-50 text-[#2563EB] border border-blue-200">Shared Pool</span>;
      case 'received':
        return <span className="px-2 py-0.5 rounded-full text-[11px] font-semibold bg-purple-50 text-purple-700 border border-purple-200">Inbound Feed</span>;
      case 'draft':
        return <span className="px-2 py-0.5 rounded-full text-[11px] font-semibold bg-slate-100 text-slate-600 border border-slate-200">Local Draft</span>;
      case 'revoked':
        return <span className="px-2 py-0.5 rounded-full text-[11px] font-semibold bg-red-50 text-red-600 border border-red-200">Revoked</span>;
      case 'expired':
        return <span className="px-2 py-0.5 rounded-full text-[11px] font-semibold bg-slate-100 text-slate-500 border border-slate-200">Expired</span>;
      default:
        return <span className="px-2 py-0.5 rounded-full text-[11px] text-slate-500">{status}</span>;
    }
  };

  return (
    <div className="flex h-screen bg-[#F4F8FF] text-[#172B4D] overflow-hidden font-sans">
      <Sidebar isMobileOpen={isMobileMenuOpen} onMobileClose={() => setIsMobileMenuOpen(false)} />

      <div className="flex-1 flex flex-col min-w-0 overflow-hidden">
        <TopNav
          title="Collaborative Threat Intelligence (CTI)"
          subtitle="STIX 2.1 Threat Indicator Exchange & Reputation Hub"
          onMobileMenuToggle={() => setIsMobileMenuOpen(!isMobileMenuOpen)}
        />

        <main className="flex-1 overflow-y-auto px-4 sm:px-6 lg:px-8 py-6 space-y-6">
          {/* Header Banner */}
          <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 pb-4 border-b border-[#DCE6F1]">
            <div>
              <div className="flex items-center space-x-3">
                <div className="p-2 rounded-lg bg-blue-100 border border-blue-200 text-[#2563EB]">
                  <Shield className="w-6 h-6" />
                </div>
                <div>
                  <h1 className="text-2xl font-bold tracking-tight text-[#163B70] flex items-center gap-2">
                    Collaborative Threat Intelligence (CTI)
                    <Badge variant="info">Phase 5</Badge>
                  </h1>
                  <p className="text-sm text-slate-500">
                    STIX 2.1 cross-silo threat indicator exchange, reputation scoring, and collaborative detection enhancement.
                  </p>
                </div>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <Button
                variant="outline"
                size="sm"
                onClick={handleExportSTIX}
                className="border-[#DCE6F1] bg-white hover:bg-slate-50 text-[#172B4D]"
                title="Download all active threat indicators as STIX 2.1 JSON bundle"
              >
                <Download className="w-4 h-4 mr-1.5 text-[#2563EB]" />
                Export STIX 2.1
              </Button>

              <Button
                variant="outline"
                size="sm"
                onClick={() => setShowImportModal(true)}
                className="border-[#DCE6F1] bg-white hover:bg-slate-50 text-[#172B4D]"
              >
                <Upload className="w-4 h-4 mr-1.5 text-[#2563EB]" />
                Import STIX
              </Button>

              <Button
                variant="primary"
                size="sm"
                onClick={() => setShowAddModal(true)}
                className="bg-[#2563EB] hover:bg-[#1D4ED8] text-white font-semibold"
              >
                <Plus className="w-4 h-4 mr-1.5" />
                Add Indicator
              </Button>

              <Button
                variant="ghost"
                size="sm"
                onClick={fetchData}
                disabled={loading}
                className="text-slate-400 hover:text-slate-700"
                title="Refresh intelligence"
              >
                <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin text-[#2563EB]' : ''}`} />
              </Button>
            </div>
          </div>

          {/* Status Alert if any */}
          {statusMessage && (
            <div className="p-3 bg-blue-50 border border-blue-200 rounded-lg flex items-center justify-between text-sm text-blue-900">
              <div className="flex items-center gap-2">
                <Info className="w-4 h-4 shrink-0 text-[#2563EB]" />
                <span>{statusMessage}</span>
              </div>
              <button onClick={() => setStatusMessage('')} className="text-slate-400 hover:text-slate-700">
                <X className="w-4 h-4" />
              </button>
            </div>
          )}

          {/* KPI Metrics Ribbon */}
          <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-7 gap-3">
            <Card className="bg-white border border-[#DCE6F1] shadow-sm">
              <CardContent className="p-3.5 flex flex-col justify-between">
                <span className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">Total Indicators</span>
                <span className="text-2xl font-bold font-mono text-[#163B70] mt-1">
                  {statistics?.total_indicators ?? indicators.length}
                </span>
                <span className="text-[10px] text-slate-400 mt-1">Verified repository</span>
              </CardContent>
            </Card>

            <Card className="bg-white border border-[#DCE6F1] shadow-sm">
              <CardContent className="p-3.5 flex flex-col justify-between">
                <span className="text-[11px] font-semibold uppercase tracking-wider text-rose-600">Malicious</span>
                <span className="text-2xl font-bold font-mono text-rose-600 mt-1">
                  {statistics?.malicious_count ?? indicators.filter((i) => i.classification === 'malicious').length}
                </span>
                <span className="text-[10px] text-rose-500 mt-1">Critical threats</span>
              </CardContent>
            </Card>

            <Card className="bg-white border border-[#DCE6F1] shadow-sm">
              <CardContent className="p-3.5 flex flex-col justify-between">
                <span className="text-[11px] font-semibold uppercase tracking-wider text-amber-600">Suspicious</span>
                <span className="text-2xl font-bold font-mono text-amber-600 mt-1">
                  {statistics?.suspicious_count ?? indicators.filter((i) => i.classification === 'suspicious').length}
                </span>
                <span className="text-[10px] text-amber-500 mt-1">Under observation</span>
              </CardContent>
            </Card>

            <Card className="bg-white border border-[#DCE6F1] shadow-sm">
              <CardContent className="p-3.5 flex flex-col justify-between">
                <span className="text-[11px] font-semibold uppercase tracking-wider text-emerald-600">Benign</span>
                <span className="text-2xl font-bold font-mono text-emerald-600 mt-1">
                  {statistics?.benign_count ?? indicators.filter((i) => i.classification === 'benign').length}
                </span>
                <span className="text-[10px] text-emerald-500 mt-1">Cleared / safe</span>
              </CardContent>
            </Card>

            <Card className="bg-white border border-[#DCE6F1] shadow-sm">
              <CardContent className="p-3.5 flex flex-col justify-between">
                <span className="text-[11px] font-semibold uppercase tracking-wider text-[#2563EB]">Shared Outbound</span>
                <span className="text-2xl font-bold font-mono text-[#2563EB] mt-1">
                  {statistics?.published_shared_count ?? indicators.filter((i) => i.sharing_status === 'published').length}
                </span>
                <span className="text-[10px] text-blue-400 mt-1">To cross-silo peers</span>
              </CardContent>
            </Card>

            <Card className="bg-white border border-[#DCE6F1] shadow-sm">
              <CardContent className="p-3.5 flex flex-col justify-between">
                <span className="text-[11px] font-semibold uppercase tracking-wider text-purple-600">Received Inbound</span>
                <span className="text-2xl font-bold font-mono text-purple-600 mt-1">
                  {statistics?.received_count ?? indicators.filter((i) => i.sharing_status === 'received').length}
                </span>
                <span className="text-[10px] text-purple-400 mt-1">From Org A / B / C</span>
              </CardContent>
            </Card>

            <Card className="bg-white border border-[#DCE6F1] shadow-sm">
              <CardContent className="p-3.5 flex flex-col justify-between">
                <span className="text-[11px] font-semibold uppercase tracking-wider text-emerald-600">Active Orgs</span>
                <span className="text-2xl font-bold font-mono text-emerald-600 mt-1">
                  {organisations.length > 0 ? organisations.length : 4}
                </span>
                <span className="text-[10px] text-slate-400 mt-1">Collaborative silos</span>
              </CardContent>
            </Card>
          </div>

          {/* Quick Reputation Lookup Tool */}
          <Card className="bg-white border border-[#DCE6F1] shadow-sm">
            <CardHeader className="py-3 px-4 border-b border-[#DCE6F1] flex flex-row items-center justify-between">
              <div className="flex items-center gap-2">
                <Search className="w-4 h-4 text-[#2563EB]" />
                <CardTitle className="text-sm font-semibold text-[#163B70] tracking-wide">
                  Fast Collaborative Reputation Lookup
                </CardTitle>
                <span className="text-xs text-slate-500 hidden sm:inline">
                  (Queries active STIX 2.1 cross-silo repository without executing or visiting target)
                </span>
              </div>
              {indicators.length === 0 && (
                <Button
                  size="sm"
                  variant="outline"
                  onClick={handlePopulateSampleData}
                  className="text-xs border-blue-200 text-[#2563EB] hover:bg-blue-50"
                >
                  <RefreshCw className="w-3.5 h-3.5 mr-1" />
                  Load Sample CTI Data
                </Button>
              )}
            </CardHeader>
            <CardContent className="p-4">
              <form onSubmit={handleQuickCheck} className="flex flex-col sm:flex-row items-stretch sm:items-center gap-3">
                <select
                  value={checkType}
                  onChange={(e) => setCheckType(e.target.value)}
                  className="bg-white border border-[#DCE6F1] rounded-lg px-3 py-2 text-xs text-[#172B4D] focus:outline-none focus:border-[#2563EB]"
                >
                  <option value="url">URL</option>
                  <option value="domain">Domain</option>
                  <option value="ip">IP Address</option>
                  <option value="file_hash">SHA-256 Hash</option>
                  <option value="email_sender">Email Sender</option>
                </select>

                <Input
                  value={checkValue}
                  onChange={(e) => setCheckValue(e.target.value)}
                  placeholder="e.g. http://secure-login.bank-update.xyz/auth or bad-domain.net"
                  className="flex-1 bg-white border-[#DCE6F1] text-sm font-mono text-[#172B4D]"
                />

                <Button
                  type="submit"
                  disabled={checkLoading || !checkValue.trim()}
                  variant="primary"
                  className="bg-[#2563EB] hover:bg-[#1D4ED8] text-white font-semibold px-4 whitespace-nowrap"
                >
                  {checkLoading ? <RefreshCw className="w-4 h-4 animate-spin" /> : <Search className="w-4 h-4 mr-1.5" />}
                  Check Reputation
                </Button>
              </form>

              {checkResult && (
                <div className="mt-4 p-3.5 rounded-lg border bg-[#F4F8FF] border-[#DCE6F1] flex flex-col sm:flex-row items-start sm:items-center justify-between gap-3 text-sm">
                  <div className="space-y-1">
                    <div className="flex items-center gap-2">
                      <span className="font-semibold text-[#163B70]">Status:</span>
                      {checkResult.matched ? (
                        <span className="text-rose-600 font-bold flex items-center gap-1">
                          <AlertTriangle className="w-4 h-4" /> Matched in Intelligence Repository
                        </span>
                      ) : (
                        <span className="text-emerald-600 font-medium flex items-center gap-1">
                          <CheckCircle className="w-4 h-4" /> No Known Threat Records Found
                        </span>
                      )}
                      {checkResult.matched && getClassificationBadge(checkResult.classification)}
                    </div>

                    {checkResult.matched && (
                      <p className="text-xs text-slate-600">
                        Category: <strong className="text-[#163B70]">{checkResult.threat_category}</strong> | Source Org: <strong className="text-[#2563EB]">{checkResult.source_organisation}</strong>
                        {checkResult.reporting_organisations && checkResult.reporting_organisations.length > 0 && (
                          <span> (Confirmed by {checkResult.reporting_organisations.join(', ')})</span>
                        )}
                      </p>
                    )}
                  </div>

                  {checkResult.matched && (
                    <div className="flex items-center gap-4">
                      <div className="text-right">
                        <span className="text-xs text-slate-500 block">Reputation Score</span>
                        <span className={`text-xl font-bold font-mono ${checkResult.reputation_score >= 70 ? 'text-rose-600' : checkResult.reputation_score >= 40 ? 'text-amber-600' : 'text-emerald-600'}`}>
                          {checkResult.reputation_score}/100
                        </span>
                      </div>
                    </div>
                  )}
                </div>
              )}
            </CardContent>
          </Card>

          {/* Navigation Tabs */}
          <div className="flex items-center space-x-1 border-b border-[#DCE6F1]">
            <button
              onClick={() => setActiveTab('registry')}
              className={`px-4 py-2.5 text-sm font-medium border-b-2 transition-colors flex items-center gap-2 ${
                activeTab === 'registry'
                  ? 'border-[#2563EB] text-[#2563EB] font-semibold'
                  : 'border-transparent text-slate-500 hover:text-slate-800'
              }`}
            >
              <FileText className="w-4 h-4" />
              Indicator Registry ({filteredIndicators.length})
            </button>

            <button
              onClick={() => setActiveTab('sharing')}
              className={`px-4 py-2.5 text-sm font-medium border-b-2 transition-colors flex items-center gap-2 ${
                activeTab === 'sharing'
                  ? 'border-[#2563EB] text-[#2563EB] font-semibold'
                  : 'border-transparent text-slate-500 hover:text-slate-800'
              }`}
            >
              <Share2 className="w-4 h-4" />
              Sharing Centre (Cross-Silo)
            </button>

            <button
              onClick={() => setActiveTab('stix')}
              className={`px-4 py-2.5 text-sm font-medium border-b-2 transition-colors flex items-center gap-2 ${
                activeTab === 'stix'
                  ? 'border-[#2563EB] text-[#2563EB] font-semibold'
                  : 'border-transparent text-slate-500 hover:text-slate-800'
              }`}
            >
              <FileCode className="w-4 h-4" />
              STIX 2.1 & Standards
            </button>

            <button
              onClick={() => setActiveTab('policies')}
              className={`px-4 py-2.5 text-sm font-medium border-b-2 transition-colors flex items-center gap-2 ${
                activeTab === 'policies'
                  ? 'border-[#2563EB] text-[#2563EB] font-semibold'
                  : 'border-transparent text-slate-500 hover:text-slate-800'
              }`}
            >
              <Sliders className="w-4 h-4" />
              Organisations & Policies
            </button>

            <button
              onClick={() => setActiveTab('audit')}
              className={`px-4 py-2.5 text-sm font-medium border-b-2 transition-colors flex items-center gap-2 ${
                activeTab === 'audit'
                  ? 'border-[#2563EB] text-[#2563EB] font-semibold'
                  : 'border-transparent text-slate-500 hover:text-slate-800'
              }`}
            >
              <History className="w-4 h-4" />
              Audit Trail
            </button>
          </div>

          {/* TAB 1: INDICATOR REGISTRY */}
          {activeTab === 'registry' && (
            <div className="space-y-4">
              {/* Filter controls */}
              <div className="flex flex-col sm:flex-row items-stretch sm:items-center justify-between gap-3 bg-white p-3 rounded-lg border border-[#DCE6F1] shadow-sm">
                <div className="relative flex-1">
                  <Search className="w-4 h-4 absolute left-3 top-3 text-slate-400" />
                  <Input
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                    placeholder="Search by URL, domain, hash, sender, category..."
                    className="pl-9 bg-white border-[#DCE6F1] text-sm text-[#172B4D]"
                  />
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  <select
                    value={typeFilter}
                    onChange={(e) => setTypeFilter(e.target.value)}
                    className="bg-white border border-[#DCE6F1] rounded-lg px-2.5 py-1.5 text-xs text-[#172B4D]"
                  >
                    <option value="all">All Types</option>
                    <option value="url">URL</option>
                    <option value="domain">Domain</option>
                    <option value="ip">IP Address</option>
                    <option value="file_hash">File Hash</option>
                    <option value="email_sender">Email Sender</option>
                  </select>

                  <select
                    value={classFilter}
                    onChange={(e) => setClassFilter(e.target.value)}
                    className="bg-white border border-[#DCE6F1] rounded-lg px-2.5 py-1.5 text-xs text-[#172B4D]"
                  >
                    <option value="all">All Classifications</option>
                    <option value="malicious">Malicious</option>
                    <option value="suspicious">Suspicious</option>
                    <option value="benign">Benign</option>
                  </select>

                  <select
                    value={severityFilter}
                    onChange={(e) => setSeverityFilter(e.target.value)}
                    className="bg-white border border-[#DCE6F1] rounded-lg px-2.5 py-1.5 text-xs text-[#172B4D]"
                  >
                    <option value="all">All Severities</option>
                    <option value="critical">Critical</option>
                    <option value="high">High</option>
                    <option value="medium">Medium</option>
                    <option value="low">Low</option>
                  </select>
                </div>
              </div>

              {/* Data Table */}
              <div className="bg-white rounded-lg border border-[#DCE6F1] overflow-hidden shadow-sm">
                <div className="overflow-x-auto">
                  <table className="w-full text-left border-collapse text-sm">
                    <thead>
                      <tr className="border-b border-[#DCE6F1] bg-[#F4F8FF] text-slate-500 text-xs uppercase tracking-wider font-semibold">
                        <th className="py-3 px-4">Type</th>
                        <th className="py-3 px-4">Indicator Value</th>
                        <th className="py-3 px-4">Threat / Severity</th>
                        <th className="py-3 px-4">Classification</th>
                        <th className="py-3 px-4">Reputation</th>
                        <th className="py-3 px-4">Source Org</th>
                        <th className="py-3 px-4">Sharing</th>
                        <th className="py-3 px-4 text-right">Actions</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#DCE6F1]">
                      {filteredIndicators.length === 0 ? (
                        <tr>
                          <td colSpan={8} className="py-8 text-center text-slate-400">
                            {indicators.length === 0 ? (
                              <div className="space-y-2">
                                <p>No threat indicators registered yet.</p>
                                <Button
                                  size="sm"
                                  variant="primary"
                                  onClick={handlePopulateSampleData}
                                  className="bg-[#2563EB] hover:bg-[#1D4ED8] text-white"
                                >
                                  Load Simulated Cross-Silo Data (Org A, B, C)
                                </Button>
                              </div>
                            ) : (
                              'No threat indicators match the current filters.'
                            )}
                          </td>
                        </tr>
                      ) : (
                        filteredIndicators.map((ind) => (
                          <tr key={ind.id} className="hover:bg-slate-50 transition-colors">
                            <td className="py-3 px-4 whitespace-nowrap">
                              <span className="font-mono text-xs uppercase px-2 py-0.5 rounded bg-[#EFF6FF] border border-blue-200 text-[#2563EB]">
                                {ind.indicator_type}
                              </span>
                            </td>

                            <td className="py-3 px-4 font-mono text-xs text-[#163B70] max-w-xs truncate" title={ind.indicator_value}>
                              <div className="flex items-center gap-1.5">
                                <span className="truncate">{ind.indicator_value}</span>
                                <button
                                  onClick={() => handleCopy(ind.indicator_value, ind.id)}
                                  className="text-slate-400 hover:text-[#2563EB] transition-colors"
                                  title="Copy indicator value"
                                >
                                  {copiedId === ind.id ? <Check className="w-3.5 h-3.5 text-emerald-600" /> : <Copy className="w-3.5 h-3.5" />}
                                </button>
                              </div>
                            </td>

                            <td className="py-3 px-4 whitespace-nowrap">
                              <div className="flex items-center gap-1.5">
                                <span className="text-[#172B4D] font-medium capitalize text-xs">{ind.threat_category}</span>
                                {getSeverityBadge(ind.severity)}
                              </div>
                            </td>

                            <td className="py-3 px-4 whitespace-nowrap">
                              {getClassificationBadge(ind.classification)}
                            </td>

                            <td className="py-3 px-4 whitespace-nowrap font-mono">
                              <div className="flex items-center gap-2">
                                <div className="w-16 bg-slate-200 h-2 rounded-full overflow-hidden border border-[#DCE6F1]">
                                  <div
                                    className={`h-full ${ind.reputation_score >= 70 ? 'bg-red-500' : ind.reputation_score >= 40 ? 'bg-amber-500' : 'bg-emerald-500'}`}
                                    style={{ width: `${Math.min(100, ind.reputation_score)}%` }}
                                  />
                                </div>
                                <span className="text-xs text-slate-700">{ind.reputation_score.toFixed(0)}</span>
                              </div>
                            </td>

                            <td className="py-3 px-4 whitespace-nowrap text-xs text-slate-600">
                              <span className="font-semibold text-[#2563EB]">{ind.source_organisation}</span>
                              {ind.report_count > 1 && (
                                <span className="ml-1 text-[10px] text-slate-400">({ind.report_count} orgs)</span>
                              )}
                            </td>

                            <td className="py-3 px-4 whitespace-nowrap">
                              {getSharingBadge(ind.sharing_status)}
                            </td>

                            <td className="py-3 px-4 whitespace-nowrap text-right">
                              <div className="flex items-center justify-end gap-1.5">
                                <Button
                                  size="sm"
                                  variant="ghost"
                                  onClick={() => {
                                    setSelectedIndicator(ind);
                                    setShowDetailModal(true);
                                  }}
                                  className="text-xs text-slate-600 hover:text-[#163B70] hover:bg-slate-100"
                                  title="View full indicator and STIX 2.1 metadata"
                                >
                                  <Eye className="w-3.5 h-3.5 mr-1 text-[#2563EB]" />
                                  Details
                                </Button>

                                {ind.sharing_status === 'draft' && !ind.is_revoked && (
                                  <Button
                                    size="sm"
                                    variant="outline"
                                    onClick={() => handlePublishIndicator(ind.id)}
                                    className="text-xs border-blue-200 text-[#2563EB] hover:bg-blue-50"
                                  >
                                    <Share2 className="w-3.5 h-3.5 mr-1" />
                                    Publish
                                  </Button>
                                )}
                              </div>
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

          {/* TAB 2: SHARING CENTRE */}
          {activeTab === 'sharing' && (
            <div className="space-y-6">
              <div className="p-4 rounded-lg bg-white border border-[#DCE6F1] shadow-sm space-y-2">
                <h3 className="text-base font-semibold text-[#163B70] flex items-center gap-2">
                  <Share2 className="w-5 h-5 text-[#2563EB]" />
                  Cross-Silo Collaborative Intelligence Sharing Feed
                </h3>
                <p className="text-sm text-slate-600">
                  Simulated multi-organisation threat intelligence network involving <strong>Organisation A</strong>,{' '}
                  <strong>Organisation B</strong>, <strong>Organisation C</strong>, and your local enterprise node.
                  Sanitised indicators are normalized into canonical STIX 2.1 representations before broadcast.
                </p>
                <div className="pt-2 flex flex-wrap items-center gap-4 text-xs text-slate-500">
                  <span className="flex items-center gap-1.5 text-[#2563EB] font-mono">
                    <CheckCircle className="w-4 h-4 text-[#2563EB]" /> Zero Raw Email Disclosure
                  </span>
                  <span className="flex items-center gap-1.5 text-[#2563EB] font-mono">
                    <CheckCircle className="w-4 h-4 text-[#2563EB]" /> Privacy-Safe Indicator Hashes
                  </span>
                  <span className="flex items-center gap-1.5 text-[#2563EB] font-mono">
                    <CheckCircle className="w-4 h-4 text-[#2563EB]" /> Automated Reciprocal Ingestion
                  </span>
                </div>
              </div>

              <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                {/* Outbound Published Feed */}
                <Card className="bg-white border border-[#DCE6F1] shadow-sm">
                  <CardHeader className="py-3 px-4 border-b border-[#DCE6F1] flex flex-row items-center justify-between">
                    <CardTitle className="text-sm font-semibold text-[#163B70] flex items-center gap-2">
                      <Share2 className="w-4 h-4 text-[#2563EB]" />
                      Outbound Published Pool ({sharedFeed.length})
                    </CardTitle>
                    <span className="text-xs text-slate-500">Shared with federated partners</span>
                  </CardHeader>
                  <CardContent className="p-0">
                    <div className="max-h-96 overflow-y-auto divide-y divide-[#DCE6F1]">
                      {sharedFeed.length === 0 ? (
                        <div className="p-6 text-center text-slate-400 text-sm">
                          No indicators published to the collaborative pool yet.
                        </div>
                      ) : (
                        sharedFeed.map((ind) => (
                          <div key={ind.id} className="p-3 hover:bg-slate-50 transition-colors flex items-center justify-between">
                            <div className="space-y-0.5 max-w-sm truncate">
                              <div className="flex items-center gap-2">
                                <span className="font-mono text-[10px] uppercase text-[#2563EB] px-1.5 py-0.5 rounded bg-[#EFF6FF] border border-blue-200">
                                  {ind.indicator_type}
                                </span>
                                <span className="font-mono text-xs text-[#163B70] truncate">{ind.indicator_value}</span>
                              </div>
                              <p className="text-xs text-slate-500">
                                Category: {ind.threat_category} | Rep: {ind.reputation_score.toFixed(0)}/100
                              </p>
                            </div>
                            <div>{getClassificationBadge(ind.classification)}</div>
                          </div>
                        ))
                      )}
                    </div>
                  </CardContent>
                </Card>

                {/* Inbound Received Feed */}
                <Card className="bg-white border border-[#DCE6F1] shadow-sm">
                  <CardHeader className="py-3 px-4 border-b border-[#DCE6F1] flex flex-row items-center justify-between">
                    <CardTitle className="text-sm font-semibold text-purple-700 flex items-center gap-2">
                      <Download className="w-4 h-4" />
                      Inbound Feed from Partners ({receivedFeed.length})
                    </CardTitle>
                    <span className="text-xs text-slate-500">From Org A / B / C</span>
                  </CardHeader>
                  <CardContent className="p-0">
                    <div className="max-h-96 overflow-y-auto divide-y divide-[#DCE6F1]">
                      {receivedFeed.length === 0 ? (
                        <div className="p-6 text-center text-slate-400 text-sm">
                          No inbound partner indicators received yet.
                        </div>
                      ) : (
                        receivedFeed.map((ind) => (
                          <div key={ind.id} className="p-3 hover:bg-slate-50 transition-colors flex items-center justify-between">
                            <div className="space-y-0.5 max-w-sm truncate">
                              <div className="flex items-center gap-2">
                                <span className="font-mono text-[10px] uppercase text-purple-700 px-1.5 py-0.5 rounded bg-purple-50 border border-purple-200">
                                  {ind.indicator_type}
                                </span>
                                <span className="font-mono text-xs text-[#163B70] truncate">{ind.indicator_value}</span>
                              </div>
                              <p className="text-xs text-slate-500">
                                From: <strong className="text-purple-700">{ind.source_organisation}</strong> | Category: {ind.threat_category}
                              </p>
                            </div>
                            <div>{getClassificationBadge(ind.classification)}</div>
                          </div>
                        ))
                      )}
                    </div>
                  </CardContent>
                </Card>
              </div>
            </div>
          )}

          {/* TAB 3: STIX 2.1 & STANDARDS */}
          {activeTab === 'stix' && (
            <div className="space-y-6">
              <Card className="bg-white border border-[#DCE6F1] shadow-sm">
                <CardHeader>
                  <CardTitle className="text-base font-semibold text-[#163B70] flex items-center gap-2">
                    <FileCode className="w-5 h-5 text-[#2563EB]" />
                    STIX 2.1 Standardized Indicator Representation
                  </CardTitle>
                </CardHeader>
                <CardContent className="space-y-4">
                  <p className="text-sm text-slate-600">
                    All indicators in PhishGuard AI are compliant with the OASIS Cyber Threat Intelligence STIX 2.1 specification.
                    Observable values are mapped to exact STIX indicator patterns:
                  </p>

                  <div className="grid grid-cols-1 md:grid-cols-2 gap-3 font-mono text-xs">
                    <div className="p-3 bg-[#F4F8FF] rounded border border-[#DCE6F1]">
                      <span className="text-[#2563EB] font-bold block mb-1">URL Indicator Pattern:</span>
                      <code className="text-[#172B4D]">[url:value = &apos;http://phish-site.org/login&apos;]</code>
                    </div>
                    <div className="p-3 bg-[#F4F8FF] rounded border border-[#DCE6F1]">
                      <span className="text-[#2563EB] font-bold block mb-1">Domain Indicator Pattern:</span>
                      <code className="text-[#172B4D]">[domain-name:value = &apos;evil-gateway.xyz&apos;]</code>
                    </div>
                    <div className="p-3 bg-[#F4F8FF] rounded border border-[#DCE6F1]">
                      <span className="text-[#2563EB] font-bold block mb-1">File Hash (SHA-256) Pattern:</span>
                      <code className="text-[#172B4D]">[file:hashes.&apos;SHA-256&apos; = &apos;e3b0c44298fc...&apos;]</code>
                    </div>
                    <div className="p-3 bg-[#F4F8FF] rounded border border-[#DCE6F1]">
                      <span className="text-[#2563EB] font-bold block mb-1">Email Sender Pattern:</span>
                      <code className="text-[#172B4D]">[email-message:from_ref.value = &apos;attacker@spoofed.com&apos;]</code>
                    </div>
                  </div>

                  <div className="p-4 rounded-lg bg-[#F4F8FF] border border-[#DCE6F1] space-y-2">
                    <div className="flex items-center justify-between">
                      <h4 className="text-sm font-semibold text-[#163B70] flex items-center gap-2">
                        <Radio className="w-4 h-4 text-[#2563EB]" />
                        TAXII 2.1 Transport Layer Notice
                      </h4>
                      <Badge variant="muted">Academic Simulation Mode</Badge>
                    </div>
                    <p className="text-xs text-slate-500">
                      In this academic deployment, STIX 2.1 bundles are exchanged directly over the authenticated FastAPI REST bus.
                      A standard TAXII 2.1 discovery service schema is pre-configured and accessible via <code>/api/v1/cti/taxii</code>.
                    </p>
                  </div>

                  <div className="flex gap-3">
                    <Button onClick={handleExportSTIX} variant="primary" className="bg-[#2563EB] hover:bg-[#1D4ED8] text-white font-semibold">
                      <Download className="w-4 h-4 mr-1.5" /> Download Current STIX 2.1 Bundle (JSON)
                    </Button>
                    <Button onClick={() => setShowImportModal(true)} variant="outline" className="border-[#DCE6F1] bg-white text-[#172B4D]">
                      <Upload className="w-4 h-4 mr-1.5 text-[#2563EB]" /> Import STIX Bundle
                    </Button>
                  </div>
                </CardContent>
              </Card>
            </div>
          )}

          {/* TAB 4: ORGANISATIONS & POLICIES */}
          {activeTab === 'policies' && (
            <div className="space-y-6">
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                {/* Sharing Policy Card */}
                <Card className="bg-white border border-[#DCE6F1] shadow-sm">
                  <CardHeader>
                    <CardTitle className="text-base font-semibold text-[#163B70] flex items-center gap-2">
                      <Sliders className="w-5 h-5 text-[#2563EB]" />
                      Organisation Sharing Policy Controls
                    </CardTitle>
                  </CardHeader>
                  <CardContent className="space-y-4 text-sm">
                    <div className="flex items-center justify-between p-3 rounded-lg bg-[#F4F8FF] border border-[#DCE6F1]">
                      <div>
                        <span className="font-semibold text-[#163B70] block">Cross-Organisation Sharing</span>
                        <span className="text-xs text-slate-500">Allow participation in threat intelligence exchange</span>
                      </div>
                      <Button
                        size="sm"
                        variant={policy?.sharing_enabled ? 'primary' : 'outline'}
                        onClick={handleTogglePolicySharing}
                        className={policy?.sharing_enabled ? 'bg-emerald-600 hover:bg-emerald-500 text-white' : 'border-[#DCE6F1] bg-white text-slate-600'}
                      >
                        {policy?.sharing_enabled ? 'Enabled' : 'Disabled'}
                      </Button>
                    </div>

                    <div className="p-3 rounded-lg bg-[#F4F8FF] border border-[#DCE6F1] space-y-2">
                      <span className="font-semibold text-[#163B70] block">Confidence Ceiling for Automated Publishing</span>
                      <p className="text-xs text-slate-500">
                        Indicators with confidence score &ge; {policy?.min_confidence_to_share ?? 70}% are automatically published to partners.
                      </p>
                      <div className="flex items-center gap-3">
                        <span className="font-mono text-[#2563EB] font-bold text-sm">{policy?.min_confidence_to_share ?? 70}%</span>
                        <div className="w-full bg-slate-200 h-2 rounded-full overflow-hidden border border-[#DCE6F1]">
                          <div className="bg-[#2563EB] h-full" style={{ width: `${policy?.min_confidence_to_share ?? 70}%` }} />
                        </div>
                      </div>
                    </div>

                    <div className="p-3 rounded-lg bg-[#F4F8FF] border border-[#DCE6F1] space-y-1">
                      <span className="font-semibold text-[#163B70] block">Allowed Sharing Types</span>
                      <div className="flex flex-wrap gap-1.5 pt-1">
                        {['url', 'domain', 'ip', 'file_hash', 'email_sender'].map((t) => (
                          <span key={t} className="px-2 py-0.5 rounded text-xs bg-white border border-[#DCE6F1] text-slate-700 font-mono">
                            {t}
                          </span>
                        ))}
                      </div>
                    </div>

                    <div className="p-3 rounded-lg bg-[#F4F8FF] border border-[#DCE6F1] flex items-center justify-between">
                      <div>
                        <span className="font-semibold text-[#163B70] block">Default TLP Marking</span>
                        <span className="text-xs text-slate-500">Traffic Light Protocol designation</span>
                      </div>
                      <Badge variant="warning">TLP:AMBER</Badge>
                    </div>
                  </CardContent>
                </Card>

                {/* Participating Organisations Status */}
                <Card className="bg-white border border-[#DCE6F1] shadow-sm">
                  <CardHeader>
                    <CardTitle className="text-base font-semibold text-[#163B70] flex items-center gap-2">
                      <Users className="w-5 h-5 text-[#2563EB]" />
                      Participating Cross-Silo Nodes ({organisations.length})
                    </CardTitle>
                  </CardHeader>
                  <CardContent className="p-0">
                    <div className="divide-y divide-[#DCE6F1]">
                      {organisations.map((org) => (
                        <div key={org.name} className="p-4 hover:bg-slate-50 flex items-center justify-between">
                          <div>
                            <div className="flex items-center gap-2">
                              <span className="font-semibold text-[#163B70]">{org.name}</span>
                              {org.is_local ? (
                                <Badge variant="info">Local Node</Badge>
                              ) : (
                                <Badge variant="success">Partner Silo</Badge>
                              )}
                            </div>
                            <p className="text-xs text-slate-500 mt-0.5">
                              Shared: <strong className="text-[#2563EB]">{org.indicators_shared}</strong> | Received: <strong className="text-purple-700">{org.indicators_received}</strong>
                            </p>
                          </div>
                          <span className="text-xs font-mono text-emerald-600 flex items-center gap-1">
                            <span className="w-2 h-2 rounded-full bg-emerald-500 animate-pulse" /> Active
                          </span>
                        </div>
                      ))}
                    </div>
                  </CardContent>
                </Card>
              </div>
            </div>
          )}

          {/* TAB 5: AUDIT TRAIL */}
          {activeTab === 'audit' && (
            <Card className="bg-white border border-[#DCE6F1] shadow-sm">
              <CardHeader className="py-3 px-4 border-b border-[#DCE6F1] flex flex-row items-center justify-between">
                <CardTitle className="text-sm font-semibold text-[#163B70] flex items-center gap-2">
                  <History className="w-4 h-4 text-[#2563EB]" />
                  Immutable CTI Compliance & Audit Log
                </CardTitle>
                <Button size="sm" variant="ghost" onClick={fetchAuditLogs} className="text-xs text-slate-500 hover:text-slate-800">
                  <RefreshCw className="w-3.5 h-3.5 mr-1" /> Refresh Logs
                </Button>
              </CardHeader>
              <CardContent className="p-0">
                <div className="overflow-x-auto">
                  <table className="w-full text-left border-collapse text-xs">
                    <thead>
                      <tr className="border-b border-[#DCE6F1] bg-[#F4F8FF] text-slate-500 uppercase font-semibold">
                        <th className="py-2.5 px-3">Timestamp</th>
                        <th className="py-2.5 px-3">Action</th>
                        <th className="py-2.5 px-3">Organisation</th>
                        <th className="py-2.5 px-3">User</th>
                        <th className="py-2.5 px-3">Indicator Value</th>
                        <th className="py-2.5 px-3">Details</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#DCE6F1]">
                      {auditLogs.length === 0 ? (
                        <tr>
                          <td colSpan={6} className="py-6 text-center text-slate-400">
                            No audit log entries recorded yet.
                          </td>
                        </tr>
                      ) : (
                        auditLogs.map((log) => (
                          <tr key={log.id} className="hover:bg-slate-50">
                            <td className="py-2.5 px-3 whitespace-nowrap font-mono text-slate-500">
                              {new Date(log.timestamp).toLocaleString()}
                            </td>
                            <td className="py-2.5 px-3 whitespace-nowrap">
                              <span className={`px-2 py-0.5 rounded font-bold uppercase text-[10px] ${
                                log.action === 'created' ? 'bg-blue-50 text-[#2563EB] border border-blue-200' :
                                log.action === 'approved' || log.action === 'published' ? 'bg-emerald-50 text-emerald-700 border border-emerald-200' :
                                log.action === 'revoked' ? 'bg-rose-50 text-rose-700 border border-rose-200' :
                                log.action === 'matched' ? 'bg-amber-50 text-amber-700 border border-amber-200' : 'bg-slate-100 text-slate-700 border border-slate-200'
                              }`}>
                                {log.action}
                              </span>
                            </td>
                            <td className="py-2.5 px-3 whitespace-nowrap text-[#2563EB] font-medium">
                              {log.organisation_name}
                            </td>
                            <td className="py-2.5 px-3 whitespace-nowrap text-slate-500 font-mono">
                              {log.user_email || 'system'}
                            </td>
                            <td className="py-2.5 px-3 font-mono text-[#163B70] max-w-xs truncate" title={log.indicator_value}>
                              {log.indicator_value || '—'}
                            </td>
                            <td className="py-2.5 px-3 text-slate-500 font-mono max-w-xs truncate">
                              {log.details ? JSON.stringify(log.details) : '—'}
                            </td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>
              </CardContent>
            </Card>
          )}

          {/* ADD INDICATOR MODAL */}
          {showAddModal && (
            <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-900/40 backdrop-blur-sm">
              <div className="bg-white border border-[#DCE6F1] rounded-xl shadow-2xl w-full max-w-lg max-h-[90vh] overflow-y-auto">
                <div className="p-4 border-b border-[#DCE6F1] flex items-center justify-between">
                  <h3 className="text-base font-bold text-[#163B70] flex items-center gap-2">
                    <Plus className="w-5 h-5 text-[#2563EB]" />
                    Register Threat Intelligence Indicator
                  </h3>
                  <button onClick={() => setShowAddModal(false)} className="text-slate-400 hover:text-slate-700">
                    <X className="w-5 h-5" />
                  </button>
                </div>

                <form onSubmit={handleAddIndicator} className="p-4 space-y-4 text-sm">
                  {addError && (
                    <div className="p-3 rounded bg-red-50 border border-red-200 text-red-800 text-xs flex items-center gap-2">
                      <AlertOctagon className="w-4 h-4 shrink-0 text-red-600" />
                      <span>{addError}</span>
                    </div>
                  )}

                  <div className="grid grid-cols-2 gap-3">
                    <div>
                      <label className="block text-xs font-semibold text-slate-700 mb-1">Indicator Type</label>
                      <select
                        value={newType}
                        onChange={(e) => setNewType(e.target.value as IndicatorType)}
                        className="w-full bg-white border border-[#DCE6F1] rounded px-3 py-2 text-xs text-[#172B4D] focus:outline-none focus:border-[#2563EB]"
                      >
                        <option value="url">Malicious URL</option>
                        <option value="domain">Phishing / Suspicious Domain</option>
                        <option value="ip">IP Address</option>
                        <option value="file_hash">File Hash (SHA-256)</option>
                        <option value="email_sender">Email Sender Address</option>
                        <option value="attachment">Attachment Indicator</option>
                      </select>
                    </div>

                    <div>
                      <label className="block text-xs font-semibold text-slate-700 mb-1">Threat Category</label>
                      <select
                        value={newCategory}
                        onChange={(e) => setNewCategory(e.target.value as ThreatCategory)}
                        className="w-full bg-white border border-[#DCE6F1] rounded px-3 py-2 text-xs text-[#172B4D] focus:outline-none focus:border-[#2563EB]"
                      >
                        <option value="phishing">Phishing</option>
                        <option value="malware">Malware Payload</option>
                        <option value="credential_theft">Credential Theft</option>
                        <option value="c2">Command & Control (C2)</option>
                        <option value="scam">Scam / Fraud</option>
                        <option value="suspicious_infrastructure">Suspicious Infrastructure</option>
                        <option value="benign">Benign False-Positive</option>
                      </select>
                    </div>
                  </div>

                  <div>
                    <label className="block text-xs font-semibold text-slate-700 mb-1">
                      Indicator Value <span className="text-[#2563EB] font-normal">(canonical string, URL, or hash)</span>
                    </label>
                    <Input
                      value={newValue}
                      onChange={(e) => setNewValue(e.target.value)}
                      placeholder={
                        newType === 'url' ? 'https://phish-login-bank.com/account' :
                        newType === 'domain' ? 'evil-domain.org' :
                        newType === 'ip' ? '198.51.100.45' :
                        newType === 'file_hash' ? '64-character SHA-256 hex string' :
                        'attacker@phishing-sender.com'
                      }
                      className="bg-white border-[#DCE6F1] text-sm font-mono text-[#172B4D]"
                      required
                    />
                  </div>

                  <div className="grid grid-cols-2 gap-3">
                    <div>
                      <label className="block text-xs font-semibold text-slate-700 mb-1">Severity Level</label>
                      <select
                        value={newSeverity}
                        onChange={(e) => setNewSeverity(e.target.value as SeverityLevel)}
                        className="w-full bg-white border border-[#DCE6F1] rounded px-3 py-2 text-xs text-[#172B4D] focus:outline-none focus:border-[#2563EB]"
                      >
                        <option value="critical">Critical</option>
                        <option value="high">High</option>
                        <option value="medium">Medium</option>
                        <option value="low">Low</option>
                      </select>
                    </div>

                    <div>
                      <label className="block text-xs font-semibold text-slate-700 mb-1">
                        Base Confidence: <span className="text-[#2563EB] font-bold">{newConfidence}%</span>
                      </label>
                      <input
                        type="range"
                        min="1"
                        max="100"
                        value={newConfidence}
                        onChange={(e) => setNewConfidence(parseInt(e.target.value, 10))}
                        className="w-full accent-blue-600"
                      />
                    </div>
                  </div>

                  <div>
                    <label className="block text-xs font-semibold text-slate-700 mb-1">Description & Context</label>
                    <textarea
                      value={newDescription}
                      onChange={(e) => setNewDescription(e.target.value)}
                      placeholder="Observed in credential harvesting phishing campaign masquerading as Microsoft 365 login..."
                      rows={3}
                      className="w-full bg-white border border-[#DCE6F1] rounded px-3 py-2 text-xs text-[#172B4D] placeholder-slate-400 focus:outline-none focus:border-[#2563EB]"
                    />
                  </div>

                  <div className="p-3 rounded bg-[#F4F8FF] border border-[#DCE6F1] space-y-2">
                    <label className="flex items-center gap-2 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={newShareImmediately}
                        onChange={(e) => setNewShareImmediately(e.target.checked)}
                        className="accent-blue-600 rounded"
                      />
                      <span className="text-xs font-semibold text-[#163B70]">
                        Publish to Collaborative Intelligence Pool
                      </span>
                    </label>
                    <p className="text-[11px] text-slate-500 pl-5">
                      Broadcasts sanitized STIX 2.1 indicator to Organisation A, B, and C nodes.
                    </p>
                  </div>

                  <div className="flex items-center justify-end gap-2 pt-2 border-t border-[#DCE6F1]">
                    <Button type="button" variant="ghost" onClick={() => setShowAddModal(false)} className="text-slate-500 hover:text-slate-800">
                      Cancel
                    </Button>
                    <Button type="submit" disabled={addLoading} variant="primary" className="bg-[#2563EB] hover:bg-[#1D4ED8] text-white font-semibold">
                      {addLoading ? 'Submitting...' : 'Register Indicator'}
                    </Button>
                  </div>
                </form>
              </div>
            </div>
          )}

          {/* INDICATOR DETAIL MODAL */}
          {showDetailModal && selectedIndicator && (
            <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-900/40 backdrop-blur-sm">
              <div className="bg-white border border-[#DCE6F1] rounded-xl shadow-2xl w-full max-w-xl max-h-[90vh] overflow-y-auto">
                <div className="p-4 border-b border-[#DCE6F1] flex items-center justify-between">
                  <h3 className="text-base font-bold text-[#163B70] flex items-center gap-2">
                    <Info className="w-5 h-5 text-[#2563EB]" />
                    Threat Indicator Details
                  </h3>
                  <button onClick={() => setShowDetailModal(false)} className="text-slate-400 hover:text-slate-700">
                    <X className="w-5 h-5" />
                  </button>
                </div>

                <div className="p-4 space-y-4 text-xs">
                  <div className="p-3 bg-[#F4F8FF] rounded border border-[#DCE6F1] space-y-1 font-mono">
                    <span className="text-slate-500 block text-[10px]">INDICATOR VALUE</span>
                    <span className="text-[#163B70] text-sm break-all font-bold">{selectedIndicator.indicator_value}</span>
                  </div>

                  <div className="grid grid-cols-2 sm:grid-cols-3 gap-2">
                    <div className="p-2.5 rounded bg-[#F4F8FF] border border-[#DCE6F1]">
                      <span className="text-slate-500 block text-[10px]">Type</span>
                      <span className="font-semibold text-[#163B70] uppercase">{selectedIndicator.indicator_type}</span>
                    </div>
                    <div className="p-2.5 rounded bg-[#F4F8FF] border border-[#DCE6F1]">
                      <span className="text-slate-500 block text-[10px]">Classification</span>
                      <div>{getClassificationBadge(selectedIndicator.classification)}</div>
                    </div>
                    <div className="p-2.5 rounded bg-[#F4F8FF] border border-[#DCE6F1]">
                      <span className="text-slate-500 block text-[10px]">Reputation Score</span>
                      <span className="font-bold text-[#2563EB] text-sm">{selectedIndicator.reputation_score.toFixed(1)}/100</span>
                    </div>
                    <div className="p-2.5 rounded bg-[#F4F8FF] border border-[#DCE6F1]">
                      <span className="text-slate-500 block text-[10px]">Source Organisation</span>
                      <span className="font-semibold text-[#163B70]">{selectedIndicator.source_organisation}</span>
                    </div>
                    <div className="p-2.5 rounded bg-[#F4F8FF] border border-[#DCE6F1]">
                      <span className="text-slate-500 block text-[10px]">Sharing Status</span>
                      <div>{getSharingBadge(selectedIndicator.sharing_status)}</div>
                    </div>
                    <div className="p-2.5 rounded bg-[#F4F8FF] border border-[#DCE6F1]">
                      <span className="text-slate-500 block text-[10px]">TLP Level</span>
                      <span className="font-semibold text-amber-600 uppercase">{selectedIndicator.tlp_marking}</span>
                    </div>
                  </div>

                  {selectedIndicator.description && (
                    <div className="p-3 rounded bg-[#F4F8FF] border border-[#DCE6F1]">
                      <span className="text-slate-500 block text-[10px] mb-1">DESCRIPTION</span>
                      <p className="text-[#172B4D]">{selectedIndicator.description}</p>
                    </div>
                  )}

                  <div className="p-3 rounded bg-[#F4F8FF] border border-[#DCE6F1] space-y-1 font-mono text-[11px]">
                    <div className="flex justify-between">
                      <span className="text-slate-500">STIX 2.1 ID:</span>
                      <span className="text-[#2563EB] truncate max-w-xs">{selectedIndicator.stix_id || `indicator--${selectedIndicator.id}`}</span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-slate-500">First Observed:</span>
                      <span className="text-slate-700">{new Date(selectedIndicator.first_observed).toLocaleString()}</span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-slate-500">Last Observed:</span>
                      <span className="text-slate-700">{new Date(selectedIndicator.last_observed).toLocaleString()}</span>
                    </div>
                  </div>

                  {/* Revoke Section if not revoked */}
                  {!selectedIndicator.is_revoked ? (
                    <div className="pt-2 border-t border-[#DCE6F1] space-y-2">
                      <span className="font-semibold text-rose-600 block">Revoke Indicator</span>
                      <p className="text-[11px] text-slate-500">
                        Mark this indicator as a false positive or cleared threat across all collaborative peers.
                      </p>
                      <div className="flex gap-2">
                        <Input
                          value={revocationReason}
                          onChange={(e) => setRevocationReason(e.target.value)}
                          placeholder="Reason: e.g. Valid domain erroneously flagged"
                          className="bg-white border-[#DCE6F1] text-xs flex-1 text-[#172B4D]"
                        />
                        <Button
                          size="sm"
                          variant="danger"
                          onClick={handleRevokeIndicator}
                          disabled={revokeLoading || !revocationReason.trim()}
                          className="bg-rose-600 hover:bg-rose-700 text-white font-semibold whitespace-nowrap"
                        >
                          {revokeLoading ? 'Revoking...' : 'Revoke'}
                        </Button>
                      </div>
                    </div>
                  ) : (
                    <div className="p-3 rounded bg-rose-50 border border-rose-200 text-rose-800">
                      <span className="font-bold block">REVOKED</span>
                      <span>Reason: {selectedIndicator.revocation_reason}</span>
                    </div>
                  )}
                </div>
              </div>
            </div>
          )}

          {/* STIX IMPORT MODAL */}
          {showImportModal && (
            <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-900/40 backdrop-blur-sm">
              <div className="bg-white border border-[#DCE6F1] rounded-xl shadow-2xl w-full max-w-lg">
                <div className="p-4 border-b border-[#DCE6F1] flex items-center justify-between">
                  <h3 className="text-base font-bold text-[#163B70] flex items-center gap-2">
                    <Upload className="w-5 h-5 text-[#2563EB]" />
                    Import STIX 2.1 Threat Bundle
                  </h3>
                  <button onClick={() => setShowImportModal(false)} className="text-slate-400 hover:text-slate-700">
                    <X className="w-5 h-5" />
                  </button>
                </div>

                <div className="p-4 space-y-3 text-sm">
                  <p className="text-xs text-slate-600">
                    Paste valid STIX 2.1 JSON bundle below. Indicator patterns will be validated and mapped into the local threat repository safely.
                  </p>

                  <textarea
                    value={stixInput}
                    onChange={(e) => setStixInput(e.target.value)}
                    placeholder='{"type": "bundle", "id": "bundle--...", "spec_version": "2.1", "objects": [...]}'
                    rows={8}
                    className="w-full bg-[#F4F8FF] border border-[#DCE6F1] rounded p-2.5 font-mono text-xs text-[#172B4D] placeholder-slate-400 focus:outline-none focus:border-[#2563EB]"
                  />

                  {stixImportResult && (
                    <div className={`p-3 rounded text-xs border ${stixImportResult.rejected === 0 ? 'bg-emerald-50 border-emerald-200 text-emerald-800' : 'bg-amber-50 border-amber-200 text-amber-800'}`}>
                      <p className="font-bold">
                        Imported: {stixImportResult.imported} | Rejected: {stixImportResult.rejected}
                      </p>
                      {stixImportResult.errors.length > 0 && (
                        <ul className="list-disc pl-4 mt-1 space-y-0.5">
                          {stixImportResult.errors.slice(0, 3).map((err, i) => (
                            <li key={i}>{err}</li>
                          ))}
                        </ul>
                      )}
                    </div>
                  )}

                  <div className="flex items-center justify-end gap-2 pt-2 border-t border-[#DCE6F1]">
                    <Button variant="ghost" onClick={() => setShowImportModal(false)} className="text-slate-500 hover:text-slate-800">
                      Close
                    </Button>
                    <Button
                      onClick={handleImportSTIX}
                      disabled={stixImportLoading || !stixInput.trim()}
                      variant="primary"
                      className="bg-[#2563EB] hover:bg-[#1D4ED8] text-white font-semibold"
                    >
                      {stixImportLoading ? 'Validating...' : 'Import Bundle'}
                    </Button>
                  </div>
                </div>
              </div>
            </div>
          )}
        </main>
      </div>
    </div>
  );
};
