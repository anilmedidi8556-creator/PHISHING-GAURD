import React, { useState, useEffect, useCallback } from 'react';
import {
  ShieldAlert,
  Search,
  CheckCircle,
  XCircle,
  AlertTriangle,
  RefreshCw,
  Eye,
  Lock,
  Unlock,
  Ban,
  FileText,
  Paperclip,
  Globe,
  Clock,
  User,
  X,
  Filter,
} from 'lucide-react';
import { Sidebar } from '../../components/layout/Sidebar';
import { TopNav } from '../../components/layout/TopNav';
import { Card, CardContent, CardHeader, CardTitle } from '../../components/ui/Card';
import { Badge } from '../../components/ui/Badge';
import { RiskGauge } from '../../components/detection/RiskGauge';
import { gatewayApi } from '../../api/gateway';
import {
  QuarantinedEmailItem,
  QuarantineDetailResponse,
  ReviewStatus,
} from '../../types/gateway';

export const QuarantinePage: React.FC = () => {
  const [isMobileMenuOpen, setIsMobileMenuOpen] = useState(false);
  const [items, setItems] = useState<QuarantinedEmailItem[]>([]);
  const [loading, setLoading] = useState(false);
  const [statusFilter, setStatusFilter] = useState<string>('all');
  const [searchQuery, setSearchQuery] = useState('');

  // Detail Modal
  const [selectedEmailId, setSelectedEmailId] = useState<string | null>(null);
  const [detail, setDetail] = useState<QuarantineDetailResponse | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);

  // Action states
  const [actionModal, setActionModal] = useState<'review' | 'release' | 'block' | null>(null);
  const [actionNotes, setActionNotes] = useState('');
  const [actionReason, setActionReason] = useState('');
  const [actionSubmitting, setActionSubmitting] = useState(false);
  const [actionError, setActionError] = useState('');

  const loadData = useCallback(async () => {
    setLoading(true);
    try {
      const data = await gatewayApi.getQuarantineList({
        limit: 50,
        status: statusFilter !== 'all' ? statusFilter : undefined,
      });
      setItems(data.quarantined);
    } catch (err) {
      console.error('Failed to load quarantine list:', err);
    } finally {
      setLoading(false);
    }
  }, [statusFilter]);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const openDetail = async (emailId: string) => {
    setSelectedEmailId(emailId);
    setDetailLoading(true);
    try {
      const data = await gatewayApi.getQuarantineDetail(emailId);
      setDetail(data);
    } catch (err) {
      console.error('Failed to load quarantine detail:', err);
    } finally {
      setDetailLoading(false);
    }
  };

  const handleAnalystAction = async () => {
    if (!selectedEmailId || !actionModal) return;
    setActionSubmitting(true);
    setActionError('');
    try {
      if (actionModal === 'review') {
        await gatewayApi.reviewQuarantine(selectedEmailId, actionNotes);
      } else if (actionModal === 'release') {
        if (!actionReason.trim()) {
          setActionError('Authorization release reason is mandatory.');
          setActionSubmitting(false);
          return;
        }
        await gatewayApi.releaseQuarantine(selectedEmailId, {
          reason: actionReason,
          notes: actionNotes,
        });
      } else if (actionModal === 'block') {
        if (!actionReason.trim()) {
          setActionError('Blocking reason is mandatory.');
          setActionSubmitting(false);
          return;
        }
        await gatewayApi.blockQuarantine(selectedEmailId, {
          reason: actionReason,
          notes: actionNotes,
        });
      }
      setActionModal(null);
      setActionNotes('');
      setActionReason('');
      await loadData();
      if (selectedEmailId) {
        await openDetail(selectedEmailId);
      }
    } catch (err: unknown) {
      const msg = (err as { response?: { data?: { detail?: string } } })?.response?.data?.detail;
      setActionError(msg || 'Action failed.');
    } finally {
      setActionSubmitting(false);
    }
  };

  const getStatusBadge = (st: ReviewStatus) => {
    switch (st) {
      case 'unreviewed':
        return <Badge variant="warning">UNREVIEWED</Badge>;
      case 'reviewed':
        return <Badge variant="info">REVIEWED</Badge>;
      case 'released':
        return <Badge variant="success">RELEASED</Badge>;
      case 'blocked':
        return <Badge variant="danger">BLOCKED</Badge>;
      default:
        return <Badge variant="muted">{st}</Badge>;
    }
  };

  const filteredItems = items.filter((item) => {
    if (!searchQuery) return true;
    const q = searchQuery.toLowerCase();
    return (
      item.subject.toLowerCase().includes(q) ||
      item.sender.toLowerCase().includes(q) ||
      (item.recipient && item.recipient.toLowerCase().includes(q))
    );
  });

  return (
    <div className="flex min-h-screen bg-[#F4F8FF] text-[#172B4D]">
      <Sidebar isMobileOpen={isMobileMenuOpen} onMobileClose={() => setIsMobileMenuOpen(false)} />
      <div className="flex-1 flex flex-col min-w-0">
        <TopNav
          title="Quarantine Management Center"
          subtitle="Isolated Threat Vault, Sanitized Inspection & Role-Based Authorization"
          onMobileMenuToggle={() => setIsMobileMenuOpen(!isMobileMenuOpen)}
        />
        <main className="flex-1 p-6 md:p-8 space-y-6 overflow-y-auto">

          {/* Quarantine Safety Banner */}
          <div className="flex items-start gap-3 p-4 rounded-xl bg-amber-50 border border-amber-200 shadow-sm">
            <Lock className="w-5 h-5 text-amber-700 shrink-0 mt-0.5" />
            <div className="space-y-1 font-mono text-xs">
              <span className="font-bold text-amber-900">Isolated Threat Quarantine Protocol:</span>
              <p className="text-amber-800">
                Quarantined messages are held in cold isolation. HTML email rendering executes through an aggressive multi-pass tag stripper, and links are defanged. Attachments remain unexecuted to preserve sandbox security.
              </p>
            </div>
            <button
              onClick={loadData}
              disabled={loading}
              className="ml-auto px-3.5 py-1.5 rounded-lg bg-white hover:bg-[#F4F8FF] border border-[#DCE6F1] text-[#163B70] text-xs font-mono font-semibold flex items-center gap-1.5 transition-colors shrink-0 cursor-pointer"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} /> Refresh
            </button>
          </div>

          {/* Search & Filter Toolbar */}
          <div className="flex flex-col sm:flex-row items-center justify-between gap-3 bg-white p-3 rounded-xl border border-[#DCE6F1] font-mono text-xs shadow-sm">
            <div className="relative w-full sm:w-80">
              <Search className="w-4 h-4 text-[#64748B] absolute left-3 top-2.5" />
              <input
                type="text"
                placeholder="Search subject, sender, recipient..."
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                className="w-full pl-9 pr-3 py-2 rounded-lg bg-white border border-[#DCE6F1] text-[#172B4D] placeholder-slate-400 focus:outline-none focus:border-[#2563EB] focus:ring-1 focus:ring-[#2563EB]"
              />
            </div>

            <div className="flex items-center gap-2 w-full sm:w-auto">
              <Filter className="w-4 h-4 text-[#64748B]" />
              <span className="text-[#64748B] font-semibold">Review Status:</span>
              {['all', 'unreviewed', 'reviewed', 'released', 'blocked'].map((st) => (
                <button
                  key={st}
                  onClick={() => setStatusFilter(st)}
                  className={`px-2.5 py-1 rounded capitalize transition-colors cursor-pointer ${
                    statusFilter === st
                      ? 'bg-[#2563EB] text-white font-bold'
                      : 'text-[#64748B] hover:text-[#163B70]'
                  }`}
                >
                  {st}
                </button>
              ))}
            </div>
          </div>

          {/* Quarantine Items Table */}
          <div className="bg-white border border-[#DCE6F1] rounded-2xl overflow-hidden shadow-sm">
            <div className="overflow-x-auto">
              <table className="w-full text-left font-mono text-xs">
                <thead className="bg-[#F4F8FF] text-[#163B70] uppercase tracking-wider border-b border-[#DCE6F1]">
                  <tr>
                    <th className="p-3.5">Quarantined Subject</th>
                    <th className="p-3.5">Sender</th>
                    <th className="p-3.5">Risk Score</th>
                    <th className="p-3.5">Review Status</th>
                    <th className="p-3.5">Auditor / Reviewer</th>
                    <th className="p-3.5">Quarantine Date</th>
                    <th className="p-3.5 text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#DCE6F1] text-[#172B4D]">
                  {loading ? (
                    <tr>
                      <td colSpan={7} className="p-6 text-center text-[#64748B]">
                        Scanning quarantine vault...
                      </td>
                    </tr>
                  ) : filteredItems.length === 0 ? (
                    <tr>
                      <td colSpan={7} className="p-8 text-center text-[#64748B]">
                        No quarantined messages found matching your criteria.
                      </td>
                    </tr>
                  ) : (
                    filteredItems.map((item) => (
                      <tr key={item.quarantine_id} className="hover:bg-[#F4F8FF] transition-colors">
                        <td className="p-3.5 max-w-xs">
                          <p className="font-semibold text-[#163B70] truncate" title={item.subject}>
                            {item.subject}
                          </p>
                          {item.domain_mismatch && (
                            <span className="text-[10px] text-amber-700 font-bold">⚠ Domain Mismatch</span>
                          )}
                        </td>
                        <td className="p-3.5 text-[#172B4D] truncate max-w-[200px]">{item.sender}</td>
                        <td className="p-3.5">
                          <span
                            className={`px-2 py-0.5 rounded font-bold ${
                              item.risk_score >= 70
                                ? 'bg-red-50 text-red-700 border border-red-200'
                                : 'bg-amber-50 text-amber-800 border border-amber-200'
                            }`}
                          >
                            {item.risk_score.toFixed(1)}
                          </span>
                        </td>
                        <td className="p-3.5">{getStatusBadge(item.review_status)}</td>
                        <td className="p-3.5 text-[#64748B]">{item.reviewed_by || '—'}</td>
                        <td className="p-3.5 text-[#64748B]">
                          {new Date(item.quarantined_at).toLocaleDateString()}
                        </td>
                        <td className="p-3.5 text-right">
                          <button
                            onClick={() => openDetail(item.email_id)}
                            className="px-3 py-1 rounded-lg bg-[#EFF6FF] hover:bg-[#DBEAFE] border border-[#BFDBFE] text-[#2563EB] font-semibold text-xs inline-flex items-center gap-1 transition-colors cursor-pointer"
                          >
                            <Eye className="w-3.5 h-3.5" /> Inspect Vault
                          </button>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>

          {/* Quarantine Inspection Drawer / Modal */}
          {selectedEmailId && (
            <div className="fixed inset-0 z-50 bg-slate-900/40 backdrop-blur-sm flex items-center justify-center p-4">
              <div className="bg-white border border-[#DCE6F1] rounded-2xl w-full max-w-3xl max-h-[90vh] flex flex-col shadow-2xl overflow-hidden font-mono text-[#172B4D]">
                <div className="flex items-center justify-between p-4 border-b border-[#DCE6F1] bg-[#F4F8FF]">
                  <div className="flex items-center gap-2 font-mono text-sm font-bold text-[#163B70]">
                    <ShieldAlert className="w-5 h-5 text-amber-600" />
                    <span>Quarantine Inspection Station</span>
                  </div>
                  <button
                    onClick={() => {
                      setSelectedEmailId(null);
                      setDetail(null);
                    }}
                    className="p-1 rounded-lg text-[#64748B] hover:text-[#163B70] hover:bg-[#E2E8F0] cursor-pointer"
                  >
                    <X className="w-5 h-5" />
                  </button>
                </div>

                <div className="p-6 overflow-y-auto space-y-5 font-mono text-xs">
                  {detailLoading ? (
                    <div className="py-12 text-center text-[#64748B]">
                      <RefreshCw className="w-6 h-6 animate-spin mx-auto mb-2 text-[#2563EB]" />
                      Decrypting quarantine record...
                    </div>
                  ) : detail ? (
                    <>
                      {/* Status & Action Buttons Banner */}
                      <div className="flex flex-wrap items-center justify-between gap-3 p-4 rounded-xl bg-[#F4F8FF] border border-[#DCE6F1]">
                        <div className="flex items-center gap-3">
                          <div>
                            <span className="text-[#64748B] block text-[10px] uppercase">Review Status</span>
                            <div className="mt-0.5">{getStatusBadge(detail.review_status)}</div>
                          </div>
                          <div className="border-l border-[#DCE6F1] pl-3">
                            <span className="text-[#64748B] block text-[10px] uppercase">Evaluated Risk</span>
                            <span className="font-bold text-[#163B70] text-base">
                              {detail.risk_score.toFixed(1)} / 100
                            </span>
                          </div>
                        </div>

                        {/* Analyst Action Triggers */}
                        <div className="flex items-center gap-2">
                          <button
                            onClick={() => setActionModal('review')}
                            disabled={detail.review_status === 'blocked'}
                            className="px-3 py-1.5 rounded-lg bg-white hover:bg-[#F4F8FF] border border-[#DCE6F1] text-[#163B70] text-xs font-semibold flex items-center gap-1 transition-colors disabled:opacity-50 cursor-pointer"
                          >
                            <FileText className="w-3.5 h-3.5 text-[#2563EB]" /> Add Notes
                          </button>
                          <button
                            onClick={() => setActionModal('release')}
                            disabled={detail.review_status === 'released' || detail.review_status === 'blocked'}
                            className="px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white text-xs font-semibold flex items-center gap-1 transition-colors disabled:opacity-50 cursor-pointer"
                          >
                            <Unlock className="w-3.5 h-3.5" /> Release Email
                          </button>
                          <button
                            onClick={() => setActionModal('block')}
                            disabled={detail.review_status === 'blocked'}
                            className="px-3 py-1.5 rounded-lg bg-red-600 hover:bg-red-700 text-white text-xs font-semibold flex items-center gap-1 transition-colors disabled:opacity-50 cursor-pointer"
                          >
                            <Ban className="w-3.5 h-3.5" /> Block Permanently
                          </button>
                        </div>
                      </div>

                      {/* Header Information */}
                      <div className="p-4 rounded-xl bg-[#F4F8FF] border border-[#DCE6F1] space-y-2">
                        <div className="flex justify-between border-b border-[#DCE6F1] pb-1.5">
                          <span className="text-[#64748B]">Subject:</span>
                          <span className="text-[#163B70] font-bold">{detail.subject}</span>
                        </div>
                        <div className="flex justify-between border-b border-[#DCE6F1] pb-1.5">
                          <span className="text-[#64748B]">Sender:</span>
                          <span className="text-[#2563EB] font-semibold">{detail.sender}</span>
                        </div>
                        {detail.reply_to && (
                          <div className="flex justify-between border-b border-[#DCE6F1] pb-1.5">
                            <span className="text-[#64748B]">Reply-To:</span>
                            <span className="text-amber-800 font-semibold">{detail.reply_to}</span>
                          </div>
                        )}
                        <div className="flex justify-between border-b border-[#DCE6F1] pb-1.5">
                          <span className="text-[#64748B]">Recipient:</span>
                          <span className="text-[#172B4D]">{detail.recipient || '—'}</span>
                        </div>
                        <div className="flex justify-between">
                          <span className="text-[#64748B]">Quarantine Policy Rule:</span>
                          <span className="text-[#172B4D] italic">{detail.policy_rule || 'Default Threshold'}</span>
                        </div>
                      </div>

                      {/* Analyst Notes Banner if present */}
                      {detail.analyst_notes && (
                        <div className="p-3.5 rounded-xl bg-[#EFF6FF] border border-[#BFDBFE]">
                          <span className="font-bold text-[#163B70] block mb-1">Analyst Audit Notes:</span>
                          <p className="text-[#172B4D]">{detail.analyst_notes}</p>
                          {detail.reviewed_by && (
                            <span className="text-[10px] text-[#64748B] mt-1 block">
                              Recorded by {detail.reviewed_by} at {new Date(detail.reviewed_at || '').toLocaleString()}
                            </span>
                          )}
                        </div>
                      )}

                      {/* Sanitized Body Preview (Never raw HTML) */}
                      <div>
                        <span className="text-[#163B70] block mb-1 font-bold">
                          Sanitized Text Body Preview (Safe Mode):
                        </span>
                        <div className="p-4 rounded-xl bg-[#F4F8FF] border border-[#DCE6F1] font-mono text-xs whitespace-pre-wrap text-[#172B4D] max-h-56 overflow-y-auto">
                          {detail.body_text || detail.body_html_safe || '(No preview available)'}
                        </div>
                      </div>

                      {/* Defanged Extracted URLs */}
                      {detail.extracted_urls.length > 0 && (
                        <div>
                          <span className="text-[#163B70] block mb-1 font-bold">
                            Extracted URLs (Defanged - Not Clickable):
                          </span>
                          <div className="space-y-1">
                            {detail.extracted_urls.map((u, i) => (
                              <div
                                key={i}
                                className="p-2 rounded bg-[#F4F8FF] border border-[#DCE6F1] text-[#172B4D] select-all"
                              >
                                {u.replace('http', 'hxxp')}
                              </div>
                            ))}
                          </div>
                        </div>
                      )}
                    </>
                  ) : null}
                </div>
              </div>
            </div>
          )}

          {/* Action Modal (Review, Release, Block) */}
          {actionModal && (
            <div className="fixed inset-0 z-50 bg-slate-900/40 backdrop-blur-sm flex items-center justify-center p-4">
              <div className="bg-white border border-[#DCE6F1] rounded-2xl w-full max-w-md p-6 font-mono text-xs space-y-4 shadow-2xl text-[#172B4D]">
                <div className="flex justify-between items-center border-b border-[#DCE6F1] pb-3">
                  <h3 className="font-bold text-sm text-[#163B70] capitalize">
                    {actionModal === 'review'
                      ? 'Mark as Reviewed'
                      : actionModal === 'release'
                      ? 'Authorize Email Release'
                      : 'Block Email Permanently'}
                  </h3>
                  <button onClick={() => setActionModal(null)} className="text-[#64748B] hover:text-[#163B70] cursor-pointer">
                    <X className="w-4 h-4" />
                  </button>
                </div>

                {actionError && <p className="text-red-700 font-bold">{actionError}</p>}

                {(actionModal === 'release' || actionModal === 'block') && (
                  <div>
                    <label className="block text-[#163B70] mb-1 font-bold">
                      Mandatory Reason for {actionModal.toUpperCase()}:
                    </label>
                    <input
                      type="text"
                      value={actionReason}
                      onChange={(e) => setActionReason(e.target.value)}
                      placeholder={
                        actionModal === 'release'
                          ? 'e.g. Valid executive communication verified with sender'
                          : 'e.g. Confirmed zero-day credential harvesting payload'
                      }
                      className="w-full px-3 py-2 rounded-xl bg-white border border-[#DCE6F1] text-[#172B4D] focus:outline-none focus:border-[#2563EB] focus:ring-1 focus:ring-[#2563EB]"
                    />
                  </div>
                )}

                <div>
                  <label className="block text-[#163B70] mb-1 font-bold">Analyst Work Notes:</label>
                  <textarea
                    rows={3}
                    value={actionNotes}
                    onChange={(e) => setActionNotes(e.target.value)}
                    placeholder="Enter observations, IOC references, or ticket identifiers..."
                    className="w-full px-3 py-2 rounded-xl bg-white border border-[#DCE6F1] text-[#172B4D] focus:outline-none focus:border-[#2563EB] focus:ring-1 focus:ring-[#2563EB]"
                  />
                </div>

                <div className="flex justify-end gap-2 pt-2">
                  <button
                    onClick={() => setActionModal(null)}
                    className="px-4 py-2 rounded-xl bg-white hover:bg-[#F4F8FF] border border-[#DCE6F1] text-[#163B70] font-semibold cursor-pointer"
                  >
                    Cancel
                  </button>
                  <button
                    onClick={handleAnalystAction}
                    disabled={actionSubmitting}
                    className={`px-4 py-2 rounded-xl font-bold transition-colors cursor-pointer ${
                      actionModal === 'block'
                        ? 'bg-red-600 hover:bg-red-700 text-white'
                        : actionModal === 'release'
                        ? 'bg-emerald-600 hover:bg-emerald-700 text-white'
                        : 'bg-[#2563EB] hover:bg-[#1D4ED8] text-white'
                    }`}
                  >
                    {actionSubmitting ? 'Recording Action...' : 'Confirm Decision'}
                  </button>
                </div>
              </div>
            </div>
          )}
        </main>
      </div>
    </div>
  );
};
