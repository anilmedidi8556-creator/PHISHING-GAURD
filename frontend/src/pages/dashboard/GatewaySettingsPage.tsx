import React, { useState, useEffect, useCallback } from 'react';
import {
  Sliders,
  ShieldCheck,
  Save,
  RefreshCw,
  Clock,
  User,
  History,
  FileCheck,
  CheckCircle,
  AlertTriangle,
  Info,
} from 'lucide-react';
import { Sidebar } from '../../components/layout/Sidebar';
import { TopNav } from '../../components/layout/TopNav';
import { Card, CardContent, CardHeader, CardTitle } from '../../components/ui/Card';
import { Badge } from '../../components/ui/Badge';
import { gatewayApi } from '../../api/gateway';
import { GatewayPolicySettings, GatewayAuditLogItem } from '../../types/gateway';

export const GatewaySettingsPage: React.FC = () => {
  const [isMobileMenuOpen, setIsMobileMenuOpen] = useState(false);
  const [activeTab, setActiveTab] = useState<'policy' | 'audit'>('policy');

  // Policy Settings State
  const [settings, setSettings] = useState<GatewayPolicySettings>({
    version: '1.0.0',
    threshold_safe_max: 35.0,
    threshold_malicious_min: 70.0,
    action_safe: 'allow',
    action_suspicious: 'quarantine',
    action_malicious: 'quarantine',
    max_email_size_bytes: 10485760,
    max_attachment_size_bytes: 5242880,
    max_attachments_per_email: 20,
    quarantine_retention_days: 30,
  });
  const [settingsLoading, setSettingsLoading] = useState(false);
  const [saveSuccess, setSaveSuccess] = useState('');
  const [saveError, setSaveError] = useState('');
  const [saving, setSaving] = useState(false);

  // Audit Logs State
  const [auditLogs, setAuditLogs] = useState<GatewayAuditLogItem[]>([]);
  const [auditLoading, setAuditLoading] = useState(false);
  const [eventFilter, setEventFilter] = useState<string>('all');

  const loadSettings = useCallback(async () => {
    setSettingsLoading(true);
    try {
      const data = await gatewayApi.getSettings();
      setSettings(data);
    } catch (err) {
      console.error('Failed to load settings:', err);
    } finally {
      setSettingsLoading(false);
    }
  }, []);

  const loadAuditLogs = useCallback(async () => {
    setAuditLoading(true);
    try {
      const data = await gatewayApi.getAuditLogs({
        limit: 100,
        event_type: eventFilter !== 'all' ? eventFilter : undefined,
      });
      setAuditLogs(data.audit_logs);
    } catch (err) {
      console.error('Failed to load audit logs:', err);
    } finally {
      setAuditLoading(false);
    }
  }, [eventFilter]);

  useEffect(() => {
    loadSettings();
    loadAuditLogs();
  }, [loadSettings, loadAuditLogs]);

  const handleSaveSettings = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setSaveSuccess('');
    setSaveError('');
    if (settings.threshold_safe_max >= settings.threshold_malicious_min) {
      setSaveError('Safe threshold must strictly be less than malicious threshold.');
      setSaving(false);
      return;
    }
    try {
      const res = await gatewayApi.updateSettings(settings);
      setSaveSuccess(`✓ Policy settings updated successfully (Version ${res.version})`);
      await loadAuditLogs();
    } catch (err: unknown) {
      const msg = (err as { response?: { data?: { detail?: string } } })?.response?.data?.detail;
      setSaveError(msg || 'Failed to update policy settings.');
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="flex min-h-screen bg-[#F4F8FF] text-[#172B4D]">
      <Sidebar isMobileOpen={isMobileMenuOpen} onMobileClose={() => setIsMobileMenuOpen(false)} />
      <div className="flex-1 flex flex-col min-w-0">
        <TopNav
          title="Gateway Configuration & Audit Trail"
          subtitle="Adaptive Thresholds, Routing Policies & Immutable Governance"
          onMobileMenuToggle={() => setIsMobileMenuOpen(!isMobileMenuOpen)}
        />
        <main className="flex-1 p-6 md:p-8 space-y-6 overflow-y-auto">

          {/* Sub-tabs */}
          <div className="flex border-b border-[#DCE6F1]">
            <button
              onClick={() => setActiveTab('policy')}
              className={`px-4 py-2 font-mono text-xs border-b-2 font-medium transition-colors flex items-center gap-2 cursor-pointer ${
                activeTab === 'policy'
                  ? 'border-[#2563EB] text-[#2563EB] font-bold'
                  : 'border-transparent text-[#64748B] hover:text-[#163B70]'
              }`}
            >
              <Sliders className="w-4 h-4 text-[#2563EB]" /> Gateway Filtering Policies
            </button>
            <button
              onClick={() => setActiveTab('audit')}
              className={`px-4 py-2 font-mono text-xs border-b-2 font-medium transition-colors flex items-center gap-2 cursor-pointer ${
                activeTab === 'audit'
                  ? 'border-[#2563EB] text-[#2563EB] font-bold'
                  : 'border-transparent text-[#64748B] hover:text-[#163B70]'
              }`}
            >
              <History className="w-4 h-4 text-[#2563EB]" /> Immutable Audit Trail
            </button>
          </div>

          {/* TAB 1: Policy Settings */}
          {activeTab === 'policy' && (
            <form onSubmit={handleSaveSettings} className="space-y-6">
              {saveSuccess && (
                <div className="p-4 rounded-xl bg-emerald-50 border border-emerald-200 text-emerald-800 font-mono text-xs flex items-center gap-2 shadow-sm">
                  <CheckCircle className="w-4 h-4 text-emerald-600" /> {saveSuccess}
                </div>
              )}
              {saveError && (
                <div className="p-4 rounded-xl bg-red-50 border border-red-200 text-red-700 font-mono text-xs flex items-center gap-2 shadow-sm">
                  <AlertTriangle className="w-4 h-4 text-red-600" /> {saveError}
                </div>
              )}

              <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                {/* Card 1: Risk Scoring Thresholds */}
                <Card>
                  <CardHeader>
                    <CardTitle className="text-sm font-mono uppercase text-[#163B70] flex items-center gap-2">
                      <Sliders className="w-4 h-4 text-[#2563EB]" /> Risk Classification Thresholds
                    </CardTitle>
                  </CardHeader>
                  <CardContent className="space-y-4 font-mono text-xs">
                    <div>
                      <div className="flex justify-between items-center mb-1">
                        <label className="text-[#163B70] font-semibold">
                          Safe Email Max Score (0 - {settings.threshold_safe_max}):
                        </label>
                        <span className="text-emerald-700 font-bold">{settings.threshold_safe_max}</span>
                      </div>
                      <input
                        type="range"
                        min={10}
                        max={50}
                        step={1}
                        value={settings.threshold_safe_max}
                        onChange={(e) =>
                          setSettings({ ...settings, threshold_safe_max: parseFloat(e.target.value) })
                        }
                        className="w-full accent-emerald-600 cursor-pointer"
                      />
                      <p className="text-[11px] text-[#64748B] mt-1">
                        Scores strictly below this value are classified as SAFE.
                      </p>
                    </div>

                    <div className="pt-2 border-t border-[#DCE6F1]">
                      <div className="flex justify-between items-center mb-1">
                        <label className="text-[#163B70] font-semibold">
                          Malicious Email Min Score ({settings.threshold_malicious_min} - 100):
                        </label>
                        <span className="text-red-700 font-bold">{settings.threshold_malicious_min}</span>
                      </div>
                      <input
                        type="range"
                        min={55}
                        max={95}
                        step={1}
                        value={settings.threshold_malicious_min}
                        onChange={(e) =>
                          setSettings({ ...settings, threshold_malicious_min: parseFloat(e.target.value) })
                        }
                        className="w-full accent-red-600 cursor-pointer"
                      />
                      <p className="text-[11px] text-[#64748B] mt-1">
                        Scores at or above this value are classified as MALICIOUS. Scores in between are SUSPICIOUS.
                      </p>
                    </div>

                    <div className="p-3 rounded-lg bg-[#F4F8FF] border border-[#DCE6F1] text-[#172B4D] space-y-1">
                      <div className="flex justify-between">
                        <span className="text-emerald-700 font-semibold">Safe:</span>
                        <span>0.0 – {settings.threshold_safe_max}</span>
                      </div>
                      <div className="flex justify-between">
                        <span className="text-amber-800 font-semibold">Suspicious:</span>
                        <span>{settings.threshold_safe_max} – {settings.threshold_malicious_min}</span>
                      </div>
                      <div className="flex justify-between">
                        <span className="text-red-700 font-semibold">Malicious:</span>
                        <span>{settings.threshold_malicious_min} – 100.0</span>
                      </div>
                    </div>
                  </CardContent>
                </Card>

                {/* Card 2: Gateway Routing Actions */}
                <Card>
                  <CardHeader>
                    <CardTitle className="text-sm font-mono uppercase text-[#163B70] flex items-center gap-2">
                      <ShieldCheck className="w-4 h-4 text-[#2563EB]" /> Action Policies by Severity
                    </CardTitle>
                  </CardHeader>
                  <CardContent className="space-y-4 font-mono text-xs">
                    <div>
                      <label className="block text-[#163B70] font-semibold mb-1">Safe Email Action:</label>
                      <select
                        value={settings.action_safe}
                        onChange={(e) =>
                          setSettings({
                            ...settings,
                            action_safe: e.target.value as 'allow' | 'quarantine' | 'block',
                          })
                        }
                        className="w-full px-3 py-2 rounded-xl bg-white border border-[#DCE6F1] text-[#172B4D] focus:outline-none focus:border-[#2563EB] focus:ring-1 focus:ring-[#2563EB]"
                      >
                        <option value="allow">Allow (Deliver to recipient mailbox)</option>
                        <option value="quarantine">Quarantine (Hold for verification)</option>
                      </select>
                    </div>

                    <div>
                      <label className="block text-[#163B70] font-semibold mb-1">Suspicious Email Action:</label>
                      <select
                        value={settings.action_suspicious}
                        onChange={(e) =>
                          setSettings({
                            ...settings,
                            action_suspicious: e.target.value as 'allow' | 'quarantine' | 'block',
                          })
                        }
                        className="w-full px-3 py-2 rounded-xl bg-white border border-[#DCE6F1] text-[#172B4D] focus:outline-none focus:border-[#2563EB] focus:ring-1 focus:ring-[#2563EB]"
                      >
                        <option value="quarantine">Quarantine (Recommended — Analyst Review)</option>
                        <option value="block">Block Immediately</option>
                        <option value="allow">Allow with Header Tag</option>
                      </select>
                    </div>

                    <div>
                      <label className="block text-[#163B70] font-semibold mb-1">Malicious Email Action:</label>
                      <select
                        value={settings.action_malicious}
                        onChange={(e) =>
                          setSettings({
                            ...settings,
                            action_malicious: e.target.value as 'allow' | 'quarantine' | 'block',
                          })
                        }
                        className="w-full px-3 py-2 rounded-xl bg-white border border-[#DCE6F1] text-[#172B4D] focus:outline-none focus:border-[#2563EB] focus:ring-1 focus:ring-[#2563EB]"
                      >
                        <option value="quarantine">Quarantine (Forensic Evidence Vault)</option>
                        <option value="block">Block Permanently</option>
                      </select>
                    </div>
                  </CardContent>
                </Card>

                {/* Card 3: Size & Payload Limits */}
                <Card>
                  <CardHeader>
                    <CardTitle className="text-sm font-mono uppercase text-[#163B70] flex items-center gap-2">
                      <FileCheck className="w-4 h-4 text-[#2563EB]" /> Size &amp; Attachment Guardrails
                    </CardTitle>
                  </CardHeader>
                  <CardContent className="space-y-4 font-mono text-xs">
                    <div>
                      <label className="block text-[#163B70] font-semibold mb-1">Max Overall Email Size (Bytes):</label>
                      <input
                        type="number"
                        value={settings.max_email_size_bytes}
                        onChange={(e) =>
                          setSettings({ ...settings, max_email_size_bytes: parseInt(e.target.value) || 0 })
                        }
                        className="w-full px-3 py-2 rounded-xl bg-white border border-[#DCE6F1] text-[#172B4D] focus:outline-none focus:border-[#2563EB] focus:ring-1 focus:ring-[#2563EB]"
                      />
                      <span className="text-[11px] text-[#64748B] mt-1 block">
                        {(settings.max_email_size_bytes / (1024 * 1024)).toFixed(1)} MB maximum
                      </span>
                    </div>

                    <div>
                      <label className="block text-[#163B70] font-semibold mb-1">Max Single Attachment Size (Bytes):</label>
                      <input
                        type="number"
                        value={settings.max_attachment_size_bytes}
                        onChange={(e) =>
                          setSettings({ ...settings, max_attachment_size_bytes: parseInt(e.target.value) || 0 })
                        }
                        className="w-full px-3 py-2 rounded-xl bg-white border border-[#DCE6F1] text-[#172B4D] focus:outline-none focus:border-[#2563EB] focus:ring-1 focus:ring-[#2563EB]"
                      />
                      <span className="text-[11px] text-[#64748B] mt-1 block">
                        {(settings.max_attachment_size_bytes / (1024 * 1024)).toFixed(1)} MB maximum
                      </span>
                    </div>

                    <div>
                      <label className="block text-[#163B70] font-semibold mb-1">Quarantine Retention Policy (Days):</label>
                      <input
                        type="number"
                        value={settings.quarantine_retention_days}
                        onChange={(e) =>
                          setSettings({ ...settings, quarantine_retention_days: parseInt(e.target.value) || 0 })
                        }
                        className="w-full px-3 py-2 rounded-xl bg-white border border-[#DCE6F1] text-[#172B4D] focus:outline-none focus:border-[#2563EB] focus:ring-1 focus:ring-[#2563EB]"
                      />
                    </div>
                  </CardContent>
                </Card>

                {/* Card 4: Governance & Version */}
                <Card>
                  <CardHeader>
                    <CardTitle className="text-sm font-mono uppercase text-[#163B70] flex items-center gap-2">
                      <Info className="w-4 h-4 text-[#2563EB]" /> Policy Governance &amp; Version
                    </CardTitle>
                  </CardHeader>
                  <CardContent className="space-y-3 font-mono text-xs">
                    <div className="flex justify-between border-b border-[#DCE6F1] pb-2">
                      <span className="text-[#64748B]">Current Policy Version:</span>
                      <span className="text-[#163B70] font-bold">{settings.version}</span>
                    </div>
                    <div className="flex justify-between border-b border-[#DCE6F1] pb-2">
                      <span className="text-[#64748B]">Last Modified By:</span>
                      <span className="text-[#2563EB] font-semibold">{settings.updated_by || 'system'}</span>
                    </div>
                    <div className="flex justify-between border-b border-[#DCE6F1] pb-2">
                      <span className="text-[#64748B]">Last Modified At:</span>
                      <span className="text-[#172B4D]">
                        {settings.updated_at ? new Date(settings.updated_at).toLocaleString() : 'System Default'}
                      </span>
                    </div>
                    <div className="pt-4">
                      <button
                        type="submit"
                        disabled={saving}
                        className="w-full py-2.5 rounded-xl bg-[#2563EB] hover:bg-[#1D4ED8] text-white font-bold flex items-center justify-center gap-2 transition-colors disabled:opacity-50 cursor-pointer shadow-sm"
                      >
                        {saving ? (
                          <>
                            <RefreshCw className="w-4 h-4 animate-spin" /> Saving Configuration...
                          </>
                        ) : (
                          <>
                            <Save className="w-4 h-4" /> Save Policy Settings
                          </>
                        )}
                      </button>
                    </div>
                  </CardContent>
                </Card>
              </div>
            </form>
          )}

          {/* TAB 2: Immutable Audit Logs */}
          {activeTab === 'audit' && (
            <div className="space-y-4">
              <div className="flex items-center justify-between bg-white p-3 rounded-xl border border-[#DCE6F1] font-mono text-xs shadow-sm">
                <span className="text-[#163B70] font-bold flex items-center gap-2">
                  <History className="w-4 h-4 text-[#2563EB]" /> Filter Audit Event Type:
                </span>
                <div className="flex items-center gap-2">
                  {[
                    'all',
                    'email_ingested',
                    'analyst_review',
                    'analyst_release',
                    'analyst_block',
                    'settings_updated',
                  ].map((ev) => (
                    <button
                      key={ev}
                      onClick={() => setEventFilter(ev)}
                      className={`px-2.5 py-1 rounded capitalize transition-colors cursor-pointer ${
                        eventFilter === ev
                          ? 'bg-[#2563EB] text-white font-bold'
                          : 'text-[#64748B] hover:text-[#163B70]'
                      }`}
                    >
                      {ev.replace('_', ' ')}
                    </button>
                  ))}
                  <button
                    onClick={loadAuditLogs}
                    disabled={auditLoading}
                    className="ml-2 px-3 py-1 rounded-lg bg-[#EFF6FF] hover:bg-[#DBEAFE] text-[#2563EB] border border-[#BFDBFE] flex items-center gap-1 cursor-pointer font-semibold"
                  >
                    <RefreshCw className={`w-3.5 h-3.5 ${auditLoading ? 'animate-spin' : ''}`} />
                  </button>
                </div>
              </div>

              {/* Audit Log Table */}
              <div className="bg-white border border-[#DCE6F1] rounded-2xl overflow-hidden shadow-sm">
                <div className="overflow-x-auto">
                  <table className="w-full text-left font-mono text-xs">
                    <thead className="bg-[#F4F8FF] text-[#163B70] uppercase tracking-wider border-b border-[#DCE6F1]">
                      <tr>
                        <th className="p-3.5">Event Type</th>
                        <th className="p-3.5">Actor</th>
                        <th className="p-3.5">Details</th>
                        <th className="p-3.5">IP Address</th>
                        <th className="p-3.5 text-right">Timestamp</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#DCE6F1] text-[#172B4D]">
                      {auditLoading ? (
                        <tr>
                          <td colSpan={5} className="p-6 text-center text-[#64748B]">
                            Loading immutable audit logs...
                          </td>
                        </tr>
                      ) : auditLogs.length === 0 ? (
                        <tr>
                          <td colSpan={5} className="p-8 text-center text-[#64748B]">
                            No audit events found. Actions taken on the gateway will be logged here.
                          </td>
                        </tr>
                      ) : (
                        auditLogs.map((log) => (
                          <tr key={log.id} className="hover:bg-[#F4F8FF] transition-colors">
                            <td className="p-3.5">
                              <span
                                className={`px-2 py-0.5 rounded text-[11px] font-bold ${
                                  log.event_type.includes('block')
                                    ? 'bg-red-50 text-red-700 border border-red-200'
                                    : log.event_type.includes('release')
                                    ? 'bg-emerald-50 text-emerald-700 border border-emerald-200'
                                    : log.event_type.includes('review')
                                    ? 'bg-[#EFF6FF] text-[#2563EB] border border-[#BFDBFE]'
                                    : 'bg-[#EFF6FF] text-[#2563EB] border border-[#BFDBFE]'
                                }`}
                              >
                                {log.event_type.replace('_', ' ').toUpperCase()}
                              </span>
                            </td>
                            <td className="p-3.5 text-[#163B70] font-semibold">{log.actor}</td>
                            <td className="p-3.5 text-[#172B4D] max-w-md truncate">
                              {log.details ? JSON.stringify(log.details) : '—'}
                            </td>
                            <td className="p-3.5 text-[#64748B]">{log.ip_address || 'internal'}</td>
                            <td className="p-3.5 text-right text-[#64748B]">
                              {new Date(log.created_at).toLocaleString()}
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
        </main>
      </div>
    </div>
  );
};
