// Phase 3 — Email Gateway API Client
import api from './axios';
import {
  GatewayDashboardStats,
  GatewayEmailSummary,
  GatewayEmailDetail,
  GatewayEmailAnalysisResponse,
  TestSendRequest,
  IngestResponse,
  QuarantinedEmailItem,
  QuarantineDetailResponse,
  GatewayPolicySettings,
  GatewayAuditLogItem,
  MailpitStatusResponse,
  MailpitSyncResponse,
  MailpitEmailsResponse,
} from '../types/gateway';

export const gatewayApi = {
  // Ingestion
  ingestRaw: async (rawRfcBytes: Blob | string): Promise<IngestResponse> => {
    const res = await api.post<IngestResponse>('/gateway/ingest', rawRfcBytes, {
      headers: { 'Content-Type': 'message/rfc822' },
    });
    return res.data;
  },

  uploadEml: async (file: File): Promise<IngestResponse> => {
    const formData = new FormData();
    formData.append('file', file);
    const res = await api.post<IngestResponse>('/gateway/upload-eml', formData, {
      headers: { 'Content-Type': 'multipart/form-data' },
    });
    return res.data;
  },

  testSend: async (payload: TestSendRequest): Promise<IngestResponse> => {
    const res = await api.post<IngestResponse>('/gateway/test-send', payload);
    return res.data;
  },

  // Dashboard & Email List
  getDashboardStats: async (): Promise<GatewayDashboardStats> => {
    const res = await api.get<GatewayDashboardStats>('/gateway/dashboard');
    return res.data;
  },

  getEmails: async (params?: {
    limit?: number;
    offset?: number;
    action?: string;
    classification?: string;
    auto_fetch?: boolean;
  }): Promise<{ emails: GatewayEmailSummary[]; total: number }> => {
    const res = await api.get('/gateway/emails', { params });
    return res.data;
  },

  getEmailDetail: async (emailId: string): Promise<GatewayEmailDetail> => {
    const res = await api.get<GatewayEmailDetail>(`/gateway/emails/${emailId}`);
    return res.data;
  },

  getEmailAnalysis: async (emailId: string): Promise<GatewayEmailAnalysisResponse> => {
    const res = await api.get<GatewayEmailAnalysisResponse>(`/gateway/emails/${emailId}/analysis`);
    return res.data;
  },

  // Quarantine
  getQuarantineList: async (params?: {
    limit?: number;
    offset?: number;
    status?: string;
  }): Promise<{ quarantined: QuarantinedEmailItem[]; total: number }> => {
    const res = await api.get('/gateway/quarantine', { params });
    return res.data;
  },

  getQuarantineDetail: async (emailId: string): Promise<QuarantineDetailResponse> => {
    const res = await api.get<QuarantineDetailResponse>(`/gateway/quarantine/${emailId}`);
    return res.data;
  },

  reviewQuarantine: async (
    emailId: string,
    notes?: string
  ): Promise<{ status: string; email_id: string; reviewed_by: string }> => {
    const res = await api.post(`/gateway/quarantine/${emailId}/review`, { notes });
    return res.data;
  },

  releaseQuarantine: async (
    emailId: string,
    payload?: { reason?: string; notes?: string }
  ): Promise<{ status: string; email_id: string; released_by: string }> => {
    const res = await api.post(`/gateway/quarantine/${emailId}/release`, payload || {});
    return res.data;
  },

  blockQuarantine: async (
    emailId: string,
    payload?: { reason?: string; notes?: string }
  ): Promise<{ status: string; email_id: string; blocked_by: string }> => {
    const res = await api.post(`/gateway/quarantine/${emailId}/block`, payload || {});
    return res.data;
  },

  // Settings
  getSettings: async (): Promise<GatewayPolicySettings> => {
    const res = await api.get<GatewayPolicySettings>('/gateway/settings');
    return res.data;
  },

  updateSettings: async (settings: Partial<GatewayPolicySettings>): Promise<{ status: string; version: string }> => {
    const res = await api.put('/gateway/settings', settings);
    return res.data;
  },

  // Audit Logs
  getAuditLogs: async (params?: { limit?: number; offset?: number; event_type?: string }): Promise<{
    audit_logs: GatewayAuditLogItem[];
    total: number;
  }> => {
    const res = await api.get('/gateway/audit-logs', { params });
    return res.data;
  },

  // Mailpit Integration & Sync
  getMailpitStatus: async (): Promise<MailpitStatusResponse> => {
    const res = await api.get<MailpitStatusResponse>('/gateway/mailpit/status');
    return res.data;
  },

  getMailpitEmails: async (params?: { limit?: number; auto_fetch?: boolean }): Promise<MailpitEmailsResponse> => {
    const res = await api.get<MailpitEmailsResponse>('/gateway/mailpit/emails', { params });
    return res.data;
  },

  fetchMailpitEmails: async (limit: number = 50): Promise<MailpitSyncResponse & { emails: GatewayEmailSummary[] }> => {
    const res = await api.post('/gateway/mailpit/fetch', null, { params: { limit } });
    return res.data;
  },

  syncMailpitEmails: async (limit: number = 50): Promise<MailpitSyncResponse> => {
    const res = await api.post<MailpitSyncResponse>('/gateway/mailpit/sync', null, {
      params: { limit },
    });
    return res.data;
  },

  fetchMailpitMessages: async (limit: number = 20): Promise<{ messages: any[]; count: number }> => {
    const res = await api.get('/gateway/mailpit/messages', { params: { limit } });
    return res.data;
  },

  ingestMailpitMessage: async (mailpitMessageId: string): Promise<IngestResponse> => {
    const res = await api.post<IngestResponse>(`/gateway/mailpit/ingest/${mailpitMessageId}`);
    return res.data;
  },
};
