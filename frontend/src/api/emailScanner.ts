import api from './axios';
import {
  MailboxMessage,
  MailboxScanResult,
  ScannerStatus,
  EmailIntegration,
  OAuthInitResponse,
  SettingsUpdatePayload,
  EmailSyncLog,
} from '../types/integration';

export const emailScannerApi = {
  // Scanner Telemetry & Status
  getStatus: async (): Promise<ScannerStatus> => {
    const res = await api.get<ScannerStatus>('/email-scanner/status');
    return res.data;
  },

  // Message Management
  listMessages: async (params?: {
    skip?: number;
    limit?: number;
    provider?: string;
    scan_status?: string;
    search?: string;
  }): Promise<MailboxMessage[]> => {
    const res = await api.get<MailboxMessage[]>('/email-scanner/messages', { params });
    return res.data;
  },

  getMessageDetail: async (messageId: string): Promise<MailboxMessage> => {
    const res = await api.get<MailboxMessage>(`/email-scanner/messages/${messageId}`);
    return res.data;
  },

  // Scanning Operations
  scanSingleMessage: async (messageId: string): Promise<MailboxScanResult> => {
    const res = await api.post<MailboxScanResult>(`/email-scanner/scan/${messageId}`);
    return res.data;
  },

  rescanMessage: async (messageId: string): Promise<MailboxScanResult> => {
    const res = await api.post<MailboxScanResult>(`/email-scanner/rescan/${messageId}`);
    return res.data;
  },

  scanSelectedMessages: async (
    messageIds: string[],
    forceRescan: boolean = false
  ): Promise<MailboxScanResult[]> => {
    const res = await api.post<MailboxScanResult[]>('/email-scanner/scan-selected', {
      message_ids: messageIds,
      force_rescan: forceRescan,
    });
    return res.data;
  },

  // Scan Results Forensic Breakdown
  listScanResults: async (params?: {
    skip?: number;
    limit?: number;
    classification?: string;
  }): Promise<MailboxScanResult[]> => {
    const res = await api.get<MailboxScanResult[]>('/email-scanner/results', { params });
    return res.data;
  },

  getScanResultDetail: async (scanId: string): Promise<MailboxScanResult> => {
    const res = await api.get<MailboxScanResult>(`/email-scanner/results/${scanId}`);
    return res.data;
  },

  // Account Operations
  listAccounts: async (): Promise<EmailIntegration[]> => {
    const res = await api.get<EmailIntegration[]>('/email-accounts');
    return res.data;
  },

  updateAccountSettings: async (
    accountId: string,
    payload: SettingsUpdatePayload
  ): Promise<EmailIntegration> => {
    const res = await api.patch<EmailIntegration>(
      `/email-accounts/${accountId}/settings`,
      payload
    );
    return res.data;
  },

  // Gmail API Actions
  getGmailStatus: async (): Promise<any> => {
    const res = await api.get('/email-accounts/gmail/status');
    return res.data;
  },

  listGmailAccounts: async (): Promise<EmailIntegration[]> => {
    const res = await api.get<EmailIntegration[]>('/email-accounts/gmail/accounts');
    return res.data;
  },

  listGmailMessages: async (params?: {
    skip?: number;
    limit?: number;
    search?: string;
    account_id?: string;
  }): Promise<MailboxMessage[]> => {
    const res = await api.get<MailboxMessage[]>('/email-accounts/gmail/messages', { params });
    return res.data;
  },

  initGmailOAuth: async (redirectUri?: string, prompt?: string, loginHint?: string): Promise<OAuthInitResponse> => {
    const origin = typeof window !== 'undefined' ? window.location.origin : undefined;
    const res = await api.get<OAuthInitResponse>('/email-accounts/gmail/connect', {
      params: {
        ...(redirectUri ? { redirect_uri: redirectUri } : {}),
        ...(origin ? { frontend_origin: origin } : {}),
        ...(prompt ? { prompt } : {}),
        ...(loginHint ? { login_hint: loginHint } : {}),
      },
    });
    return res.data;
  },

  syncGmail: async (accountId?: string, maxMessages: number = 20): Promise<EmailSyncLog> => {
    const res = await api.post<EmailSyncLog>('/email-accounts/gmail/sync', null, {
      params: {
        ...(accountId ? { account_id: accountId } : {}),
        max_messages: maxMessages,
      },
    });
    return res.data;
  },

  disconnectGmail: async (accountId?: string): Promise<{ message: string }> => {
    const res = await api.post<{ message: string }>(
      '/email-accounts/gmail/disconnect',
      null,
      { params: { ...(accountId ? { account_id: accountId } : {}) } }
    );
    return res.data;
  },

  // Outlook API Actions
  initOutlookOAuth: async (redirectUri?: string): Promise<OAuthInitResponse> => {
    const res = await api.get<OAuthInitResponse>('/email-accounts/outlook/connect', {
      params: redirectUri ? { redirect_uri: redirectUri } : undefined,
    });
    return res.data;
  },

  syncOutlook: async (accountId?: string, maxMessages: number = 20): Promise<EmailSyncLog> => {
    const res = await api.post<EmailSyncLog>('/email-accounts/outlook/sync', null, {
      params: { account_id: accountId, max_messages: maxMessages },
    });
    return res.data;
  },

  disconnectOutlook: async (accountId?: string): Promise<{ message: string }> => {
    const res = await api.post<{ message: string }>(
      '/email-accounts/outlook/disconnect',
      null,
      { params: { account_id: accountId } }
    );
    return res.data;
  },
};
