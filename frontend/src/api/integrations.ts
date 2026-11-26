import api from './axios';
import {
  EmailIntegration,
  EmailSyncLog,
  IntegrationOverview,
  OAuthInitResponse,
  SettingsUpdatePayload,
} from '../types/integration';

export const integrationsApi = {
  getOverview: async (): Promise<IntegrationOverview> => {
    const res = await api.get<IntegrationOverview>('/integrations/overview');
    return res.data;
  },

  listAccounts: async (): Promise<EmailIntegration[]> => {
    const res = await api.get<EmailIntegration[]>('/integrations/accounts');
    return res.data;
  },

  getAccount: async (id: string): Promise<EmailIntegration> => {
    const res = await api.get<EmailIntegration>(`/integrations/accounts/${id}`);
    return res.data;
  },

  getAuthUrl: async (provider: 'gmail' | 'outlook' | 'imap', redirectUri?: string): Promise<OAuthInitResponse> => {
    const res = await api.post<OAuthInitResponse>('/integrations/auth-url', {
      provider,
      redirect_uri: redirectUri,
    });
    return res.data;
  },

  submitCallback: async (
    provider: 'gmail' | 'outlook' | 'imap',
    code: string,
    state?: string,
    redirectUri?: string
  ): Promise<EmailIntegration> => {
    const res = await api.post<EmailIntegration>('/integrations/callback', {
      provider,
      code,
      state,
      redirect_uri: redirectUri,
    });
    return res.data;
  },

  triggerSync: async (id: string, maxMessages = 20, forceRescan = false): Promise<EmailSyncLog> => {
    const res = await api.post<EmailSyncLog>(`/integrations/${id}/sync`, {
      max_messages: maxMessages,
      force_rescan: forceRescan,
    });
    return res.data;
  },

  updateSettings: async (id: string, payload: SettingsUpdatePayload): Promise<EmailIntegration> => {
    const res = await api.patch<EmailIntegration>(`/integrations/${id}/settings`, payload);
    return res.data;
  },

  deleteAccount: async (id: string): Promise<void> => {
    await api.delete(`/integrations/${id}`);
  },

  getLogs: async (id: string, limit = 20): Promise<EmailSyncLog[]> => {
    const res = await api.get<EmailSyncLog[]>(`/integrations/${id}/logs`, {
      params: { limit },
    });
    return res.data;
  },
};
