import api from './axios';
import {
  CTIIndicator,
  CreateIndicatorRequest,
  UpdateIndicatorRequest,
  RevokeIndicatorRequest,
  CheckIndicatorRequest,
  IndicatorCheckResult,
  CTIOrganisationPolicy,
  UpdatePolicyRequest,
  CTIStatistics,
  OrganisationInfo,
  CTIAuditLog,
  STIXBundleExport,
  IndicatorType,
  ThreatCategory,
  SeverityLevel,
} from '../types/cti';

export const ctiApi = {
  getStatistics: async (): Promise<CTIStatistics> => {
    const res = await api.get('/cti/statistics');
    return res.data;
  },

  getIndicators: async (params?: {
    indicator_type?: IndicatorType;
    threat_category?: ThreatCategory;
    severity?: SeverityLevel;
    classification?: string;
    sharing_status?: string;
    search?: string;
    limit?: number;
    offset?: number;
  }): Promise<CTIIndicator[]> => {
    const res = await api.get('/cti/indicators', { params });
    return res.data;
  },

  getIndicator: async (id: string): Promise<CTIIndicator> => {
    const res = await api.get(`/cti/indicators/${id}`);
    return res.data;
  },

  createIndicator: async (data: CreateIndicatorRequest): Promise<CTIIndicator> => {
    const res = await api.post('/cti/indicators', data);
    return res.data;
  },

  updateIndicator: async (id: string, data: UpdateIndicatorRequest): Promise<CTIIndicator> => {
    const res = await api.put(`/cti/indicators/${id}`, data);
    return res.data;
  },

  revokeIndicator: async (id: string, data: RevokeIndicatorRequest): Promise<CTIIndicator> => {
    const res = await api.post(`/cti/indicators/${id}/revoke`, data);
    return res.data;
  },

  publishIndicator: async (id: string): Promise<CTIIndicator> => {
    const res = await api.post(`/cti/indicators/${id}/publish`);
    return res.data;
  },

  checkIndicator: async (data: CheckIndicatorRequest): Promise<IndicatorCheckResult> => {
    const res = await api.post('/cti/check', data);
    return res.data;
  },

  getSharedFeed: async (limit: number = 50): Promise<CTIIndicator[]> => {
    const res = await api.get('/cti/feed/shared', { params: { limit } });
    return res.data;
  },

  getReceivedFeed: async (limit: number = 50): Promise<CTIIndicator[]> => {
    const res = await api.get('/cti/feed/received', { params: { limit } });
    return res.data;
  },

  exportSTIX: async (params?: { indicator_type?: string; limit?: number }): Promise<STIXBundleExport> => {
    const res = await api.get('/cti/stix/export', { params });
    return res.data;
  },

  importSTIX: async (bundle: any): Promise<{ imported_count: number; rejected_count: number; errors: string[] }> => {
    const res = await api.post('/cti/stix/import', bundle);
    return res.data;
  },

  getPolicy: async (): Promise<CTIOrganisationPolicy> => {
    const res = await api.get('/cti/policy');
    return res.data;
  },

  updatePolicy: async (data: UpdatePolicyRequest): Promise<CTIOrganisationPolicy> => {
    const res = await api.put('/cti/policy', data);
    return res.data;
  },

  getOrganisations: async (): Promise<OrganisationInfo[]> => {
    const res = await api.get('/cti/organisations');
    return res.data;
  },

  getAuditLogs: async (limit: number = 50): Promise<CTIAuditLog[]> => {
    const res = await api.get('/cti/audit-logs', { params: { limit } });
    return res.data;
  },

  populateSampleData: async (): Promise<{ message: string; count: number }> => {
    const res = await api.post('/cti/sample-data');
    return res.data;
  },
};
