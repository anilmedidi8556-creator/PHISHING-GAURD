import api from './axios';
import {
  PartitionMetadata,
  TrainingConfig,
  TrainingJob,
  RoundMetric,
  ClientMetric,
  FederatedClientInfo,
  FederatedModelInfo,
  SecurityEvent,
  FederatedOverview,
  CommunicationOverheadItem,
  StrategyComparison,
} from '../types/federated';

export const federatedApi = {
  getOverview: async (): Promise<FederatedOverview> => {
    const res = await api.get('/federated/overview');
    return res.data;
  },

  partitionData: async (params: {
    method: 'iid' | 'non_iid';
    seed?: number;
    skew_factor?: number;
  }): Promise<PartitionMetadata> => {
    const res = await api.post('/federated/partition', params);
    return res.data;
  },

  startTraining: async (
    config: TrainingConfig
  ): Promise<{ job_id: string; status: string; message: string }> => {
    const res = await api.post('/federated/train', config);
    return res.data;
  },

  stopTraining: async (): Promise<{ message: string }> => {
    const res = await api.post('/federated/train/stop');
    return res.data;
  },

  getTrainingStatus: async (): Promise<{ is_training: boolean }> => {
    const res = await api.get('/federated/training/status');
    return res.data;
  },

  getJobs: async (limit: number = 20): Promise<TrainingJob[]> => {
    const res = await api.get(`/federated/jobs?limit=${limit}`);
    return res.data;
  },

  getJob: async (jobId: string): Promise<TrainingJob> => {
    const res = await api.get(`/federated/jobs/${jobId}`);
    return res.data;
  },

  getJobRounds: async (jobId: string): Promise<RoundMetric[]> => {
    const res = await api.get(`/federated/jobs/${jobId}/rounds`);
    return res.data;
  },

  getClientMetrics: async (
    jobId: string,
    orgName?: string
  ): Promise<ClientMetric[]> => {
    const url = orgName
      ? `/federated/jobs/${jobId}/client-metrics?org_name=${orgName}`
      : `/federated/jobs/${jobId}/client-metrics`;
    const res = await api.get(url);
    return res.data;
  },

  getJobClients: async (jobId: string): Promise<FederatedClientInfo[]> => {
    const res = await api.get(`/federated/jobs/${jobId}/clients`);
    return res.data;
  },

  getModels: async (): Promise<FederatedModelInfo[]> => {
    const res = await api.get('/federated/models');
    return res.data;
  },

  deployModel: async (modelId: string): Promise<{ message: string; model_id: string }> => {
    const res = await api.post('/federated/models/deploy', { model_id: modelId });
    return res.data;
  },

  rollbackModel: async (modelId: string): Promise<{ message: string }> => {
    const res = await api.post(`/federated/models/${modelId}/rollback`);
    return res.data;
  },

  getSecurityEvents: async (jobId?: string, limit: number = 50): Promise<SecurityEvent[]> => {
    const url = jobId
      ? `/federated/security-events?job_id=${jobId}&limit=${limit}`
      : `/federated/security-events?limit=${limit}`;
    const res = await api.get(url);
    return res.data;
  },

  getComparison: async (): Promise<StrategyComparison> => {
    const res = await api.get('/federated/comparison');
    return res.data;
  },

  getCommunicationOverhead: async (jobId?: string): Promise<CommunicationOverheadItem[]> => {
    const url = jobId
      ? `/federated/communication-overhead?job_id=${jobId}`
      : '/federated/communication-overhead';
    const res = await api.get(url);
    return res.data;
  },
};
