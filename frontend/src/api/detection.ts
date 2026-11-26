import api from './axios';
import {
  EmailScanRequest,
  EmailScanResponse,
  EmailHistoryItem,
  URLScanRequest,
  URLBatchScanRequest,
  URLScanResponse,
  URLBatchScanResponse,
  URLHistoryItem,
  AttachmentScanResponse,
  AttachmentHistoryItem,
  PredictionExplanationResponse,
  ModelDetail,
  ModelMetrics,
  DashboardStats,
} from '../types/detection';

export const detectionApi = {
  // Email APIs
  scanEmail: async (data: EmailScanRequest): Promise<EmailScanResponse> => {
    const res = await api.post<EmailScanResponse>('/email/scan', data);
    return res.data;
  },

  uploadEmailFile: async (file: File): Promise<EmailScanResponse> => {
    const formData = new FormData();
    formData.append('file', file);
    const res = await api.post<EmailScanResponse>('/email/upload', formData, {
      headers: { 'Content-Type': 'multipart/form-data' },
    });
    return res.data;
  },

  getEmailHistory: async (limit = 20): Promise<EmailHistoryItem[]> => {
    const res = await api.get<EmailHistoryItem[]>(`/email/history?limit=${limit}`);
    return res.data;
  },

  getEmailScanDetails: async (scanId: string): Promise<EmailScanResponse> => {
    const res = await api.get<EmailScanResponse>(`/email/${scanId}`);
    return res.data;
  },

  // URL APIs
  scanUrl: async (data: URLScanRequest): Promise<URLScanResponse> => {
    const res = await api.post<URLScanResponse>('/url/scan', data);
    return res.data;
  },

  scanUrlBatch: async (data: URLBatchScanRequest): Promise<URLBatchScanResponse> => {
    const res = await api.post<URLBatchScanResponse>('/url/batch-scan', data);
    return res.data;
  },

  getUrlHistory: async (limit = 20): Promise<URLHistoryItem[]> => {
    const res = await api.get<URLHistoryItem[]>(`/url/history?limit=${limit}`);
    return res.data;
  },

  getUrlScanDetails: async (scanId: string): Promise<URLScanResponse> => {
    const res = await api.get<URLScanResponse>(`/url/${scanId}`);
    return res.data;
  },

  // Attachment APIs
  scanAttachment: async (file: File): Promise<AttachmentScanResponse> => {
    const formData = new FormData();
    formData.append('file', file);
    const res = await api.post<AttachmentScanResponse>('/attachment/scan', formData, {
      headers: { 'Content-Type': 'multipart/form-data' },
    });
    return res.data;
  },

  getAttachmentHistory: async (limit = 20): Promise<AttachmentHistoryItem[]> => {
    const res = await api.get<AttachmentHistoryItem[]>(`/attachment/history?limit=${limit}`);
    return res.data;
  },

  getAttachmentScanDetails: async (scanId: string): Promise<AttachmentScanResponse> => {
    const res = await api.get<AttachmentScanResponse>(`/attachment/${scanId}`);
    return res.data;
  },

  // Explainability APIs
  getEmailExplanation: async (scanId: string): Promise<PredictionExplanationResponse> => {
    const res = await api.get<PredictionExplanationResponse>(`/explainability/email/${scanId}`);
    return res.data;
  },

  getUrlExplanation: async (scanId: string): Promise<PredictionExplanationResponse> => {
    const res = await api.get<PredictionExplanationResponse>(`/explainability/url/${scanId}`);
    return res.data;
  },

  // Model APIs
  getModels: async (): Promise<ModelDetail[]> => {
    const res = await api.get<ModelDetail[]>('/models');
    return res.data;
  },

  getModelMetrics: async (): Promise<{
    email_models: { logistic_regression: ModelMetrics; random_forest: ModelMetrics };
    url_models: { logistic_regression: ModelMetrics; random_forest: ModelMetrics };
  }> => {
    const res = await api.get('/models/metrics');
    return res.data;
  },

  trainModel: async (modelType: string, algorithm: string, hyperparameters?: Record<string, any>) => {
    const res = await api.post('/models/train', {
      model_type: modelType,
      algorithm,
      hyperparameters: hyperparameters || {},
    });
    return res.data;
  },

  importDataset: async (file: File, datasetType: string, datasetName: string) => {
    const formData = new FormData();
    formData.append('file', file);
    formData.append('dataset_type', datasetType);
    formData.append('dataset_name', datasetName);
    const res = await api.post('/models/datasets/import', formData, {
      headers: { 'Content-Type': 'multipart/form-data' },
    });
    return res.data;
  },

  // Dashboard Telemetry Stats API
  getDashboardStats: async (): Promise<DashboardStats> => {
    const res = await api.get<DashboardStats>('/dashboard/stats');
    return res.data;
  },
};

