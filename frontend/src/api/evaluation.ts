/**
 * Phase 6 — Evaluation and Research API Client.
 */

import api from './axios';
import {
  Experiment,
  ExperimentMetric,
  SecurityTestResult,
  PerformanceResult,
  GeneratedReport,
  EvaluationOverview,
  CreateExperimentPayload,
  CreateReportPayload,
} from '../types/evaluation';

export const evaluationApi = {
  // ── Overview & Metrics ───────────────────────────────────────────────────
  getOverview: async (): Promise<EvaluationOverview> => {
    const res = await api.get('/evaluation/overview');
    return res.data;
  },

  getModelMetrics: async (): Promise<any> => {
    const res = await api.get('/evaluation/model-metrics');
    return res.data;
  },

  getFederatedMetrics: async (): Promise<any> => {
    const res = await api.get('/evaluation/federated-metrics');
    return res.data;
  },

  getCtiMetrics: async (): Promise<any> => {
    const res = await api.get('/evaluation/cti-metrics');
    return res.data;
  },

  getSecurityTests: async (): Promise<{ total_tests: number; passed: number; failed: number; compliance_rate_pct: number; tests: SecurityTestResult[] }> => {
    const res = await api.get('/evaluation/security-tests');
    return res.data;
  },

  getPerformanceBenchmarks: async (): Promise<{ benchmarks: PerformanceResult[] }> => {
    const res = await api.get('/evaluation/performance');
    return res.data;
  },

  getAblationStudy: async (): Promise<any> => {
    const res = await api.get('/evaluation/ablation');
    return res.data;
  },

  getExplainability: async (): Promise<any> => {
    const res = await api.get('/evaluation/explainability');
    return res.data;
  },

  // ── Experiment Management ────────────────────────────────────────────────
  getExperiments: async (params?: { experiment_type?: string; status?: string }): Promise<Experiment[]> => {
    const res = await api.get('/evaluation/experiments', { params });
    return res.data;
  },

  getExperiment: async (id: string): Promise<Experiment> => {
    const res = await api.get(`/evaluation/experiments/${id}`);
    return res.data;
  },

  createExperiment: async (data: CreateExperimentPayload): Promise<Experiment> => {
    const res = await api.post('/evaluation/experiments', data);
    return res.data;
  },

  startExperiment: async (id: string): Promise<{ message: string; status: string; id: string }> => {
    const res = await api.post(`/evaluation/experiments/${id}/start`);
    return res.data;
  },

  getExperimentStatus: async (id: string): Promise<any> => {
    const res = await api.get(`/evaluation/experiments/${id}/status`);
    return res.data;
  },

  getExperimentResults: async (id: string): Promise<{
    experiment: Partial<Experiment>;
    metrics: ExperimentMetric[];
    security_tests: SecurityTestResult[];
    performance_results: PerformanceResult[];
  }> => {
    const res = await api.get(`/evaluation/experiments/${id}/results`);
    return res.data;
  },

  getExperimentLogs: async (id: string): Promise<any[]> => {
    const res = await api.get(`/evaluation/experiments/${id}/logs`);
    return res.data;
  },

  compareExperiments: async (experiment_ids: string[]): Promise<any> => {
    const res = await api.post('/evaluation/compare', { experiment_ids });
    return res.data;
  },

  // ── Reports ──────────────────────────────────────────────────────────────
  generateReport: async (data: CreateReportPayload): Promise<GeneratedReport> => {
    const res = await api.post('/reports/generate', data);
    return res.data;
  },

  getReports: async (): Promise<GeneratedReport[]> => {
    const res = await api.get('/reports');
    return res.data;
  },

  downloadReport: async (reportId: string, filename: string): Promise<void> => {
    const res = await api.get(`/reports/${reportId}/download`, {
      responseType: 'blob',
    });
    const blob = new Blob([res.data]);
    const url = window.URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.setAttribute('download', filename);
    document.body.appendChild(link);
    link.click();
    link.remove();
    window.URL.revokeObjectURL(url);
  },
};
