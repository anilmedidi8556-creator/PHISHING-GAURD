/**
 * Phase 6 — Evaluation and Research Dashboard TypeScript Definitions.
 */

export type ExperimentType =
  | 'ml_evaluation'
  | 'federated'
  | 'cti_effectiveness'
  | 'security'
  | 'performance'
  | 'ablation'
  | 'explainability';

export type ExperimentStatus = 'pending' | 'running' | 'completed' | 'failed';

export interface Experiment {
  id: string;
  name: string;
  experiment_type: ExperimentType;
  status: ExperimentStatus;
  dataset_name?: string | null;
  dataset_version?: string | null;
  model_type?: string | null;
  hyperparameters: Record<string, any>;
  random_seed: number;
  config: Record<string, any>;
  started_at?: string | null;
  completed_at?: string | null;
  error_message?: string | null;
  created_by?: string | null;
  created_at: string;
  updated_at: string;
}

export interface ExperimentMetric {
  id: string;
  experiment_id: string;
  task?: string | null;
  metric_name: string;
  metric_value?: number | null;
  metric_data?: Record<string, any> | null;
  split?: string | null;
  round_number?: number | null;
  created_at: string;
}

export interface SecurityTestResult {
  id: string;
  category: string;
  test_name: string;
  description?: string | null;
  passed: boolean;
  expected_behaviour?: string | null;
  actual_behaviour?: string | null;
  severity: string;
  created_at: string;
}

export interface PerformanceResult {
  id: string;
  endpoint: string;
  operation: string;
  sample_count: number;
  avg_ms: number;
  median_ms: number;
  p95_ms: number;
  min_ms: number;
  max_ms: number;
  throughput_rps?: number | null;
  created_at: string;
}

export interface GeneratedReport {
  id: string;
  report_name: string;
  report_type: 'pdf' | 'csv' | 'json';
  experiment_ids: string[];
  file_path?: string | null;
  file_size_bytes?: number | null;
  status: 'pending' | 'generating' | 'ready' | 'failed';
  error_message?: string | null;
  created_by?: string | null;
  created_at: string;
}

export interface EvaluationOverview {
  total_experiments: number;
  completed_experiments: number;
  failed_experiments: number;
  running_experiments: number;
  pending_experiments: number;
  by_type: Record<string, number>;
  latest_metrics: Record<string, any>;
}

export interface CreateExperimentPayload {
  name: string;
  experiment_type: ExperimentType;
  dataset_name?: string;
  model_type?: string;
  hyperparameters?: Record<string, any>;
  random_seed?: number;
  config?: Record<string, any>;
}

export interface CreateReportPayload {
  report_name: string;
  report_type: 'pdf' | 'csv';
  experiment_ids?: string[];
}
