export type PartitionMethod = 'iid' | 'non_iid';
export type FLStrategy = 'fedavg' | 'fedprox';
export type FLDataType = 'email' | 'url';
export type JobStatus = 'pending' | 'running' | 'completed' | 'stopped' | 'failed';

export interface PartitionMetadata {
  method: PartitionMethod;
  seed: number;
  organisations: Record<
    string,
    {
      email?: {
        total: number;
        train: number;
        val: number;
        test: number;
        label_distribution: Record<string, number>;
      };
      url?: {
        total: number;
        train: number;
        val: number;
        test: number;
        label_distribution: Record<string, number>;
      };
    }
  >;
}

export interface TrainingConfig {
  strategy: FLStrategy;
  num_rounds: number;
  epochs_per_round: number;
  learning_rate: number;
  batch_size: number;
  proximal_mu: number;
  partition_method: PartitionMethod;
  data_type: FLDataType;
  max_norm: number;
  seed: number;
}

export interface TrainingJob {
  id: string;
  strategy: FLStrategy;
  num_rounds: number;
  epochs_per_round?: number;
  learning_rate?: number;
  batch_size?: number;
  proximal_mu?: number;
  partition_method: PartitionMethod;
  data_type: FLDataType;
  status: JobStatus;
  final_accuracy?: number;
  final_f1_score?: number;
  total_bytes_communicated: number;
  started_at?: string;
  completed_at?: string;
}

export interface RoundMetric {
  round_number: number;
  train_loss?: number;
  train_accuracy?: number;
  val_loss?: number;
  val_accuracy?: number;
  precision?: number;
  recall?: number;
  f1_score?: number;
  participating_clients: number;
  bytes_communicated: number;
  duration_seconds?: number;
}

export interface ClientMetric {
  org_name: string;
  round_number: number;
  train_loss?: number;
  train_accuracy?: number;
  val_loss?: number;
  val_accuracy?: number;
  precision?: number;
  recall?: number;
  f1_score?: number;
  num_samples: number;
}

export interface FederatedClientInfo {
  id: string;
  org_name: string;
  num_samples: number;
  status: string;
}

export interface FederatedModelInfo {
  id: string;
  job_id: string;
  strategy: FLStrategy;
  version: string;
  accuracy?: number;
  f1_score?: number;
  is_deployed: boolean;
  created_at?: string;
}

export interface SecurityEvent {
  id: string;
  job_id: string;
  round_number?: number;
  org_name?: string;
  event_type: string;
  details?: string;
  created_at?: string;
}

export interface FederatedOverview {
  total_jobs: number;
  completed_jobs: number;
  total_rounds: number;
  total_models: number;
  security_events_count: number;
  is_training: boolean;
  organisations: string[];
  deployed_model?: {
    id: string;
    version: string;
    strategy: string;
    accuracy?: number;
    f1_score?: number;
  } | null;
  latest_job?: {
    id: string;
    strategy: string;
    final_accuracy?: number;
    final_f1_score?: number;
    completed_at?: string;
  } | null;
}

export interface CommunicationOverheadItem {
  round_number: number;
  bytes_this_round: number;
  cumulative_bytes: number;
  bytes_this_round_kb: number;
  cumulative_kb: number;
}

export interface StrategyComparison {
  fedavg?: {
    job_id: string;
    num_rounds: number;
    final_accuracy?: number;
    final_f1_score?: number;
    total_bytes_communicated: number;
    rounds: Array<{
      round_number: number;
      train_loss?: number;
      train_accuracy?: number;
      val_accuracy?: number;
      f1_score?: number;
    }>;
  };
  fedprox?: {
    job_id: string;
    num_rounds: number;
    final_accuracy?: number;
    final_f1_score?: number;
    total_bytes_communicated: number;
    rounds: Array<{
      round_number: number;
      train_loss?: number;
      train_accuracy?: number;
      val_accuracy?: number;
      f1_score?: number;
    }>;
  };
}
