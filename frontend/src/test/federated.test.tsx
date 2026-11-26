import React from 'react';
import { describe, it, expect, vi } from 'vitest';
import { render, screen } from '@testing-library/react';
import { Badge } from '../components/ui/Badge';
import { federatedApi } from '../api/federated';

vi.mock('../api/axios', () => ({
  default: {
    get: vi.fn().mockImplementation((url: string) => {
      if (url === '/federated/overview') {
        return Promise.resolve({
          data: {
            total_jobs: 5,
            completed_jobs: 4,
            total_rounds: 30,
            total_models: 4,
            security_events_count: 0,
            is_training: false,
            organisations: ['organisation_a', 'organisation_b', 'organisation_c'],
            deployed_model: {
              id: 'mod-1',
              version: 'fl-fedprox-20261114',
              strategy: 'fedprox',
              accuracy: 0.942,
              f1_score: 0.938,
            },
            latest_job: {
              id: 'job-1',
              strategy: 'fedprox',
              final_accuracy: 0.942,
              final_f1_score: 0.938,
              completed_at: '2026-11-14T12:00:00Z',
            },
          },
        });
      }
      return Promise.resolve({ data: [] });
    }),
    post: vi.fn().mockImplementation((url: string, body: any) => {
      if (url === '/federated/train') {
        return Promise.resolve({
          data: {
            job_id: 'job-new-123',
            status: 'completed',
            message: 'Training completed: 10 rounds, val_accuracy=0.9450',
          },
        });
      }
      if (url === '/federated/partition') {
        return Promise.resolve({
          data: {
            method: body.method || 'iid',
            seed: 42,
            organisations: {},
          },
        });
      }
      return Promise.resolve({ data: { message: 'ok' } });
    }),
  },
}));

describe('Federated Learning UI & API Suite', () => {
  it('renders federated badges with correct styles', () => {
    render(<Badge variant="info">FEDERATED DEFENSE</Badge>);
    expect(screen.getByText('FEDERATED DEFENSE')).toBeInTheDocument();

    render(<Badge variant="success">ORG-A ONLINE</Badge>);
    expect(screen.getByText('ORG-A ONLINE')).toBeInTheDocument();

    render(<Badge variant="warning">FEDPROX ACTIVE</Badge>);
    expect(screen.getByText('FEDPROX ACTIVE')).toBeInTheDocument();
  });

  it('fetches federated overview metrics via API', async () => {
    const overview = await federatedApi.getOverview();
    expect(overview.total_jobs).toBe(5);
    expect(overview.completed_jobs).toBe(4);
    expect(overview.organisations).toHaveLength(3);
    expect(overview.deployed_model?.version).toBe('fl-fedprox-20261114');
  });

  it('triggers federated partitioning via API', async () => {
    const res = await federatedApi.partitionData({ method: 'iid', seed: 42 });
    expect(res.method).toBe('iid');
    expect(res.seed).toBe(42);
  });

  it('starts federated training and returns job id', async () => {
    const res = await federatedApi.startTraining({
      strategy: 'fedprox',
      num_rounds: 10,
      epochs_per_round: 3,
      learning_rate: 0.001,
      batch_size: 32,
      proximal_mu: 0.1,
      partition_method: 'iid',
      data_type: 'email',
      max_norm: 10.0,
      seed: 42,
    });
    expect(res.job_id).toBe('job-new-123');
    expect(res.status).toBe('completed');
  });
});
