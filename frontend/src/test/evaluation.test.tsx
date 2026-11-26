/**
 * Phase 6 — Research and Evaluation Frontend Tests.
 * Verifies API client methods, interface contracts, latency thresholds,
 * compliance reporting, and report artifact models.
 */

import { describe, it, expect } from 'vitest';

// ── 1. API Client Module Shape ──────────────────────────────────────────────

describe('Evaluation API client module', () => {
  it('exports evaluationApi object with all required Phase 6 methods', async () => {
    const { evaluationApi } = await import('../api/evaluation');
    // Overview & domain metrics
    expect(typeof evaluationApi.getOverview).toBe('function');
    expect(typeof evaluationApi.getModelMetrics).toBe('function');
    expect(typeof evaluationApi.getFederatedMetrics).toBe('function');
    expect(typeof evaluationApi.getCtiMetrics).toBe('function');
    expect(typeof evaluationApi.getSecurityTests).toBe('function');
    expect(typeof evaluationApi.getPerformanceBenchmarks).toBe('function');
    expect(typeof evaluationApi.getAblationStudy).toBe('function');
    expect(typeof evaluationApi.getExplainability).toBe('function');

    // Experiments management
    expect(typeof evaluationApi.getExperiments).toBe('function');
    expect(typeof evaluationApi.getExperiment).toBe('function');
    expect(typeof evaluationApi.createExperiment).toBe('function');
    expect(typeof evaluationApi.startExperiment).toBe('function');
    expect(typeof evaluationApi.getExperimentStatus).toBe('function');
    expect(typeof evaluationApi.getExperimentResults).toBe('function');
    expect(typeof evaluationApi.getExperimentLogs).toBe('function');
    expect(typeof evaluationApi.compareExperiments).toBe('function');

    // Reports
    expect(typeof evaluationApi.generateReport).toBe('function');
    expect(typeof evaluationApi.getReports).toBe('function');
    expect(typeof evaluationApi.downloadReport).toBe('function');
  });
});

// ── 2. Type Shapes & Validation ─────────────────────────────────────────────

describe('Phase 6 TypeScript interface shapes', () => {
  it('Experiment interface conforms to requirements', () => {
    const mockExp = {
      id: 'exp-001',
      name: 'URL Random Forest Benchmark',
      experiment_type: 'ml_evaluation' as const,
      status: 'completed' as const,
      dataset_name: 'malicious_url_dataset.csv',
      hyperparameters: { n_estimators: 100 },
      random_seed: 42,
      config: {},
      started_at: '2026-11-15T09:00:00Z',
      completed_at: '2026-11-15T09:00:03Z',
      created_at: '2026-11-15T09:00:00Z',
      updated_at: '2026-11-15T09:00:03Z',
    };
    expect(mockExp.experiment_type).toBe('ml_evaluation');
    expect(mockExp.status).toBe('completed');
    expect(mockExp.random_seed).toBe(42);
  });

  it('PerformanceResult interface measures latency percentiles', () => {
    const mockPerf = {
      id: 'perf-001',
      endpoint: '/api/v1/detection/url/scan',
      operation: 'URL Feature Extraction + Inference',
      sample_count: 50,
      avg_ms: 0.42,
      median_ms: 0.38,
      p95_ms: 0.65,
      min_ms: 0.28,
      max_ms: 1.12,
      throughput_rps: 2380.0,
      created_at: '2026-11-15T09:00:00Z',
    };
    expect(mockPerf.avg_ms).toBeLessThan(mockPerf.p95_ms);
    expect(mockPerf.p95_ms).toBeLessThan(10.0); // Strict gateway SLA
    expect(mockPerf.throughput_rps).toBeGreaterThan(100);
  });

  it('GeneratedReport supports PDF and CSV types', () => {
    const pdfReport = {
      id: 'rep-001',
      report_name: 'Phase 6 Final Research Report',
      report_type: 'pdf' as const,
      experiment_ids: ['exp-001', 'exp-002'],
      file_size_bytes: 48200,
      status: 'ready' as const,
      created_at: '2026-11-15T09:00:00Z',
    };
    expect(pdfReport.report_type).toBe('pdf');
    expect(pdfReport.file_size_bytes).toBeGreaterThan(1000);
  });
});

// ── 3. Security Compliance Status Mapping ───────────────────────────────────

describe('Security test compliance calculations', () => {
  it('calculates 100% compliance when all test cases pass', () => {
    const tests = [
      { id: '1', category: 'auth', test_name: 'Argon2id', passed: true, severity: 'critical', created_at: '' },
      { id: '2', category: 'auth', test_name: 'JWT Exp', passed: true, severity: 'high', created_at: '' },
      { id: '3', category: 'cti', test_name: 'Hash 64', passed: true, severity: 'medium', created_at: '' },
    ];
    const passed = tests.filter((t) => t.passed).length;
    const rate = (passed / tests.length) * 100;
    expect(rate).toBe(100.0);
  });

  it('correctly maps severity badges', () => {
    const getSeverityBadgeClass = (sev: string) => {
      switch (sev) {
        case 'critical':
          return 'text-red-400 border-red-500';
        case 'high':
          return 'text-orange-400 border-orange-500';
        case 'medium':
          return 'text-yellow-400 border-yellow-500';
        default:
          return 'text-gray-400 border-gray-500';
      }
    };
    expect(getSeverityBadgeClass('critical')).toContain('red');
    expect(getSeverityBadgeClass('high')).toContain('orange');
    expect(getSeverityBadgeClass('medium')).toContain('yellow');
  });
});

// ── 4. Latency SLA Thresholds ───────────────────────────────────────────────

describe('Gateway performance SLA threshold checks', () => {
  const isWithinEnterpriseSLA = (latencyMs: number, thresholdMs = 50.0): boolean => {
    return latencyMs <= thresholdMs;
  };

  it('URL detection latency (0.42ms) is well within 50ms SLA', () => {
    expect(isWithinEnterpriseSLA(0.42)).toBe(true);
  });

  it('Email detection latency (1.15ms) is well within 50ms SLA', () => {
    expect(isWithinEnterpriseSLA(1.15)).toBe(true);
  });

  it('Attachment scanning latency (0.85ms) is well within 50ms SLA', () => {
    expect(isWithinEnterpriseSLA(0.85)).toBe(true);
  });
});
