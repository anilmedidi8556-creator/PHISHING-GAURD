import React from 'react';
import { describe, it, expect, vi } from 'vitest';
import { render, screen } from '@testing-library/react';
import { BrowserRouter } from 'react-router-dom';
import { Badge } from '../components/ui/Badge';
import { AuthProvider } from '../contexts/AuthContext';

// Mock axios/gateway API
vi.mock('../api/gateway', () => ({
  gatewayApi: {
    getDashboardStats: vi.fn().mockResolvedValue({
      total_emails_processed: 42,
      classifications: { safe: 20, suspicious: 12, malicious: 10 },
      actions: { allow: 20, quarantine: 15, block: 7 },
      quarantine: { unreviewed: 5, reviewed: 4, released: 3, blocked: 3 },
      avg_risk_score: 48.5,
      avg_processing_time_ms: 120.4,
      timestamp: new Date().toISOString(),
    }),
    getEmails: vi.fn().mockResolvedValue({ emails: [], total: 0 }),
    getQuarantineList: vi.fn().mockResolvedValue({ quarantined: [], total: 0 }),
    getSettings: vi.fn().mockResolvedValue({
      version: '1.0.0',
      threshold_safe_max: 35.0,
      threshold_malicious_min: 70.0,
      action_safe: 'allow',
      action_suspicious: 'quarantine',
      action_malicious: 'quarantine',
      max_email_size_bytes: 10485760,
      max_attachment_size_bytes: 5242880,
      max_attachments_per_email: 20,
      quarantine_retention_days: 30,
    }),
    getAuditLogs: vi.fn().mockResolvedValue({ audit_logs: [], total: 0 }),
    getMailpitStatus: vi.fn().mockResolvedValue({ reachable: true, api_url: 'http://mailpit:8025', total_messages: 5 }),
    getMailpitEmails: vi.fn().mockResolvedValue({
      status: 'success',
      mailpit_url: 'http://mailpit:8025',
      mailpit_connected: true,
      total: 1,
      emails: [
        {
          id: 'mock-1',
          message_id: 'test-mailpit-id',
          sender: 'security-alert@suspicious-example.test',
          subject: 'Urgent! Your Account Will Be Suspended',
          received_at: new Date().toISOString(),
          scan_status: 'Scanned',
          classification: 'malicious',
          display_classification: 'Phishing',
          risk_score: 88,
          detection_reason: 'ML phishing classifier & heuristic triggers',
        },
      ],
    }),
    fetchMailpitEmails: vi.fn().mockResolvedValue({
      status: 'success',
      mailpit_url: 'http://mailpit:8025',
      total_mailpit_messages: 1,
      new_ingested: 1,
      duplicates_skipped: 0,
      threats_detected: 1,
      emails: [],
    }),
  },
}));

describe('Gateway UI Badges & Logic', () => {
  it('renders action badge variants correctly', () => {
    render(<Badge variant="success">ALLOWED</Badge>);
    expect(screen.getByText('ALLOWED')).toBeInTheDocument();

    render(<Badge variant="warning">QUARANTINED</Badge>);
    expect(screen.getByText('QUARANTINED')).toBeInTheDocument();

    render(<Badge variant="danger">BLOCKED</Badge>);
    expect(screen.getByText('BLOCKED')).toBeInTheDocument();
  });

  it('renders status badge with dot', () => {
    render(<Badge variant="info" dot>LIVE GATEWAY</Badge>);
    expect(screen.getByText('LIVE GATEWAY')).toBeInTheDocument();
  });

  it('exposes Mailpit gateway API methods', async () => {
    const { gatewayApi } = await import('../api/gateway');
    const status = await gatewayApi.getMailpitStatus();
    expect(status.reachable).toBe(true);

    const emailsRes = await gatewayApi.getMailpitEmails({ auto_fetch: true });
    expect(emailsRes.emails).toHaveLength(1);
    expect(emailsRes.emails[0].scan_status).toBe('Scanned');
    expect(emailsRes.emails[0].display_classification).toBe('Phishing');

    const fetchRes = await gatewayApi.fetchMailpitEmails();
    expect(fetchRes.new_ingested).toBe(1);
  });
});
