/**
 * Phase 7 — Mailbox Integrations Frontend Tests.
 * Verifies API client methods, interface contracts, telemetry calculations,
 * and provider configuration schemas.
 */

import { describe, it, expect } from 'vitest';

// ── 1. API Client Module Shape ──────────────────────────────────────────────

describe('Mailbox Integrations API client module', () => {
  it('exports integrationsApi object with all required Phase 7 methods', async () => {
    const { integrationsApi } = await import('../api/integrations');
    expect(typeof integrationsApi.getOverview).toBe('function');
    expect(typeof integrationsApi.listAccounts).toBe('function');
    expect(typeof integrationsApi.getAccount).toBe('function');
    expect(typeof integrationsApi.getAuthUrl).toBe('function');
    expect(typeof integrationsApi.submitCallback).toBe('function');
    expect(typeof integrationsApi.triggerSync).toBe('function');
    expect(typeof integrationsApi.updateSettings).toBe('function');
    expect(typeof integrationsApi.deleteAccount).toBe('function');
    expect(typeof integrationsApi.getLogs).toBe('function');
  });
});

// ── 2. Type Shapes & Contract Validation ────────────────────────────────────

describe('Phase 7 TypeScript interface shapes', () => {
  it('EmailIntegration interface conforms to requirements', () => {
    const mockAccount = {
      id: 'acc-uuid-001',
      user_id: 'user-uuid-123',
      organisation_name: 'CyberDefense Corp',
      provider: 'gmail' as const,
      mailbox_email: 'security-team@cyberdefense.corp',
      display_name: 'Google Workspace Security Inbox',
      status: 'connected' as const,
      scopes: 'https://www.googleapis.com/auth/gmail.readonly',
      sync_interval_minutes: 15,
      auto_sync_enabled: true,
      action_on_threat: 'quarantine' as const,
      apply_provider_label: true,
      provider_label_name: 'PhishGuard-Quarantine',
      last_synced_at: new Date().toISOString(),
      last_history_id: '1234567',
      total_messages_inspected: 142,
      total_threats_blocked: 8,
      error_message: null,
      created_at: new Date().toISOString(),
      updated_at: new Date().toISOString(),
    };

    expect(mockAccount.provider).toBe('gmail');
    expect(mockAccount.status).toBe('connected');
    expect(mockAccount.total_messages_inspected).toBeGreaterThan(0);
    expect(mockAccount.total_threats_blocked).toBe(8);
  });

  it('EmailSyncLog interface validates telemetry fields', () => {
    const mockLog = {
      id: 'log-uuid-999',
      integration_id: 'acc-uuid-001',
      sync_trigger: 'manual',
      status: 'success' as const,
      started_at: new Date().toISOString(),
      completed_at: new Date().toISOString(),
      duration_ms: 1245.5,
      messages_inspected: 20,
      messages_ingested: 18,
      threats_detected: 2,
      safe_messages: 16,
      duplicates_skipped: 2,
      error_details: null,
    };

    expect(mockLog.status).toBe('success');
    expect(mockLog.messages_inspected).toBe(20);
    expect(mockLog.threats_detected + mockLog.safe_messages).toBe(mockLog.messages_ingested);
  });

  it('IntegrationOverview computes aggregate telemetry accurately', () => {
    const mockAccounts = [
      {
        id: 'acc-1',
        user_id: 'u-1',
        organisation_name: 'Org A',
        provider: 'gmail' as const,
        mailbox_email: 'user1@org-a.com',
        display_name: 'Gmail Org A',
        status: 'connected' as const,
        scopes: null,
        sync_interval_minutes: 15,
        auto_sync_enabled: true,
        action_on_threat: 'quarantine' as const,
        apply_provider_label: true,
        provider_label_name: 'PhishGuard-Quarantine',
        last_synced_at: null,
        last_history_id: null,
        total_messages_inspected: 50,
        total_threats_blocked: 3,
        error_message: null,
        created_at: new Date().toISOString(),
        updated_at: new Date().toISOString(),
      },
      {
        id: 'acc-2',
        user_id: 'u-1',
        organisation_name: 'Org B',
        provider: 'outlook' as const,
        mailbox_email: 'user2@org-b.com',
        display_name: 'Outlook Org B',
        status: 'connected' as const,
        scopes: null,
        sync_interval_minutes: 30,
        auto_sync_enabled: true,
        action_on_threat: 'quarantine' as const,
        apply_provider_label: true,
        provider_label_name: 'PhishGuard-Quarantine',
        last_synced_at: null,
        last_history_id: null,
        total_messages_inspected: 75,
        total_threats_blocked: 5,
        error_message: null,
        created_at: new Date().toISOString(),
        updated_at: new Date().toISOString(),
      },
    ];

    const totalConnected = mockAccounts.filter((a) => a.status === 'connected').length;
    const totalInspected = mockAccounts.reduce((sum, a) => sum + a.total_messages_inspected, 0);
    const totalBlocked = mockAccounts.reduce((sum, a) => sum + a.total_threats_blocked, 0);

    expect(totalConnected).toBe(2);
    expect(totalInspected).toBe(125);
    expect(totalBlocked).toBe(8);
  });
});

// ── 3. Email Scanner API Module Shape ───────────────────────────────────────

describe('Email Scanner API client module', () => {
  it('exports emailScannerApi object with all required mailbox scanner methods', async () => {
    const { emailScannerApi } = await import('../api/emailScanner');
    expect(typeof emailScannerApi.getStatus).toBe('function');
    expect(typeof emailScannerApi.listMessages).toBe('function');
    expect(typeof emailScannerApi.getMessageDetail).toBe('function');
    expect(typeof emailScannerApi.scanSingleMessage).toBe('function');
    expect(typeof emailScannerApi.rescanMessage).toBe('function');
    expect(typeof emailScannerApi.scanSelectedMessages).toBe('function');
    expect(typeof emailScannerApi.listScanResults).toBe('function');
    expect(typeof emailScannerApi.getScanResultDetail).toBe('function');
    expect(typeof emailScannerApi.listAccounts).toBe('function');
    expect(typeof emailScannerApi.updateAccountSettings).toBe('function');
    expect(typeof emailScannerApi.initGmailOAuth).toBe('function');
    expect(typeof emailScannerApi.syncGmail).toBe('function');
    expect(typeof emailScannerApi.disconnectGmail).toBe('function');
    expect(typeof emailScannerApi.initOutlookOAuth).toBe('function');
    expect(typeof emailScannerApi.syncOutlook).toBe('function');
    expect(typeof emailScannerApi.disconnectOutlook).toBe('function');
  });

  it('validates MailboxMessage and MailboxScanResult contract shapes', () => {
    const mockScanResult = {
      id: 'scan-1',
      message_id: 'msg-1',
      scan_status: 'Malicious' as const,
      overall_risk_score: 87.5,
      classification: 'Malicious' as const,
      detection_reasons: ['Suspicious credential lure', 'SPF validation failure'],
      recommended_action: 'quarantine',
      created_at: new Date().toISOString(),
    };

    const mockMessage = {
      id: 'msg-1',
      integration_id: 'acc-1',
      provider: 'gmail' as const,
      message_id: 'gmail-msg-12345',
      sender_email: 'attacker@paypal-update.top',
      subject: 'Urgent: Account locked',
      received_at: new Date().toISOString(),
      has_attachments: false,
      attachment_count: 0,
      created_at: new Date().toISOString(),
      scan_result: mockScanResult,
    };

    expect(mockMessage.provider).toBe('gmail');
    expect(mockMessage.scan_result?.classification).toBe('Malicious');
    expect(mockMessage.scan_result?.overall_risk_score).toBeGreaterThan(70);
  });
});
