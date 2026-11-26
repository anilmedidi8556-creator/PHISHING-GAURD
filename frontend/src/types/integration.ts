export type ProviderType = 'gmail' | 'outlook' | 'imap';
export type IntegrationStatus = 'connected' | 'syncing' | 'error' | 'paused' | 'disconnected' | 'not_connected';
export type ThreatAction = 'quarantine' | 'tag_only' | 'none';

export interface EmailIntegration {
  id: string;
  user_id: string;
  organisation_name: string | null;
  provider: ProviderType;
  mailbox_email: string;
  display_name: string | null;
  status: IntegrationStatus;
  scopes: string | null;
  sync_interval_seconds: number;
  sync_interval_minutes: number;
  auto_sync_enabled: boolean;
  action_on_threat: ThreatAction;
  apply_provider_label: boolean;
  provider_label_name: string;
  last_synced_at: string | null;
  last_history_id: string | null;
  total_messages_inspected: number;
  total_threats_blocked: number;
  error_message: string | null;
  created_at: string;
  updated_at: string;
}

export interface EmailSyncLog {
  id: string;
  integration_id: string;
  sync_trigger: string;
  status: 'success' | 'partial' | 'failed' | 'running';
  started_at: string;
  completed_at: string | null;
  duration_ms: number;
  messages_inspected: number;
  messages_ingested: number;
  threats_detected: number;
  safe_messages: number;
  duplicates_skipped: number;
  error_details: string | null;
}

export interface IntegrationOverview {
  total_connected: number;
  active_syncing: number;
  total_threats_blocked: number;
  total_messages_inspected: number;
  accounts: EmailIntegration[];
}

export interface OAuthInitResponse {
  provider: string;
  auth_url: string;
  state: string;
}

export interface SettingsUpdatePayload {
  display_name?: string;
  sync_interval_seconds?: number;
  sync_interval_minutes?: number;
  auto_sync_enabled?: boolean;
  action_on_threat?: ThreatAction;
  apply_provider_label?: boolean;
  provider_label_name?: string;
}

export interface MailboxAttachment {
  id: string;
  filename: string;
  content_type: string;
  file_size: number;
  sha256_hash: string;
  is_malicious: boolean;
  clamav_status: string;
  scan_notes?: string | null;
  created_at?: string;
}

export interface MailboxScanResult {
  id: string;
  message_id: string;
  scan_status: 'Pending' | 'Scanning' | 'Safe' | 'Suspicious' | 'Malicious' | 'Failed';
  overall_risk_score: number;
  classification: 'Safe' | 'Suspicious' | 'Malicious' | 'Pending';
  detection_reasons?: string[] | null;
  suspicious_urls?: Array<{
    url: string;
    risk_score: number;
    is_malicious: boolean;
    reasons: string[];
  }> | null;
  attachment_risk?: {
    total_attachments: number;
    malicious_count: number;
    details: MailboxAttachment[];
  } | null;
  sender_reputation?: {
    sender_email: string;
    sender_name?: string | null;
    spf?: string | null;
    dkim?: string | null;
    dmarc?: string | null;
    spoofing_detected?: boolean;
    findings?: string[];
  } | null;
  recommended_action: string;
  scanned_at?: string | null;
  error_message?: string | null;
  created_at: string;
  updated_at?: string;
}

export interface MailboxMessage {
  id: string;
  integration_id: string;
  provider: ProviderType;
  message_id: string;
  thread_id?: string | null;
  sender_email: string;
  sender_name?: string | null;
  recipient?: string | null;
  reply_to?: string | null;
  subject: string;
  snippet?: string | null;
  body_text?: string | null;
  body_html?: string | null;
  received_at: string;
  has_attachments: boolean;
  attachment_count: number;
  auth_spf?: string | null;
  auth_dkim?: string | null;
  auth_dmarc?: string | null;
  folder?: string | null;
  labels?: string[] | null;
  raw_headers_json?: Record<string, any> | null;
  created_at: string;
  scan_result?: MailboxScanResult | null;
  attachments?: MailboxAttachment[];
}

export interface ScannerStatus {
  total_received: number;
  total_scanned: number;
  safe_emails: number;
  suspicious_emails: number;
  malicious_emails: number;
  pending_emails: number;
  auto_scanning_enabled: boolean;
  last_sync_time: string | null;
  connected_gmail_status: string;
  connected_outlook_status: string;
  active_accounts_count: number;
}
