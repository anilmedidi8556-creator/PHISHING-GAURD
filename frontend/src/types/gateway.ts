// Phase 3 — Email Gateway TypeScript Types

export type GatewayAction = 'allow' | 'quarantine' | 'block' | 'pending';
export type ReviewStatus = 'unreviewed' | 'reviewed' | 'released' | 'blocked';
export type RiskClassification = 'safe' | 'suspicious' | 'malicious';

export interface GatewayDashboardStats {
  total_emails_processed: number;
  classifications: {
    safe: number;
    suspicious: number;
    malicious: number;
  };
  actions: {
    allow: number;
    quarantine: number;
    block: number;
  };
  quarantine: {
    unreviewed: number;
    reviewed: number;
    released: number;
    blocked: number;
  };
  avg_risk_score: number;
  avg_processing_time_ms: number;
  timestamp: string;
}

export interface GatewayEmailSummary {
  id: string;
  message_id: string | null;
  sender: string;
  sender_name?: string | null;
  sender_domain: string | null;
  recipient: string | null;
  subject: string;
  received_at: string | null;
  email_date?: string | null;
  has_attachments: boolean;
  attachment_count: number;
  source: string;
  domain_mismatch: boolean;
  display_name_spoofing: boolean;
  action: GatewayAction;
  risk_score: number;
  classification: RiskClassification;
  review_status: ReviewStatus | null;
  duplicate: boolean;
  scan_status?: string;
  detection_reason?: string;
  detection_reasons?: string[];
  display_classification?: string;
  body?: string | null;
  body_text?: string | null;
  urls?: string[];
  attachments?: Array<{
    filename: string;
    content_type?: string;
    size_bytes: number;
    risk_score?: number;
    classification?: string;
  }>;
}

export interface MailpitStatusResponse {
  reachable: boolean;
  api_url: string;
  total_messages: number;
  latest_messages?: Array<any>;
  error?: string;
}

export interface MailpitSyncResponse {
  status: string;
  mailpit_url?: string;
  total_mailpit_messages: number;
  new_ingested: number;
  duplicates_skipped: number;
  threats_detected: number;
  results: any[];
}

export interface MailpitEmailsResponse {
  status: string;
  mailpit_url: string;
  mailpit_connected: boolean;
  total: number;
  emails: GatewayEmailSummary[];
}

export interface GatewayEmailDetail extends GatewayEmailSummary {
  body_text: string | null;
  body_html_safe: string | null;
  extracted_urls: string[];
  extracted_domains: string[];
  reply_to: string | null;
  content_type: string;
  raw_size_bytes: number;
  policy_rule: string | null;
  policy_version: string | null;
  analyst_notes: string | null;
  quarantined_at: string | null;
  reviewed_by: string | null;
  reviewed_at: string | null;
}

export interface GatewayEmailAnalysisResponse {
  email_id: string;
  email_phishing: {
    ml_prob: number;
    ml_confidence: number;
    classification: string;
    heuristic_score: number;
    model_version: string | null;
  };
  url_analysis: {
    scan_results: Array<{
      url?: string;
      risk_score?: number;
      predicted_class?: string;
      indicators?: string[];
      impersonated_brand?: string | null;
    }>;
    threat_score: number;
    malicious_count: number;
  };
  attachment_analysis: {
    scan_results: Array<{
      filename?: string;
      risk_score?: number;
      classification?: string;
      detected_file_type?: string;
      detection_reasons?: string[];
      sha256_hash?: string;
    }>;
    threat_score: number;
    malicious_count: number;
  };
  risk_assessment: {
    sender_heuristic_score: number;
    overall_risk_score: number;
    classification: RiskClassification;
    component_scores?: {
      email_ml_score?: number;
      sender_heuristic_score?: number;
      url_threat_score?: number;
      attachment_threat_score?: number;
    };
    critical_triggers: string[];
    detection_reasons: string[];
  };
  attachments: Array<{
    id: string;
    filename: string;
    content_type: string | null;
    size_bytes: number;
    sha256: string | null;
    detected_type: string | null;
    risk_score: number;
    classification: string;
    detection_reasons: string[];
  }>;
  processing_time_ms: number;
  analysed_at: string;
}

export interface TestSendRequest {
  sender: string;
  recipient: string;
  subject: string;
  body: string;
  reply_to?: string;
  send_to_mailpit: boolean;
}

export interface IngestResponse {
  status: 'processed' | 'duplicate';
  email_id?: string;
  action?: GatewayAction;
  classification?: RiskClassification;
  overall_risk_score?: number;
  detection_reasons?: string[];
  policy_rule?: string;
  processing_time_ms?: number;
  sender?: string;
  subject?: string;
  mailpit_sent?: boolean;
  mailpit_note?: string;
  content_hash?: string;
}

export interface QuarantinedEmailItem {
  quarantine_id: string;
  email_id: string;
  sender: string;
  recipient: string | null;
  subject: string;
  quarantined_at: string;
  review_status: ReviewStatus;
  risk_score: number;
  classification: RiskClassification;
  action: GatewayAction;
  analyst_notes: string | null;
  reviewed_by: string | null;
  reviewed_at: string | null;
  has_attachments: boolean;
  domain_mismatch: boolean;
}

export interface QuarantineDetailResponse {
  quarantine_id: string;
  email_id: string;
  sender: string;
  sender_name: string | null;
  recipient: string | null;
  reply_to: string | null;
  subject: string;
  body_text: string | null;
  body_html_safe: string | null;
  extracted_urls: string[];
  has_attachments: boolean;
  attachment_count: number;
  received_at: string;
  quarantined_at: string;
  review_status: ReviewStatus;
  analyst_notes: string | null;
  reviewed_by: string | null;
  reviewed_at: string | null;
  risk_score: number;
  classification: RiskClassification;
  policy_rule: string | null;
  domain_mismatch: boolean;
  display_name_spoofing: boolean;
}

export interface GatewayPolicySettings {
  id?: string;
  version: string;
  threshold_safe_max: number;
  threshold_malicious_min: number;
  action_safe: 'allow' | 'quarantine' | 'block';
  action_suspicious: 'allow' | 'quarantine' | 'block';
  action_malicious: 'allow' | 'quarantine' | 'block';
  max_email_size_bytes: number;
  max_attachment_size_bytes: number;
  max_attachments_per_email: number;
  allowed_attachment_types?: string[];
  quarantine_retention_days: number;
  updated_at?: string;
  updated_by?: string;
}

export interface GatewayAuditLogItem {
  id: string;
  email_id: string | null;
  event_type: string;
  actor: string;
  details: Record<string, unknown> | null;
  ip_address: string | null;
  created_at: string;
}
