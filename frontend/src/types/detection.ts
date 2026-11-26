export type Classification = 'safe' | 'suspicious' | 'malicious';

export interface SenderAnalysis {
  sender_domain: string;
  reply_to_domain?: string | null;
  domain_mismatch: boolean;
  display_name_spoofing: boolean;
  suspicious_tld: boolean;
  indicators: string[];
}

export interface AttachmentSummary {
  filename: string;
  size_bytes: number;
  content_type: string;
  is_suspicious_extension: boolean;
}

export interface EmailScanRequest {
  sender?: string;
  recipient?: string;
  reply_to?: string;
  subject?: string;
  body?: string;
  raw_content?: string;
}

export interface EmailScanResponse {
  scan_id: string;
  email_id: string;
  sender: string;
  recipient?: string | null;
  reply_to?: string | null;
  subject: string;
  predicted_class: Classification;
  overall_risk_score: number;
  ml_confidence: number;
  calibrated_probability: number;
  heuristic_score: number;
  detection_reasons: string[];
  suspicious_keywords: string[];
  extracted_urls: string[];
  sender_analysis: SenderAnalysis;
  attachments: AttachmentSummary[];
  model_version: string;
  scan_duration_ms: number;
  scan_timestamp: string;
}

export interface EmailHistoryItem {
  scan_id: string;
  email_id: string;
  sender: string;
  subject: string;
  predicted_class: Classification;
  overall_risk_score: number;
  ml_confidence: number;
  urls_count: number;
  attachments_count: number;
  scan_timestamp: string;
}

export interface URLScanRequest {
  url: string;
}

export interface URLBatchScanRequest {
  urls: string[];
}

export interface URLFeaturesSnapshot {
  url_length: number;
  hostname_length: number;
  path_length: number;
  num_subdomains: number;
  num_dots: number;
  num_hyphens: number;
  num_digits: number;
  num_special_chars: number;
  is_https: boolean;
  is_ip_address: boolean;
  is_shortened: boolean;
  is_punycode: boolean;
  has_suspicious_tld: boolean;
  suspicious_keywords_count: number;
}

export interface URLScanResponse {
  scan_id: string;
  url: string;
  domain: string;
  scheme: string;
  predicted_class: Classification;
  risk_score: number;
  confidence: number;
  features: URLFeaturesSnapshot;
  suspicious_indicators: string[];
  detection_explanation: string;
  model_version: string;
  scan_duration_ms: number;
  scan_timestamp: string;
}

export interface URLBatchScanResponse {
  total_scanned: number;
  malicious_count: number;
  suspicious_count: number;
  safe_count: number;
  average_risk_score: number;
  results: URLScanResponse[];
}

export interface URLHistoryItem {
  scan_id: string;
  url: string;
  domain: string;
  predicted_class: Classification;
  risk_score: number;
  confidence: number;
  scan_timestamp: string;
}

export interface AttachmentScanResponse {
  scan_id: string;
  attachment_id: string;
  filename: string;
  sanitized_filename: string;
  file_size_bytes: number;
  claimed_extension: string;
  claimed_mime_type: string;
  detected_mime_type: string;
  detected_file_type: string;
  sha256_hash: string;
  classification: Classification;
  risk_score: number;
  signature_matched: boolean;
  double_extension_detected: boolean;
  macro_detected: boolean;
  pdf_javascript_detected: boolean;
  extracted_urls: string[];
  suspicious_archive_entries: string[];
  detection_reasons: string[];
  metadata_extracted: Record<string, any>;
  scan_duration_ms: number;
  scan_timestamp: string;
}

export interface AttachmentHistoryItem {
  scan_id: string;
  attachment_id: string;
  filename: string;
  file_size_bytes: number;
  detected_file_type: string;
  classification: Classification;
  risk_score: number;
  sha256_hash: string;
  scan_timestamp: string;
}

export interface FeatureContributionItem {
  feature: string;
  display_name: string;
  value: any;
  contribution: number;
  direction: 'increases_risk' | 'decreases_risk';
  baseline?: number;
}

export interface PredictionExplanationResponse {
  scan_id: string;
  target_type: 'email' | 'url';
  method: string;
  predicted_class: Classification;
  overall_risk_score: number;
  confidence: number;
  top_positive_contributors: FeatureContributionItem[];
  top_negative_contributors: FeatureContributionItem[];
  all_contributions: FeatureContributionItem[];
  explanation_summary: string;
}

export interface ConfusionMatrix {
  tn: number;
  fp: number;
  fn: number;
  tp: number;
}

export interface ModelMetrics {
  accuracy: number;
  precision: number;
  recall: number;
  f1_score: number;
  confusion_matrix: ConfusionMatrix;
  false_positive_rate: number;
  false_negative_rate: number;
  train_duration_seconds: number;
  avg_prediction_latency_ms: number;
  dataset_split: Record<string, number>;
}

export interface ModelDetail {
  id: string;
  model_name: string;
  model_type: string;
  algorithm: string;
  version: string;
  is_active: boolean;
  dataset_name: string;
  hyperparameters: Record<string, any>;
  training_date: string;
  metrics?: ModelMetrics | null;
}

export interface DashboardStats {
  total_scans: number;
  email: { total: number; safe: number; suspicious: number; malicious: number };
  url: { total: number; safe: number; suspicious: number; malicious: number };
  attachment: { total: number; safe: number; suspicious: number; malicious: number };
  threats_flagged: number;
  timestamp: string;
}

