export type IndicatorType =
  | 'url'
  | 'domain'
  | 'ip'
  | 'file_hash'
  | 'email_sender'
  | 'sender_domain'
  | 'attachment';

export type ThreatCategory =
  | 'phishing'
  | 'malware'
  | 'c2'
  | 'credential_theft'
  | 'scam'
  | 'spam'
  | 'suspicious_infrastructure'
  | 'benign'
  | 'unknown';

export type SeverityLevel = 'critical' | 'high' | 'medium' | 'low' | 'informational';

export type VerificationStatus =
  | 'unverified'
  | 'analyst_verified'
  | 'community_verified'
  | 'disputed';

export type SharingStatus =
  | 'draft'
  | 'pending_approval'
  | 'published'
  | 'received'
  | 'revoked'
  | 'expired';

export type IndicatorClassification = 'malicious' | 'suspicious' | 'benign' | 'unknown';

export interface CTIIndicatorSource {
  id: string;
  organisation_name: string;
  confidence_score: number;
  classification: string;
  reported_at: string;
  context?: string;
}

export interface CTISharingRecord {
  id: string;
  indicator_id: string;
  shared_by_org: string;
  shared_at: string;
  tlp_level: string;
  status: string;
}

export interface CTIIndicator {
  id: string;
  indicator_type: IndicatorType;
  indicator_value: string;
  normalized_value: string;
  threat_category: ThreatCategory;
  classification: IndicatorClassification;
  severity: SeverityLevel;
  confidence_score: number;
  reputation_score: number;
  source_organisation: string;
  created_by_user_id?: string;
  description?: string;
  verification_status: VerificationStatus;
  sharing_status: SharingStatus;
  first_observed: string;
  last_observed: string;
  expiration_timestamp?: string;
  is_revoked: boolean;
  revoked_at?: string;
  revocation_reason?: string;
  report_count: number;
  stix_id?: string;
  tlp_marking: string;
  created_at: string;
  updated_at: string;
  sources?: CTIIndicatorSource[];
  sharing_record?: CTISharingRecord;
}

export interface CreateIndicatorRequest {
  indicator_type: IndicatorType;
  indicator_value: string;
  threat_category?: ThreatCategory;
  severity?: SeverityLevel;
  confidence_score?: number;
  description?: string;
  verification_status?: VerificationStatus;
  share_with_collaborators?: boolean;
  expiration_days?: number;
  tlp_marking?: string;
}

export interface UpdateIndicatorRequest {
  threat_category?: ThreatCategory;
  severity?: SeverityLevel;
  confidence_score?: number;
  description?: string;
  verification_status?: VerificationStatus;
  expiration_days?: number;
}

export interface RevokeIndicatorRequest {
  reason: string;
}

export interface CheckIndicatorRequest {
  value: string;
  indicator_type?: IndicatorType;
}

export interface IndicatorCheckResult {
  matched: boolean;
  value: string;
  indicator_id?: string;
  indicator_type?: IndicatorType;
  threat_category?: ThreatCategory;
  classification: IndicatorClassification;
  severity?: SeverityLevel;
  reputation_score: number;
  confidence_score?: number;
  source_organisation?: string;
  reporting_organisations?: string[];
  is_expired?: boolean;
  is_shared?: boolean;
  description?: string;
  last_observed?: string;
}

export interface CTIOrganisationPolicy {
  organisation_name: string;
  sharing_enabled: boolean;
  auto_share_enabled: boolean;
  min_confidence_to_share: number;
  allowed_sharing_types: string[];
  tlp_level: string;
  anonymize_attribution: boolean;
  stix_export_allowed: boolean;
  updated_at: string;
}

export interface UpdatePolicyRequest {
  sharing_enabled?: boolean;
  auto_share_enabled?: boolean;
  min_confidence_to_share?: number;
  allowed_sharing_types?: string[];
  tlp_level?: string;
  anonymize_attribution?: boolean;
  stix_export_allowed?: boolean;
}

export interface CTIStatistics {
  total_indicators: number;
  malicious_count: number;
  suspicious_count: number;
  benign_count: number;
  published_shared_count: number;
  received_count: number;
  expired_count: number;
  type_breakdown: Record<string, number>;
  severity_breakdown: Record<string, number>;
  top_categories: Record<string, number>;
  participating_organisations: number;
  total_matches_detected: number;
}

export interface OrganisationInfo {
  name: string;
  is_local: boolean;
  status: string;
  sharing_enabled: boolean;
  indicators_shared: number;
  indicators_received: number;
  last_active: string;
}

export interface CTIAuditLog {
  id: string;
  organisation_name: string;
  action: string;
  user_email?: string;
  indicator_id?: string;
  indicator_value?: string;
  details?: Record<string, any>;
  timestamp: string;
}

export interface STIXBundleExport {
  type: string;
  id: string;
  spec_version: string;
  objects: any[];
}
