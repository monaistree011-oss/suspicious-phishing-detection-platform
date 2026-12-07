export type Verdict = 'SAFE' | 'INCONCLUSIVE' | 'SUSPICIOUS' | 'DANGEROUS' | 'FAILURE';
export type SubmissionStatus = 'PENDING' | 'RUNNING' | 'DONE' | 'FAILURE';
export type ArtifactType = 'MAIL' | 'URL' | 'FILE' | 'IP' | 'HASH' | 'IOC';
export type IndicatorKind = 'url' | 'ip' | 'hash' | 'domain';

export interface User {
  id: number;
  name: string;
  email: string;
  role: 'USER' | 'CERT' | 'ADMIN';
  is_cert: boolean;
  is_admin: boolean;
  country: string | null;
  created_at: string;
}

export interface AppConfig {
  org_name: string;
  report_address: string;
  app_name: string;
  version: string;
  virustotal_configured?: boolean;
}

export interface ParsedIndicator {
  raw: string;
  refanged: string;
  kind: IndicatorKind;
  unwrapped_from?: string | null;
}

export interface AnalysisReport {
  id: number;
  submission_id: number;
  artifact_id: number | null;
  indicator_value: string;
  indicator_kind: string; // 'Hash' | 'URL' | 'IP address' | 'Email' | 'File' | 'Domain'
  analyzer_name: string;
  analyzer_title: string; // e.g., 'Hash check'
  tier: number;
  verdict: 'malicious' | 'suspicious' | 'clean' | 'inconclusive';
  risk_label?: 'High risk' | 'Needs attention' | 'Clean' | 'No detections' | 'Unknown';
  counted: boolean;
  status: 'SUCCESS' | 'ERROR' | 'UNAVAILABLE';
  confidence: number;
  note: string;
  evidence: Record<string, unknown>;
}

export interface CommentItem {
  id: number;
  author_name: string;
  author_email: string;
  is_internal: boolean;
  body: string;
  created_at: string;
}

export interface Submission {
  id: number;
  verdict: Verdict;
  status: SubmissionStatus;
  artifact_display: string;
  type: ArtifactType;
  date: string; // ISO string
  tests_count: number;
  reports_count: number;
  score: number; // 0..10
  confidence: number; // 0..100
  user_email: string;
  user_name: string;
  context?: string | null;
  channel?: string;
  ai_classifier?: {
    label: string; // 'Phishing' | 'Benign' | 'Spam'
    score: number;
    confidence: number;
    category: string;
  };
  indicators?: ParsedIndicator[];
  reports?: AnalysisReport[];
  comments?: CommentItem[];
  raw_payload?: Record<string, unknown>;
}

export interface DashboardData {
  month: number;
  year: number;
  month_label: string;
  scope: string;
  has_country: boolean;
  reports_total: number;
  prev_reports_total: number;
  reports_delta: number;
  reports_delta_pct: number;
  weekly_sparkline: { week: string; count: number }[];
  dangerous_total: number;
  dangerous_pct_of_verdict: number;
  prev_dangerous_total: number;
  dangerous_delta: number;
  dangerous_delta_pct: number;
  reporters_total: number;
  new_accounts_month: number;
  outcomes_total_with_verdict: number;
  outcomes: {
    safe: { count: number; pct: number };
    inconclusive: { count: number; pct: number };
    suspicious: { count: number; pct: number };
    dangerous: { count: number; pct: number };
    failure: { count: number; pct: number };
  };
  in_progress: number;
  reported_breakdown: {
    emails: number;
    files: number;
    urls: number;
    ips: number;
    hashes: number;
    ioc_groups: number;
  };
}

export type MessageClassification = 'Safe' | 'Unwanted' | 'Suspicious' | 'Dangerous';

export interface EmbeddingPoint {
  id: number;
  x: number;
  y: number;
  classification: MessageClassification;
  subject: string;
  sender: string;
  date: string;
  campaign_name?: string | null;
}

export interface CampaignWindow {
  name: string;
  start_date: string;
  end_date: string;
  start_label: string;
  end_label: string;
  start_offset_days: number;
  duration_days: number;
  message_count: number;
}

export interface CampaignsData {
  period_days: number;
  total_messages: number;
  largest_campaign: {
    name: string;
    count: number;
  };
  peak_day: {
    date_label: string;
    count: number;
  };
  variance_explained_pct: number;
  cluster_counts: {
    Safe: number;
    Unwanted: number;
    Suspicious: number;
    Dangerous: number;
  };
  embedding_points: EmbeddingPoint[];
  near_known_bad: EmbeddingPoint[];
  novel_messages: EmbeddingPoint[];
  messages_per_day: {
    date_label: string;
    other: number;
    dangerous: number;
  }[];
  campaign_windows: CampaignWindow[];
  classification_mix: {
    Safe: { count: number; pct: number };
    Unwanted: { count: number; pct: number };
    Suspicious: { count: number; pct: number };
    Dangerous: { count: number; pct: number };
  };
}

export type LiveEventType =
  | 'threat_detected'
  | 'url_analyzed'
  | 'email_analyzed'
  | 'blocked'
  | 'alert'
  | 'detection';

export interface LiveEvent {
  id: string;
  type: LiveEventType;
  message: string;
  timestamp: Date | string;
  data?: Record<string, unknown>;
}

