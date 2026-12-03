export type Severity = "critical" | "high" | "medium" | "low" | "informational";
export type Confidence = "very_high" | "high" | "medium" | "low";
export type ScanMode = "directory" | "git_tracked" | "git_staged" | "git_history";
export type ScanStatus = "pending" | "running" | "completed" | "failed" | "cancelled";

export interface HealthResponse {
  status: string;
  service: string;
  version: string;
  platform?: {
    os_family: string;
    system: string;
    machine: string;
    python_version: string;
  };
  ai_enabled: boolean;
  ai_configured: boolean;
  total_scans: number;
  workspace_root: string;
}

export interface ScanListItem {
  scan_id: string;
  target_path: string;
  scan_mode: ScanMode | string;
  status: ScanStatus | string;
  is_git_repo?: boolean;
  git_branch?: string | null;
  git_commit?: string | null;
  ai_enabled?: boolean;
  total_files_scanned?: number;
  total_findings: number;
  critical_count: number;
  high_count: number;
  medium_count?: number;
  low_count?: number;
  info_count?: number;
  duration_ms: number;
  started_at: string;
  completed_at?: string | null;
}

export interface OverviewMetrics {
  total_scans: number;
  total_findings: number;
  critical_findings: number;
  high_findings: number;
  monitored_repositories: number;
  severity_distribution: { name: string; value: number }[];
  recent_scans: ScanListItem[];
}

export interface Finding {
  finding_id: string;
  scan_id: string;
  rule_id: string;
  rule_name: string;
  category: string;
  file_path: string;
  line_number: number;
  column_start: number;
  column_end: number;
  masked_evidence: string;
  masked_line: string;
  fingerprint: string;
  severity: Severity;
  confidence: Confidence;
  risk_score: number;
  confidence_score: number;
  entropy: number | null;
  detection_method: "pattern" | "entropy" | "hybrid";
  remediation: string;
  doc_ref: string;
  context_tags: string[];
  commit_hash: string | null;
  commit_author: string | null;
  commit_date: string | null;
  first_seen: string;
  still_present: boolean;
  ai_status: string;
  is_suppressed: boolean;
  suppression_reason: string | null;
  ai_analysis?: {
    analysis_type: string;
    provider: string;
    model: string;
    created_at: string;
    result: AIFindingAnalysis;
  } | null;
}

export interface ScanDetail {
  scan_id: string;
  target_path: string;
  scan_mode: string;
  status: ScanStatus;
  started_at: string;
  completed_at: string | null;
  is_git_repo: boolean;
  git_branch: string | null;
  git_commit: string | null;
  ai_enabled: boolean;
  summary: {
    total_files_discovered: number;
    total_files_scanned: number;
    total_files_skipped: number;
    total_lines_scanned: number;
    total_findings: number;
    suppressed_findings: number;
    by_severity: Record<string, number>;
    by_category: Record<string, number>;
    by_confidence: Record<string, number>;
    duration_ms: number;
  };
  findings: Finding[];
  errors: string[];
  progress?: {
    files_scanned: number;
    files_total: number;
    current_file: string;
  };
}

export interface AIFindingAnalysis {
  explanation: string;
  security_implications: string;
  false_positive_likelihood: "low" | "medium" | "high";
  false_positive_reasoning: string;
  remediation_steps: string[];
  secure_coding_alternative: string;
  sanitized_data_notice: string;
  verification_disclaimer: string;
}

export interface AIScanSummary {
  executive_summary: string;
  grouped_risks: string[];
  investigation_priority: string[];
  recommended_actions: string[];
  sanitized_data_notice: string;
}

export interface AIQuestionAnswer {
  answer: string;
  referenced_finding_ids: string[];
  sanitized_data_notice: string;
}

export interface RepositoryItem {
  id: number;
  name: string;
  path: string;
  is_git_repo: boolean;
  default_branch: string | null;
  scan_count: number;
  latest_findings: number;
  latest_critical: number;
  last_scanned_at: string | null;
}

export interface DetectionRule {
  rule_id: string;
  name: string;
  description: string;
  severity: Severity;
  default_confidence: Confidence;
  category: string;
  remediation: string;
  doc_ref: string;
  enabled: boolean;
  has_strong_prefix: boolean;
  tags: string[];
}

export interface SafeSettings {
  env: string;
  log_level: string;
  host: string;
  port: number;
  workspace_root: string;
  max_file_size_bytes: number;
  entropy_threshold: number;
  min_entropy_length: number;
  max_workers: number;
  max_git_commits: number;
  default_report_format: "json" | "html" | "sarif";
  custom_exclusions: string[];
  disabled_rules: string[];
  pre_commit_enabled: boolean;
  ai_enabled: boolean;
  ai_provider: string;
  ai_base_url: string;
  ai_model: string;
  ai_timeout: number;
  ai_max_tokens: number;
  privacy_redact_lines: boolean;
  privacy_disclose_ai: boolean;
  ai_api_key_configured: boolean;
  api_token_configured: boolean;
}

export interface WorkspaceBrowseResponse {
  workspace_root: string;
  current_path: string;
  parent_path: string;
  directories: { name: string; path: string; is_git_repo: boolean }[];
}
