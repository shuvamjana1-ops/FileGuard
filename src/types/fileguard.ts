export type NavSection =
  | 'overview'
  | 'create-baseline'
  | 'run-scan'
  | 'scan-results'
  | 'scan-history'
  | 'baselines'
  | 'hash-inspector'
  | 'settings'
  | 'about';

export interface BaselineSummary {
  name: string;
  path: string;
  valid: boolean;
  created_at: string | null;
  root_directory: string | null;
  file_count: number;
  skipped_count: number;
  total_size_bytes: number;
  follow_symlinks: boolean;
  error: string | null;
}

export interface DemoDirectoryEntry {
  relative_path: string;
  kind: 'file' | 'symlink';
  size_bytes: number | null;
}

export interface ScanHistoryStats {
  total_scans: number;
  clean_scans: number;
  alert_scans: number;
  warning_scans: number;
  total_added: number;
  total_modified: number;
  total_deleted: number;
  total_unreadable: number;
  last_scanned_at: string | null;
}

export interface ScanHistoryItem {
  id: number;
  scanned_at: string;
  duration_ms: number;
  target_directory: string;
  baseline_path: string | null;
  baseline_name: string | null;
  baseline_created_at: string;
  follow_symlinks: boolean;
  status: ScanStatus;
  summary: ScanSummary;
}

export interface WorkspaceInfo {
  app: {
    name: string;
    subtitle: string;
    version: string;
    python_version: string;
    hash_algorithm: string;
    chunk_size_bytes: number;
    follow_symlinks_default: boolean;
  };
  paths: {
    data_dir: string;
    baselines_dir: string;
    reports_dir: string;
    database_path: string;
    demo_monitored_dir: string;
  };
  security_notice: string;
  demo_entries: DemoDirectoryEntry[];
  baselines: BaselineSummary[];
  history_stats: ScanHistoryStats;
  recent_scans: ScanHistoryItem[];
}

export interface ManifestFileRecord {
  sha256: string;
  size_bytes: number;
  modified_time: number;
  modified_at: string;
}

export interface SkippedFileRecord {
  relative_path: string;
  status: string;
  error: string;
}

export interface BaselineManifest {
  schema_version: number;
  created_at: string;
  hash_algorithm: string;
  root_directory: string;
  follow_symlinks: boolean;
  file_count: number;
  skipped_count: number;
  total_size_bytes: number;
  security_notice: string;
  files: Record<string, ManifestFileRecord>;
  skipped_files: SkippedFileRecord[];
}

export interface LoadedBaselinePayload {
  name: string;
  path: string;
  manifest: BaselineManifest;
}

export interface ManifestValidationResponse {
  valid: boolean;
  error: string | null;
  summary: {
    schema_version: number;
    hash_algorithm: string;
    created_at: string;
    root_directory: string;
    file_count: number;
    skipped_count: number;
    total_size_bytes: number;
  } | null;
}

export interface SingleHashResponse {
  path: string;
  relative_path: string;
  ok: boolean;
  status: string;
  sha256: string | null;
  size_bytes: number | null;
  modified_time: number | null;
  error: string | null;
}

export type ScanChangeType =
  | 'added'
  | 'modified'
  | 'deleted'
  | 'unreadable'
  | 'skipped_symlink';

export type ScanStatus = 'clean' | 'changes_detected' | 'completed_with_warnings';

export interface ScanFinding {
  relative_path: string;
  change_type: ScanChangeType;
  baseline_sha256: string | null;
  current_sha256: string | null;
  baseline_size_bytes: number | null;
  current_size_bytes: number | null;
  baseline_modified_at: string | null;
  current_modified_at: string | null;
  reason: string | null;
}

export interface ScanSummary {
  total_baseline_files: number;
  total_scanned_files: number;
  unchanged_count: number;
  added_count: number;
  modified_count: number;
  deleted_count: number;
  unreadable_count: number;
  skipped_symlink_count: number;
}

export interface ScanReport {
  scanned_at: string;
  duration_ms: number;
  target_directory: string;
  baseline_path: string | null;
  baseline_created_at: string;
  follow_symlinks: boolean;
  status: ScanStatus;
  advisory_note: string;
  summary: ScanSummary;
  added: ScanFinding[];
  modified: ScanFinding[];
  deleted: ScanFinding[];
  unreadable_or_skipped: ScanFinding[];
}

export interface RunScanPayload {
  scan_id?: number;
  baseline_name: string | null;
  report: ScanReport;
}

export interface ScanHistoryResponse {
  scans: ScanHistoryItem[];
  stats: ScanHistoryStats;
}

export interface ExportReportResponse {
  filename: string;
  mime_type: string;
  content: string;
  saved_path: string | null;
}
