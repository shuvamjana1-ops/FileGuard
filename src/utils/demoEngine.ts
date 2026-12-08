import type {
  BaselineManifest,
  BaselineSummary,
  DemoDirectoryEntry,
  ExportReportResponse,
  LoadedBaselinePayload,
  ManifestFileRecord,
  ManifestValidationResponse,
  RunScanPayload,
  ScanFinding,
  ScanHistoryItem,
  ScanHistoryStats,
  ScanReport,
  ScanStatus,
  SingleHashResponse,
  WorkspaceInfo,
} from '../types/fileguard.ts';

interface DemoFileNode {
  kind: 'file' | 'symlink';
  content?: string;
  modifiedAt: string;
  modifiedTime: number;
  target?: string;
}

interface StoredScanRecord {
  item: ScanHistoryItem;
  report: ScanReport;
}

interface DemoState {
  files: Record<string, DemoFileNode>;
  baselines: Record<string, BaselineManifest>;
  scans: StoredScanRecord[];
  nextScanId: number;
}

const DEMO_STORAGE_KEY = 'fileguard_browser_demo_v1';
const DEMO_ROOT_DIR = '/demo_workspace';
const DEMO_DATA_DIR = '/browser_storage/fileguard';
const SHA256_HEX_RE = /^[a-f0-9]{64}$/;

let demoModeActive = false;
let memoryState: DemoState | null = null;

export function isDemoModeActive(): boolean {
  return demoModeActive;
}

export function activateDemoMode(): void {
  demoModeActive = true;
}

export function resetDemoModeForTests(): void {
  demoModeActive = false;
  memoryState = null;
}

function bytesToHex(buffer: ArrayBuffer): string {
  const bytes = new Uint8Array(buffer);
  let hex = '';
  for (let i = 0; i < bytes.length; i += 1) {
    hex += bytes[i].toString(16).padStart(2, '0');
  }
  return hex;
}

async function sha256Hex(text: string): Promise<string> {
  const encoded = new TextEncoder().encode(text);
  const digest = await globalThis.crypto.subtle.digest('SHA-256', encoded);
  return bytesToHex(digest);
}

function utf8ByteLength(text: string): number {
  return new TextEncoder().encode(text).length;
}

function normalizeRelativePath(raw: string): string | null {
  const normalized = raw.replace(/\\/g, '/').replace(/^\/+/, '').trim();
  if (!normalized || raw.startsWith('/') || /^[a-zA-Z]:/.test(raw)) {
    return null;
  }
  const parts = normalized.split('/').filter((segment) => segment !== '' && segment !== '.');
  if (parts.length === 0 || parts.some((segment) => segment === '..')) {
    return null;
  }
  return parts.join('/');
}

function sanitizeBaselineName(raw: string): string | null {
  const cleaned = raw.trim().replace(/[^a-zA-Z0-9._-]+/g, '_').replace(/^[._-]+|[._-]+$/g, '');
  if (!cleaned || cleaned.length > 100) {
    return null;
  }
  return cleaned;
}

async function createInitialState(): Promise<DemoState> {
  const initialConfig = 'port=8443\ntls_min_version=1.3\naudit_mode=read_only\nlog_retention_days=90\n';
  const modifiedConfig = 'port=8443\ntls_min_version=1.2\naudit_mode=read_only\nlog_retention_days=90\n';
  const deployScript = '#!/usr/bin/env bash\nset -euo pipefail\necho "Deploying verified release artifact"\n';
  const readmeText = 'Authorized service configuration directory monitored by FileGuard.\n';
  const manifestJson = '{\n  "service": "edge-gateway",\n  "version": "2.4.1",\n  "integrity": "sha256"\n}\n';
  const hotfixNote = '# Added after initial baseline approval\necho "Temporary diagnostic probe"\n';

  const baselineTime = '2026-12-06T09:15:00.000Z';
  const baselineEpoch = Math.floor(new Date(baselineTime).getTime() / 1000);
  const updateTime = '2026-12-07T14:22:00.000Z';
  const updateEpoch = Math.floor(new Date(updateTime).getTime() / 1000);

  const baselineFiles: Record<string, ManifestFileRecord> = {
    'app/manifest.json': {
      sha256: await sha256Hex(manifestJson),
      size_bytes: utf8ByteLength(manifestJson),
      modified_time: baselineEpoch,
      modified_at: baselineTime,
    },
    'config/service.conf': {
      sha256: await sha256Hex(initialConfig),
      size_bytes: utf8ByteLength(initialConfig),
      modified_time: baselineEpoch,
      modified_at: baselineTime,
    },
    'README.txt': {
      sha256: await sha256Hex(readmeText),
      size_bytes: utf8ByteLength(readmeText),
      modified_time: baselineEpoch,
      modified_at: baselineTime,
    },
    'scripts/deploy.sh': {
      sha256: await sha256Hex(deployScript),
      size_bytes: utf8ByteLength(deployScript),
      modified_time: baselineEpoch,
      modified_at: baselineTime,
    },
  };

  const defaultBaseline: BaselineManifest = {
    schema_version: 1,
    created_at: baselineTime,
    hash_algorithm: 'sha256',
    root_directory: DEMO_ROOT_DIR,
    follow_symlinks: false,
    file_count: Object.keys(baselineFiles).length,
    skipped_count: 1,
    total_size_bytes: Object.values(baselineFiles).reduce((acc, rec) => acc + rec.size_bytes, 0),
    security_notice:
      'Browser Demo Mode: SHA-256 manifests are stored in local browser storage outside the virtual workspace.',
    files: baselineFiles,
    skipped_files: [
      {
        relative_path: 'config/current.link',
        status: 'skipped_symlink',
        error: 'Symbolic links are skipped by default (FOLLOW_SYMLINKS_DEFAULT = False).',
      },
    ],
  };

  const liveFiles: Record<string, DemoFileNode> = {
    'app/manifest.json': {
      kind: 'file',
      content: manifestJson,
      modifiedAt: baselineTime,
      modifiedTime: baselineEpoch,
    },
    'config/service.conf': {
      kind: 'file',
      content: modifiedConfig,
      modifiedAt: updateTime,
      modifiedTime: updateEpoch,
    },
    'config/current.link': {
      kind: 'symlink',
      target: 'config/service.conf',
      modifiedAt: baselineTime,
      modifiedTime: baselineEpoch,
    },
    'README.txt': {
      kind: 'file',
      content: readmeText,
      modifiedAt: baselineTime,
      modifiedTime: baselineEpoch,
    },
    'scripts/deploy.sh': {
      kind: 'file',
      content: deployScript,
      modifiedAt: baselineTime,
      modifiedTime: baselineEpoch,
    },
    'scripts/hotfix.sh': {
      kind: 'file',
      content: hotfixNote,
      modifiedAt: updateTime,
      modifiedTime: updateEpoch,
    },
  };

  const cleanReport: ScanReport = {
    scanned_at: '2026-12-06T09:30:00.000Z',
    duration_ms: 14,
    target_directory: DEMO_ROOT_DIR,
    baseline_path: `${DEMO_DATA_DIR}/baselines/demo-baseline.json`,
    baseline_created_at: baselineTime,
    follow_symlinks: false,
    status: 'clean',
    advisory_note: 'All 4 baseline files matched expected SHA-256 digests; 1 symlink was safely skipped.',
    summary: {
      total_baseline_files: 4,
      total_scanned_files: 4,
      unchanged_count: 4,
      added_count: 0,
      modified_count: 0,
      deleted_count: 0,
      unreadable_count: 0,
      skipped_symlink_count: 1,
    },
    added: [],
    modified: [],
    deleted: [],
    unreadable_or_skipped: [
      {
        relative_path: 'config/current.link',
        change_type: 'skipped_symlink',
        baseline_sha256: null,
        current_sha256: null,
        baseline_size_bytes: null,
        current_size_bytes: null,
        baseline_modified_at: null,
        current_modified_at: null,
        reason: 'Symbolic links are skipped by default.',
      },
    ],
  };

  const driftReport = await computeScanReport(liveFiles, 'demo-baseline', defaultBaseline, false, '2026-12-07T14:25:00.000Z');

  const scan1: StoredScanRecord = {
    item: {
      id: 1,
      scanned_at: cleanReport.scanned_at,
      duration_ms: cleanReport.duration_ms,
      target_directory: DEMO_ROOT_DIR,
      baseline_path: cleanReport.baseline_path,
      baseline_name: 'demo-baseline',
      baseline_created_at: baselineTime,
      follow_symlinks: false,
      status: cleanReport.status,
      summary: cleanReport.summary,
    },
    report: cleanReport,
  };

  const scan2: StoredScanRecord = {
    item: {
      id: 2,
      scanned_at: driftReport.scanned_at,
      duration_ms: driftReport.duration_ms,
      target_directory: DEMO_ROOT_DIR,
      baseline_path: driftReport.baseline_path,
      baseline_name: 'demo-baseline',
      baseline_created_at: baselineTime,
      follow_symlinks: false,
      status: driftReport.status,
      summary: driftReport.summary,
    },
    report: driftReport,
  };

  return {
    files: liveFiles,
    baselines: { 'demo-baseline': defaultBaseline },
    scans: [scan2, scan1],
    nextScanId: 3,
  };
}

function saveState(state: DemoState): void {
  memoryState = state;
  try {
    if (typeof window !== 'undefined' && window.localStorage) {
      window.localStorage.setItem(DEMO_STORAGE_KEY, JSON.stringify(state));
    }
  } catch {
    // Ignore storage quota or private-browsing errors.
  }
}

async function getState(): Promise<DemoState> {
  if (memoryState) {
    return memoryState;
  }
  try {
    if (typeof window !== 'undefined' && window.localStorage) {
      const saved = window.localStorage.getItem(DEMO_STORAGE_KEY);
      if (saved) {
        const parsed = JSON.parse(saved) as DemoState;
        if (parsed && typeof parsed === 'object' && parsed.files && parsed.baselines && Array.isArray(parsed.scans)) {
          memoryState = parsed;
          return parsed;
        }
      }
    }
  } catch {
    // Fall back to fresh seeded state.
  }
  const initial = await createInitialState();
  saveState(initial);
  return initial;
}

export async function resetDemoWorkspace(): Promise<void> {
  const initial = await createInitialState();
  saveState(initial);
}

async function computeScanReport(
  files: Record<string, DemoFileNode>,
  baselineName: string,
  manifest: BaselineManifest,
  followSymlinks: boolean,
  scannedAtIso?: string,
): Promise<ScanReport> {
  const started = Date.now();
  const added: ScanFinding[] = [];
  const modified: ScanFinding[] = [];
  const deleted: ScanFinding[] = [];
  const unreadableOrSkipped: ScanFinding[] = [];

  let unchangedCount = 0;
  let totalScannedFiles = 0;
  let skippedSymlinkCount = 0;
  const seenPaths = new Set<string>();

  const sortedPaths = Object.keys(files).sort((a, b) => a.localeCompare(b));
  for (const relPath of sortedPaths) {
    const node = files[relPath];
    if (node.kind === 'symlink' && !followSymlinks) {
      skippedSymlinkCount += 1;
      unreadableOrSkipped.push({
        relative_path: relPath,
        change_type: 'skipped_symlink',
        baseline_sha256: manifest.files[relPath]?.sha256 ?? null,
        current_sha256: null,
        baseline_size_bytes: manifest.files[relPath]?.size_bytes ?? null,
        current_size_bytes: null,
        baseline_modified_at: manifest.files[relPath]?.modified_at ?? null,
        current_modified_at: null,
        reason: 'Symbolic links are skipped by default.',
      });
      continue;
    }

    const resolvedNode =
      node.kind === 'symlink' && node.target && files[node.target] ? files[node.target] : node;
    const content = resolvedNode.content ?? '';
    const currentHash = await sha256Hex(content);
    const currentSize = utf8ByteLength(content);
    totalScannedFiles += 1;
    seenPaths.add(relPath);

    const expected = manifest.files[relPath];
    if (!expected) {
      added.push({
        relative_path: relPath,
        change_type: 'added',
        baseline_sha256: null,
        current_sha256: currentHash,
        baseline_size_bytes: null,
        current_size_bytes: currentSize,
        baseline_modified_at: null,
        current_modified_at: resolvedNode.modifiedAt,
        reason: null,
      });
    } else if (expected.sha256 !== currentHash) {
      modified.push({
        relative_path: relPath,
        change_type: 'modified',
        baseline_sha256: expected.sha256,
        current_sha256: currentHash,
        baseline_size_bytes: expected.size_bytes,
        current_size_bytes: currentSize,
        baseline_modified_at: expected.modified_at,
        current_modified_at: resolvedNode.modifiedAt,
        reason: null,
      });
    } else {
      unchangedCount += 1;
    }
  }

  for (const [relPath, expected] of Object.entries(manifest.files).sort((a, b) => a[0].localeCompare(b[0]))) {
    if (!seenPaths.has(relPath)) {
      deleted.push({
        relative_path: relPath,
        change_type: 'deleted',
        baseline_sha256: expected.sha256,
        current_sha256: null,
        baseline_size_bytes: expected.size_bytes,
        current_size_bytes: null,
        baseline_modified_at: expected.modified_at,
        current_modified_at: null,
        reason: null,
      });
    }
  }

  let status: ScanStatus = 'clean';
  if (added.length > 0 || modified.length > 0 || deleted.length > 0) {
    status = 'changes_detected';
  } else if (skippedSymlinkCount > 0) {
    status = 'completed_with_warnings';
  }

  const durationMs = Math.max(4, Date.now() - started);
  const scannedAt = scannedAtIso ?? new Date().toISOString();

  return {
    scanned_at: scannedAt,
    duration_ms: durationMs,
    target_directory: DEMO_ROOT_DIR,
    baseline_path: `${DEMO_DATA_DIR}/baselines/${baselineName}.json`,
    baseline_created_at: manifest.created_at,
    follow_symlinks: followSymlinks,
    status,
    advisory_note:
      status === 'clean'
        ? `All ${unchangedCount} baseline files matched expected SHA-256 digests.`
        : `Detected ${modified.length} modified, ${added.length} added, and ${deleted.length} deleted entries in ${DEMO_ROOT_DIR}.`,
    summary: {
      total_baseline_files: Object.keys(manifest.files).length,
      total_scanned_files: totalScannedFiles,
      unchanged_count: unchangedCount,
      added_count: added.length,
      modified_count: modified.length,
      deleted_count: deleted.length,
      unreadable_count: 0,
      skipped_symlink_count: skippedSymlinkCount,
    },
    added,
    modified,
    deleted,
    unreadable_or_skipped: unreadableOrSkipped,
  };
}

function buildHistoryStats(scans: StoredScanRecord[]): ScanHistoryStats {
  return scans.reduce<ScanHistoryStats>(
    (acc, { item }) => {
      acc.total_scans += 1;
      if (item.status === 'clean') acc.clean_scans += 1;
      if (item.status === 'changes_detected') acc.alert_scans += 1;
      if (item.status === 'completed_with_warnings') acc.warning_scans += 1;
      acc.total_added += item.summary.added_count;
      acc.total_modified += item.summary.modified_count;
      acc.total_deleted += item.summary.deleted_count;
      acc.total_unreadable += item.summary.unreadable_count;
      if (!acc.last_scanned_at || item.scanned_at > acc.last_scanned_at) {
        acc.last_scanned_at = item.scanned_at;
      }
      return acc;
    },
    {
      total_scans: 0,
      clean_scans: 0,
      alert_scans: 0,
      warning_scans: 0,
      total_added: 0,
      total_modified: 0,
      total_deleted: 0,
      total_unreadable: 0,
      last_scanned_at: null,
    },
  );
}

function buildBaselineSummaries(baselines: Record<string, BaselineManifest>): BaselineSummary[] {
  return Object.entries(baselines)
    .sort((a, b) => b[1].created_at.localeCompare(a[1].created_at))
    .map(([name, manifest]) => ({
      name,
      path: `${DEMO_DATA_DIR}/baselines/${name}.json`,
      valid: true,
      created_at: manifest.created_at,
      root_directory: manifest.root_directory,
      file_count: manifest.file_count,
      skipped_count: manifest.skipped_count,
      total_size_bytes: manifest.total_size_bytes,
      follow_symlinks: manifest.follow_symlinks,
      error: null,
    }));
}

function buildDemoEntries(files: Record<string, DemoFileNode>): DemoDirectoryEntry[] {
  return Object.entries(files)
    .sort((a, b) => a[0].localeCompare(b[0]))
    .map(([relative_path, node]) => ({
      relative_path,
      kind: node.kind,
      size_bytes: node.kind === 'file' ? utf8ByteLength(node.content ?? '') : null,
    }));
}

function sanitizeCsvCell(value: unknown): string {
  const str = value === null || value === undefined ? '' : String(value);
  const safe = /^[=+\-@\t\r]/.test(str) ? `'${str}` : str;
  return `"${safe.replace(/"/g, '""')}"`;
}

function reportToCsv(report: ScanReport): string {
  const header = [
    'relative_path',
    'change_type',
    'baseline_sha256',
    'current_sha256',
    'baseline_size_bytes',
    'current_size_bytes',
    'reason',
  ].join(',');
  const findings = [
    ...report.modified,
    ...report.added,
    ...report.deleted,
    ...report.unreadable_or_skipped,
  ];
  const rows = findings.map((f) =>
    [
      f.relative_path,
      f.change_type,
      f.baseline_sha256 ?? '',
      f.current_sha256 ?? '',
      f.baseline_size_bytes ?? '',
      f.current_size_bytes ?? '',
      f.reason ?? '',
    ]
      .map(sanitizeCsvCell)
      .join(','),
  );
  return [header, ...rows].join('\n');
}

function validateManifestJson(rawJson: string): ManifestValidationResponse {
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawJson);
  } catch (err) {
    return {
      valid: false,
      error: err instanceof Error ? `Invalid JSON syntax: ${err.message}` : 'Invalid JSON syntax.',
      summary: null,
    };
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return { valid: false, error: 'Baseline manifest must be a JSON object.', summary: null };
  }

  const obj = parsed as Record<string, unknown>;
  if (obj.schema_version !== 1) {
    return { valid: false, error: 'Unsupported or missing schema_version (expected 1).', summary: null };
  }
  if (obj.hash_algorithm !== 'sha256') {
    return { valid: false, error: 'Unsupported hash_algorithm (expected "sha256").', summary: null };
  }
  if (typeof obj.root_directory !== 'string' || !obj.root_directory.trim()) {
    return { valid: false, error: 'Missing root_directory string.', summary: null };
  }
  if (typeof obj.created_at !== 'string' || !obj.created_at.trim()) {
    return { valid: false, error: 'Missing created_at timestamp.', summary: null };
  }
  if (!obj.files || typeof obj.files !== 'object' || Array.isArray(obj.files)) {
    return { valid: false, error: 'Missing files map in manifest.', summary: null };
  }

  const filesObj = obj.files as Record<string, unknown>;
  let totalBytes = 0;
  for (const [relPath, entry] of Object.entries(filesObj)) {
    if (!normalizeRelativePath(relPath) || normalizeRelativePath(relPath) !== relPath) {
      return { valid: false, error: `Unsafe or invalid relative path: ${relPath}`, summary: null };
    }
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
      return { valid: false, error: `Invalid file record for ${relPath}.`, summary: null };
    }
    const rec = entry as Record<string, unknown>;
    if (typeof rec.sha256 !== 'string' || !SHA256_HEX_RE.test(rec.sha256)) {
      return { valid: false, error: `Invalid SHA-256 digest for ${relPath}.`, summary: null };
    }
    if (typeof rec.size_bytes !== 'number' || !Number.isInteger(rec.size_bytes) || rec.size_bytes < 0) {
      return { valid: false, error: `Invalid size_bytes for ${relPath}.`, summary: null };
    }
    totalBytes += rec.size_bytes;
  }

  const skippedCount = Array.isArray(obj.skipped_files) ? obj.skipped_files.length : 0;
  return {
    valid: true,
    error: null,
    summary: {
      schema_version: 1,
      hash_algorithm: 'sha256',
      created_at: obj.created_at,
      root_directory: obj.root_directory,
      file_count: Object.keys(filesObj).length,
      skipped_count: skippedCount,
      total_size_bytes: totalBytes,
    },
  };
}

function parseBody(init?: RequestInit): Record<string, unknown> {
  if (!init?.body || typeof init.body !== 'string') {
    return {};
  }
  return JSON.parse(init.body) as Record<string, unknown>;
}

export async function handleDemoApiRequest<T>(url: string, init?: RequestInit): Promise<T> {
  const parsedUrl = new URL(url, 'https://demo.fileguard.local');
  const pathname = parsedUrl.pathname;
  const method = (init?.method ?? 'GET').toUpperCase();
  const state = await getState();

  if (method === 'GET' && pathname === '/api/workspace') {
    const payload: WorkspaceInfo & { demo_mode: boolean; demo_entries_truncated: boolean } = {
      app: {
        name: 'FileGuard',
        subtitle: 'Read-Only SHA-256 File Integrity Monitor (Browser Demo)',
        version: '0.1.0',
        python_version: 'Web Crypto API (Browser Demo)',
        hash_algorithm: 'sha256',
        chunk_size_bytes: 65536,
        follow_symlinks_default: false,
      },
      paths: {
        data_dir: DEMO_DATA_DIR,
        baselines_dir: `${DEMO_DATA_DIR}/baselines`,
        reports_dir: `${DEMO_DATA_DIR}/reports`,
        database_path: `${DEMO_DATA_DIR}/fileguard.db`,
        demo_monitored_dir: DEMO_ROOT_DIR,
      },
      security_notice:
        'Running in Browser Demo Mode with Web Crypto SHA-256 over a sandboxed virtual directory (/demo_workspace).',
      demo_entries: buildDemoEntries(state.files),
      demo_entries_truncated: false,
      baselines: buildBaselineSummaries(state.baselines),
      history_stats: buildHistoryStats(state.scans),
      recent_scans: state.scans.slice(0, 10).map((s) => s.item),
      demo_mode: true,
    };
    return payload as unknown as T;
  }

  if (method === 'POST' && pathname === '/api/baselines/create') {
    const body = parseBody(init);
    const directory = typeof body.directory === 'string' ? body.directory.trim() : '';
    const rawName = typeof body.baselineName === 'string' ? body.baselineName : '';
    const overwrite = Boolean(body.overwrite);
    const followSymlinks = Boolean(body.followSymlinks);

    if (directory !== DEMO_ROOT_DIR) {
      throw new Error(
        `Browser Demo Mode can only snapshot ${DEMO_ROOT_DIR}. Run locally with npm run dev for disk paths.`,
      );
    }

    const name = sanitizeBaselineName(rawName);
    if (!name) {
      throw new Error('A valid baseline name is required.');
    }
    if (state.baselines[name] && !overwrite) {
      throw new Error(`Baseline "${name}" already exists. Enable overwrite to replace it.`);
    }

    const createdAt = new Date().toISOString();
    const filesMap: Record<string, ManifestFileRecord> = {};
    const skippedFiles: BaselineManifest['skipped_files'] = [];
    let totalSize = 0;

    for (const [relPath, node] of Object.entries(state.files).sort((a, b) => a[0].localeCompare(b[0]))) {
      if (node.kind === 'symlink' && !followSymlinks) {
        skippedFiles.push({
          relative_path: relPath,
          status: 'skipped_symlink',
          error: 'Symbolic links are skipped by default.',
        });
        continue;
      }
      const targetNode = node.kind === 'symlink' && node.target && state.files[node.target] ? state.files[node.target] : node;
      const content = targetNode.content ?? '';
      const sizeBytes = utf8ByteLength(content);
      totalSize += sizeBytes;
      filesMap[relPath] = {
        sha256: await sha256Hex(content),
        size_bytes: sizeBytes,
        modified_time: targetNode.modifiedTime,
        modified_at: targetNode.modifiedAt,
      };
    }

    const manifest: BaselineManifest = {
      schema_version: 1,
      created_at: createdAt,
      hash_algorithm: 'sha256',
      root_directory: DEMO_ROOT_DIR,
      follow_symlinks: followSymlinks,
      file_count: Object.keys(filesMap).length,
      skipped_count: skippedFiles.length,
      total_size_bytes: totalSize,
      security_notice:
        'Browser Demo Mode: manifest generated via Web Crypto SHA-256 and stored in browser localStorage.',
      files: filesMap,
      skipped_files: skippedFiles,
    };

    state.baselines[name] = manifest;
    saveState(state);

    const loaded: LoadedBaselinePayload = {
      name,
      path: `${DEMO_DATA_DIR}/baselines/${name}.json`,
      manifest,
    };
    return loaded as unknown as T;
  }

  if (method === 'GET' && pathname.startsWith('/api/baselines/')) {
    const rawName = decodeURIComponent(pathname.slice('/api/baselines/'.length));
    const manifest = state.baselines[rawName];
    if (!manifest) {
      throw new Error(`Baseline "${rawName}" not found.`);
    }
    const loaded: LoadedBaselinePayload = {
      name: rawName,
      path: `${DEMO_DATA_DIR}/baselines/${rawName}.json`,
      manifest,
    };
    return loaded as unknown as T;
  }

  if (method === 'POST' && pathname === '/api/baselines/validate') {
    const body = parseBody(init);
    const rawJson = typeof body.rawJson === 'string' ? body.rawJson : '';
    if (!rawJson.trim()) {
      throw new Error('Paste a JSON baseline manifest to validate.');
    }
    return validateManifestJson(rawJson) as unknown as T;
  }

  if (method === 'POST' && pathname === '/api/hash') {
    const body = parseBody(init);
    const rootDir = typeof body.rootDirectory === 'string' ? body.rootDirectory.trim() : '';
    const relInput = typeof body.relativePath === 'string' ? body.relativePath.trim() : '';
    const followSymlinks = Boolean(body.followSymlinks);

    if (rootDir !== DEMO_ROOT_DIR) {
      throw new Error(`Browser Demo Mode only inspects files inside ${DEMO_ROOT_DIR}.`);
    }

    const normalized = normalizeRelativePath(relInput);
    if (!normalized) {
      const blocked: SingleHashResponse = {
        path: `${DEMO_ROOT_DIR}/${relInput}`,
        relative_path: relInput,
        ok: false,
        status: 'outside_root',
        sha256: null,
        size_bytes: null,
        modified_time: null,
        error: 'Path escapes the authorized root directory.',
      };
      return blocked as unknown as T;
    }

    const node = state.files[normalized];
    if (!node) {
      const missing: SingleHashResponse = {
        path: `${DEMO_ROOT_DIR}/${normalized}`,
        relative_path: normalized,
        ok: false,
        status: 'not_found',
        sha256: null,
        size_bytes: null,
        modified_time: null,
        error: `File "${normalized}" was not found in ${DEMO_ROOT_DIR}.`,
      };
      return missing as unknown as T;
    }

    if (node.kind === 'symlink' && !followSymlinks) {
      const skipped: SingleHashResponse = {
        path: `${DEMO_ROOT_DIR}/${normalized}`,
        relative_path: normalized,
        ok: false,
        status: 'skipped_symlink',
        sha256: null,
        size_bytes: null,
        modified_time: null,
        error: 'Symbolic link skipped because followSymlinks is disabled.',
      };
      return skipped as unknown as T;
    }

    const targetNode = node.kind === 'symlink' && node.target && state.files[node.target] ? state.files[node.target] : node;
    const content = targetNode.content ?? '';
    const hashed: SingleHashResponse = {
      path: `${DEMO_ROOT_DIR}/${normalized}`,
      relative_path: normalized,
      ok: true,
      status: 'ok',
      sha256: await sha256Hex(content),
      size_bytes: utf8ByteLength(content),
      modified_time: targetNode.modifiedTime,
      error: null,
    };
    return hashed as unknown as T;
  }

  if (method === 'POST' && pathname === '/api/scan') {
    const body = parseBody(init);
    const directory = typeof body.directory === 'string' ? body.directory.trim() : '';
    const baselineName = typeof body.baselineName === 'string' ? body.baselineName.trim() : '';
    if (directory !== DEMO_ROOT_DIR) {
      throw new Error(`Browser Demo Mode only scans ${DEMO_ROOT_DIR}.`);
    }
    const manifest = state.baselines[baselineName];
    if (!manifest) {
      throw new Error(`Baseline "${baselineName}" not found.`);
    }

    const followSymlinks =
      body.followSymlinks === undefined || body.followSymlinks === null
        ? manifest.follow_symlinks
        : Boolean(body.followSymlinks);

    const report = await computeScanReport(state.files, baselineName, manifest, followSymlinks);
    const scanId = state.nextScanId;
    state.nextScanId += 1;

    const item: ScanHistoryItem = {
      id: scanId,
      scanned_at: report.scanned_at,
      duration_ms: report.duration_ms,
      target_directory: report.target_directory,
      baseline_path: report.baseline_path,
      baseline_name: baselineName,
      baseline_created_at: report.baseline_created_at,
      follow_symlinks: followSymlinks,
      status: report.status,
      summary: report.summary,
    };

    state.scans.unshift({ item, report });
    saveState(state);

    const payload: RunScanPayload = {
      scan_id: scanId,
      baseline_name: baselineName,
      report,
    };
    return payload as unknown as T;
  }

  if (method === 'GET' && pathname === '/api/history') {
    const statusParam = parsedUrl.searchParams.get('status');
    const searchParam = (parsedUrl.searchParams.get('search') ?? '').trim().toLowerCase();
    const limitParam = Number(parsedUrl.searchParams.get('limit') ?? '100');
    const limit = Number.isFinite(limitParam) ? Math.max(1, Math.min(Math.trunc(limitParam), 500)) : 100;

    const filtered = state.scans.filter(({ item }) => {
      if (statusParam && statusParam !== 'all' && item.status !== statusParam) {
        return false;
      }
      if (searchParam) {
        const hay = `${item.target_directory} ${item.baseline_name ?? ''} ${item.baseline_path ?? ''}`.toLowerCase();
        if (!hay.includes(searchParam)) {
          return false;
        }
      }
      return true;
    });

    const sliced = filtered.slice(0, limit).map((entry) => entry.item);
    return {
      scans: sliced,
      stats: buildHistoryStats(state.scans),
      total_matching: filtered.length,
      has_more: filtered.length > limit,
    } as unknown as T;
  }

  if (method === 'GET' && pathname.startsWith('/api/history/')) {
    const scanId = Number(pathname.slice('/api/history/'.length));
    const found = state.scans.find((entry) => entry.item.id === scanId);
    if (!found) {
      throw new Error(`Scan record #${scanId} not found.`);
    }
    return {
      id: found.item.id,
      baseline_name: found.item.baseline_name,
      report: found.report,
    } as unknown as T;
  }

  if (method === 'DELETE' && pathname.startsWith('/api/history/')) {
    const scanId = Number(pathname.slice('/api/history/'.length));
    const idx = state.scans.findIndex((entry) => entry.item.id === scanId);
    if (idx === -1) {
      throw new Error(`Scan record #${scanId} not found.`);
    }
    state.scans.splice(idx, 1);
    saveState(state);
    return { ok: true, deleted_id: scanId } as unknown as T;
  }

  if (method === 'POST' && pathname === '/api/history/clear') {
    const removed = state.scans.length;
    state.scans = [];
    saveState(state);
    return { removed_count: removed } as unknown as T;
  }

  if (method === 'POST' && pathname === '/api/reports/export') {
    const body = parseBody(init);
    const format = typeof body.format === 'string' ? body.format.trim().toLowerCase() : 'json';
    let report = body.report as ScanReport | undefined;

    if (!report && typeof body.scanId === 'number') {
      const found = state.scans.find((entry) => entry.item.id === body.scanId);
      report = found?.report;
    }
    if (!report) {
      throw new Error('Scan report data was not found for export.');
    }

    const stamp = report.scanned_at.replace(/[:.]/g, '-').slice(0, 19);
    const isCsv = format === 'csv';
    const response: ExportReportResponse = {
      filename: `fileguard-report-${stamp}.${isCsv ? 'csv' : 'json'}`,
      mime_type: isCsv ? 'text/csv;charset=utf-8' : 'application/json;charset=utf-8',
      content: isCsv ? reportToCsv(report) : JSON.stringify(report, null, 2),
      saved_path: null,
    };
    return response as unknown as T;
  }

  throw new Error(`Unsupported demo API route: ${method} ${pathname}`);
}
