import type { ManifestFileRecord } from '../types/fileguard';
import {
  activateDemoMode,
  handleDemoApiRequest,
  isDemoModeActive,
  resetDemoWorkspace,
} from './demoEngine.ts';

export { isDemoModeActive, resetDemoWorkspace };

export interface ManifestFileRow {
  relativePath: string;
  sha256: string;
  sizeBytes: number;
  modifiedAt: string;
}

export function formatBytes(bytes: number | null | undefined): string {
  if (bytes === null || bytes === undefined || !Number.isFinite(bytes) || bytes < 0) {
    return '—';
  }
  if (bytes === 0) {
    return '0 B';
  }
  const units = ['B', 'KiB', 'MiB', 'GiB'];
  let value = bytes;
  let unitIndex = 0;
  while (value >= 1024 && unitIndex < units.length - 1) {
    value /= 1024;
    unitIndex += 1;
  }
  return unitIndex === 0 ? `${value} B` : `${value.toFixed(1)} ${units[unitIndex]}`;
}

export function formatUtcTimestamp(iso: string | null | undefined): string {
  if (!iso) {
    return '—';
  }
  const parsed = new Date(iso);
  if (Number.isNaN(parsed.getTime())) {
    return iso;
  }
  return `${parsed.toISOString().replace('T', ' ').slice(0, 19)} UTC`;
}

export function truncateHash(hash: string | null | undefined, head = 12, tail = 8): string {
  if (!hash) {
    return '—';
  }
  if (hash.length <= head + tail + 3) {
    return hash;
  }
  return `${hash.slice(0, head)}...${hash.slice(-tail)}`;
}

export function toManifestRows(
  files: Record<string, ManifestFileRecord>,
  query: string
): ManifestFileRow[] {
  const normalizedQuery = query.trim().toLowerCase();
  return Object.entries(files)
    .map(([relativePath, record]) => ({
      relativePath,
      sha256: record.sha256,
      sizeBytes: record.size_bytes,
      modifiedAt: record.modified_at,
    }))
    .filter((row) => {
      if (!normalizedQuery) {
        return true;
      }
      return (
        row.relativePath.toLowerCase().includes(normalizedQuery) ||
        row.sha256.toLowerCase().includes(normalizedQuery)
      );
    })
    .sort((a, b) => a.relativePath.localeCompare(b.relativePath));
}

const HASH_STATUS_LABELS: Record<string, string> = {
  ok: 'Verified (SHA-256 computed)',
  skipped_symlink: 'Skipped (symbolic link)',
  permission_denied: 'Permission denied',
  not_found: 'File not found',
  not_a_file: 'Not a regular file',
  outside_root: 'Blocked (outside authorized root)',
  read_error: 'Read error',
};

export function formatHashStatus(status: string | null | undefined): string {
  if (!status) {
    return 'Unknown status';
  }
  return HASH_STATUS_LABELS[status] ?? status.replace(/_/g, ' ');
}

export async function parseJsonResponse<T = Record<string, unknown>>(
  response: Response
): Promise<T | null> {
  const rawText = await response.text();
  if (!rawText.trim()) {
    return null;
  }
  try {
    return JSON.parse(rawText) as T;
  } catch {
    return null;
  }
}

export async function requestJson<T = Record<string, unknown>>(
  url: string,
  init?: RequestInit,
  fallbackError = 'Request failed'
): Promise<T> {
  if (isDemoModeActive() && url.startsWith('/api/')) {
    return handleDemoApiRequest<T>(url, init);
  }

  const response = await fetch(url, init);
  const contentType = (response.headers.get('content-type') ?? '').toLowerCase();
  const isStaticSpaFallback =
    url.startsWith('/api/') &&
    ((response.ok && contentType.includes('text/html')) ||
      (url === '/api/workspace' &&
        (response.status === 404 || response.status === 405) &&
        !contentType.includes('application/json')));

  if (isStaticSpaFallback) {
    activateDemoMode();
    return handleDemoApiRequest<T>(url, init);
  }

  const payload = await parseJsonResponse<T & { error?: string }>(response);
  if (!response.ok || payload === null) {
    throw new Error(payload?.error || `${fallbackError} (HTTP ${response.status})`);
  }
  return payload as T;
}

export function triggerBrowserDownload(filename: string, mimeType: string, content: string): void {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
}
