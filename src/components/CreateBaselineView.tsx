import { useState, type FormEvent } from 'react';
import { AlertTriangle, CheckCircle2, Search } from 'lucide-react';
import type { LoadedBaselinePayload, WorkspaceInfo } from '../types/fileguard';
import {
  formatBytes,
  formatUtcTimestamp,
  parseJsonResponse,
  toManifestRows,
} from '../utils/format';
import { HashCell } from './HashCell';

interface CreateBaselineViewProps {
  workspace: WorkspaceInfo;
  onBaselineCreated: (created: LoadedBaselinePayload) => void;
}

export function CreateBaselineView({
  workspace,
  onBaselineCreated,
}: CreateBaselineViewProps) {
  const hasExistingBaselines = workspace.baselines.length > 0;
  const [directory, setDirectory] = useState(
    hasExistingBaselines ? '' : workspace.paths.demo_monitored_dir
  );
  const [baselineName, setBaselineName] = useState(
    hasExistingBaselines ? '' : 'demo-baseline'
  );
  const [followSymlinks, setFollowSymlinks] = useState(false);
  const [overwrite, setOverwrite] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [errorCode, setErrorCode] = useState<string | null>(null);
  const [createdResult, setCreatedResult] = useState<LoadedBaselinePayload | null>(null);
  const [searchQuery, setSearchQuery] = useState('');

  const handleUseDemoFolder = () => {
    setDirectory(workspace.paths.demo_monitored_dir);
    if (!baselineName.trim()) {
      setBaselineName('demo-baseline');
    }
  };

  const handleSubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setSubmitting(true);
    setErrorMessage(null);
    setErrorCode(null);
    setCreatedResult(null);

    try {
      const response = await fetch('/api/baselines/create', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          directory,
          baselineName,
          overwrite,
          followSymlinks,
        }),
      });
      const payload = await parseJsonResponse<
        LoadedBaselinePayload & { error?: string; code?: string }
      >(response);

      if (!response.ok || !payload) {
        setErrorMessage(
          payload?.error || `Failed to create baseline (HTTP ${response.status})`
        );
        setErrorCode(payload?.code || null);
        return;
      }

      setCreatedResult(payload);
      onBaselineCreated(payload);
    } catch (err) {
      setErrorMessage(
        err instanceof Error ? err.message : 'Network error while creating baseline'
      );
    } finally {
      setSubmitting(false);
    }
  };

  const manifestRows = createdResult
    ? toManifestRows(createdResult.manifest.files, searchQuery)
    : [];

  return (
    <div className="space-y-6">
      <div className="space-y-1">
        <h1 className="text-2xl sm:text-3xl font-semibold tracking-tight text-[#EEF0F5]">
          Create baseline manifest
        </h1>
        <p className="text-sm text-[#A3A9B8] max-w-2xl">
          Hash files in an authorized directory read-only and save a SHA-256 baseline outside the
          monitored folder
        </p>
      </div>

      <form
        onSubmit={handleSubmit}
        className="rounded-xl bg-[#11141C] border border-[#58657E] p-6 space-y-6"
      >
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <div className="space-y-2">
            <div className="flex items-center justify-between gap-2">
              <label htmlFor="target-directory" className="text-sm font-medium text-[#EEF0F5]">
                Target directory
              </label>
              <button
                type="button"
                onClick={handleUseDemoFolder}
                className="inline-flex items-center min-h-11 px-2 py-2 -my-2 rounded-md text-xs font-medium text-[#00E5FF] hover:underline whitespace-nowrap cursor-pointer transition-colors duration-150 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#00E5FF]"
              >
                Use demo folder
              </button>
            </div>
            <input
              id="target-directory"
              type="text"
              value={directory}
              onChange={(e) => setDirectory(e.target.value)}
              placeholder="/path/to/authorized/directory"
              required
              className="w-full min-h-11 px-4 py-2 rounded-lg bg-[#0B0D14] border border-[#58657E] text-base sm:text-sm font-mono text-[#EEF0F5] placeholder:text-[#8D95A8] focus-visible:outline-2 focus-visible:outline-offset-0 focus-visible:outline-[#00E5FF] focus-visible:border-[#00E5FF]"
            />
            <p className="text-xs text-[#8D95A8]">
              Files inside this directory are read-only hashed and never modified
            </p>
          </div>

          <div className="space-y-2">
            <label htmlFor="baseline-name" className="block text-sm font-medium text-[#EEF0F5]">
              Baseline manifest name
            </label>
            <input
              id="baseline-name"
              type="text"
              value={baselineName}
              onChange={(e) => setBaselineName(e.target.value)}
              placeholder="e.g. app-configs"
              required
              className="w-full min-h-11 px-4 py-2 rounded-lg bg-[#0B0D14] border border-[#58657E] text-base sm:text-sm font-mono text-[#EEF0F5] placeholder:text-[#8D95A8] focus-visible:outline-2 focus-visible:outline-offset-0 focus-visible:outline-[#00E5FF] focus-visible:border-[#00E5FF]"
            />
            <p className="text-xs text-[#8D95A8] font-mono truncate">
              Stored in {workspace.paths.baselines_dir}
            </p>
          </div>
        </div>

        <div className="pt-4 border-t border-[#2A3347] grid grid-cols-1 md:grid-cols-2 gap-4">
          <label className="flex items-start gap-3 cursor-pointer">
            <input
              type="checkbox"
              checked={followSymlinks}
              onChange={(e) => setFollowSymlinks(e.target.checked)}
              className="mt-1 w-4 h-4 accent-[#00E5FF] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#00E5FF]"
            />
            <span className="space-y-1">
              <span className="block text-sm font-medium text-[#EEF0F5]">
                Follow symbolic links inside root
              </span>
              <span className="block text-xs text-[#A3A9B8]">
                Disabled by default; links resolving outside the selected root are blocked
              </span>
            </span>
          </label>

          <label className="flex items-start gap-3 cursor-pointer">
            <input
              type="checkbox"
              checked={overwrite}
              onChange={(e) => setOverwrite(e.target.checked)}
              className="mt-1 w-4 h-4 accent-[#00E5FF] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#00E5FF]"
            />
            <span className="space-y-1">
              <span className="block text-sm font-medium text-[#EEF0F5]">
                Confirm overwrite existing baseline
              </span>
              <span className="block text-xs text-[#A3A9B8]">
                Required to replace an existing manifest so baselines are never overwritten silently
              </span>
            </span>
          </label>
        </div>

        {errorMessage && (
          <div
            role="alert"
            className="flex items-start gap-3 p-4 rounded-lg bg-[#2B1220] border border-[#7F1D3A] text-sm text-[#FECDD3]"
          >
            <AlertTriangle
              className="w-4 h-4 text-[#FB7185] shrink-0 mt-1"
              strokeWidth={1.5}
              aria-hidden="true"
            />
            <div className="space-y-1">
              <p className="font-medium text-[#EEF0F5]">
                {errorCode === 'BASELINE_EXISTS'
                  ? 'Baseline already exists, overwrite blocked'
                  : 'Baseline creation failed'}
              </p>
              <p className="text-xs leading-relaxed text-[#FECDD3]">{errorMessage}</p>
            </div>
          </div>
        )}

        <div className="flex items-center justify-end gap-3 pt-2">
          <button
            type="submit"
            disabled={submitting}
            aria-busy={submitting}
            className="inline-flex items-center justify-center min-h-11 px-5 py-2 rounded-lg text-sm font-semibold text-[#04101E] bg-[#00E5FF] hover:bg-[#33ECFF] active:scale-[0.98] cursor-pointer transition-colors duration-150 whitespace-nowrap disabled:opacity-50 disabled:cursor-not-allowed focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#00E5FF]"
          >
            {submitting ? 'Hashing directory...' : 'Create baseline'}
          </button>
        </div>
      </form>

      {createdResult && (
        <section aria-label="Created baseline manifest" className="space-y-6">
          <div
            role="status"
            className="flex items-start gap-3 p-4 rounded-xl bg-[#0D2622] border border-[#145345] text-sm"
          >
            <CheckCircle2
              className="w-4 h-4 text-[#10B981] shrink-0 mt-1"
              strokeWidth={1.5}
              aria-hidden="true"
            />
            <div className="space-y-1">
              <p className="font-medium text-[#EEF0F5]">
                Baseline saved to <span className="font-mono">{createdResult.name}</span>
              </p>
              <p className="text-xs text-[#A7F3D0] font-mono tabular-nums">
                {createdResult.manifest.file_count} files hashed ·{' '}
                {createdResult.manifest.skipped_count} skipped ·{' '}
                {formatBytes(createdResult.manifest.total_size_bytes)} ·{' '}
                {formatUtcTimestamp(createdResult.manifest.created_at)}
              </p>
            </div>
          </div>

          <div className="rounded-2xl bg-[#11141C] border border-[#58657E] overflow-hidden">
            <div className="p-4 px-6 border-b border-[#2A3347] flex flex-col sm:flex-row sm:items-center justify-between gap-4">
              <h2 className="text-base font-semibold text-[#EEF0F5]">
                Hashed files ({manifestRows.length})
              </h2>
              <div className="relative w-full sm:w-72">
                <Search
                  className="w-4 h-4 text-[#8D95A8] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
                  strokeWidth={1.5}
                  aria-hidden="true"
                />
                <input
                  type="search"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder="Filter paths or hashes"
                  aria-label="Filter hashed files"
                  className="w-full min-h-11 pl-10 pr-3 py-2 rounded-lg bg-[#0B0D14] border border-[#58657E] text-base sm:text-sm text-[#EEF0F5] placeholder:text-[#8D95A8] focus-visible:outline-2 focus-visible:outline-offset-0 focus-visible:outline-[#00E5FF] focus-visible:border-[#00E5FF]"
                />
              </div>
            </div>

            {manifestRows.length === 0 ? (
              <p className="px-6 py-8 text-sm text-[#A3A9B8] text-center">
                No files match the current filter
              </p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse">
                  <thead>
                    <tr className="border-b border-[#2A3347] text-xs font-medium text-[#A3A9B8]">
                      <th className="py-3 px-6">Relative path</th>
                      <th className="py-3 px-4">SHA-256 digest</th>
                      <th className="py-3 px-4 text-right">Size</th>
                      <th className="py-3 px-6 text-right">Modified</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#2A3347] text-xs font-mono">
                    {manifestRows.map((row) => (
                      <tr
                        key={row.relativePath}
                        className="hover:bg-[#1A1E28] transition-colors duration-150"
                      >
                        <td className="py-2 px-6 text-[#EEF0F5] break-all max-w-md">
                          {row.relativePath}
                        </td>
                        <td className="py-2 px-4">
                          <HashCell hash={row.sha256} tone="accent" head={16} tail={10} />
                        </td>
                        <td className="py-2 px-4 text-right tabular-nums text-[#A3A9B8] whitespace-nowrap">
                          {formatBytes(row.sizeBytes)}
                        </td>
                        <td className="py-2 px-6 text-right tabular-nums text-[#A3A9B8] whitespace-nowrap">
                          {formatUtcTimestamp(row.modifiedAt)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          {createdResult.manifest.skipped_files.length > 0 && (
            <div className="rounded-xl bg-[#11141C] border border-[#58657E] overflow-hidden">
              <div className="px-6 py-4 border-b border-[#2A3347]">
                <h2 className="text-base font-semibold text-[#EEF0F5]">
                  Unreadable or skipped entries ({createdResult.manifest.skipped_files.length})
                </h2>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse">
                  <thead>
                    <tr className="border-b border-[#2A3347] text-xs font-medium text-[#A3A9B8]">
                      <th className="py-3 px-6">Relative path</th>
                      <th className="py-3 px-4">Reason</th>
                      <th className="py-3 px-6">Details</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#2A3347] text-xs">
                    {createdResult.manifest.skipped_files.map((entry, idx) => (
                      <tr
                        key={`${entry.relative_path}-${entry.status}-${idx}`}
                        className="hover:bg-[#1A1E28] transition-colors duration-150"
                      >
                        <td className="py-3 px-6 font-mono text-[#EEF0F5] break-all max-w-md">
                          {entry.relative_path}
                        </td>
                        <td className="py-3 px-4 font-medium text-[#F59E0B] whitespace-nowrap">
                          {entry.status}
                        </td>
                        <td className="py-3 px-6 text-[#A3A9B8]">{entry.error}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </section>
      )}
    </div>
  );
}
