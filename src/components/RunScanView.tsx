import { useEffect, useState, type FormEvent } from 'react';
import { AlertTriangle } from 'lucide-react';
import type { NavSection, RunScanPayload, WorkspaceInfo } from '../types/fileguard';
import { formatUtcTimestamp, parseJsonResponse } from '../utils/format';
import {
  formatDurationMs,
  ScanFindingsTable,
  ScanStatusBanner,
  ScanSummaryCards,
} from './ScanFindingsPanel';

interface RunScanViewProps {
  workspace: WorkspaceInfo;
  lastScan: RunScanPayload | null;
  onScanComplete: (payload: RunScanPayload) => void;
  onNavigate: (section: NavSection) => void;
}

export function RunScanView({
  workspace,
  lastScan,
  onScanComplete,
  onNavigate,
}: RunScanViewProps) {
  const validBaselines = workspace.baselines.filter((b) => b.valid);
  const [selectedBaseline, setSelectedBaseline] = useState(validBaselines[0]?.name ?? '');
  const [directory, setDirectory] = useState(
    validBaselines[0]?.root_directory ?? workspace.paths.demo_monitored_dir
  );
  const [followSymlinks, setFollowSymlinks] = useState(
    validBaselines[0]?.follow_symlinks ?? false
  );
  const [scanning, setScanning] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  useEffect(() => {
    if (validBaselines.length === 0) {
      if (selectedBaseline !== '') {
        setSelectedBaseline('');
      }
      return;
    }

    const match = validBaselines.find((b) => b.name === selectedBaseline);
    if (!match) {
      const first = validBaselines[0];
      setSelectedBaseline(first.name);
      if (first.root_directory) {
        setDirectory(first.root_directory);
      }
      setFollowSymlinks(first.follow_symlinks);
    }
  }, [selectedBaseline, validBaselines]);

  const handleBaselineChange = (name: string) => {
    setSelectedBaseline(name);
    setErrorMessage(null);
    const match = validBaselines.find((item) => item.name === name);
    if (match?.root_directory) {
      setDirectory(match.root_directory);
      setFollowSymlinks(match.follow_symlinks);
    }
  };

  const handleSubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setScanning(true);
    setErrorMessage(null);

    try {
      const response = await fetch('/api/scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          directory,
          baselineName: selectedBaseline,
          followSymlinks,
        }),
      });
      const body = await parseJsonResponse<RunScanPayload & { error?: string }>(response);
      if (!response.ok || !body) {
        setErrorMessage(
          body?.error || `Integrity scan failed (HTTP ${response.status})`
        );
        return;
      }
      onScanComplete(body);
    } catch (err) {
      setErrorMessage(
        err instanceof Error ? err.message : 'Network error while running integrity scan'
      );
    } finally {
      setScanning(false);
    }
  };

  const report = lastScan?.report ?? null;

  return (
    <div className="space-y-6">
      <div className="space-y-1">
        <h1 className="text-2xl sm:text-3xl font-semibold tracking-tight text-[#EEF0F5]">
          Run integrity scan
        </h1>
        <p className="text-sm text-[#A3A9B8] max-w-2xl">
          Compare a target directory against a saved SHA-256 baseline to detect modified, added,
          deleted, or skipped entries
        </p>
      </div>

      {validBaselines.length === 0 ? (
        <div className="rounded-xl bg-[#11141C] border border-[#58657E] p-10 text-center space-y-4">
          <p className="text-sm font-medium text-[#EEF0F5]">No valid baseline available</p>
          <p className="text-xs text-[#A3A9B8] max-w-md mx-auto">
            Create a baseline manifest before running an integrity scan
          </p>
          <div className="pt-1">
            <button
              type="button"
              onClick={() => onNavigate('create-baseline')}
              className="inline-flex items-center justify-center min-h-11 px-4 py-2 rounded-lg text-sm font-semibold text-[#04101E] bg-[#00E5FF] hover:bg-[#33ECFF] active:scale-[0.98] cursor-pointer transition-colors duration-150 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#00E5FF]"
            >
              Create baseline
            </button>
          </div>
        </div>
      ) : (
        <form
          onSubmit={handleSubmit}
          className="rounded-xl bg-[#11141C] border border-[#58657E] p-6 space-y-6"
        >
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <div className="space-y-2">
              <label
                htmlFor="scan-baseline-select"
                className="block text-sm font-medium text-[#EEF0F5]"
              >
                Baseline manifest
              </label>
              <select
                id="scan-baseline-select"
                value={selectedBaseline}
                onChange={(e) => handleBaselineChange(e.target.value)}
                required
                className="w-full min-h-11 px-4 py-2 rounded-lg bg-[#0B0D14] border border-[#58657E] font-mono text-base sm:text-sm text-[#EEF0F5] focus-visible:outline-2 focus-visible:outline-offset-0 focus-visible:outline-[#00E5FF] focus-visible:border-[#00E5FF]"
              >
                {validBaselines.map((item) => (
                  <option key={item.name} value={item.name}>
                    {item.name} ({item.file_count} files)
                  </option>
                ))}
              </select>
            </div>

            <div className="space-y-2">
              <label
                htmlFor="scan-target-dir"
                className="block text-sm font-medium text-[#EEF0F5]"
              >
                Directory to scan
              </label>
              <input
                id="scan-target-dir"
                type="text"
                value={directory}
                onChange={(e) => setDirectory(e.target.value)}
                placeholder="/path/to/directory"
                required
                className="w-full min-h-11 px-4 py-2 rounded-lg bg-[#0B0D14] border border-[#58657E] font-mono text-base sm:text-sm text-[#EEF0F5] placeholder:text-[#8D95A8] focus-visible:outline-2 focus-visible:outline-offset-0 focus-visible:outline-[#00E5FF] focus-visible:border-[#00E5FF]"
              />
            </div>
          </div>

          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pt-4 border-t border-[#2A3347]">
            <label className="flex items-center gap-3 cursor-pointer text-sm text-[#A3A9B8] min-h-11">
              <input
                type="checkbox"
                checked={followSymlinks}
                onChange={(e) => setFollowSymlinks(e.target.checked)}
                className="w-4 h-4 accent-[#00E5FF] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#00E5FF]"
              />
              Follow symbolic links inside root (off by default)
            </label>

            <button
              type="submit"
              disabled={scanning}
              aria-busy={scanning}
              className="inline-flex items-center justify-center min-h-11 px-5 py-2 rounded-lg text-sm font-semibold text-[#04101E] bg-[#00E5FF] hover:bg-[#33ECFF] active:scale-[0.98] cursor-pointer transition-colors duration-150 whitespace-nowrap disabled:opacity-50 disabled:cursor-not-allowed focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#00E5FF]"
            >
              {scanning ? 'Scanning directory...' : 'Run integrity scan'}
            </button>
          </div>

          {errorMessage && (
            <div
              role="alert"
              className="p-4 rounded-lg bg-[#2B1220] border border-[#7F1D3A] flex items-start gap-3 text-sm text-[#FECDD3]"
            >
              <AlertTriangle
                className="w-4 h-4 text-[#FB7185] shrink-0 mt-1"
                strokeWidth={1.5}
                aria-hidden="true"
              />
              <p className="text-xs leading-relaxed">{errorMessage}</p>
            </div>
          )}
        </form>
      )}

      {report && (
        <section
          aria-label="Scan results"
          aria-busy={scanning}
          className={`space-y-6 transition-opacity duration-150 ${
            scanning ? 'opacity-50 pointer-events-none' : 'opacity-100'
          }`}
        >
          <ScanStatusBanner
            report={report}
            subtitle={`${lastScan?.scan_id ? `Scan #${lastScan.scan_id} · ` : ''}Baseline ${
              lastScan?.baseline_name ?? 'unknown'
            } · ${formatUtcTimestamp(report.scanned_at)} · ${formatDurationMs(report.duration_ms)}`}
            action={
              <button
                type="button"
                onClick={() => onNavigate('scan-results')}
                className="inline-flex items-center justify-center min-h-11 px-4 py-2 rounded-lg text-xs font-semibold text-[#04101E] bg-[#00E5FF] hover:bg-[#33ECFF] active:scale-[0.98] cursor-pointer transition-colors duration-150 whitespace-nowrap focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#00E5FF]"
              >
                Open results &amp; export
              </button>
            }
          />

          <ScanSummaryCards report={report} />

          <ScanFindingsTable key={lastScan?.scan_id ?? report.scanned_at} report={report} />
        </section>
      )}
    </div>
  );
}
