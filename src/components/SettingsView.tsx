import { useState } from 'react';
import { Database, Shield, Trash2 } from 'lucide-react';
import type { WorkspaceInfo } from '../types/fileguard';
import { formatBytes, parseJsonResponse } from '../utils/format';

interface SettingsViewProps {
  workspace: WorkspaceInfo;
  onHistoryCleared: () => void;
}

export function SettingsView({ workspace, onHistoryCleared }: SettingsViewProps) {
  const [confirmClear, setConfirmClear] = useState(false);
  const [clearing, setClearing] = useState(false);
  const [feedback, setFeedback] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const handleClearHistory = async () => {
    if (!confirmClear) return;
    setClearing(true);
    setFeedback(null);
    setError(null);
    try {
      const response = await fetch('/api/history/clear', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ confirm: true }),
      });
      const data = await parseJsonResponse<{ removed_count?: number; error?: string }>(response);
      if (!response.ok || typeof data?.removed_count !== 'number') {
        throw new Error(data?.error || 'Failed to clear scan history');
      }
      setConfirmClear(false);
      setFeedback(`Removed ${data.removed_count} recorded scan(s) from history`);
      onHistoryCleared();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to clear scan history');
    } finally {
      setClearing(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="space-y-1">
        <h1 className="text-2xl sm:text-3xl font-semibold tracking-tight text-[#EEF0F5]">
          Settings &amp; external storage
        </h1>
        <p className="text-sm text-[#A3A9B8]">
          Review read-only security defaults, isolated storage paths, and local history maintenance
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <section className="rounded-xl bg-[#11141C] border border-white/15 p-6 space-y-4">
          <div className="flex items-center gap-2 text-[#EEF0F5]">
            <Shield className="w-4 h-4 text-[#00E5FF]" strokeWidth={1.5} aria-hidden="true" />
            <h2 className="text-base font-semibold">Security &amp; hashing defaults</h2>
          </div>

          <dl className="divide-y divide-white/10 text-xs">
            <div className="py-3 flex items-center justify-between gap-4">
              <dt className="text-[#A3A9B8]">Cryptographic algorithm</dt>
              <dd className="font-mono text-[#00E5FF]">{workspace.app.hash_algorithm}</dd>
            </div>
            <div className="py-3 flex items-center justify-between gap-4">
              <dt className="text-[#A3A9B8]">Streaming read chunk size</dt>
              <dd className="font-mono tabular-nums text-[#EEF0F5]">
                {formatBytes(workspace.app.chunk_size_bytes)}
              </dd>
            </div>
            <div className="py-3 flex items-center justify-between gap-4">
              <dt className="text-[#A3A9B8]">Follow symbolic links default</dt>
              <dd className="font-mono text-[#EEF0F5]">
                {workspace.app.follow_symlinks_default ? 'Enabled' : 'Disabled (skip by default)'}
              </dd>
            </div>
            <div className="py-3 flex items-center justify-between gap-4">
              <dt className="text-[#A3A9B8]">Python engine runtime</dt>
              <dd className="font-mono tabular-nums text-[#EEF0F5]">
                Python {workspace.app.python_version}
              </dd>
            </div>
          </dl>
        </section>

        <section className="rounded-xl bg-[#11141C] border border-white/15 p-6 space-y-4">
          <div className="flex items-center gap-2 text-[#EEF0F5]">
            <Database className="w-4 h-4 text-[#00E5FF]" strokeWidth={1.5} aria-hidden="true" />
            <h2 className="text-base font-semibold">Isolated application paths</h2>
          </div>

          <div className="space-y-3 text-xs">
            {[
              { label: 'App data root', value: workspace.paths.data_dir },
              { label: 'Baseline manifests', value: workspace.paths.baselines_dir },
              { label: 'Exported reports', value: workspace.paths.reports_dir },
              { label: 'Scan history database', value: workspace.paths.database_path },
              { label: 'Isolated demo directory', value: workspace.paths.demo_monitored_dir },
            ].map((item) => (
              <div key={item.label} className="space-y-1">
                <p className="text-[#8892A6]">{item.label}</p>
                <p className="font-mono text-[#EEF0F5] bg-[#1A1E28] px-3 py-2 rounded-lg border border-white/15 break-all">
                  {item.value}
                </p>
              </div>
            ))}
          </div>
        </section>
      </div>

      <section className="rounded-xl bg-[#11141C] border border-white/15 p-6 space-y-4">
        <div className="space-y-1">
          <h2 className="text-base font-semibold text-[#EEF0F5]">Scan history maintenance</h2>
          <p className="text-xs text-[#A3A9B8]">
            Clears recorded scan summaries from{' '}
            <span className="font-mono">{workspace.paths.database_path}</span>. Saved baseline
            manifests and monitored files are never modified.
          </p>
        </div>

        <label className="inline-flex items-center gap-3 min-h-11 text-xs text-[#A3A9B8] cursor-pointer">
          <input
            type="checkbox"
            checked={confirmClear}
            onChange={(e) => setConfirmClear(e.target.checked)}
            className="w-4 h-4 rounded border border-[#5E6E8B] bg-[#1A1E28] accent-[#00E5FF] cursor-pointer focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#00E5FF]"
          />
          I confirm removing all persisted scan history records ({workspace.history_stats.total_scans}{' '}
          total)
        </label>

        <div className="flex flex-wrap items-center gap-3">
          <button
            type="button"
            disabled={!confirmClear || clearing}
            onClick={() => void handleClearHistory()}
            className="fg-btn-danger !text-xs"
          >
            <Trash2 className="w-4 h-4" strokeWidth={1.5} aria-hidden="true" />
            {clearing ? 'Clearing...' : 'Clear scan history'}
          </button>
          {feedback && (
            <span role="status" className="text-xs text-[#10B981]">
              {feedback}
            </span>
          )}
          {error && (
            <span role="alert" className="text-xs text-[#FB7185]">
              {error}
            </span>
          )}
        </div>
      </section>
    </div>
  );
}
