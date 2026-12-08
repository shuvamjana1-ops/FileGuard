import { ArrowRight, FolderOpen, RefreshCw } from 'lucide-react';
import type { NavSection, WorkspaceInfo } from '../types/fileguard';
import { formatBytes, formatUtcTimestamp } from '../utils/format';
import { HistoryTrendChart } from './IntegrityCharts';

interface OverviewViewProps {
  workspace: WorkspaceInfo;
  onNavigate: (section: NavSection) => void;
  onInspectBaseline: (name: string) => void;
  onInspectScanId: (scanId: number) => void;
  onRefresh: () => void;
  refreshing: boolean;
}

export function OverviewView({
  workspace,
  onNavigate,
  onInspectBaseline,
  onInspectScanId,
  onRefresh,
  refreshing,
}: OverviewViewProps) {
  const validBaselines = workspace.baselines.filter((b) => b.valid);
  const totalTrackedFiles = validBaselines.reduce((sum, b) => sum + b.file_count, 0);
  const demoRegularFiles = workspace.demo_entries.filter((e) => e.kind === 'file').length;
  const demoSymlinks = workspace.demo_entries.filter((e) => e.kind === 'symlink').length;
  const stats = workspace.history_stats;
  const hasBaselines = workspace.baselines.length > 0;

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div className="space-y-1">
          <h1 className="text-2xl sm:text-3xl font-semibold tracking-tight text-[#EEF0F5]">
            Integrity monitoring overview
          </h1>
          <p className="text-sm text-[#A3A9B8] max-w-2xl">
            Create read-only SHA-256 directory baselines, detect file changes, and export audit
            reports
          </p>
        </div>

        <div className="flex items-center gap-3 shrink-0">
          <button
            type="button"
            onClick={onRefresh}
            disabled={refreshing}
            aria-busy={refreshing}
            className="inline-flex items-center justify-center gap-2 min-h-11 px-4 py-2 rounded-lg text-sm font-medium text-[#EEF0F5] bg-[#1A1E28] border border-[#58657E] hover:bg-[#232836] hover:border-[#7A90B3] active:scale-[0.98] cursor-pointer transition-colors duration-150 whitespace-nowrap disabled:opacity-50 disabled:cursor-not-allowed focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#00E5FF]"
          >
            <RefreshCw
              className={`w-4 h-4 ${refreshing ? 'motion-safe:animate-spin' : ''}`}
              strokeWidth={1.5}
              aria-hidden="true"
            />
            {refreshing ? 'Refreshing...' : 'Refresh'}
          </button>
          <button
            type="button"
            onClick={() => onNavigate('run-scan')}
            className="inline-flex items-center justify-center gap-2 min-h-11 px-4 py-2 rounded-lg text-sm font-semibold text-[#04101E] bg-[#00E5FF] hover:bg-[#33ECFF] active:scale-[0.98] cursor-pointer transition-colors duration-150 whitespace-nowrap focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#00E5FF]"
          >
            Run integrity scan
            <ArrowRight className="w-4 h-4" strokeWidth={1.5} aria-hidden="true" />
          </button>
        </div>
      </div>

      <section aria-label="Workspace metrics" className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <div className="p-5 rounded-xl bg-[#11141C] border border-[#58657E]">
          <p className="text-xs font-medium text-[#A3A9B8]">Saved baselines</p>
          <p className="mt-2 text-2xl font-semibold font-mono tabular-nums text-[#EEF0F5]">
            {workspace.baselines.length}
          </p>
          <p className="mt-1 text-xs text-[#8D95A8] font-mono tabular-nums">
            {validBaselines.length} valid · {workspace.baselines.length - validBaselines.length}{' '}
            invalid
          </p>
        </div>

        <div className="p-5 rounded-xl bg-[#11141C] border border-[#58657E]">
          <p className="text-xs font-medium text-[#A3A9B8]">Recorded scans</p>
          <p className="mt-2 text-2xl font-semibold font-mono tabular-nums text-[#EEF0F5]">
            {stats.total_scans}
          </p>
          <p className="mt-1 text-xs text-[#8D95A8] font-mono tabular-nums">
            {stats.clean_scans} clean · {stats.alert_scans} alert · {stats.warning_scans} warn
          </p>
        </div>

        <div className="p-5 rounded-xl bg-[#11141C] border border-[#58657E]">
          <p className="text-xs font-medium text-[#A3A9B8]">Tracked files</p>
          <p className="mt-2 text-2xl font-semibold font-mono tabular-nums text-[#00E5FF]">
            {totalTrackedFiles}
          </p>
          <p className="mt-1 text-xs text-[#8D95A8] font-mono tabular-nums">
            {workspace.app.hash_algorithm} · {formatBytes(workspace.app.chunk_size_bytes)} read
            buffer
          </p>
        </div>

        <div className="p-5 rounded-xl bg-[#11141C] border border-[#58657E]">
          <p className="text-xs font-medium text-[#A3A9B8]">Symlink policy</p>
          <p className="mt-2 text-2xl font-semibold text-[#EEF0F5]">
            {workspace.app.follow_symlinks_default ? 'Follow' : 'Skip default'}
          </p>
          <p className="mt-1 text-xs text-[#8D95A8]">Read-only root confinement</p>
        </div>
      </section>

      {workspace.recent_scans.length > 0 ? (
        <HistoryTrendChart scans={workspace.recent_scans} onSelectScan={onInspectScanId} />
      ) : (
        <section
          aria-label="Recent scan trend"
          className="rounded-xl bg-[#11141C] border border-[#58657E] p-6 flex flex-col sm:flex-row sm:items-center justify-between gap-4"
        >
          <div className="space-y-1">
            <h2 className="text-sm font-semibold text-[#EEF0F5]">No integrity scans recorded yet</h2>
            <p className="text-xs text-[#A3A9B8]">
              {validBaselines.length > 0
                ? 'Run an integrity scan to populate the recent events chart'
                : 'Create a baseline manifest first, then run a scan to track file changes over time'}
            </p>
          </div>
          <button
            type="button"
            onClick={() => onNavigate(validBaselines.length > 0 ? 'run-scan' : 'create-baseline')}
            className="inline-flex items-center justify-center gap-2 min-h-11 px-4 py-2 rounded-lg text-sm font-medium text-[#EEF0F5] bg-[#1A1E28] border border-[#58657E] hover:bg-[#232836] hover:border-[#7A90B3] cursor-pointer transition-colors duration-150 whitespace-nowrap shrink-0 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#00E5FF]"
          >
            {validBaselines.length > 0 ? 'Run first scan' : 'Create baseline'}
          </button>
        </section>
      )}

      <section
        className={`grid grid-cols-1 ${hasBaselines ? '' : 'xl:grid-cols-3'} gap-6`}
        aria-label="Baselines and workspace"
      >
        <div
          className={`${
            hasBaselines ? '' : 'xl:col-span-2'
          } rounded-xl bg-[#11141C] border border-[#58657E] overflow-hidden`}
        >
          <div className="px-6 py-4 border-b border-[#2A3347] flex items-center justify-between gap-4">
            <div className="min-w-0">
              <h2 className="text-base font-semibold text-[#EEF0F5]">Saved baseline manifests</h2>
              <p className="text-xs text-[#8D95A8] font-mono mt-1 truncate">
                {workspace.paths.baselines_dir}
              </p>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('baselines')}
              className="inline-flex items-center justify-center min-h-11 px-3 py-2 rounded-lg text-xs font-medium text-[#EEF0F5] bg-[#1A1E28] border border-[#58657E] hover:bg-[#232836] hover:border-[#7A90B3] cursor-pointer transition-colors duration-150 whitespace-nowrap shrink-0 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#00E5FF]"
            >
              Manage all
            </button>
          </div>

          {!hasBaselines ? (
            <div className="px-6 py-12 text-center space-y-4">
              <p className="text-sm font-medium text-[#EEF0F5]">No baseline manifests saved yet</p>
              <p className="text-xs text-[#A3A9B8] max-w-md mx-auto">
                Create a SHA-256 baseline from the isolated demo folder or any authorized path.
                Baselines are stored outside monitored folders
              </p>
              <div className="pt-1">
                <button
                  type="button"
                  onClick={() => onNavigate('create-baseline')}
                  className="inline-flex items-center justify-center gap-2 min-h-11 px-4 py-2 rounded-lg text-sm font-semibold text-[#04101E] bg-[#00E5FF] hover:bg-[#33ECFF] active:scale-[0.98] cursor-pointer transition-colors duration-150 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#00E5FF]"
                >
                  Create first baseline
                </button>
              </div>
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-[#2A3347] text-xs font-medium text-[#A3A9B8]">
                    <th className="py-3 px-6">Manifest</th>
                    <th className="py-3 px-4">Status</th>
                    <th className="py-3 px-4 text-right">Files</th>
                    <th className="py-3 px-4 text-right">Size</th>
                    <th className="py-3 px-6 text-right">Created</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#2A3347] text-sm">
                  {workspace.baselines.map((item) => (
                    <tr
                      key={item.name}
                      className="hover:bg-[#1A1E28] transition-colors duration-150"
                    >
                      <td className="py-2 px-6">
                        <button
                          type="button"
                          onClick={() => onInspectBaseline(item.name)}
                          className="inline-flex items-center min-h-11 px-2 py-2 -ml-2 rounded-md font-mono text-sm text-[#00E5FF] hover:underline text-left cursor-pointer transition-colors duration-150 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#00E5FF]"
                        >
                          {item.name}
                        </button>
                      </td>
                      <td className="py-2 px-4">
                        <span
                          className={
                            item.valid
                              ? 'text-xs font-medium text-[#10B981]'
                              : 'text-xs font-medium text-[#FB7185]'
                          }
                        >
                          {item.valid ? 'Valid' : 'Invalid'}
                        </span>
                        {!item.valid && item.error && (
                          <p className="text-xs text-[#A3A9B8] mt-1 max-w-xs break-words">
                            {item.error}
                          </p>
                        )}
                      </td>
                      <td className="py-2 px-4 text-right font-mono tabular-nums text-[#EEF0F5]">
                        {item.file_count}
                      </td>
                      <td className="py-2 px-4 text-right font-mono tabular-nums text-[#A3A9B8]">
                        {formatBytes(item.total_size_bytes)}
                      </td>
                      <td className="py-2 px-6 text-right font-mono tabular-nums text-xs text-[#A3A9B8] whitespace-nowrap">
                        {formatUtcTimestamp(item.created_at)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {!hasBaselines ? (
          <div className="rounded-xl bg-[#11141C] border border-[#58657E] p-6 flex flex-col justify-between gap-6">
            <div className="space-y-4">
              <div className="flex items-center gap-2 text-[#EEF0F5]">
                <FolderOpen className="w-4 h-4 shrink-0" strokeWidth={1.5} aria-hidden="true" />
                <h2 className="text-base font-semibold">Isolated demo directory</h2>
              </div>
              <p className="text-xs text-[#A3A9B8] leading-relaxed">
                A temporary folder with sample files, an empty log, and a symbolic link for testing
                baseline creation without modifying system files
              </p>
              <div className="space-y-2 pt-1 text-xs">
                <p className="text-[#A3A9B8]">Demo target path</p>
                <p className="font-mono text-[#EEF0F5] break-all bg-[#0B0D14] px-3 py-2 rounded-lg border border-[#58657E]">
                  {workspace.paths.demo_monitored_dir}
                </p>
                <p className="text-[#8D95A8] font-mono tabular-nums pt-1">
                  {demoRegularFiles} regular files · {demoSymlinks} symbolic link
                </p>
              </div>
            </div>

            <div className="pt-4 border-t border-[#2A3347] space-y-2">
              <p className="text-xs font-medium text-[#EEF0F5]">Security model</p>
              <p className="text-xs text-[#A3A9B8] leading-relaxed">{workspace.security_notice}</p>
            </div>
          </div>
        ) : (
          <div className="rounded-xl bg-[#11141C] border border-[#58657E] px-6 py-4 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
            <div className="space-y-1 min-w-0">
              <div className="flex items-center gap-2 text-[#EEF0F5]">
                <FolderOpen className="w-4 h-4 shrink-0" strokeWidth={1.5} aria-hidden="true" />
                <h2 className="text-sm font-semibold">Isolated demo workspace</h2>
                <span className="text-xs font-mono tabular-nums text-[#8D95A8]">
                  ({demoRegularFiles} files · {demoSymlinks} symlink)
                </span>
              </div>
              <p className="text-xs font-mono text-[#A3A9B8] break-all">
                {workspace.paths.demo_monitored_dir}
              </p>
            </div>
            <p className="text-xs text-[#A3A9B8] lg:max-w-md">{workspace.security_notice}</p>
          </div>
        )}
      </section>
    </div>
  );
}
