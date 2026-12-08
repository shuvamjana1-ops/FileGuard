import { useState, type FormEvent } from 'react';
import { AlertTriangle, CheckCircle2 } from 'lucide-react';
import type { SingleHashResponse, WorkspaceInfo } from '../types/fileguard';
import { formatBytes, formatHashStatus, parseJsonResponse } from '../utils/format';

interface HashInspectorViewProps {
  workspace: WorkspaceInfo;
}

type ExtendedWorkspaceInfo = WorkspaceInfo & {
  demo_entries_truncated?: boolean;
};

export function HashInspectorView({ workspace }: HashInspectorViewProps) {
  const extendedWorkspace = workspace as ExtendedWorkspaceInfo;
  const defaultRelative = workspace.demo_entries[0]?.relative_path ?? 'config/service.conf';
  const [rootDirectory, setRootDirectory] = useState(workspace.paths.demo_monitored_dir);
  const [relativePath, setRelativePath] = useState(defaultRelative);
  const [followSymlinks, setFollowSymlinks] = useState(false);
  const [running, setRunning] = useState(false);
  const [result, setResult] = useState<SingleHashResponse | null>(null);
  const [requestError, setRequestError] = useState<string | null>(null);

  const runHash = async (targetPath: string, follow = followSymlinks) => {
    setRunning(true);
    setRequestError(null);
    try {
      const response = await fetch('/api/hash', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          rootDirectory,
          relativePath: targetPath,
          followSymlinks: follow,
        }),
      });
      const body = await parseJsonResponse<SingleHashResponse & { error?: string }>(response);
      if (!response.ok || !body) {
        setRequestError(body?.error || 'Hashing request failed');
        setResult(null);
        return;
      }
      setResult(body);
    } catch (err) {
      setRequestError(err instanceof Error ? err.message : 'Unable to reach hashing engine');
      setResult(null);
    } finally {
      setRunning(false);
    }
  };

  const handleSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    void runHash(relativePath);
  };

  return (
    <div className="space-y-6">
      <div className="space-y-1">
        <h1 className="text-2xl sm:text-3xl font-semibold tracking-tight text-[#EEF0F5]">
          SHA-256 hash inspector
        </h1>
        <p className="text-sm text-[#A3A9B8] max-w-2xl">
          Compute a SHA-256 digest for any file inside an authorized root, with symlink protection
          and path-confinement checks
        </p>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-3 gap-6">
        <form
          onSubmit={handleSubmit}
          className="xl:col-span-2 rounded-xl bg-[#11141C] border border-white/15 p-6 space-y-4"
        >
          <div className="space-y-2">
            <label htmlFor="hash-root-dir" className="text-sm font-medium text-[#EEF0F5]">
              Authorized root directory
            </label>
            <input
              id="hash-root-dir"
              type="text"
              value={rootDirectory}
              onChange={(e) => setRootDirectory(e.target.value)}
              placeholder="Path to authorized directory"
              required
              className="w-full min-h-11 px-3 py-2 rounded-lg bg-[#1A1E28] border border-[#5E6E8B] font-mono text-base sm:text-sm text-[#EEF0F5] placeholder:text-[#8892A6] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#00E5FF]"
            />
          </div>

          <div className="space-y-2">
            <label htmlFor="hash-rel-path" className="text-sm font-medium text-[#EEF0F5]">
              Relative file path
            </label>
            <input
              id="hash-rel-path"
              type="text"
              value={relativePath}
              onChange={(e) => setRelativePath(e.target.value)}
              placeholder="config/service.conf"
              required
              className="w-full min-h-11 px-3 py-2 rounded-lg bg-[#1A1E28] border border-[#5E6E8B] font-mono text-base sm:text-sm text-[#EEF0F5] placeholder:text-[#8892A6] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#00E5FF]"
            />
          </div>

          <label className="inline-flex items-center gap-3 min-h-11 cursor-pointer text-sm text-[#A3A9B8]">
            <input
              type="checkbox"
              checked={followSymlinks}
              onChange={(e) => setFollowSymlinks(e.target.checked)}
              className="w-4 h-4 rounded border border-[#5E6E8B] bg-[#1A1E28] accent-[#00E5FF] cursor-pointer focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#00E5FF]"
            />
            Follow symbolic links (off by default)
          </label>

          <div className="flex justify-end">
            <button
              type="submit"
              disabled={running}
              className="fg-btn-primary whitespace-nowrap"
            >
              {running ? 'Computing SHA-256...' : 'Compute SHA-256'}
            </button>
          </div>

          {requestError && (
            <div
              role="alert"
              className="p-4 rounded-lg bg-[#2B1220] border border-[#9F1239] text-xs text-[#FECDD3]"
            >
              {requestError}
            </div>
          )}

          {result && (
            <div
              role={result.ok ? 'status' : 'alert'}
              className={`p-4 rounded-lg border space-y-3 ${
                result.ok
                  ? 'bg-[#0D2622] border-[#145345]'
                  : 'bg-[#2B1E0E] border-[#784A12]'
              }`}
            >
              <div className="flex items-center gap-2">
                {result.ok ? (
                  <CheckCircle2
                    className="w-4 h-4 text-[#10B981] shrink-0"
                    strokeWidth={1.5}
                    aria-hidden="true"
                  />
                ) : (
                  <AlertTriangle
                    className="w-4 h-4 text-[#F59E0B] shrink-0"
                    strokeWidth={1.5}
                    aria-hidden="true"
                  />
                )}
                <span className="text-sm font-semibold text-[#EEF0F5]">
                  {formatHashStatus(result.status)}
                </span>
              </div>

              {result.sha256 ? (
                <div className="space-y-2 text-xs">
                  <div>
                    <p className="text-[#A3A9B8]">SHA-256 digest</p>
                    <p className="mt-1 font-mono text-[#00E5FF] break-all select-all">
                      {result.sha256}
                    </p>
                  </div>
                  <p className="font-mono tabular-nums text-[#A3A9B8]">
                    Size: {formatBytes(result.size_bytes)}
                  </p>
                </div>
              ) : (
                <p className="text-xs text-[#FDE68A]">{result.error}</p>
              )}
            </div>
          )}
        </form>

        <div className="rounded-xl bg-[#11141C] border border-white/15 overflow-hidden self-start">
          <div className="px-4 py-4 border-b border-white/10">
            <h2 className="text-sm font-semibold text-[#EEF0F5]">Demo directory entries</h2>
            <p className="text-xs text-[#8892A6] mt-1">Select an entry to compute its digest</p>
          </div>
          {extendedWorkspace.demo_entries_truncated && (
            <div
              role="status"
              className="px-4 py-2 border-b border-white/10 bg-[#1A1E28]/70 text-xs text-[#A3A9B8]"
            >
              Showing the first {workspace.demo_entries.length} directory entries
            </div>
          )}
          <ul className="divide-y divide-white/10">
            {workspace.demo_entries.map((entry) => (
              <li key={entry.relative_path}>
                <button
                  type="button"
                  disabled={running}
                  onClick={() => {
                    setRootDirectory(workspace.paths.demo_monitored_dir);
                    setRelativePath(entry.relative_path);
                    void runHash(entry.relative_path);
                  }}
                  className="w-full min-h-11 text-left px-4 py-3 hover:bg-[#1A1E28] transition-colors flex items-center justify-between gap-3 cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#00E5FF]"
                >
                  <span className="font-mono text-xs text-[#EEF0F5] break-all text-left">
                    {entry.relative_path}
                  </span>
                  <span
                    className={`text-xs font-mono shrink-0 ${
                      entry.kind === 'symlink' ? 'text-[#F59E0B]' : 'text-[#8892A6]'
                    }`}
                  >
                    {entry.kind === 'symlink' ? 'symlink' : formatBytes(entry.size_bytes)}
                  </span>
                </button>
              </li>
            ))}
          </ul>
        </div>
      </div>
    </div>
  );
}
