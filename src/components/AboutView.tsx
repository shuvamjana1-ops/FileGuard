import type { WorkspaceInfo } from '../types/fileguard';
import { formatBytes } from '../utils/format';

interface AboutViewProps {
  workspace: WorkspaceInfo;
}

export function AboutView({ workspace }: AboutViewProps) {
  return (
    <div className="space-y-6">
      <div className="space-y-1 max-w-prose">
        <h1 className="text-2xl sm:text-3xl font-semibold tracking-tight text-[#EEF0F5]">
          About FileGuard
        </h1>
        <p className="text-sm text-[#A3A9B8]">
          FileGuard is a local file integrity monitor that computes SHA-256 cryptographic digests to
          detect file changes inside user-authorized directories
        </p>
      </div>

      <section className="rounded-xl bg-[#11141C] border border-white/15 p-6 space-y-4">
        <h2 className="text-base font-semibold text-[#EEF0F5]">
          Security principles &amp; limitations
        </h2>
        <ul className="space-y-3 text-sm text-[#A3A9B8] leading-relaxed list-disc pl-5 max-w-prose">
          <li>
            <strong className="text-[#EEF0F5]">Read-only monitoring:</strong> FileGuard never
            modifies, deletes, renames, or executes files inside a monitored directory.
          </li>
          <li>
            <strong className="text-[#EEF0F5]">External data isolation:</strong> Baselines, scan
            history records, and exported reports are stored outside monitored folders (
            <span className="font-mono text-xs text-[#00E5FF] break-all">
              {workspace.paths.data_dir}
            </span>
            ).
          </li>
          <li>
            <strong className="text-[#EEF0F5]">Symlink &amp; path confinement:</strong> Symbolic
            links are skipped by default and resolved targets are verified to remain within the
            selected root directory.
          </li>
          <li>
            <strong className="text-[#EEF0F5]">No silent overwrites:</strong> Replacing a trusted
            baseline requires explicit user confirmation.
          </li>
          <li>
            <strong className="text-[#EEF0F5]">Local baseline tamper risk:</strong>{' '}
            {workspace.security_notice}
          </li>
          <li>
            <strong className="text-[#EEF0F5]">Changes are not automatically malware:</strong> A
            modified hash means a file&apos;s bytes changed; legitimate software updates,
            configuration edits, and log rotation also trigger integrity events. Always investigate
            context before assuming compromise.
          </li>
        </ul>
      </section>

      <section className="rounded-xl bg-[#11141C] border border-white/15 p-6 space-y-4">
        <h2 className="text-base font-semibold text-[#EEF0F5]">
          Core capabilities &amp; runtime
        </h2>
        <dl className="divide-y divide-white/10 text-sm">
          <div className="py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
            <dt className="font-medium text-[#EEF0F5]">Streaming SHA-256 hashing</dt>
            <dd className="text-xs text-[#A3A9B8] font-mono tabular-nums">
              {workspace.app.hash_algorithm} · {formatBytes(workspace.app.chunk_size_bytes)} chunks
            </dd>
          </div>
          <div className="py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
            <dt className="font-medium text-[#EEF0F5]">Manifest schema validation</dt>
            <dd className="text-xs text-[#A3A9B8]">
              Validates schema version, digest format, and relative path confinement
            </dd>
          </div>
          <div className="py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
            <dt className="font-medium text-[#EEF0F5]">Non-destructive integrity scanning</dt>
            <dd className="text-xs text-[#A3A9B8]">
              Reports added, modified, deleted, unreadable, and skipped symlink entries
            </dd>
          </div>
          <div className="py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
            <dt className="font-medium text-[#EEF0F5]">Audit history &amp; reporting</dt>
            <dd className="text-xs text-[#A3A9B8]">
              Persists scan summaries locally with JSON and CSV export
            </dd>
          </div>
          <div className="py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
            <dt className="font-medium text-[#EEF0F5]">Engine runtime</dt>
            <dd className="text-xs text-[#A3A9B8] font-mono tabular-nums">
              FileGuard v{workspace.app.version} · Python {workspace.app.python_version}
            </dd>
          </div>
        </dl>
      </section>
    </div>
  );
}
