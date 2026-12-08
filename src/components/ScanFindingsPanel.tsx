import { useMemo, useState, type ReactNode } from 'react';
import { AlertTriangle, CheckCircle2, Search, ShieldAlert } from 'lucide-react';
import type { ScanChangeType, ScanFinding, ScanReport, ScanStatus } from '../types/fileguard';
import { formatBytes } from '../utils/format';
import { HashCell } from './HashCell';

export const CHANGE_META: Record<
  ScanChangeType,
  { label: string; colorClass: string; hex: string }
> = {
  modified: { label: 'Modified', colorClass: 'text-[#F59E0B]', hex: '#F59E0B' },
  added: { label: 'Added', colorClass: 'text-[#00E5FF]', hex: '#00E5FF' },
  deleted: { label: 'Deleted', colorClass: 'text-[#FB7185]', hex: '#FB7185' },
  unreadable: { label: 'Unreadable', colorClass: 'text-[#C084FC]', hex: '#C084FC' },
  skipped_symlink: { label: 'Skipped symlink', colorClass: 'text-[#A3A9B8]', hex: '#A3A9B8' },
};

export const STATUS_META: Record<
  ScanStatus,
  {
    headline: string;
    containerClass: string;
    iconClass: string;
  }
> = {
  clean: {
    headline: 'Integrity verified, no changes detected',
    containerClass: 'bg-[#0D2622] border-[#145345]',
    iconClass: 'text-[#10B981]',
  },
  changes_detected: {
    headline: 'Integrity changes detected',
    containerClass: 'bg-[#2B1220] border-[#7F1D3A]',
    iconClass: 'text-[#FB7185]',
  },
  completed_with_warnings: {
    headline: 'Scan completed with unreadable or skipped entries',
    containerClass: 'bg-[#2B1E0E] border-[#784A12]',
    iconClass: 'text-[#F59E0B]',
  },
};

export function formatDurationMs(durationMs: number): string {
  return `${durationMs.toFixed(1)} ms`;
}

export type FindingsFilter = 'all' | ScanChangeType;

interface ScanSummaryCardsProps {
  report: ScanReport;
}

export function ScanSummaryCards({ report }: ScanSummaryCardsProps) {
  const skippedOrUnreadable =
    report.summary.unreadable_count + report.summary.skipped_symlink_count;

  return (
    <div className="grid grid-cols-2 sm:grid-cols-5 gap-4">
      <div className="p-4 rounded-xl bg-[#11141C] border border-[#58657E]">
        <p className="text-xs text-[#A3A9B8]">Unchanged</p>
        <p className="mt-2 text-2xl font-semibold font-mono tabular-nums text-[#10B981]">
          {report.summary.unchanged_count}
        </p>
      </div>
      <div className="p-4 rounded-xl bg-[#11141C] border border-[#58657E]">
        <p className="text-xs text-[#A3A9B8]">Modified</p>
        <p className="mt-2 text-2xl font-semibold font-mono tabular-nums text-[#F59E0B]">
          {report.summary.modified_count}
        </p>
      </div>
      <div className="p-4 rounded-xl bg-[#11141C] border border-[#58657E]">
        <p className="text-xs text-[#A3A9B8]">Added</p>
        <p className="mt-2 text-2xl font-semibold font-mono tabular-nums text-[#00E5FF]">
          {report.summary.added_count}
        </p>
      </div>
      <div className="p-4 rounded-xl bg-[#11141C] border border-[#58657E]">
        <p className="text-xs text-[#A3A9B8]">Deleted</p>
        <p className="mt-2 text-2xl font-semibold font-mono tabular-nums text-[#FB7185]">
          {report.summary.deleted_count}
        </p>
      </div>
      <div className="p-4 rounded-xl bg-[#11141C] border border-[#58657E] col-span-2 sm:col-span-1">
        <p className="text-xs text-[#A3A9B8]">Unreadable or skipped</p>
        <p className="mt-2 text-2xl font-semibold font-mono tabular-nums text-[#EEF0F5]">
          {skippedOrUnreadable}
        </p>
      </div>
    </div>
  );
}

interface ScanStatusBannerProps {
  report: ScanReport;
  subtitle?: string;
  action?: ReactNode;
}

export function ScanStatusBanner({ report, subtitle, action }: ScanStatusBannerProps) {
  const statusMeta = STATUS_META[report.status];
  const hasChanges = report.status === 'changes_detected';

  return (
    <div
      role={hasChanges ? 'alert' : 'status'}
      className={`p-5 rounded-xl border flex items-start gap-4 ${statusMeta.containerClass}`}
    >
      {report.status === 'clean' ? (
        <CheckCircle2
          className={`w-4 h-4 shrink-0 mt-1 ${statusMeta.iconClass}`}
          strokeWidth={1.5}
          aria-hidden="true"
        />
      ) : report.status === 'changes_detected' ? (
        <ShieldAlert
          className={`w-4 h-4 shrink-0 mt-1 ${statusMeta.iconClass}`}
          strokeWidth={1.5}
          aria-hidden="true"
        />
      ) : (
        <AlertTriangle
          className={`w-4 h-4 shrink-0 mt-1 ${statusMeta.iconClass}`}
          strokeWidth={1.5}
          aria-hidden="true"
        />
      )}

      <div className="space-y-1 flex-1 min-w-0">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <p className="text-sm font-semibold text-[#EEF0F5]">{statusMeta.headline}</p>
          {action}
        </div>
        {subtitle && (
          <p className="text-xs font-mono tabular-nums text-[#A3A9B8] break-all">{subtitle}</p>
        )}
        <p className="text-xs text-[#A3A9B8] pt-1 leading-relaxed">{report.advisory_note}</p>
      </div>
    </div>
  );
}

interface ScanFindingsTableProps {
  report: ScanReport;
}

export function ScanFindingsTable({ report }: ScanFindingsTableProps) {
  const [filter, setFilter] = useState<FindingsFilter>('all');
  const [searchQuery, setSearchQuery] = useState('');

  const allFindings = useMemo<ScanFinding[]>(() => {
    return [
      ...report.modified,
      ...report.added,
      ...report.deleted,
      ...report.unreadable_or_skipped,
    ];
  }, [report]);

  const counts = useMemo(() => {
    const unreadable = report.unreadable_or_skipped.filter(
      (item) => item.change_type === 'unreadable'
    ).length;
    const skippedSymlink = report.unreadable_or_skipped.filter(
      (item) => item.change_type === 'skipped_symlink'
    ).length;

    return {
      all: allFindings.length,
      modified: report.modified.length,
      added: report.added.length,
      deleted: report.deleted.length,
      unreadable,
      skipped_symlink: skippedSymlink,
    };
  }, [allFindings.length, report]);

  const filteredFindings = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return allFindings.filter((item) => {
      if (filter !== 'all' && item.change_type !== filter) {
        return false;
      }
      if (!q) return true;
      return (
        item.relative_path.toLowerCase().includes(q) ||
        (item.reason ?? '').toLowerCase().includes(q) ||
        (item.current_sha256 ?? '').toLowerCase().includes(q) ||
        (item.baseline_sha256 ?? '').toLowerCase().includes(q)
      );
    });
  }, [allFindings, filter, searchQuery]);

  const filterButtons: Array<{ key: FindingsFilter; label: string }> = [
    { key: 'all', label: `All (${counts.all})` },
    { key: 'modified', label: `Modified (${counts.modified})` },
    { key: 'added', label: `Added (${counts.added})` },
    { key: 'deleted', label: `Deleted (${counts.deleted})` },
    { key: 'unreadable', label: `Unreadable (${counts.unreadable})` },
    { key: 'skipped_symlink', label: `Skipped symlinks (${counts.skipped_symlink})` },
  ];

  return (
    <div className="rounded-2xl bg-[#11141C] border border-[#58657E] overflow-hidden">
      <div className="p-4 border-b border-[#2A3347] flex flex-col xl:flex-row xl:items-center justify-between gap-4">
        <div
          className="flex flex-wrap items-center gap-1 p-1 rounded-xl bg-[#0B0D14] border border-[#58657E]"
          role="group"
          aria-label="Filter findings by change type"
        >
          {filterButtons.map(({ key, label }) => {
            const active = filter === key;
            return (
              <button
                key={key}
                type="button"
                aria-pressed={active}
                onClick={() => setFilter(key)}
                className={`min-h-11 px-3 py-2 rounded-lg text-xs font-medium whitespace-nowrap cursor-pointer transition-colors duration-150 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#00E5FF] ${
                  active
                    ? 'bg-[#00E5FF]/15 text-[#00E5FF] border border-[#00E5FF]/60 font-semibold'
                    : 'text-[#A3A9B8] border border-transparent hover:text-[#EEF0F5] hover:bg-[#1A1E28]'
                }`}
              >
                {label}
              </button>
            );
          })}
        </div>

        <div className="relative w-full xl:w-72">
          <Search
            className="w-4 h-4 text-[#8D95A8] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
            strokeWidth={1.5}
            aria-hidden="true"
          />
          <input
            type="search"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search findings"
            aria-label="Search scan findings"
            className="w-full min-h-11 pl-10 pr-3 py-2 rounded-lg bg-[#0B0D14] border border-[#58657E] text-base sm:text-sm text-[#EEF0F5] placeholder:text-[#8D95A8] focus-visible:outline-2 focus-visible:outline-offset-0 focus-visible:outline-[#00E5FF] focus-visible:border-[#00E5FF]"
          />
        </div>
      </div>

      {filteredFindings.length === 0 ? (
        <p className="px-6 py-10 text-sm text-[#A3A9B8] text-center">
          {allFindings.length === 0
            ? 'All baseline files matched their expected SHA-256 digests with zero skipped entries'
            : 'No findings match the current filter'}
        </p>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-[#2A3347] text-xs font-medium text-[#A3A9B8]">
                <th className="py-3 px-6">Change</th>
                <th className="py-3 px-4">Relative path</th>
                <th className="py-3 px-4">Baseline SHA-256</th>
                <th className="py-3 px-4">Current SHA-256</th>
                <th className="py-3 px-4 text-right">Size</th>
                <th className="py-3 px-6">Reason</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#2A3347]">
              {filteredFindings.map((item, idx) => {
                const meta = CHANGE_META[item.change_type];
                const displaySize = item.current_size_bytes ?? item.baseline_size_bytes;
                return (
                  <tr
                    key={`${item.change_type}-${item.relative_path}-${idx}`}
                    className="hover:bg-[#1A1E28] transition-colors duration-150"
                  >
                    <td className={`py-2 px-6 font-medium whitespace-nowrap ${meta.colorClass}`}>
                      {meta.label}
                    </td>
                    <td className="py-2 px-4 font-mono text-[#EEF0F5] break-all max-w-md">
                      {item.relative_path}
                    </td>
                    <td className="py-2 px-4">
                      <HashCell hash={item.baseline_sha256} tone="secondary" head={10} tail={6} />
                    </td>
                    <td className="py-2 px-4">
                      <HashCell hash={item.current_sha256} tone="accent" head={10} tail={6} />
                    </td>
                    <td className="py-2 px-4 text-right font-mono tabular-nums text-[#A3A9B8] whitespace-nowrap">
                      {formatBytes(displaySize)}
                    </td>
                    <td className="py-2 px-6 text-[#A3A9B8] max-w-xs">
                      {item.reason ?? '—'}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
