import { useState } from 'react';
import type { ScanHistoryItem, ScanSummary } from '../types/fileguard';
import { formatUtcTimestamp } from '../utils/format';

interface ScanBreakdownChartProps {
  summary: ScanSummary;
  title?: string;
}

const BREAKDOWN_SERIES: Array<{
  key: keyof ScanSummary;
  label: string;
  color: string;
}> = [
  { key: 'unchanged_count', label: 'Unchanged', color: '#10B981' },
  { key: 'modified_count', label: 'Modified', color: '#F59E0B' },
  { key: 'added_count', label: 'Added', color: '#00E5FF' },
  { key: 'deleted_count', label: 'Deleted', color: '#FB7185' },
  { key: 'unreadable_count', label: 'Unreadable', color: '#C084FC' },
  { key: 'skipped_symlink_count', label: 'Skipped symlinks', color: '#A3A9B8' },
];

export function ScanBreakdownChart({
  summary,
  title = 'Integrity finding breakdown',
}: ScanBreakdownChartProps) {
  const [hoveredKey, setHoveredKey] = useState<string | null>(null);
  const rows = BREAKDOWN_SERIES.map((item) => ({
    ...item,
    value: summary[item.key],
  }));
  const totalCount = Math.max(
    1,
    rows.reduce((sum, r) => sum + r.value, 0)
  );
  const maxVal = Math.max(1, ...rows.map((r) => r.value));

  return (
    <section
      aria-label={title}
      className="rounded-xl bg-[#11141C] border border-[#58657E] p-6 space-y-4"
    >
      <div className="flex items-center justify-between gap-4">
        <h3 className="text-sm font-semibold text-[#EEF0F5]">{title}</h3>
        <span className="text-xs font-mono tabular-nums text-[#A3A9B8]">
          {summary.total_scanned_files} scanned
        </span>
      </div>

      <div
        aria-hidden="true"
        className="h-3 w-full rounded-lg bg-[#0B0D14] border border-[#58657E] overflow-hidden flex"
      >
        {rows.map((row) => {
          if (row.value === 0) return null;
          const sharePct = (row.value / totalCount) * 100;
          const isHovered = hoveredKey === row.key;
          return (
            <div
              key={row.key}
              className="h-full transition-opacity duration-150 ease-[cubic-bezier(0.22,1,0.36,1)]"
              style={{
                width: `${sharePct}%`,
                backgroundColor: row.color,
                opacity: hoveredKey && !isHovered ? 0.35 : 1,
              }}
            />
          );
        })}
      </div>

      <dl className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4">
        {rows.map((row) => {
          const ratio = row.value / maxVal;
          const sharePct = ((row.value / totalCount) * 100).toFixed(1);
          const isHovered = hoveredKey === row.key;

          return (
            <div
              key={row.key}
              onMouseEnter={() => setHoveredKey(row.key)}
              onMouseLeave={() => setHoveredKey(null)}
              className="space-y-2 p-3 rounded-lg bg-[#0B0D14] border border-[#2A3347]"
            >
              <div className="flex items-center justify-between gap-2 text-xs">
                <dt className="inline-flex items-center gap-2 min-w-0">
                  <span
                    className="w-3 h-3 rounded-xs shrink-0"
                    style={{ backgroundColor: row.color }}
                    aria-hidden="true"
                  />
                  <span className={isHovered ? 'text-[#EEF0F5] font-medium' : 'text-[#A3A9B8]'}>
                    {row.label}
                  </span>
                </dt>
                <dd className="font-mono tabular-nums text-[#EEF0F5] shrink-0">
                  {row.value}{' '}
                  <span className="text-[#8D95A8]">({sharePct}%)</span>
                </dd>
              </div>
              <div
                aria-hidden="true"
                className="h-2 w-full rounded bg-[#11141C] overflow-hidden"
              >
                <div
                  className="h-full w-full rounded origin-left transition-[transform,opacity] duration-150 ease-[cubic-bezier(0.22,1,0.36,1)]"
                  style={{
                    transform: `scaleX(${ratio})`,
                    backgroundColor: row.color,
                    opacity: hoveredKey && !isHovered ? 0.45 : 1,
                  }}
                />
              </div>
            </div>
          );
        })}
      </dl>
    </section>
  );
}

interface HistoryTrendChartProps {
  scans: ScanHistoryItem[];
  onSelectScan?: (scanId: number) => void;
}

export function HistoryTrendChart({ scans, onSelectScan }: HistoryTrendChartProps) {
  const [activeScanId, setActiveScanId] = useState<number | null>(null);
  const recent = [...scans].slice(0, 12).reverse();

  if (recent.length === 0) {
    return null;
  }

  const totals = recent.map(
    (s) =>
      s.summary.modified_count +
      s.summary.added_count +
      s.summary.deleted_count +
      s.summary.unreadable_count
  );
  const maxEvents = Math.max(1, ...totals);
  const midTick = Math.ceil(maxEvents / 2);
  const activeScan = recent.find((s) => s.id === activeScanId) ?? null;

  return (
    <section
      aria-label="Detected integrity events across recent scans"
      className="rounded-xl bg-[#11141C] border border-[#58657E] p-6 space-y-4"
    >
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h3 className="text-sm font-semibold text-[#EEF0F5]">
            Detected integrity events across recent scans
          </h3>
          <p className="text-xs text-[#A3A9B8] mt-1 font-mono tabular-nums" aria-live="polite">
            {activeScan
              ? `Scan #${activeScan.id} (${formatUtcTimestamp(activeScan.scanned_at)}): ${activeScan.summary.modified_count} modified, ${activeScan.summary.added_count} added, ${activeScan.summary.deleted_count} deleted, ${activeScan.summary.unreadable_count} unreadable`
              : 'Hover, focus, or select a bar to inspect that recorded scan'}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-4 text-xs text-[#A3A9B8]">
          <span className="inline-flex items-center gap-2">
            <span className="w-3 h-3 rounded-xs bg-[#F59E0B]" aria-hidden="true" />
            Modified
          </span>
          <span className="inline-flex items-center gap-2">
            <span className="w-3 h-3 rounded-xs bg-[#00E5FF]" aria-hidden="true" />
            Added
          </span>
          <span className="inline-flex items-center gap-2">
            <span className="w-3 h-3 rounded-xs bg-[#FB7185]" aria-hidden="true" />
            Deleted
          </span>
          <span className="inline-flex items-center gap-2">
            <span className="w-3 h-3 rounded-xs bg-[#C084FC]" aria-hidden="true" />
            Unreadable
          </span>
        </div>
      </div>

      <div className="flex items-stretch gap-3">
        <div
          aria-hidden="true"
          className="flex flex-col justify-between text-right text-xs font-mono tabular-nums text-[#8D95A8] py-1 pb-8 select-none shrink-0"
        >
          <span>{maxEvents}</span>
          <span>{midTick}</span>
          <span>0</span>
        </div>

        <div className="flex-1 overflow-x-auto">
          <div className="flex items-end justify-between gap-2 min-w-max sm:min-w-0 h-44 pt-2 border-b border-[#58657E] pb-2">
            {recent.map((scan) => {
              const total =
                scan.summary.modified_count +
                scan.summary.added_count +
                scan.summary.deleted_count +
                scan.summary.unreadable_count;
              const barHeightPct = total === 0 ? 4 : Math.max(4, (total / maxEvents) * 100);
              const modPct = total > 0 ? (scan.summary.modified_count / total) * 100 : 0;
              const addPct = total > 0 ? (scan.summary.added_count / total) * 100 : 0;
              const delPct = total > 0 ? (scan.summary.deleted_count / total) * 100 : 0;
              const unrPct = total > 0 ? (scan.summary.unreadable_count / total) * 100 : 0;

              return (
                <button
                  key={scan.id}
                  type="button"
                  onMouseEnter={() => setActiveScanId(scan.id)}
                  onMouseLeave={() => setActiveScanId(null)}
                  onFocus={() => setActiveScanId(scan.id)}
                  onBlur={() => setActiveScanId(null)}
                  onClick={() => onSelectScan?.(scan.id)}
                  aria-label={`Inspect scan #${scan.id} (${formatUtcTimestamp(scan.scanned_at)}): ${total} events (${scan.summary.modified_count} modified, ${scan.summary.added_count} added, ${scan.summary.deleted_count} deleted, ${scan.summary.unreadable_count} unreadable)`}
                  className="group flex-1 min-w-11 min-h-11 flex flex-col items-center justify-end h-full gap-2 px-1 cursor-pointer rounded-md focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#00E5FF]"
                >
                  <div
                    className="w-8 rounded-t overflow-hidden flex flex-col-reverse border border-[#58657E] group-hover:border-[#00E5FF] group-focus-visible:border-[#00E5FF] transition-colors duration-150 ease-[cubic-bezier(0.22,1,0.36,1)]"
                    style={{ height: `${barHeightPct}%` }}
                  >
                    {total === 0 ? (
                      <div className="w-full h-full bg-[#10B981]/60" />
                    ) : (
                      <>
                        {modPct > 0 && (
                          <div style={{ height: `${modPct}%`, backgroundColor: '#F59E0B' }} />
                        )}
                        {addPct > 0 && (
                          <div style={{ height: `${addPct}%`, backgroundColor: '#00E5FF' }} />
                        )}
                        {delPct > 0 && (
                          <div style={{ height: `${delPct}%`, backgroundColor: '#FB7185' }} />
                        )}
                        {unrPct > 0 && (
                          <div style={{ height: `${unrPct}%`, backgroundColor: '#C084FC' }} />
                        )}
                      </>
                    )}
                  </div>
                  <span className="text-xs font-mono tabular-nums text-[#8D95A8] group-hover:text-[#00E5FF] group-focus-visible:text-[#00E5FF] transition-colors duration-150">
                    #{scan.id}
                  </span>
                </button>
              );
            })}
          </div>
        </div>
      </div>

      <table className="sr-only">
        <caption>Recent integrity scan event counts</caption>
        <thead>
          <tr>
            <th>Scan</th>
            <th>Timestamp</th>
            <th>Modified</th>
            <th>Added</th>
            <th>Deleted</th>
            <th>Unreadable</th>
          </tr>
        </thead>
        <tbody>
          {recent.map((scan) => (
            <tr key={scan.id}>
              <td>#{scan.id}</td>
              <td>{formatUtcTimestamp(scan.scanned_at)}</td>
              <td>{scan.summary.modified_count}</td>
              <td>{scan.summary.added_count}</td>
              <td>{scan.summary.deleted_count}</td>
              <td>{scan.summary.unreadable_count}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </section>
  );
}
