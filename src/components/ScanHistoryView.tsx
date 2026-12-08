import { useCallback, useEffect, useState } from 'react';
import {
  Eye,
  FileJson,
  FileSpreadsheet,
  Loader2,
  RefreshCw,
  Search,
  Trash2,
} from 'lucide-react';
import type {
  ExportReportResponse,
  RunScanPayload,
  ScanHistoryItem,
  ScanHistoryResponse,
  ScanHistoryStats,
} from '../types/fileguard';
import {
  formatUtcTimestamp,
  parseJsonResponse,
  triggerBrowserDownload,
} from '../utils/format';
import { HistoryTrendChart } from './IntegrityCharts';

interface ScanHistoryViewProps {
  onOpenScan: (payload: RunScanPayload) => void;
  onHistoryMutated: () => void;
}

type ExtendedScanHistoryResponse = ScanHistoryResponse & {
  limit?: number;
  total_matching?: number;
  has_more?: boolean;
};

type BusyAction = {
  id: number;
  action: 'inspect' | 'json' | 'csv' | 'delete';
};

const STATUS_STYLE: Record<string, { label: string; cls: string }> = {
  clean: { label: 'Clean', cls: 'text-[#10B981]' },
  changes_detected: { label: 'Changes detected', cls: 'text-[#FB7185]' },
  completed_with_warnings: { label: 'Warnings', cls: 'text-[#F59E0B]' },
};

export function ScanHistoryView({ onOpenScan, onHistoryMutated }: ScanHistoryViewProps) {
  const [scans, setScans] = useState<ScanHistoryItem[]>([]);
  const [stats, setStats] = useState<ScanHistoryStats | null>(null);
  const [totalMatching, setTotalMatching] = useState<number | null>(null);
  const [hasMore, setHasMore] = useState(false);
  const [limit, setLimit] = useState(100);
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState('all');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [busyAction, setBusyAction] = useState<BusyAction | null>(null);
  const [confirmDeleteId, setConfirmDeleteId] = useState<number | null>(null);

  const loadHistory = useCallback(async () => {
    setLoading(true);
    setError(null);
    setConfirmDeleteId(null);
    try {
      const params = new URLSearchParams();
      if (statusFilter !== 'all') params.set('status', statusFilter);
      if (search.trim()) params.set('search', search.trim());
      params.set('limit', String(limit));

      const response = await fetch(`/api/history?${params.toString()}`);
      const data = await parseJsonResponse<
        ExtendedScanHistoryResponse & { error?: string }
      >(response);
      if (!response.ok || !data || !Array.isArray(data.scans)) {
        throw new Error(data?.error || 'Failed to query scan history');
      }
      setScans(data.scans);
      setStats(data.stats);
      setTotalMatching(
        typeof data.total_matching === 'number' ? data.total_matching : data.scans.length
      );
      setHasMore(Boolean(data.has_more));
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load scan history');
    } finally {
      setLoading(false);
    }
  }, [limit, search, statusFilter]);

  useEffect(() => {
    void loadHistory();
  }, [loadHistory]);

  const handleInspect = async (scanId: number) => {
    setBusyAction({ id: scanId, action: 'inspect' });
    setError(null);
    try {
      const response = await fetch(`/api/history/${scanId}`);
      const data = await parseJsonResponse<{
        id?: number;
        baseline_name?: string | null;
        report?: RunScanPayload['report'];
        error?: string;
      }>(response);
      if (!response.ok || !data?.report || typeof data.id !== 'number') {
        throw new Error(data?.error || `Failed to load scan #${scanId}`);
      }
      onOpenScan({
        scan_id: data.id,
        baseline_name: data.baseline_name ?? null,
        report: data.report,
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to inspect scan');
    } finally {
      setBusyAction(null);
    }
  };

  const handleExportRow = async (scanId: number, format: 'json' | 'csv') => {
    setBusyAction({ id: scanId, action: format });
    setError(null);
    try {
      const response = await fetch('/api/reports/export', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ format, scanId, saveToDisk: false }),
      });
      const data = await parseJsonResponse<ExportReportResponse & { error?: string }>(
        response
      );
      if (!response.ok || !data?.filename || typeof data.content !== 'string') {
        throw new Error(data?.error || 'Export failed');
      }
      triggerBrowserDownload(data.filename, data.mime_type, data.content);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Export failed');
    } finally {
      setBusyAction(null);
    }
  };

  const handleDeleteRow = async (scanId: number) => {
    setBusyAction({ id: scanId, action: 'delete' });
    setError(null);
    try {
      const response = await fetch(`/api/history/${scanId}`, { method: 'DELETE' });
      const data = await parseJsonResponse<{ error?: string }>(response);
      if (!response.ok) {
        throw new Error(data?.error || 'Delete failed');
      }
      setConfirmDeleteId(null);
      await loadHistory();
      onHistoryMutated();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Delete failed');
    } finally {
      setBusyAction(null);
    }
  };

  const hasActiveFilters = search.trim() !== '' || statusFilter !== 'all';

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div className="space-y-1">
          <h1 className="text-2xl sm:text-3xl font-semibold tracking-tight text-[#EEF0F5]">
            Scan history
          </h1>
          <p className="text-sm text-[#A3A9B8]">
            Local audit trail storing scan timestamps, target paths, digests, and finding counts
          </p>
        </div>

        <button
          type="button"
          onClick={() => void loadHistory()}
          disabled={loading}
          className="fg-btn-secondary shrink-0"
        >
          <RefreshCw
            className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`}
            strokeWidth={1.5}
            aria-hidden="true"
          />
          Refresh history
        </button>
      </div>

      {stats && (
        <section
          aria-label="Scan history summary"
          className="rounded-xl bg-[#11141C] border border-white/15 overflow-hidden"
        >
          <dl className="grid grid-cols-2 lg:grid-cols-4 divide-y sm:divide-y-0 sm:divide-x divide-white/10">
            <div className="p-4">
              <dt className="text-xs text-[#A3A9B8]">Total scans</dt>
              <dd className="mt-1 text-2xl font-semibold font-mono tabular-nums text-[#EEF0F5]">
                {stats.total_scans}
              </dd>
            </div>
            <div className="p-4">
              <dt className="text-xs text-[#A3A9B8]">Clean scans</dt>
              <dd className="mt-1 text-2xl font-semibold font-mono tabular-nums text-[#10B981]">
                {stats.clean_scans}
              </dd>
            </div>
            <div className="p-4">
              <dt className="text-xs text-[#A3A9B8]">Changes detected</dt>
              <dd className="mt-1 text-2xl font-semibold font-mono tabular-nums text-[#FB7185]">
                {stats.alert_scans}
              </dd>
            </div>
            <div className="p-4">
              <dt className="text-xs text-[#A3A9B8]">Completed with warnings</dt>
              <dd className="mt-1 text-2xl font-semibold font-mono tabular-nums text-[#F59E0B]">
                {stats.warning_scans}
              </dd>
            </div>
          </dl>
        </section>
      )}

      {scans.length > 0 && (
        <HistoryTrendChart scans={scans} onSelectScan={(id) => void handleInspect(id)} />
      )}

      {error && (
        <div
          role="alert"
          className="rounded-xl bg-[#2B1220] border border-[#9F1239] px-4 py-3 text-xs text-[#FECDD3]"
        >
          {error}
        </div>
      )}

      <div
        className="rounded-xl bg-[#11141C] border border-white/15 overflow-hidden"
        aria-busy={loading}
      >
        <div className="p-4 border-b border-white/10 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="relative flex-1 max-w-md">
            <Search
              className="w-4 h-4 text-[#8892A6] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
              strokeWidth={1.5}
              aria-hidden="true"
            />
            <input
              type="search"
              value={search}
              onChange={(e) => {
                setSearch(e.target.value);
                setLimit(100);
              }}
              placeholder="Search directory or baseline"
              aria-label="Filter scan history"
              className="w-full min-h-11 pl-9 pr-3 py-2 rounded-lg bg-[#1A1E28] border border-[#5E6E8B] text-base sm:text-xs text-[#EEF0F5] placeholder:text-[#8892A6] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#00E5FF]"
            />
          </div>

          <select
            value={statusFilter}
            onChange={(e) => {
              setStatusFilter(e.target.value);
              setLimit(100);
            }}
            aria-label="Filter by scan status"
            className="min-h-11 px-3 py-2 rounded-lg bg-[#1A1E28] border border-[#5E6E8B] text-base sm:text-xs text-[#EEF0F5] cursor-pointer focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#00E5FF]"
          >
            <option value="all">All statuses</option>
            <option value="clean">Clean</option>
            <option value="changes_detected">Changes detected</option>
            <option value="completed_with_warnings">Completed with warnings</option>
          </select>
        </div>

        {(hasMore || (totalMatching !== null && totalMatching > scans.length)) && (
          <div
            role="status"
            className="px-4 py-3 border-b border-white/10 bg-[#1A1E28]/70 flex flex-wrap items-center justify-between gap-3 text-xs text-[#A3A9B8]"
          >
            <span>
              Showing latest{' '}
              <span className="font-mono tabular-nums text-[#EEF0F5]">{scans.length}</span> of{' '}
              <span className="font-mono tabular-nums text-[#EEF0F5]">{totalMatching}</span>{' '}
              matching scans
              {limit >= 500 && hasMore
                ? ' (display cap of 500 reached; filter to narrow older entries)'
                : ''}
            </span>
            {limit < 500 && hasMore && (
              <button
                type="button"
                onClick={() => setLimit((prev) => Math.min(prev + 100, 500))}
                disabled={loading}
                className="fg-btn-secondary !min-h-11 !py-2 !px-3 !text-xs"
              >
                Load more
              </button>
            )}
          </div>
        )}

        {loading ? (
          <div className="overflow-x-auto">
            <span className="sr-only" role="status">
              Loading scan history
            </span>
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-white/10 text-xs font-medium text-[#8892A6]">
                  <th scope="col" className="py-3 px-4">ID</th>
                  <th scope="col" className="py-3 px-4">Scanned (UTC)</th>
                  <th scope="col" className="py-3 px-4">Status</th>
                  <th scope="col" className="py-3 px-4">Target directory</th>
                  <th scope="col" className="py-3 px-3 text-right">Modified</th>
                  <th scope="col" className="py-3 px-3 text-right">Added</th>
                  <th scope="col" className="py-3 px-3 text-right">Deleted</th>
                  <th scope="col" className="py-3 px-4 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/10">
                {[0, 1, 2, 3].map((rowIdx) => (
                  <tr key={rowIdx}>
                    <td className="py-4 px-4">
                      <div className="h-4 w-10 rounded bg-[#1A1E28]" />
                    </td>
                    <td className="py-4 px-4">
                      <div className="h-4 w-36 rounded bg-[#1A1E28]" />
                    </td>
                    <td className="py-4 px-4">
                      <div className="h-4 w-24 rounded bg-[#1A1E28]" />
                    </td>
                    <td className="py-4 px-4">
                      <div className="h-4 w-48 rounded bg-[#1A1E28]" />
                    </td>
                    <td className="py-4 px-3">
                      <div className="h-4 w-8 ml-auto rounded bg-[#1A1E28]" />
                    </td>
                    <td className="py-4 px-3">
                      <div className="h-4 w-8 ml-auto rounded bg-[#1A1E28]" />
                    </td>
                    <td className="py-4 px-3">
                      <div className="h-4 w-8 ml-auto rounded bg-[#1A1E28]" />
                    </td>
                    <td className="py-4 px-4">
                      <div className="h-8 w-40 ml-auto rounded bg-[#1A1E28]" />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : scans.length === 0 ? (
          <div className="p-8 text-center space-y-3">
            <p className="text-xs text-[#A3A9B8]">
              {hasActiveFilters
                ? 'No scan records match your current search or status filter'
                : 'No scan history records found yet. Run an integrity scan to populate the audit log'}
            </p>
            {hasActiveFilters && (
              <button
                type="button"
                onClick={() => {
                  setSearch('');
                  setStatusFilter('all');
                  setLimit(100);
                }}
                className="fg-btn-secondary !text-xs"
              >
                Reset filters
              </button>
            )}
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-white/10 text-xs font-medium text-[#8892A6]">
                  <th scope="col" className="py-3 px-4">ID</th>
                  <th scope="col" className="py-3 px-4">Scanned (UTC)</th>
                  <th scope="col" className="py-3 px-4">Status</th>
                  <th scope="col" className="py-3 px-4">Target directory</th>
                  <th scope="col" className="py-3 px-3 text-right">Modified</th>
                  <th scope="col" className="py-3 px-3 text-right">Added</th>
                  <th scope="col" className="py-3 px-3 text-right">Deleted</th>
                  <th scope="col" className="py-3 px-4 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/10 text-xs">
                {scans.map((scan) => {
                  const st = STATUS_STYLE[scan.status] ?? {
                    label: scan.status,
                    cls: 'text-[#A3A9B8]',
                  };
                  const isBusy = busyAction?.id === scan.id;
                  const isConfirmingDelete = confirmDeleteId === scan.id;
                  return (
                    <tr
                      key={scan.id}
                      aria-busy={isBusy}
                      className="hover:bg-[#1A1E28]/70 transition-colors"
                    >
                      <td className="py-3 px-4 font-mono tabular-nums text-[#8892A6]">
                        #{scan.id}
                      </td>
                      <td className="py-3 px-4 font-mono tabular-nums text-[#A3A9B8] whitespace-nowrap">
                        {formatUtcTimestamp(scan.scanned_at)}
                      </td>
                      <td className={`py-3 px-4 font-medium whitespace-nowrap ${st.cls}`}>
                        {st.label}
                      </td>
                      <td className="py-3 px-4 font-mono text-[#EEF0F5] break-all min-w-[180px]">
                        {scan.target_directory}
                      </td>
                      <td className="py-3 px-3 text-right font-mono tabular-nums text-[#F59E0B]">
                        {scan.summary.modified_count}
                      </td>
                      <td className="py-3 px-3 text-right font-mono tabular-nums text-[#00E5FF]">
                        {scan.summary.added_count}
                      </td>
                      <td className="py-3 px-3 text-right font-mono tabular-nums text-[#FB7185]">
                        {scan.summary.deleted_count}
                      </td>
                      <td
                        className="py-3 px-4 text-right whitespace-nowrap"
                        onKeyDown={(e) => {
                          if (e.key === 'Escape' && isConfirmingDelete) {
                            setConfirmDeleteId(null);
                          }
                        }}
                      >
                        {isConfirmingDelete ? (
                          <div
                            role="group"
                            aria-label={`Confirm deletion for scan #${scan.id}`}
                            className="inline-flex items-center gap-2"
                          >
                            <button
                              type="button"
                              disabled={isBusy}
                              onClick={() => void handleDeleteRow(scan.id)}
                              aria-label={`Confirm delete scan #${scan.id}`}
                              className="fg-btn-danger !min-h-11 !px-3 !py-2 !text-xs"
                            >
                              {isBusy && busyAction?.action === 'delete' ? (
                                <Loader2
                                  className="w-4 h-4 animate-spin"
                                  strokeWidth={1.5}
                                  aria-hidden="true"
                                />
                              ) : null}
                              Confirm delete
                            </button>
                            <button
                              type="button"
                              disabled={isBusy}
                              onClick={() => setConfirmDeleteId(null)}
                              aria-label={`Cancel deleting scan #${scan.id}`}
                              className="fg-btn-secondary !min-h-11 !px-3 !py-2 !text-xs"
                            >
                              Cancel
                            </button>
                          </div>
                        ) : (
                          <div className="inline-flex items-center gap-2">
                            <button
                              type="button"
                              disabled={isBusy}
                              onClick={() => void handleInspect(scan.id)}
                              title="Inspect scan results"
                              className="inline-flex items-center justify-center min-h-11 min-w-11 p-2 rounded-lg bg-[#1A1E28] border border-[#5E6E8B] text-[#00E5FF] hover:bg-[#222836] hover:border-[#00E5FF] cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#00E5FF]"
                            >
                              {isBusy && busyAction?.action === 'inspect' ? (
                                <Loader2
                                  className="w-4 h-4 animate-spin"
                                  strokeWidth={1.5}
                                  aria-hidden="true"
                                />
                              ) : (
                                <Eye className="w-4 h-4" strokeWidth={1.5} aria-hidden="true" />
                              )}
                              <span className="sr-only">Inspect scan #{scan.id}</span>
                            </button>
                            <button
                              type="button"
                              disabled={isBusy}
                              onClick={() => void handleExportRow(scan.id, 'json')}
                              title="Export JSON"
                              className="inline-flex items-center justify-center min-h-11 min-w-11 p-2 rounded-lg bg-[#1A1E28] border border-[#5E6E8B] text-[#EEF0F5] hover:bg-[#222836] hover:text-[#00E5FF] cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#00E5FF]"
                            >
                              {isBusy && busyAction?.action === 'json' ? (
                                <Loader2
                                  className="w-4 h-4 animate-spin"
                                  strokeWidth={1.5}
                                  aria-hidden="true"
                                />
                              ) : (
                                <FileJson
                                  className="w-4 h-4"
                                  strokeWidth={1.5}
                                  aria-hidden="true"
                                />
                              )}
                              <span className="sr-only">Export scan #{scan.id} as JSON</span>
                            </button>
                            <button
                              type="button"
                              disabled={isBusy}
                              onClick={() => void handleExportRow(scan.id, 'csv')}
                              title="Export CSV"
                              className="inline-flex items-center justify-center min-h-11 min-w-11 p-2 rounded-lg bg-[#1A1E28] border border-[#5E6E8B] text-[#EEF0F5] hover:bg-[#222836] hover:text-[#00E5FF] cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#00E5FF]"
                            >
                              {isBusy && busyAction?.action === 'csv' ? (
                                <Loader2
                                  className="w-4 h-4 animate-spin"
                                  strokeWidth={1.5}
                                  aria-hidden="true"
                                />
                              ) : (
                                <FileSpreadsheet
                                  className="w-4 h-4"
                                  strokeWidth={1.5}
                                  aria-hidden="true"
                                />
                              )}
                              <span className="sr-only">Export scan #{scan.id} as CSV</span>
                            </button>
                            <button
                              type="button"
                              disabled={isBusy}
                              onClick={() => setConfirmDeleteId(scan.id)}
                              title="Delete scan record"
                              className="inline-flex items-center justify-center min-h-11 min-w-11 p-2 rounded-lg bg-[#1A1E28] border border-[#5E6E8B] text-[#A3A9B8] hover:bg-[#2B1220] hover:text-[#FECDD3] hover:border-[#FB7185] cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#00E5FF]"
                            >
                              <Trash2 className="w-4 h-4" strokeWidth={1.5} aria-hidden="true" />
                              <span className="sr-only">Delete scan #{scan.id}</span>
                            </button>
                          </div>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
