import { useEffect, useState } from 'react';
import {
  Download,
  FileJson,
  FileSpreadsheet,
  HardDriveDownload,
} from 'lucide-react';
import type {
  ExportReportResponse,
  NavSection,
  RunScanPayload,
} from '../types/fileguard';
import {
  formatUtcTimestamp,
  parseJsonResponse,
  triggerBrowserDownload,
} from '../utils/format';
import { ScanBreakdownChart } from './IntegrityCharts';
import {
  formatDurationMs,
  ScanFindingsTable,
  ScanStatusBanner,
  ScanSummaryCards,
} from './ScanFindingsPanel';

interface ScanResultsViewProps {
  activeScan: RunScanPayload | null;
  onNavigate: (section: NavSection) => void;
}

export function ScanResultsView({ activeScan, onNavigate }: ScanResultsViewProps) {
  const [exporting, setExporting] = useState<string | null>(null);
  const [exportNotice, setExportNotice] = useState<string | null>(null);
  const [exportError, setExportError] = useState<string | null>(null);

  useEffect(() => {
    setExportNotice(null);
    setExportError(null);
  }, [activeScan?.scan_id, activeScan?.report.scanned_at]);

  const handleExport = async (format: 'json' | 'csv', saveToDisk: boolean) => {
    if (!activeScan) return;
    const key = `${format}-${saveToDisk ? 'disk' : 'dl'}`;
    setExporting(key);
    setExportNotice(null);
    setExportError(null);

    try {
      const response = await fetch('/api/reports/export', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          format,
          scanId: activeScan.scan_id ?? null,
          report: activeScan.scan_id ? null : activeScan.report,
          saveToDisk,
        }),
      });
      const payload = await parseJsonResponse<ExportReportResponse & { error?: string }>(
        response
      );
      if (!response.ok || !payload) {
        throw new Error(
          payload?.error ||
            `Failed to export ${format.toUpperCase()} report (HTTP ${response.status})`
        );
      }
      if (saveToDisk && payload.saved_path) {
        setExportNotice(`Saved ${format.toUpperCase()} report to ${payload.saved_path}`);
      } else {
        triggerBrowserDownload(payload.filename, payload.mime_type, payload.content);
        setExportNotice(`Downloaded ${payload.filename}`);
      }
    } catch (err) {
      setExportError(err instanceof Error ? err.message : 'Report export failed');
    } finally {
      setExporting(null);
    }
  };

  if (!activeScan) {
    return (
      <div className="space-y-6">
        <div className="space-y-1">
          <h1 className="text-2xl sm:text-3xl font-semibold tracking-tight text-[#EEF0F5]">
            Scan results
          </h1>
          <p className="text-sm text-[#A3A9B8]">
            Search findings, compare SHA-256 digests, and export JSON or CSV audit reports
          </p>
        </div>

        <div className="rounded-xl bg-[#11141C] border border-[#58657E] p-10 text-center space-y-4">
          <p className="text-base font-medium text-[#EEF0F5]">No scan report loaded</p>
          <p className="text-xs text-[#A3A9B8] max-w-md mx-auto">
            Run an integrity scan or pick a recorded scan from history to inspect findings and
            export reports
          </p>
          <div className="flex flex-wrap items-center justify-center gap-3 pt-1">
            <button
              type="button"
              onClick={() => onNavigate('run-scan')}
              className="inline-flex items-center justify-center min-h-11 px-4 py-2 rounded-lg text-sm font-semibold text-[#04101E] bg-[#00E5FF] hover:bg-[#33ECFF] active:scale-[0.98] cursor-pointer transition-colors duration-150 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#00E5FF]"
            >
              Run integrity scan
            </button>
            <button
              type="button"
              onClick={() => onNavigate('scan-history')}
              className="inline-flex items-center justify-center min-h-11 px-4 py-2 rounded-lg text-sm font-medium text-[#EEF0F5] bg-[#1A1E28] border border-[#58657E] hover:bg-[#232836] hover:border-[#7A90B3] active:scale-[0.98] cursor-pointer transition-colors duration-150 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#00E5FF]"
            >
              Open scan history
            </button>
          </div>
        </div>
      </div>
    );
  }

  const { report } = activeScan;

  return (
    <div className="space-y-6">
      <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-4">
        <div className="space-y-1 min-w-0">
          <h1 className="text-2xl sm:text-3xl font-semibold tracking-tight text-[#EEF0F5]">
            Scan results {activeScan.scan_id ? `#${activeScan.scan_id}` : ''}
          </h1>
          <p className="text-xs font-mono text-[#A3A9B8] break-all">
            {report.target_directory} · {formatUtcTimestamp(report.scanned_at)} ·{' '}
            {formatDurationMs(report.duration_ms)}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={() => void handleExport('json', false)}
            disabled={exporting !== null}
            aria-busy={exporting === 'json-dl'}
            className="inline-flex items-center justify-center gap-2 min-h-11 px-4 py-2 rounded-lg text-xs font-semibold text-[#04101E] bg-[#00E5FF] hover:bg-[#33ECFF] active:scale-[0.98] cursor-pointer transition-colors duration-150 whitespace-nowrap disabled:opacity-50 disabled:cursor-not-allowed focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#00E5FF]"
          >
            <FileJson className="w-4 h-4" strokeWidth={1.5} aria-hidden="true" />
            {exporting === 'json-dl' ? 'Exporting JSON...' : 'Export JSON'}
          </button>
          <button
            type="button"
            onClick={() => void handleExport('csv', false)}
            disabled={exporting !== null}
            aria-busy={exporting === 'csv-dl'}
            className="inline-flex items-center justify-center gap-2 min-h-11 px-4 py-2 rounded-lg text-xs font-medium text-[#EEF0F5] bg-[#1A1E28] border border-[#58657E] hover:bg-[#232836] hover:border-[#7A90B3] active:scale-[0.98] cursor-pointer transition-colors duration-150 whitespace-nowrap disabled:opacity-50 disabled:cursor-not-allowed focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#00E5FF]"
          >
            <FileSpreadsheet className="w-4 h-4" strokeWidth={1.5} aria-hidden="true" />
            {exporting === 'csv-dl' ? 'Exporting CSV...' : 'Export CSV'}
          </button>
          <button
            type="button"
            onClick={() => void handleExport('json', true)}
            disabled={exporting !== null}
            aria-busy={exporting === 'json-disk'}
            className="inline-flex items-center justify-center gap-2 min-h-11 px-4 py-2 rounded-lg text-xs font-medium text-[#A3A9B8] bg-[#11141C] border border-[#58657E] hover:text-[#EEF0F5] hover:bg-[#1A1E28] active:scale-[0.98] cursor-pointer transition-colors duration-150 whitespace-nowrap disabled:opacity-50 disabled:cursor-not-allowed focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#00E5FF]"
          >
            <HardDriveDownload className="w-4 h-4" strokeWidth={1.5} aria-hidden="true" />
            {exporting === 'json-disk' ? 'Saving JSON...' : 'Save JSON to reports directory'}
          </button>
        </div>
      </div>

      {exportNotice && (
        <div
          role="status"
          className="rounded-xl bg-[#0D2622] border border-[#145345] px-4 py-3 text-xs text-[#A7F3D0] flex items-center gap-2"
        >
          <Download
            className="w-4 h-4 text-[#10B981] shrink-0"
            strokeWidth={1.5}
            aria-hidden="true"
          />
          <span className="font-mono break-all">{exportNotice}</span>
        </div>
      )}

      {exportError && (
        <div
          role="alert"
          className="rounded-xl bg-[#2B1220] border border-[#7F1D3A] px-4 py-3 text-xs text-[#FECDD3]"
        >
          {exportError}
        </div>
      )}

      <ScanStatusBanner report={report} />

      <ScanSummaryCards report={report} />

      <ScanBreakdownChart summary={report.summary} />

      <ScanFindingsTable key={activeScan.scan_id ?? report.scanned_at} report={report} />
    </div>
  );
}
