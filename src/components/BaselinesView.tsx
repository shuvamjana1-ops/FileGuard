import { useEffect, useRef, useState, type KeyboardEvent } from 'react';
import { AlertTriangle, Check, CheckCircle2, Copy, Search } from 'lucide-react';
import type {
  BaselineSummary,
  LoadedBaselinePayload,
  ManifestValidationResponse,
  NavSection,
} from '../types/fileguard';
import {
  formatBytes,
  formatUtcTimestamp,
  parseJsonResponse,
  toManifestRows,
  truncateHash,
} from '../utils/format';

interface BaselinesViewProps {
  baselines: BaselineSummary[];
  selectedName: string | null;
  onSelectName: (name: string) => void;
  onNavigate?: (section: NavSection) => void;
}

export function BaselinesView({
  baselines,
  selectedName,
  onSelectName,
  onNavigate,
}: BaselinesViewProps) {
  const [activeTab, setActiveTab] = useState<'saved' | 'validator'>('saved');
  const [loaded, setLoaded] = useState<LoadedBaselinePayload | null>(null);
  const [loadingManifest, setLoadingManifest] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [searchQuery, setSearchQuery] = useState('');
  const [expandedHashPath, setExpandedHashPath] = useState<string | null>(null);
  const [copiedHash, setCopiedHash] = useState<string | null>(null);
  const [copyStatusMessage, setCopyStatusMessage] = useState<string | null>(null);
  const [copyError, setCopyError] = useState<string | null>(null);

  const [rawJson, setRawJson] = useState('');
  const [validating, setValidating] = useState(false);
  const [validationResult, setValidationResult] = useState<ManifestValidationResponse | null>(null);

  const savedTabRef = useRef<HTMLButtonElement | null>(null);
  const validatorTabRef = useRef<HTMLButtonElement | null>(null);

  const activeName = selectedName ?? (baselines[0]?.name || null);

  useEffect(() => {
    if (!activeName) {
      setLoaded(null);
      setLoadError(null);
      return;
    }

    let cancelled = false;
    setLoadingManifest(true);
    setLoadError(null);
    setExpandedHashPath(null);

    fetch(`/api/baselines/${encodeURIComponent(activeName)}`)
      .then(async (res) => {
        const body = await parseJsonResponse<LoadedBaselinePayload & { error?: string }>(res);
        if (!res.ok || !body?.manifest) {
          throw new Error(body?.error || 'Failed to load baseline manifest');
        }
        return body as LoadedBaselinePayload;
      })
      .then((data) => {
        if (!cancelled) {
          setLoaded(data);
        }
      })
      .catch((err) => {
        if (!cancelled) {
          setLoaded(null);
          setLoadError(err instanceof Error ? err.message : 'Unable to load manifest');
        }
      })
      .finally(() => {
        if (!cancelled) {
          setLoadingManifest(false);
        }
      });

    return () => {
      cancelled = true;
    };
  }, [activeName]);

  const handleCopyHash = async (sha256: string, relativePath: string) => {
    setCopyError(null);
    try {
      if (!navigator.clipboard?.writeText) {
        throw new Error('Clipboard API is unavailable in this browser context');
      }
      await navigator.clipboard.writeText(sha256);
      setCopiedHash(sha256);
      setCopyStatusMessage(`Copied SHA-256 digest for ${relativePath}`);
      setTimeout(() => {
        setCopiedHash((prev) => (prev === sha256 ? null : prev));
      }, 1500);
    } catch (err) {
      setCopiedHash(null);
      setCopyStatusMessage(null);
      setCopyError(
        err instanceof Error
          ? `${err.message}. Click the digest to expand and copy manually`
          : 'Unable to copy to clipboard. Click the digest to expand and copy manually'
      );
    }
  };

  const handleValidateJson = async () => {
    if (!rawJson.trim()) {
      setValidationResult({
        valid: false,
        error: 'Paste a JSON baseline manifest before validating',
        summary: null,
      });
      return;
    }
    setValidating(true);
    setValidationResult(null);
    try {
      const response = await fetch('/api/baselines/validate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ rawJson }),
      });
      const body = await parseJsonResponse<ManifestValidationResponse & { error?: string }>(
        response
      );
      if (!response.ok || !body) {
        setValidationResult({
          valid: false,
          error: body?.error || 'Validation failed',
          summary: null,
        });
      } else {
        setValidationResult(body);
      }
    } catch (err) {
      setValidationResult({
        valid: false,
        error: err instanceof Error ? err.message : 'Network error during validation',
        summary: null,
      });
    } finally {
      setValidating(false);
    }
  };

  const handleTabKeyDown = (event: KeyboardEvent<HTMLButtonElement>) => {
    const { key } = event;
    if (key !== 'ArrowLeft' && key !== 'ArrowRight' && key !== 'Home' && key !== 'End') {
      return;
    }
    event.preventDefault();

    let nextTab: 'saved' | 'validator' = activeTab;
    if (key === 'Home') {
      nextTab = 'saved';
    } else if (key === 'End') {
      nextTab = 'validator';
    } else if (key === 'ArrowLeft' || key === 'ArrowRight') {
      nextTab = activeTab === 'saved' ? 'validator' : 'saved';
    }

    setActiveTab(nextTab);
    if (nextTab === 'saved') {
      savedTabRef.current?.focus();
    } else {
      validatorTabRef.current?.focus();
    }
  };

  const rows = loaded ? toManifestRows(loaded.manifest.files, searchQuery) : [];

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div className="space-y-1">
          <h1 className="text-2xl sm:text-3xl font-semibold tracking-tight text-[#EEF0F5]">
            Baselines &amp; schema validation
          </h1>
          <p className="text-sm text-[#A3A9B8]">
            Inspect stored SHA-256 baseline manifests or validate raw JSON against FileGuard schema
            rules
          </p>
        </div>

        <div
          role="tablist"
          aria-label="Baseline tools"
          className="inline-flex items-center gap-1 p-1 rounded-lg bg-[#11141C] border border-white/15 self-start"
        >
          <button
            ref={savedTabRef}
            id="tab-saved"
            type="button"
            role="tab"
            aria-selected={activeTab === 'saved'}
            aria-controls="panel-saved"
            tabIndex={activeTab === 'saved' ? 0 : -1}
            onClick={() => setActiveTab('saved')}
            onKeyDown={handleTabKeyDown}
            className={`min-h-11 px-4 py-2 rounded-md text-xs font-medium transition-colors whitespace-nowrap cursor-pointer focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#00E5FF] ${
              activeTab === 'saved'
                ? 'bg-[#1A1E28] text-[#00E5FF] border border-[#00E5FF]/40'
                : 'text-[#A3A9B8] hover:text-[#EEF0F5] hover:bg-[#1A1E28]/60 border border-transparent'
            }`}
          >
            Saved baselines ({baselines.length})
          </button>
          <button
            ref={validatorTabRef}
            id="tab-validator"
            type="button"
            role="tab"
            aria-selected={activeTab === 'validator'}
            aria-controls="panel-validator"
            tabIndex={activeTab === 'validator' ? 0 : -1}
            onClick={() => setActiveTab('validator')}
            onKeyDown={handleTabKeyDown}
            className={`min-h-11 px-4 py-2 rounded-md text-xs font-medium transition-colors whitespace-nowrap cursor-pointer focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#00E5FF] ${
              activeTab === 'validator'
                ? 'bg-[#1A1E28] text-[#00E5FF] border border-[#00E5FF]/40'
                : 'text-[#A3A9B8] hover:text-[#EEF0F5] hover:bg-[#1A1E28]/60 border border-transparent'
            }`}
          >
            Manifest validator
          </button>
        </div>
      </div>

      <div
        role="tabpanel"
        id="panel-saved"
        aria-labelledby="tab-saved"
        hidden={activeTab !== 'saved'}
      >
        {baselines.length === 0 ? (
          <div className="rounded-xl bg-[#11141C] border border-white/15 p-8 text-center space-y-3">
            <p className="text-sm font-medium text-[#EEF0F5]">No baselines found</p>
            <p className="text-xs text-[#A3A9B8]">
              Create a baseline from the navigation bar to generate your first manifest
            </p>
            {onNavigate && (
              <button
                type="button"
                onClick={() => onNavigate('create-baseline')}
                className="fg-btn-primary !text-xs"
              >
                Create baseline
              </button>
            )}
          </div>
        ) : (
          <div className="grid grid-cols-1 xl:grid-cols-4 gap-6">
            <div className="rounded-xl bg-[#11141C] border border-white/15 overflow-hidden self-start">
              <div className="px-4 py-3 border-b border-white/10 text-xs font-medium text-[#8892A6]">
                Manifest files
              </div>
              <ul className="divide-y divide-white/10">
                {baselines.map((item) => {
                  const selected = item.name === activeName;
                  return (
                    <li key={item.name}>
                      <button
                        type="button"
                        onClick={() => onSelectName(item.name)}
                        aria-current={selected ? 'true' : undefined}
                        className={`w-full min-h-11 text-left px-4 py-3 transition-colors cursor-pointer focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#00E5FF] ${
                          selected ? 'bg-[#1A1E28]' : 'hover:bg-[#1A1E28]/60'
                        }`}
                      >
                        <p
                          className={`font-mono text-xs font-medium break-all ${
                            selected ? 'text-[#00E5FF]' : 'text-[#EEF0F5]'
                          }`}
                        >
                          {item.name}
                        </p>
                        <p className="mt-1 text-xs text-[#8892A6] font-mono tabular-nums">
                          {item.valid ? `${item.file_count} files` : 'Invalid schema'}
                        </p>
                      </button>
                    </li>
                  );
                })}
              </ul>
            </div>

            <div className="xl:col-span-3 space-y-6">
              {loadingManifest ? (
                <div
                  role="status"
                  aria-busy="true"
                  className="rounded-xl bg-[#11141C] border border-white/15 p-6 space-y-4"
                >
                  <span className="sr-only">Loading and validating manifest</span>
                  <div className="h-5 w-48 rounded bg-[#1A1E28]" />
                  <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
                    {[0, 1, 2, 3].map((idx) => (
                      <div key={idx} className="h-12 rounded bg-[#1A1E28]" />
                    ))}
                  </div>
                </div>
              ) : loadError ? (
                <div
                  role="alert"
                  className="rounded-xl bg-[#2B1220] border border-[#9F1239] p-4 flex items-start gap-3"
                >
                  <AlertTriangle
                    className="w-4 h-4 text-[#FB7185] shrink-0 mt-1"
                    strokeWidth={1.5}
                    aria-hidden="true"
                  />
                  <div className="space-y-1">
                    <p className="text-sm font-medium text-[#FFE4E6]">
                      Manifest failed validation
                    </p>
                    <p className="text-xs text-[#FECDD3]">{loadError}</p>
                  </div>
                </div>
              ) : loaded ? (
                <>
                  <div className="rounded-xl bg-[#11141C] border border-white/15 p-6 space-y-4">
                    <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                      <h2 className="text-lg font-semibold font-mono text-[#EEF0F5] break-all">
                        {loaded.name}
                      </h2>
                      <span className="text-xs font-medium text-[#10B981]">
                        Schema v{loaded.manifest.schema_version} · Validated
                      </span>
                    </div>

                    <dl className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 pt-3 border-t border-white/10 text-xs">
                      <div>
                        <dt className="text-[#8892A6]">Files hashed</dt>
                        <dd className="mt-1 font-mono tabular-nums text-sm text-[#EEF0F5]">
                          {loaded.manifest.file_count}
                        </dd>
                      </div>
                      <div>
                        <dt className="text-[#8892A6]">Skipped entries</dt>
                        <dd className="mt-1 font-mono tabular-nums text-sm text-[#EEF0F5]">
                          {loaded.manifest.skipped_count}
                        </dd>
                      </div>
                      <div>
                        <dt className="text-[#8892A6]">Total size</dt>
                        <dd className="mt-1 font-mono tabular-nums text-sm text-[#EEF0F5]">
                          {formatBytes(loaded.manifest.total_size_bytes)}
                        </dd>
                      </div>
                      <div>
                        <dt className="text-[#8892A6]">Created</dt>
                        <dd className="mt-1 font-mono tabular-nums text-sm text-[#EEF0F5]">
                          {formatUtcTimestamp(loaded.manifest.created_at)}
                        </dd>
                      </div>
                    </dl>

                    <div className="pt-3 border-t border-white/10 text-xs space-y-1">
                      <p className="text-[#8892A6]">Monitored root directory</p>
                      <p className="font-mono text-[#A3A9B8] break-all">
                        {loaded.manifest.root_directory}
                      </p>
                    </div>
                  </div>

                  <div className="rounded-xl bg-[#11141C] border border-white/15 overflow-hidden">
                    <div className="px-6 py-4 border-b border-white/10 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                      <h3 className="text-sm font-semibold text-[#EEF0F5]">
                        Manifest entries ({rows.length})
                      </h3>
                      <div className="relative w-full sm:w-72">
                        <Search
                          className="w-4 h-4 text-[#8892A6] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
                          strokeWidth={1.5}
                          aria-hidden="true"
                        />
                        <input
                          type="search"
                          value={searchQuery}
                          onChange={(e) => setSearchQuery(e.target.value)}
                          placeholder="Search path or hash"
                          aria-label="Search manifest entries"
                          className="w-full min-h-11 pl-9 pr-3 py-2 rounded-lg bg-[#1A1E28] border border-[#5E6E8B] text-base sm:text-xs text-[#EEF0F5] placeholder:text-[#8892A6] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#00E5FF]"
                        />
                      </div>
                    </div>

                    <div aria-live="polite" className="sr-only">
                      {copyStatusMessage ?? ''}
                    </div>
                    {copyError && (
                      <div
                        role="alert"
                        className="px-6 py-3 border-b border-white/10 bg-[#2B1220] text-xs text-[#FECDD3]"
                      >
                        {copyError}
                      </div>
                    )}

                    <div className="overflow-x-auto">
                      <table className="w-full text-left border-collapse">
                        <thead>
                          <tr className="border-b border-white/10 text-xs font-medium text-[#8892A6]">
                            <th scope="col" className="py-3 px-6">Relative path</th>
                            <th scope="col" className="py-3 px-4">SHA-256</th>
                            <th scope="col" className="py-3 px-4 text-right">Size</th>
                            <th scope="col" className="py-3 px-6 text-right">Modified</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-white/10 text-xs font-mono">
                          {rows.length === 0 ? (
                            <tr>
                              <td colSpan={4} className="py-8 px-6 text-center font-sans">
                                <div className="space-y-3">
                                  <p className="text-xs text-[#A3A9B8]">
                                    No manifest entries match your search
                                  </p>
                                  {searchQuery.trim() && (
                                    <button
                                      type="button"
                                      onClick={() => setSearchQuery('')}
                                      className="fg-btn-secondary !text-xs"
                                    >
                                      Clear search
                                    </button>
                                  )}
                                </div>
                              </td>
                            </tr>
                          ) : (
                            rows.map((row) => {
                              const isExpanded = expandedHashPath === row.relativePath;
                              return (
                                <tr
                                  key={row.relativePath}
                                  className="hover:bg-[#1A1E28]/60 transition-colors"
                                >
                                  <td className="py-3 px-6 text-[#EEF0F5] break-all">
                                    {row.relativePath}
                                  </td>
                                  <td className="py-3 px-4">
                                    <div className="flex items-center gap-2">
                                      <button
                                        type="button"
                                        onClick={() =>
                                          setExpandedHashPath((prev) =>
                                            prev === row.relativePath ? null : row.relativePath
                                          )
                                        }
                                        aria-expanded={isExpanded}
                                        aria-label={
                                          isExpanded
                                            ? `Collapse full SHA-256 for ${row.relativePath}`
                                            : `Expand full SHA-256 for ${row.relativePath}`
                                        }
                                        className={`min-h-11 px-2 py-2 rounded text-left text-[#00E5FF] hover:bg-[#1A1E28] cursor-pointer focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#00E5FF] ${
                                          isExpanded ? 'break-all select-all' : ''
                                        }`}
                                      >
                                        {isExpanded ? row.sha256 : truncateHash(row.sha256, 14, 8)}
                                      </button>
                                      <button
                                        type="button"
                                        onClick={() =>
                                          void handleCopyHash(row.sha256, row.relativePath)
                                        }
                                        aria-label={`Copy SHA-256 for ${row.relativePath}`}
                                        className="inline-flex items-center justify-center min-h-11 min-w-11 p-2 rounded-lg text-[#A3A9B8] hover:text-[#EEF0F5] hover:bg-[#1A1E28] cursor-pointer focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#00E5FF]"
                                      >
                                        {copiedHash === row.sha256 ? (
                                          <Check
                                            className="w-4 h-4 text-[#10B981]"
                                            strokeWidth={1.5}
                                            aria-hidden="true"
                                          />
                                        ) : (
                                          <Copy
                                            className="w-4 h-4"
                                            strokeWidth={1.5}
                                            aria-hidden="true"
                                          />
                                        )}
                                      </button>
                                    </div>
                                  </td>
                                  <td className="py-3 px-4 text-right tabular-nums text-[#A3A9B8]">
                                    {formatBytes(row.sizeBytes)}
                                  </td>
                                  <td className="py-3 px-6 text-right tabular-nums text-[#8892A6] whitespace-nowrap">
                                    {formatUtcTimestamp(row.modifiedAt)}
                                  </td>
                                </tr>
                              );
                            })
                          )}
                        </tbody>
                      </table>
                    </div>
                  </div>

                  {loaded.manifest.skipped_files.length > 0 && (
                    <div className="rounded-xl bg-[#11141C] border border-white/15 overflow-hidden">
                      <div className="px-6 py-4 border-b border-white/10">
                        <h3 className="text-sm font-semibold text-[#EEF0F5]">
                          Skipped entries ({loaded.manifest.skipped_files.length})
                        </h3>
                      </div>
                      <div className="overflow-x-auto">
                        <table className="w-full text-left border-collapse text-xs">
                          <thead>
                            <tr className="border-b border-white/10 text-[#8892A6]">
                              <th scope="col" className="py-3 px-6">Relative path</th>
                              <th scope="col" className="py-3 px-4">Status</th>
                              <th scope="col" className="py-3 px-6">Reason</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-white/10">
                            {loaded.manifest.skipped_files.map((item) => (
                              <tr key={`${item.relative_path}-${item.status}`}>
                                <td className="py-3 px-6 font-mono text-[#EEF0F5] break-all">
                                  {item.relative_path}
                                </td>
                                <td className="py-3 px-4 font-medium text-[#F59E0B]">
                                  {item.status}
                                </td>
                                <td className="py-3 px-6 text-[#A3A9B8]">{item.error}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </div>
                  )}
                </>
              ) : null}
            </div>
          </div>
        )}
      </div>

      <div
        role="tabpanel"
        id="panel-validator"
        aria-labelledby="tab-validator"
        hidden={activeTab !== 'validator'}
        className="rounded-xl bg-[#11141C] border border-white/15 p-6 space-y-4"
      >
        <div className="flex flex-wrap items-center justify-between gap-3">
          <label htmlFor="manifest-json-input" className="text-sm font-medium text-[#EEF0F5]">
            Baseline manifest JSON
          </label>
          <div className="flex items-center gap-2 text-xs">
            {loaded && (
              <button
                type="button"
                onClick={() => {
                  setRawJson(JSON.stringify(loaded.manifest, null, 2));
                  setValidationResult(null);
                }}
                className="fg-btn-ghost !text-xs !text-[#00E5FF]"
              >
                Load active manifest
              </button>
            )}
            {rawJson.trim() && (
              <button
                type="button"
                onClick={() => {
                  setRawJson('');
                  setValidationResult(null);
                }}
                className="fg-btn-ghost !text-xs"
              >
                Clear
              </button>
            )}
          </div>
        </div>

        <textarea
          id="manifest-json-input"
          rows={12}
          value={rawJson}
          onChange={(e) => setRawJson(e.target.value)}
          placeholder="Paste baseline JSON manifest"
          className="w-full p-4 rounded-lg bg-[#1A1E28] border border-[#5E6E8B] font-mono text-base sm:text-xs text-[#EEF0F5] placeholder:text-[#8892A6] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#00E5FF]"
        />

        <div className="flex justify-end">
          <button
            type="button"
            onClick={() => void handleValidateJson()}
            disabled={validating || !rawJson.trim()}
            className="fg-btn-primary whitespace-nowrap"
          >
            {validating ? 'Validating...' : 'Validate manifest'}
          </button>
        </div>

        {validationResult && (
          <div
            role={validationResult.valid ? 'status' : 'alert'}
            className={`p-4 rounded-lg border flex items-start gap-3 text-sm ${
              validationResult.valid
                ? 'bg-[#0D2622] border-[#145345] text-[#D1FAE5]'
                : 'bg-[#2B1220] border-[#9F1239] text-[#FECDD3]'
            }`}
          >
            {validationResult.valid ? (
              <CheckCircle2
                className="w-4 h-4 text-[#10B981] shrink-0 mt-1"
                strokeWidth={1.5}
                aria-hidden="true"
              />
            ) : (
              <AlertTriangle
                className="w-4 h-4 text-[#FB7185] shrink-0 mt-1"
                strokeWidth={1.5}
                aria-hidden="true"
              />
            )}
            <div className="space-y-1">
              <p className="font-medium">
                {validationResult.valid ? 'Manifest passed strict validation' : 'Validation failed'}
              </p>
              {validationResult.valid && validationResult.summary ? (
                <p className="text-xs font-mono tabular-nums text-[#A7F3D0]">
                  Schema v{validationResult.summary.schema_version} ·{' '}
                  {validationResult.summary.hash_algorithm.toUpperCase()} ·{' '}
                  {validationResult.summary.file_count} files ·{' '}
                  {formatBytes(validationResult.summary.total_size_bytes)}
                </p>
              ) : (
                <p className="text-xs text-[#FECDD3]">{validationResult.error}</p>
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
