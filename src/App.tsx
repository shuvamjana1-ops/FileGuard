import { Component, useCallback, useEffect, useRef, useState, type ErrorInfo, type ReactNode } from 'react';
import {
  AlertTriangle,
  ClipboardList,
  FolderPlus,
  History,
  LayoutDashboard,
  Settings,
  Shield,
  ShieldCheck,
  X,
} from 'lucide-react';
import CrestTabBar, { type CrestItem } from '@/components/ui/crest-liquid-tab-bar';
import { AboutView } from './components/AboutView';
import { BaselinesView } from './components/BaselinesView';
import { CreateBaselineView } from './components/CreateBaselineView';
import { HashInspectorView } from './components/HashInspectorView';
import { OverviewView } from './components/OverviewView';
import { RunScanView } from './components/RunScanView';
import { ScanHistoryView } from './components/ScanHistoryView';
import { ScanResultsView } from './components/ScanResultsView';
import { SettingsView } from './components/SettingsView';
import type {
  LoadedBaselinePayload,
  NavSection,
  RunScanPayload,
  WorkspaceInfo,
} from './types/fileguard';
import { isDemoModeActive, requestJson, resetDemoWorkspace } from './utils/format';

const CREST_SECTIONS: NavSection[] = [
  'overview',
  'create-baseline',
  'run-scan',
  'scan-results',
  'scan-history',
  'settings',
];

const CREST_ITEMS: CrestItem[] = [
  { label: 'Overview', shortLabel: 'Overview', icon: LayoutDashboard },
  { label: 'Create Baseline', shortLabel: 'Baseline', icon: FolderPlus },
  { label: 'Run Integrity Scan', shortLabel: 'Scan', icon: ShieldCheck },
  { label: 'Scan Results', shortLabel: 'Results', icon: ClipboardList },
  { label: 'Scan History', shortLabel: 'History', icon: History },
  { label: 'Settings', shortLabel: 'Settings', icon: Settings },
];

const VALID_SECTIONS: ReadonlySet<NavSection> = new Set<NavSection>([
  'overview',
  'create-baseline',
  'run-scan',
  'scan-results',
  'scan-history',
  'baselines',
  'hash-inspector',
  'settings',
  'about',
]);

function parseSectionFromHash(hash: string): NavSection {
  const cleaned = hash.replace(/^#\/?/, '').trim() as NavSection;
  return VALID_SECTIONS.has(cleaned) ? cleaned : 'overview';
}

class ViewErrorBoundary extends Component<
  { sectionKey: NavSection; onReset: () => void; children: ReactNode },
  { error: Error | null }
> {
  state: { error: Error | null } = { error: null };

  static getDerivedStateFromError(error: Error) {
    return { error };
  }

  componentDidUpdate(prevProps: { sectionKey: NavSection }) {
    if (prevProps.sectionKey !== this.props.sectionKey && this.state.error) {
      this.setState({ error: null });
    }
  }

  componentDidCatch(_error: Error, _info: ErrorInfo) {
    // Fallback alert is rendered to the user below.
  }

  render() {
    if (this.state.error) {
      return (
        <div
          role="alert"
          className="rounded-xl bg-[#2B1220] border border-[#9F1239] p-6 flex items-start gap-3 max-w-2xl"
        >
          <AlertTriangle className="w-[18px] h-[18px] text-[#F43F5E] shrink-0 mt-0.5" strokeWidth={1.5} aria-hidden="true" />
          <div className="space-y-3">
            <p className="text-sm font-semibold text-[#FFE4E6]">
              Unable to render this view
            </p>
            <p className="text-xs text-[#FECDD3] font-mono break-words">
              {this.state.error.message || 'An unexpected rendering error occurred.'}
            </p>
            <button
              type="button"
              onClick={() => {
                this.setState({ error: null });
                this.props.onReset();
              }}
              className="fg-btn-primary text-xs"
            >
              Return to overview
            </button>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}

export default function App() {
  const [activeSection, setActiveSection] = useState<NavSection>(() =>
    parseSectionFromHash(typeof window !== 'undefined' ? window.location.hash : ''),
  );

  const [workspace, setWorkspace] = useState<WorkspaceInfo | null>(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [scanLoadError, setScanLoadError] = useState<string | null>(null);
  const [loadingScanId, setLoadingScanId] = useState<number | null>(null);
  const [selectedBaselineName, setSelectedBaselineName] = useState<string | null>(null);
  const [lastScan, setLastScan] = useState<RunScanPayload | null>(null);
  const [demoMode, setDemoMode] = useState(false);
  const [resettingDemo, setResettingDemo] = useState(false);
  const lastScanRef = useRef<RunScanPayload | null>(null);
  lastScanRef.current = lastScan;

  useEffect(() => {
    const onHashChange = () => {
      setActiveSection(parseSectionFromHash(window.location.hash));
      setScanLoadError(null);
    };
    window.addEventListener('hashchange', onHashChange);
    return () => window.removeEventListener('hashchange', onHashChange);
  }, []);

  const navigateTo = useCallback((section: NavSection) => {
    setActiveSection(section);
    setScanLoadError(null);
    const nextHash = `#/${section}`;
    if (typeof window !== 'undefined' && window.location.hash !== nextHash) {
      window.location.hash = nextHash;
    }
  }, []);

  const loadWorkspace = useCallback(async (isRefresh = false) => {
    if (isRefresh) {
      setRefreshing(true);
    } else {
      setLoading(true);
    }
    setError(null);

    try {
      const info = await requestJson<WorkspaceInfo>(
        '/api/workspace',
        undefined,
        'Failed to initialize FileGuard workspace.',
      );
      setDemoMode(isDemoModeActive());
      setWorkspace(info);

      if (!lastScanRef.current && info.recent_scans.length > 0) {
        try {
          const rec = await requestJson<{
            id: number;
            baseline_name: string | null;
            report?: RunScanPayload['report'];
          }>(`/api/history/${info.recent_scans[0].id}`);
          if (rec.report && !lastScanRef.current) {
            const preloaded: RunScanPayload = {
              scan_id: rec.id,
              baseline_name: rec.baseline_name,
              report: rec.report,
            };
            lastScanRef.current = preloaded;
            setLastScan(preloaded);
          }
        } catch {
          // Non-blocking startup preload; explicit scan opens report errors directly.
        }
      }
    } catch (err) {
      setError(
        err instanceof Error ? err.message : 'Unable to connect to FileGuard Python engine.',
      );
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    void loadWorkspace(false);
  }, [loadWorkspace]);

  const handleBaselineCreated = (created: LoadedBaselinePayload) => {
    setSelectedBaselineName(created.name);
    void loadWorkspace(true);
  };

  const handleInspectBaseline = (name: string) => {
    setSelectedBaselineName(name);
    navigateTo('baselines');
  };

  const handleScanComplete = (payload: RunScanPayload) => {
    lastScanRef.current = payload;
    setLastScan(payload);
    void loadWorkspace(true);
  };

  const handleInspectScanId = async (scanId: number) => {
    setScanLoadError(null);
    setLoadingScanId(scanId);
    try {
      const data = await requestJson<{
        id: number;
        baseline_name: string | null;
        report?: RunScanPayload['report'];
      }>(`/api/history/${scanId}`, undefined, `Failed to load scan #${scanId}`);
      if (!data.report) {
        throw new Error(`Failed to load scan #${scanId}.`);
      }
      const loaded: RunScanPayload = {
        scan_id: data.id,
        baseline_name: data.baseline_name,
        report: data.report,
      };
      lastScanRef.current = loaded;
      setLastScan(loaded);
      navigateTo('scan-results');
    } catch (err) {
      setScanLoadError(
        err instanceof Error ? err.message : `Unable to load scan #${scanId}.`,
      );
    } finally {
      setLoadingScanId(null);
    }
  };

  const handleOpenScan = (payload: RunScanPayload) => {
    lastScanRef.current = payload;
    setLastScan(payload);
    navigateTo('scan-results');
  };

  const handleHistoryCleared = () => {
    lastScanRef.current = null;
    setLastScan(null);
    void loadWorkspace(true);
  };

  const handleResetDemo = async () => {
    setResettingDemo(true);
    try {
      await resetDemoWorkspace();
      lastScanRef.current = null;
      setLastScan(null);
      setSelectedBaselineName(null);
      await loadWorkspace(true);
    } finally {
      setResettingDemo(false);
    }
  };

  const crestIdx = CREST_SECTIONS.indexOf(activeSection);
  const crestActiveIndex = crestIdx !== -1 ? crestIdx : null;

  return (
    <div className="min-h-screen bg-[#0B0D14] text-[#EEF0F5] flex flex-col overflow-x-clip">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:top-3 focus:left-3 focus:z-50 focus:px-4 focus:py-2 focus:rounded-lg focus:bg-[#00E5FF] focus:text-[#04101E] focus:font-semibold"
      >
        Skip to main content
      </a>

      <header className="w-full border-b border-[#EEF0F5]/12 bg-[#07080D]">
        <div className="max-w-[1440px] mx-auto px-4 sm:px-8 h-16 flex items-center justify-between gap-2 sm:gap-4">
          <button
            type="button"
            onClick={() => navigateTo('overview')}
            className="inline-flex items-center gap-2 min-h-11 px-2 -ml-2 rounded-lg text-left hover:bg-[#1A1E28]/70 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#00E5FF] shrink-0 transition-colors"
          >
            <Shield className="w-[18px] h-[18px] text-[#00E5FF] shrink-0" strokeWidth={1.5} aria-hidden="true" />
            <span className="text-sm sm:text-base font-semibold tracking-tight text-[#EEF0F5] whitespace-nowrap">
              FileGuard
            </span>
          </button>

          <nav aria-label="Utility navigation" className="flex items-center gap-1 sm:gap-2 shrink-0">
            {(
              [
                { id: 'baselines', label: 'Baselines', shortLabel: 'Baselines' },
                { id: 'hash-inspector', label: 'Hash Inspector', shortLabel: 'Inspector' },
                { id: 'about', label: 'About', shortLabel: 'About' },
              ] as const
            ).map((item) => {
              const isActive = activeSection === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => navigateTo(item.id)}
                  aria-current={isActive ? 'page' : undefined}
                  className={`min-h-11 px-3 py-2 rounded-lg text-xs sm:text-sm font-medium transition-colors whitespace-nowrap focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#00E5FF] ${
                    isActive
                      ? 'bg-[#1A1E28] text-[#00E5FF] border border-[#58657E]'
                      : 'text-[#A3A9B8] hover:text-[#EEF0F5] hover:bg-[#1A1E28]/70 border border-transparent'
                  }`}
                >
                  <span className="sm:hidden">{item.shortLabel}</span>
                  <span className="hidden sm:inline">{item.label}</span>
                </button>
              );
            })}
          </nav>
        </div>
      </header>

      <main
        id="main-content"
        aria-busy={loading}
        className="flex-1 min-w-0 px-4 sm:px-8 pt-6 sm:pt-8 pb-28 sm:pb-32 max-w-[1440px] w-full mx-auto"
      >
        {scanLoadError && (
          <div
            role="alert"
            className="mb-6 rounded-xl bg-[#2B1220] border border-[#9F1239] p-4 flex items-start justify-between gap-3"
          >
            <div className="flex items-start gap-3">
              <AlertTriangle
                className="w-[18px] h-[18px] text-[#F43F5E] shrink-0 mt-0.5"
                strokeWidth={1.5}
                aria-hidden="true"
              />
              <div className="space-y-1">
                <p className="text-sm font-semibold text-[#FFE4E6]">
                  Unable to open scan record
                </p>
                <p className="text-xs text-[#FECDD3]">{scanLoadError}</p>
              </div>
            </div>
            <button
              type="button"
              onClick={() => setScanLoadError(null)}
              aria-label="Dismiss scan load error"
              className="min-h-11 min-w-11 inline-flex items-center justify-center rounded-lg text-[#FECDD3] hover:text-[#FFE4E6] hover:bg-[#7F1D3A]/60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#00E5FF] shrink-0"
            >
              <X className="w-4 h-4" strokeWidth={1.5} aria-hidden="true" />
            </button>
          </div>
        )}

        {loadingScanId !== null && (
          <div
            role="status"
            className="mb-4 rounded-lg bg-[#11141C] border border-[#58657E] px-4 py-2.5 text-xs text-[#A3A9B8]"
          >
            Loading scan #{loadingScanId}…
          </div>
        )}

        {workspace && demoMode && (
          <div
            role="status"
            className="mb-6 rounded-xl bg-[#11141C] border border-[#00E5FF]/35 px-4 py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
          >
            <div className="space-y-0.5 text-xs">
              <p className="font-semibold text-[#EEF0F5]">
                Browser Demo Mode active
              </p>
              <p className="text-[#A3A9B8]">
                Running client-side Web Crypto SHA-256 over a virtual workspace (<span className="font-mono text-[#EEF0F5]">/demo_workspace</span>). Run <span className="font-mono text-[#EEF0F5]">npm run dev</span> locally to monitor files on disk.
              </p>
            </div>
            <button
              type="button"
              disabled={resettingDemo}
              onClick={() => void handleResetDemo()}
              className="fg-btn-secondary text-xs shrink-0"
            >
              {resettingDemo ? 'Resetting…' : 'Reset demo data'}
            </button>
          </div>
        )}

        {loading ? (
          <div className="space-y-4 py-8">
            <span className="sr-only" role="status">
              Loading FileGuard workspace
            </span>
            <div className="h-8 w-64 rounded-lg bg-[#11141C] border border-[#EEF0F5]/8" />
            <div className="h-4 w-96 max-w-full rounded bg-[#11141C] border border-[#EEF0F5]/8" />
            <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4 pt-4">
              {[0, 1, 2, 3].map((idx) => (
                <div
                  key={idx}
                  className="h-28 rounded-xl bg-[#11141C] border border-[#EEF0F5]/10"
                />
              ))}
            </div>
          </div>
        ) : error || !workspace ? (
          <div
            role="alert"
            className="rounded-xl bg-[#2B1220] border border-[#9F1239] p-6 flex items-start gap-3 max-w-2xl"
          >
            <AlertTriangle
              className="w-[18px] h-[18px] text-[#F43F5E] shrink-0 mt-0.5"
              strokeWidth={1.5}
              aria-hidden="true"
            />
            <div className="space-y-3">
              <p className="text-sm font-semibold text-[#FFE4E6]">
                Unable to connect to FileGuard engine
              </p>
              <p className="text-xs text-[#FECDD3]">{error ?? 'Workspace state unavailable.'}</p>
              <button
                type="button"
                onClick={() => void loadWorkspace(false)}
                className="fg-btn-primary text-xs"
              >
                Retry connection
              </button>
            </div>
          </div>
        ) : (
          <ViewErrorBoundary
            sectionKey={activeSection}
            onReset={() => navigateTo('overview')}
          >
            {activeSection === 'overview' && (
              <OverviewView
                workspace={workspace}
                onNavigate={(section) => navigateTo(section)}
                onInspectBaseline={handleInspectBaseline}
                onInspectScanId={(id) => void handleInspectScanId(id)}
                onRefresh={() => void loadWorkspace(true)}
                refreshing={refreshing}
              />
            )}
            {activeSection === 'create-baseline' && (
              <CreateBaselineView
                workspace={workspace}
                onBaselineCreated={handleBaselineCreated}
              />
            )}
            {activeSection === 'run-scan' && (
              <RunScanView
                workspace={workspace}
                lastScan={lastScan}
                onScanComplete={handleScanComplete}
                onNavigate={(section) => navigateTo(section)}
              />
            )}
            {activeSection === 'scan-results' && (
              <ScanResultsView
                activeScan={lastScan}
                onNavigate={(section) => navigateTo(section)}
              />
            )}
            {activeSection === 'scan-history' && (
              <ScanHistoryView
                onOpenScan={handleOpenScan}
                onHistoryMutated={() => void loadWorkspace(true)}
              />
            )}
            {activeSection === 'baselines' && (
              <BaselinesView
                baselines={workspace.baselines}
                selectedName={selectedBaselineName}
                onSelectName={setSelectedBaselineName}
              />
            )}
            {activeSection === 'hash-inspector' && (
              <HashInspectorView workspace={workspace} />
            )}
            {activeSection === 'settings' && (
              <SettingsView
                workspace={workspace}
                onHistoryCleared={handleHistoryCleared}
              />
            )}
            {activeSection === 'about' && <AboutView workspace={workspace} />}
          </ViewErrorBoundary>
        )}
      </main>

      <div
        className="fixed bottom-3 sm:bottom-4 left-1/2 -translate-x-1/2 z-30 w-full sm:w-auto max-w-[calc(100vw-1rem)] sm:max-w-[calc(100vw-2rem)]"
        data-testid="crest-dock"
      >
        <CrestTabBar
          items={CREST_ITEMS}
          activeIndex={crestActiveIndex}
          ariaLabel="Primary section navigation"
          onChange={(idx) => {
            const target = CREST_SECTIONS[idx];
            if (target) {
              navigateTo(target);
            }
          }}
        />
      </div>
    </div>
  );
}
