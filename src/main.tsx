import { Component, type ErrorInfo, type ReactNode } from 'react';
import { createRoot } from 'react-dom/client';
import App from './App.tsx';
import './index.css';

interface RootErrorBoundaryState {
  error: Error | null;
}

class RootErrorBoundary extends Component<{ children: ReactNode }, RootErrorBoundaryState> {
  state: RootErrorBoundaryState = { error: null };

  static getDerivedStateFromError(error: Error): RootErrorBoundaryState {
    return { error };
  }

  componentDidCatch(_error: Error, _info: ErrorInfo) {
    // Error details are rendered in the fallback alert below.
  }

  render() {
    if (this.state.error) {
      return (
        <div className="min-h-screen bg-[#0B0D14] text-[#EEF0F5] flex items-center justify-center p-6">
          <div
            role="alert"
            className="max-w-lg w-full rounded-xl bg-[#2B1220] border border-[#9F1239] p-6 space-y-4"
          >
            <h1 className="text-base font-semibold text-[#FFE4E6]">
              Unexpected interface error
            </h1>
            <p className="text-sm text-[#FECDD3] font-mono break-words">
              {this.state.error.message || 'The FileGuard web console encountered a rendering error.'}
            </p>
            <button
              type="button"
              onClick={() => window.location.reload()}
              className="fg-btn-primary"
            >
              Reload console
            </button>
          </div>
        </div>
      );
    }

    return this.props.children;
  }
}

createRoot(document.getElementById('root')!).render(
  <RootErrorBoundary>
    <App />
  </RootErrorBoundary>
);
