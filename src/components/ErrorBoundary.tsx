import React from 'react';
import { ShieldAlert, RotateCcw } from 'lucide-react';

interface State {
  hasError: boolean;
  message: string;
}

export class ErrorBoundary extends React.Component<{ children: React.ReactNode }, State> {
  constructor(props: { children: React.ReactNode }) {
    super(props);
    this.state = { hasError: false, message: '' };
  }

  static getDerivedStateFromError(error: Error): State {
    return { hasError: true, message: error.message || 'Unexpected application error.' };
  }

  render() {
    if (this.state.hasError) {
      return (
        <div className="min-h-screen bg-[#040B06] text-[#EBF5EE] flex items-center justify-center p-6">
          <div className="cyber-modal-enter max-w-lg w-full bg-[#09180F] border border-[#04BF55]/35 rounded-lg p-6 space-y-4 shadow-xl shadow-black/50">
            <div className="flex items-center gap-3 text-[#04BF55]">
              <ShieldAlert className="w-5 h-5 shrink-0" />
              <h2 className="text-base font-semibold text-[#FFFFFF]">SOC Console Exception Caught</h2>
            </div>
            <p className="text-sm text-[#EBF5EE]/85 font-mono break-words bg-[#040B06] border border-[#04BF55]/25 rounded p-3">
              {this.state.message}
            </p>
            <button
              type="button"
              onClick={() => window.location.reload()}
              className="inline-flex items-center gap-2 px-4 py-2 text-sm font-semibold bg-[#04A84B] hover:bg-[#05C257] text-[#FFFFFF] rounded-md transition-colors"
            >
              <RotateCcw className="w-4 h-4" />
              Reload Console
            </button>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}
