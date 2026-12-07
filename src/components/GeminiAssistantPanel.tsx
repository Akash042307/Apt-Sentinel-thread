import { useState } from 'react';
import { Sparkles, Send, AlertCircle } from 'lucide-react';
import { apiFetch, parseApiResponse } from '../lib/apiClient.ts';
import type {
  AptInvestigationRecord,
  DetectionRecord,
  IncidentRecord,
  SecurityEventRecord,
} from '../types/soc.ts';

interface GeminiAssistantPanelProps {
  title?: string;
  detection?: DetectionRecord;
  incident?: IncidentRecord;
  investigation?: AptInvestigationRecord;
  relatedEvents?: SecurityEventRecord[];
  defaultMode?: 'explain_detection' | 'summarize_incident' | 'compare_events' | 'mitre_explain' | 'ask';
}

export function GeminiAssistantPanel({
  title = 'Gemini SOC Investigation Copilot',
  detection,
  incident,
  investigation,
  relatedEvents = [],
  defaultMode = 'explain_detection',
}: GeminiAssistantPanelProps) {
  const [question, setQuestion] = useState('');
  const [loading, setLoading] = useState(false);
  const [answer, setAnswer] = useState<string | null>(null);
  const [meta, setMeta] = useState<{ model: string; groundedCount: number } | null>(null);
  const [error, setError] = useState<string | null>(null);

  const runAnalysis = async (
    mode: 'explain_detection' | 'summarize_incident' | 'compare_events' | 'mitre_explain' | 'ask',
    customQuestion?: string,
  ) => {
    setLoading(true);
    setError(null);
    try {
      const resp = await apiFetch('/api/ai/analyze', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          mode,
          question: customQuestion,
          detection,
          incident,
          investigation,
          relatedEvents: relatedEvents.slice(0, 12),
        }),
      });
      const data = await parseApiResponse<{ answer: string; model: string; groundedCount: number }>(resp);
      setAnswer(data.answer);
      setMeta({ model: data.model, groundedCount: data.groundedCount });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to reach Gemini analysis endpoint.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="p-4 rounded-md bg-[#09180F] border border-[#04BF55]/25 space-y-3">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Sparkles className="w-4 h-4 text-[#04BF55] shrink-0" />
          <span className="text-xs font-semibold text-[#FFFFFF]">{title}</span>
          {meta && (
            <span className="text-[11px] font-mono text-[#12DB69]/85">
              · {meta.model} · {meta.groundedCount} telemetry record(s)
            </span>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          {detection && (
            <button
              type="button"
              disabled={loading}
              onClick={() => runAnalysis('explain_detection')}
              className="px-2.5 py-1 text-[11px] font-semibold rounded bg-[#04A84B] hover:bg-[#05C257] disabled:opacity-50 text-[#FFFFFF] whitespace-nowrap transition-colors"
            >
              Explain Detection
            </button>
          )}
          {(incident || investigation) && (
            <button
              type="button"
              disabled={loading}
              onClick={() => runAnalysis('summarize_incident')}
              className="px-2.5 py-1 text-[11px] font-semibold rounded bg-[#04A84B] hover:bg-[#05C257] disabled:opacity-50 text-[#FFFFFF] whitespace-nowrap transition-colors"
            >
              Summarize Evidence
            </button>
          )}
          <button
            type="button"
            disabled={loading}
            onClick={() => runAnalysis('mitre_explain')}
            className="px-2.5 py-1 text-[11px] font-medium rounded bg-[#0D2215] hover:bg-[#04A84B] disabled:opacity-50 text-[#EBF5EE] hover:text-[#FFFFFF] border border-[#04BF55]/30 whitespace-nowrap transition-colors"
          >
            MITRE Context
          </button>
          {relatedEvents.length > 1 && (
            <button
              type="button"
              disabled={loading}
              onClick={() => runAnalysis('compare_events')}
              className="px-2.5 py-1 text-[11px] font-medium rounded bg-[#0D2215] hover:bg-[#04A84B] disabled:opacity-50 text-[#EBF5EE] hover:text-[#FFFFFF] border border-[#04BF55]/30 whitespace-nowrap transition-colors"
            >
              Compare Events
            </button>
          )}
        </div>
      </div>

      <form
        onSubmit={(e) => {
          e.preventDefault();
          if (!question.trim() && defaultMode !== 'ask') {
            void runAnalysis(defaultMode);
            return;
          }
          if (question.trim()) {
            void runAnalysis('ask', question.trim());
          }
        }}
        className="flex gap-2"
      >
        <input
          type="text"
          value={question}
          onChange={(e) => setQuestion(e.target.value)}
          placeholder="Ask Gemini about this evidence, MITRE technique, or next investigation step..."
          className="flex-1 px-3 py-1.5 text-xs bg-[#040B06] border border-[#04BF55]/30 rounded text-[#EBF5EE] placeholder:text-[#8EB89C]/60 focus:outline-none focus:border-[#04BF55]"
        />
        <button
          type="submit"
          disabled={loading}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded bg-[#04A84B] hover:bg-[#05C257] disabled:opacity-50 text-[#FFFFFF] whitespace-nowrap transition-colors"
        >
          <Send className="w-3 h-3" />
          {loading ? 'Analyzing...' : 'Ask AI'}
        </button>
      </form>

      {error && (
        <div className="p-2.5 rounded bg-[#FF5252]/15 border border-[#FF5252]/40 text-xs text-[#FF8A8A] flex items-start gap-2">
          <AlertCircle className="w-4 h-4 text-[#FF5252] shrink-0 mt-0.5" />
          <span>{error}</span>
        </div>
      )}

      {answer && (
        <div className="p-3 rounded bg-[#040B06] border border-[#04BF55]/25 text-xs text-[#EBF5EE] whitespace-pre-wrap leading-relaxed max-h-72 overflow-y-auto">
          {answer}
        </div>
      )}
    </div>
  );
}
