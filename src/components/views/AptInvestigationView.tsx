import { useEffect, useState } from 'react';
import { GitBranch, Clock, ShieldAlert } from 'lucide-react';
import { GeminiAssistantPanel } from '../GeminiAssistantPanel.tsx';
import type { AptInvestigationRecord, AptTimelineStep, DetectionRecord, SecurityEventRecord, UserRole } from '../../types/soc.ts';
import { fetchAptTimeline } from '../../lib/socStore.ts';
import { APT_STAGES } from '../../../server/mitreCatalog.ts';

interface AptInvestigationViewProps {
  investigations: AptInvestigationRecord[];
  detections?: DetectionRecord[];
  events?: SecurityEventRecord[];
  userRole: UserRole;
  onEscalateAptIncident: (inv: AptInvestigationRecord) => Promise<void>;
  onCreateIncidentFromDetection?: (det: DetectionRecord) => Promise<void>;
}

export function AptInvestigationView({
  investigations,
  detections = [],
  events = [],
  userRole,
  onEscalateAptIncident,
  onCreateIncidentFromDetection,
}: AptInvestigationViewProps) {
  const [selectedId, setSelectedId] = useState<string | null>(investigations[0]?.id || null);
  const [timeline, setTimeline] = useState<AptTimelineStep[]>([]);
  const [loadingTimeline, setLoadingTimeline] = useState(false);

  const selected = investigations.find((i) => i.id === selectedId) || investigations[0] || null;
  const canMutate = userRole !== 'Read-Only Viewer';

  useEffect(() => {
    if (!selected) {
      setTimeline([]);
      return;
    }
    let cancelled = false;
    setLoadingTimeline(true);
    fetchAptTimeline(selected.id)
      .then((steps) => {
        if (!cancelled) setTimeline(steps);
      })
      .catch(() => {
        if (!cancelled) setTimeline([]);
      })
      .finally(() => {
        if (!cancelled) setLoadingTimeline(false);
      });
    return () => {
      cancelled = true;
    };
  }, [selected?.id]);

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold text-[#FFFFFF]">APT Detection &amp; Investigation</h1>
        <p className="text-xs text-[#8EB89C] mt-1">
          Multi-stage behavioral correlation across 11 attack stages. Sequences require corroborating multi-stage evidence
          before escalating beyond &ldquo;Potential APT Activity&rdquo;.
        </p>
      </div>

      {/* 11-Stage Kill Chain Coverage Strip */}
      <div className="p-4 rounded-md bg-[#09180F] border border-[#04BF55]/20 space-y-2.5">
        <div className="text-xs font-semibold text-[#FFFFFF]">APT Kill-Chain Stage Coverage</div>
        <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-6 xl:grid-cols-11 gap-2">
          {APT_STAGES.map((stage) => {
            const hit =
              Boolean(selected?.stages.includes(stage)) ||
              detections.some((d) => (d.mitreTactic || '').toLowerCase() === stage.toLowerCase()) ||
              events.some((ev) => (ev.mitreTactic || '').toLowerCase() === stage.toLowerCase());
            return (
              <div
                key={stage}
                className={`px-2.5 py-2 rounded border text-xs ${
                  hit
                    ? 'bg-[#04A84B] border-[#12DB69]/70 text-[#FFFFFF] font-semibold shadow-sm'
                    : 'bg-[#0D2215] border-[#04BF55]/20 text-[#8EB89C]'
                }`}
              >
                <div className="truncate">{stage}</div>
              </div>
            );
          })}
        </div>
      </div>

      {investigations.length === 0 ? (
        <div className="p-10 rounded-md bg-[#09180F] border border-[#04BF55]/20 text-center space-y-2">
          <GitBranch className="w-6 h-6 text-[#04BF55] mx-auto" />
          <div className="text-sm font-semibold text-[#FFFFFF]">No Correlated Multi-Stage Sequences</div>
          <p className="text-xs text-[#8EB89C] max-w-lg mx-auto">
            The correlation engine automatically links events sharing endpoints, accounts, or IP indicators across 3 or
            more MITRE ATT&amp;CK tactics. Trigger the &ldquo;Multi-Stage APT Kill Chain Drill&rdquo; from Overview or
            Settings to observe live correlation.
          </p>
        </div>
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          {/* Dossier Selector */}
          <div className="lg:col-span-4 space-y-3">
            {investigations.map((inv) => {
              const active = selected?.id === inv.id;
              return (
                <button
                  key={inv.id}
                  type="button"
                  onClick={() => setSelectedId(inv.id)}
                  className={`w-full text-left p-4 rounded-md border transition-colors space-y-2 ${
                    active
                      ? 'bg-[#04A84B] border-[#12DB69]/70 text-[#FFFFFF] shadow-sm'
                      : 'bg-[#09180F] border-[#04BF55]/20 text-[#EBF5EE] hover:border-[#04BF55]/55'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2 text-xs">
                    <span className={active ? 'text-[#FFFFFF] font-bold' : 'text-[#12DB69] font-semibold'}>
                      {inv.classification}
                    </span>
                    <span className={`font-mono tabular-nums ${active ? 'text-[#EBF5EE]' : 'text-[#8EB89C]'}`}>
                      {inv.confidence}% confidence
                    </span>
                  </div>
                  <div className="text-sm font-semibold text-[#FFFFFF]">{inv.title}</div>
                  <div className={`text-xs ${active ? 'text-[#EBF5EE]' : 'text-[#8EB89C]'}`}>
                    {inv.stages.length} stages · {inv.affectedEndpoints.join(', ')}
                    {inv.isDemo ? ' · DEMO DATA' : ''}
                  </div>
                </button>
              );
            })}
          </div>

          {/* Active Investigation Dossier */}
          {selected && (
            <div className="lg:col-span-8 p-6 rounded-md bg-[#09180F] border border-[#04BF55]/20 space-y-6">
              <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-4 border-b border-[#04BF55]/15 pb-4">
                <div className="space-y-1">
                  <div className="text-xs text-[#12DB69] font-semibold">
                    {selected.classification} · Confidence {selected.confidence}%
                    {selected.isDemo ? ' · DEMO DATA' : ''}
                  </div>
                  <h2 className="text-lg font-bold text-[#FFFFFF]">{selected.title}</h2>
                  <p className="text-xs text-[#8EB89C]">{selected.evidenceSummary}</p>
                </div>

                {canMutate && (
                  <button
                    type="button"
                    onClick={() => onEscalateAptIncident(selected)}
                    className="inline-flex items-center gap-2 px-3.5 py-2 text-xs font-semibold rounded-md bg-[#04A84B] hover:bg-[#05C257] text-[#FFFFFF] whitespace-nowrap shrink-0 transition-colors"
                  >
                    <ShieldAlert className="w-3.5 h-3.5" />
                    Open Response Incident
                  </button>
                )}
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 text-xs">
                <div className="p-3 rounded bg-[#0D2215] border border-[#04BF55]/20">
                  <div className="text-[#8EB89C]">First Suspicious Activity</div>
                  <div className="font-mono tabular-nums text-[#FFFFFF] font-medium mt-1">
                    {(selected.firstSuspiciousAt || '').replace('T', ' ').slice(0, 19) || 'Unknown'}
                  </div>
                </div>
                <div className="p-3 rounded bg-[#0D2215] border border-[#04BF55]/20">
                  <div className="text-[#8EB89C]">Affected Endpoints</div>
                  <div className="font-mono text-[#12DB69] font-semibold mt-1">{selected.affectedEndpoints.join(', ') || 'None'}</div>
                </div>
                <div className="p-3 rounded bg-[#0D2215] border border-[#04BF55]/20">
                  <div className="text-[#8EB89C]">Suspicious Accounts</div>
                  <div className="font-mono text-[#FFFFFF] font-medium mt-1">
                    {(selected.suspiciousAccounts || []).join(', ') || 'None identified'}
                  </div>
                </div>
                <div className="p-3 rounded bg-[#0D2215] border border-[#04BF55]/20">
                  <div className="text-[#8EB89C]">Related IP Addresses</div>
                  <div className="font-mono text-[#FFFFFF] font-medium mt-1">
                    {(selected.relatedIps || []).join(', ') || 'None'}
                  </div>
                </div>
              </div>

              {/* Chronological Investigation Timeline */}
              <div className="space-y-3">
                <div className="flex items-center gap-2 text-sm font-semibold text-[#FFFFFF]">
                  <Clock className="w-4 h-4 text-[#04BF55]" />
                  Correlated Incident Timeline
                </div>
                {loadingTimeline ? (
                  <div className="text-xs text-[#8EB89C]">Loading correlated timeline steps...</div>
                ) : timeline.length === 0 ? (
                  <div className="text-xs text-[#8EB89C]">No sub-steps recorded for this dossier.</div>
                ) : (
                  <div className="space-y-2.5">
                    {timeline.map((step, index) => (
                      <div
                        key={step.id}
                        className="p-3.5 rounded bg-[#0D2215] border border-[#04BF55]/20 flex flex-col sm:flex-row sm:items-center justify-between gap-2"
                      >
                        <div className="space-y-1">
                          <div className="text-xs font-semibold text-[#FFFFFF]">
                            {index + 1}. {step.stage}{' '}
                            {step.mitreTechniqueId && <span className="font-mono text-[#12DB69]">({step.mitreTechniqueId})</span>}
                          </div>
                          <div className="text-xs text-[#EBF5EE] font-medium">{step.summary}</div>
                          <div className="text-xs text-[#8EB89C] font-mono">
                            Host: {step.endpoint || 'N/A'} · Account: {step.account || 'N/A'} · IP: {step.ipAddress || 'N/A'}
                          </div>
                        </div>
                        <div className="text-xs font-mono tabular-nums text-[#8EB89C] shrink-0">
                          {step.eventTime.replace('T', ' ').slice(0, 19)}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
              {/* Gemini AI APT Investigation Summary */}
              <GeminiAssistantPanel
                title="Gemini APT Correlation Copilot"
                investigation={selected}
                relatedEvents={events.filter((ev) => selected.affectedEndpoints.includes(ev.hostname))}
                defaultMode="summarize_incident"
              />
            </div>
          )}
        </div>
      )}

      {/* Live Individual & Scan-Triggered APT / Threat Detections */}
      <div className="p-5 rounded-md bg-[#09180F] border border-[#04BF55]/25 space-y-3">
        <div className="flex items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-bold text-[#FFFFFF]">
              Live Threat &amp; APT Detections ({detections.length})
            </h2>
            <p className="text-[11px] text-[#8EB89C]">
              Every security detection from host/device scans, live monitoring, ML anomaly scoring, and detection rules appears here immediately.
            </p>
          </div>
        </div>
        {detections.length === 0 ? (
          <div className="p-6 rounded bg-[#0D2215]/70 border border-[#04BF55]/20 text-center text-xs text-[#8EB89C]">
            No threat or APT detections recorded yet. Run a Device Scan or Send Test Event to verify live detection correlation.
          </div>
        ) : (
          <div className="space-y-2.5 max-h-96 overflow-y-auto">
            {detections.map((det) => (
              <div
                key={det.id}
                className="p-3.5 rounded bg-[#0D2215] border border-[#04BF55]/25 flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs"
              >
                <div className="space-y-1">
                  <div className="flex flex-wrap items-center gap-2 font-mono">
                    <span
                      className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase ${
                        det.severity === 'critical'
                          ? 'bg-[#FF5252]/20 text-[#FF8A8A]'
                          : det.severity === 'high'
                            ? 'bg-[#FB923C]/20 text-[#FDBA74]'
                            : det.severity === 'medium'
                              ? 'bg-[#FACC15]/15 text-[#FDE047]'
                              : 'bg-[#04BF55]/20 text-[#12DB69]'
                      }`}
                    >
                      {det.severity}
                    </span>
                    <span className="font-bold text-[#FFFFFF]">{det.threatCategory}</span>
                    <span className="text-[#12DB69]">Risk {det.riskScore}/100</span>
                    {det.mitreTechniqueId && (
                      <span className="text-[#38BDF8]">
                        {det.mitreTactic || 'ATT&CK'} ({det.mitreTechniqueId})
                      </span>
                    )}
                  </div>
                  <div className="text-[#EBF5EE]">{det.explanation}</div>
                  <div className="text-[11px] font-mono text-[#8EB89C]">
                    Host: <span className="text-[#FFFFFF]">{det.hostname}</span>
                    {det.sourceIp ? ` · Src: ${det.sourceIp}` : ''}
                    {det.destIp ? ` → Dst: ${det.destIp}` : ''}
                    {' · '}Engine: {det.engineType} · {(det.detectedAtIso || '').replace('T', ' ').slice(0, 19)}
                  </div>
                </div>
                {canMutate && onCreateIncidentFromDetection && (
                  <button
                    type="button"
                    onClick={() => void onCreateIncidentFromDetection(det)}
                    className="px-3 py-1.5 rounded bg-[#04A84B] hover:bg-[#05C257] text-[#FFFFFF] font-semibold whitespace-nowrap shrink-0 cursor-pointer"
                  >
                    Open Incident
                  </button>
                )}
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
