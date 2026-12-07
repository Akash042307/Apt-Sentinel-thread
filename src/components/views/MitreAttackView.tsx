import { useEffect, useState } from 'react';
import { APT_STAGES, MITRE_TECHNIQUES } from '../../../server/mitreCatalog.ts';
import { safeFetchJson } from '../../lib/apiClient.ts';
import type { DetectionRecord, MitreTechnique, SecurityEventRecord } from '../../types/soc.ts';

interface MitreAttackViewProps {
  detections: DetectionRecord[];
  events: SecurityEventRecord[];
}

export function MitreAttackView({ detections, events }: MitreAttackViewProps) {
  const [selectedTech, setSelectedTech] = useState<MitreTechnique>(MITRE_TECHNIQUES[0]);
  const [backendHits, setBackendHits] = useState<Record<string, number>>({});

  useEffect(() => {
    void safeFetchJson<{ techniques?: Array<{ id: string; hitCount?: number }> }>('/api/mitre')
      .then((res) => {
        const map: Record<string, number> = {};
        for (const t of res.techniques || []) {
          if (t.id) map[t.id] = Number(t.hitCount || 0);
        }
        setBackendHits(map);
      })
      .catch(() => undefined);
  }, [detections.length, events.length]);

  const countForTechnique = (techId: string) =>
    Math.max(
      backendHits[techId] || 0,
      detections.filter((d) => d.mitreTechniqueId === techId).length +
        events.filter((e) => e.mitreTechniqueId === techId).length,
    );

  const matchingDetections = detections.filter((d) => d.mitreTechniqueId === selectedTech.id);
  const matchingEvents = events.filter((e) => e.mitreTechniqueId === selectedTech.id);

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold text-[#FFFFFF]">MITRE ATT&amp;CK Enterprise Matrix</h1>
        <p className="text-xs text-[#8EB89C] mt-1">
          Interactive tactic and technique coverage matrix. Select any technique cell to inspect matching behavioral
          criteria and linked telemetry events.
        </p>
      </div>

      {/* Interactive Matrix Grid */}
      <div className="rounded-md bg-[#09180F] border border-[#04BF55]/20 p-4 overflow-x-auto">
        <div className="grid grid-cols-11 gap-2 min-w-[1120px]">
          {APT_STAGES.map((tactic) => {
            const techs = MITRE_TECHNIQUES.filter((t) => t.tactic === tactic);
            return (
              <div key={tactic} className="space-y-2">
                <div className="p-2 rounded bg-[#0D2215] border border-[#04BF55]/35 text-xs font-semibold text-[#12DB69] text-center min-h-[44px] flex items-center justify-center">
                  {tactic}
                </div>
                <div className="space-y-2">
                  {techs.length === 0 ? (
                    <div className="p-2 rounded bg-[#0D2215]/50 border border-[#04BF55]/15 text-xs text-[#8EB89C]/60 text-center">
                      No mapped hits
                    </div>
                  ) : (
                    techs.map((tech) => {
                      const hits = countForTechnique(tech.id);
                      const isSelected = selectedTech.id === tech.id;
                      return (
                        <button
                          key={tech.id}
                          type="button"
                          onClick={() => setSelectedTech(tech)}
                          className={`w-full text-left p-2.5 rounded border transition-colors space-y-1 ${
                            isSelected
                              ? 'bg-[#04A84B] border-[#12DB69]/70 text-[#FFFFFF] shadow-sm'
                              : hits > 0
                                ? 'bg-[#04BF55]/15 border-[#04BF55]/55 text-[#FFFFFF] hover:bg-[#04BF55]/25'
                                : 'bg-[#0D2215] border-[#04BF55]/20 text-[#EBF5EE]/85 hover:text-[#FFFFFF] hover:border-[#04BF55]'
                          }`}
                        >
                          <div className="flex items-center justify-between text-[11px] font-mono">
                            <span className={`font-semibold ${isSelected ? 'text-[#FFFFFF]' : 'text-[#12DB69]'}`}>
                              {tech.id}
                            </span>
                            {hits > 0 && (
                              <span className={`font-semibold tabular-nums ${isSelected ? 'text-[#EBF5EE]' : 'text-[#12DB69]'}`}>
                                {hits} hits
                              </span>
                            )}
                          </div>
                          <div className="text-xs font-medium leading-snug">{tech.name}</div>
                        </button>
                      );
                    })
                  )}
                </div>
              </div>
            );
          })}
        </div>
      </div>

      {/* Selected Technique Inspector */}
      <div className="p-5 rounded-md bg-[#09180F] border border-[#04BF55]/25 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 border-b border-[#04BF55]/15 pb-3">
          <div>
            <div className="text-xs text-[#12DB69] font-mono font-semibold">
              {selectedTech.id} · Tactic: {selectedTech.tactic}
            </div>
            <h2 className="text-base font-bold text-[#FFFFFF] mt-0.5">{selectedTech.name}</h2>
          </div>
          <div className="text-xs font-mono tabular-nums text-[#8EB89C]">
            {matchingDetections.length} detections · {matchingEvents.length} raw events
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
          <div className="p-3.5 rounded bg-[#0D2215] border border-[#04BF55]/20 space-y-1">
            <div className="font-semibold text-[#FFFFFF]">Technique Description</div>
            <p className="text-[#8EB89C] leading-relaxed">{selectedTech.description}</p>
          </div>
          <div className="p-3.5 rounded bg-[#0D2215] border border-[#04BF55]/20 space-y-1">
            <div className="font-semibold text-[#FFFFFF]">Why Activity Matches This Technique</div>
            <p className="text-[#8EB89C] leading-relaxed">{selectedTech.detectionCriteria}</p>
          </div>
        </div>

        <div className="space-y-2">
          <h3 className="text-xs font-semibold text-[#FFFFFF]">Linked Detections &amp; Security Events</h3>
          {matchingDetections.length === 0 && matchingEvents.length === 0 ? (
            <div className="text-xs text-[#8EB89C]">No telemetry has triggered {selectedTech.id} yet.</div>
          ) : (
            <div className="space-y-2">
              {matchingDetections.slice(0, 8).map((d) => (
                <div key={d.id} className="p-3 rounded bg-[#0D2215] border border-[#04BF55]/20 text-xs flex justify-between gap-4">
                  <div>
                    <span className="font-semibold text-[#FFFFFF]">{d.threatCategory}</span> ·{' '}
                    <span className="font-mono text-[#12DB69] font-semibold">{d.hostname}</span>
                    {d.isDemo ? <span className="text-[#12DB69] font-mono font-semibold ml-1.5">· DEMO DATA</span> : null}
                    <div className="text-[#8EB89C] mt-0.5">{d.explanation}</div>
                  </div>
                  <div className="font-mono tabular-nums text-[#12DB69] shrink-0 font-semibold">Risk {d.riskScore}</div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
