import { useEffect, useState } from 'react';
import { BrainCircuit, RefreshCw, Save, ShieldAlert, SlidersHorizontal, Sparkles } from 'lucide-react';
import { safeFetchJson } from '../../lib/apiClient.ts';
import { GeminiAssistantPanel } from '../GeminiAssistantPanel.tsx';
import { WebGLShaderButton } from '../WebGLShaderButton.tsx';
import type {
  DetectionRecord,
  DetectionRuleConfig,
  EngineType,
  MlModelMetrics,
  SecurityEventRecord,
  Severity,
  UserRole,
} from '../../types/soc.ts';

interface ThreatDetectionViewProps {
  detections: DetectionRecord[];
  events?: SecurityEventRecord[];
  mlMetrics: MlModelMetrics | null;
  rules?: DetectionRuleConfig[];
  userRole: UserRole;
  onRetrainModel: (dataset: string) => Promise<void>;
  onSaveRules?: (rules: DetectionRuleConfig[]) => Promise<void>;
  onCreateIncidentFromDetection: (det: DetectionRecord) => Promise<void>;
}

const ENGINE_LABELS: Record<EngineType, string> = {
  ML_ISOLATION_FOREST: 'Python Isolation Forest (Anomaly)',
  ML_RANDOM_FOREST: 'Python Random Forest (Classifier)',
  RULE_BASED: 'Deterministic Security Rule',
  CORRELATION: 'Multi-Stage Correlation Engine',
};

const SEV_COLOR: Record<string, string> = {
  critical: 'text-[#FF8A8A]',
  high: 'text-[#FDBA74]',
  medium: 'text-[#FDE047]',
  low: 'text-[#12DB69]',
};

export function ThreatDetectionView({
  detections,
  events = [],
  mlMetrics,
  rules = [],
  userRole,
  onRetrainModel,
  onSaveRules,
  onCreateIncidentFromDetection,
}: ThreatDetectionViewProps) {
  const [selectedDataset, setSelectedDataset] = useState(mlMetrics?.dataset || 'CIC-IDS2017');
  const [engineFilter, setEngineFilter] = useState<'all' | EngineType>('all');
  const [training, setTraining] = useState(false);
  const [aiInspectId, setAiInspectId] = useState<string | null>(null);
  const [draftRules, setDraftRules] = useState<DetectionRuleConfig[]>(rules);
  const [savingRules, setSavingRules] = useState(false);
  const [rulesNotice, setRulesNotice] = useState<string | null>(null);
  const [bruteForceAttacks, setBruteForceAttacks] = useState<
    Array<{
      id: string;
      source_ip: string;
      target_computer: string;
      target_username: string;
      auth_method: string;
      failed_attempts: number;
      successful_after_failures: boolean;
      first_observed: string;
      last_observed: string;
      wazuh_rule_id?: string | null;
      severity: string;
      confidence: number;
      status: string;
      attack_pattern: string;
    }>
  >([]);
  const [riskSummary, setRiskSummary] = useState<{
    globalRiskScore: number;
    globalRiskLevel: string;
    activeCriticalHighCount: number;
    correlatedInvestigations: number;
    endpointRisks: Array<{
      endpointId: string;
      hostname: string;
      riskScore: number;
      riskLevel: string;
      detectionCount: number;
      correlatedStages: number;
    }>;
  } | null>(null);

  useEffect(() => {
    setDraftRules(rules);
  }, [rules]);

  useEffect(() => {
    void safeFetchJson<{ attacks?: typeof bruteForceAttacks }>('/api/brute-force')
      .then((res) => {
        if (Array.isArray(res.attacks)) setBruteForceAttacks(res.attacks);
      })
      .catch(() => undefined);
    void safeFetchJson<NonNullable<typeof riskSummary>>('/api/risk/summary')
      .then((res) => {
        if (typeof res?.globalRiskScore === 'number') setRiskSummary(res);
      })
      .catch(() => undefined);
  }, [detections.length, events.length]);

  const canMutate = userRole !== 'Read-Only Viewer';

  const handleSaveRules = async () => {
    if (!onSaveRules || draftRules.length === 0) return;
    setSavingRules(true);
    setRulesNotice(null);
    try {
      await onSaveRules(draftRules);
      setRulesNotice('Python detection rules saved and active.');
    } catch (err) {
      setRulesNotice(err instanceof Error ? err.message : 'Failed to save rules.');
    } finally {
      setSavingRules(false);
    }
  };

  const filteredDetections = detections.filter((d) =>
    engineFilter === 'all' ? true : d.engineType === engineFilter,
  );

  const handleTrain = async () => {
    setTraining(true);
    try {
      await onRetrainModel(selectedDataset);
    } finally {
      setTraining(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-[#FFFFFF]">AI-Based Threat Detection Engine</h1>
          <p className="text-xs text-[#8EB89C] mt-1">
            Independent Python 3.11 Isolation Forest &amp; Random Forest inference paired with deterministic rules and
            multi-event correlation.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <select
            value={selectedDataset}
            onChange={(e) => setSelectedDataset(e.target.value)}
            className="px-3 py-2 text-xs bg-[#09180F] border border-[#04BF55]/30 rounded-md text-[#FFFFFF] font-medium focus:outline-none focus:border-[#04BF55]"
          >
            <option value="CIC-IDS2017">CIC-IDS2017 Schema</option>
            <option value="CSE-CIC-IDS2018">CSE-CIC-IDS2018 Schema</option>
            <option value="UNSW-NB15">UNSW-NB15 Schema</option>
            <option value="BETH">BETH Endpoint Schema</option>
          </select>
          {canMutate && (
            <WebGLShaderButton
              type="button"
              disabled={training}
              onClick={handleTrain}
              className="px-3.5 py-2 text-xs font-medium"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${training ? 'animate-spin' : ''}`} />
              {training ? 'Training Python Models...' : 'Train & Evaluate Pipeline'}
            </WebGLShaderButton>
          )}
        </div>
      </div>

      {/* Fleet & Per-Host Risk Scoring Summary */}
      {riskSummary && (
        <div className="p-4 rounded-md bg-[#09180F] border border-[#04BF55]/25 flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <ShieldAlert className="w-5 h-5 text-[#12DB69]" />
            <div>
              <div className="text-xs font-semibold text-[#FFFFFF]">
                Fleet Risk Posture: <span className="font-mono text-[#12DB69]">{riskSummary.globalRiskScore}/100 ({riskSummary.globalRiskLevel})</span>
              </div>
              <div className="text-[11px] text-[#8EB89C]">
                Open High/Critical Alerts: {riskSummary.activeCriticalHighCount} · Multi-Stage APT Correlations: {riskSummary.correlatedInvestigations}
              </div>
            </div>
          </div>
          {riskSummary.endpointRisks.length > 0 && (
            <div className="flex flex-wrap gap-2 text-[11px] font-mono">
              {riskSummary.endpointRisks.slice(0, 4).map((ep) => (
                <span key={ep.endpointId} className="px-2.5 py-1 rounded bg-[#0D2215] border border-[#04BF55]/25 text-[#EBF5EE]">
                  {ep.hostname}: <span className={ep.riskScore >= 60 ? 'text-[#FDBA74] font-bold' : 'text-[#12DB69]'}>{ep.riskScore}/100</span>
                </span>
              ))}
            </div>
          )}
        </div>
      )}

      {/* ML Model Performance & Zero-Leakage Validation Metrics */}
      {mlMetrics && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
          <div className="xl:col-span-5 p-5 rounded-md bg-[#09180F] border border-[#04BF55]/20 cyber-card-hover space-y-4">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2 text-sm font-semibold text-[#FFFFFF]">
                <BrainCircuit className="w-4 h-4 text-[#04BF55]" />
                Model Evaluation ({mlMetrics.dataset})
              </div>
              <span className="text-xs text-[#8EB89C] font-mono tabular-nums">
                Split: {mlMetrics.trainSamples} train / {mlMetrics.testSamples} test
              </span>
            </div>

            <div className="grid grid-cols-2 sm:grid-cols-3 gap-3">
              <div className="p-3 rounded bg-[#0D2215] border border-[#04BF55]/20">
                <div className="text-xs text-[#8EB89C]">RF Accuracy</div>
                <div className="text-lg font-bold font-mono tabular-nums text-[#12DB69]">
                  {(mlMetrics.randomForest.accuracy * 100).toFixed(2)}%
                </div>
              </div>
              <div className="p-3 rounded bg-[#0D2215] border border-[#04BF55]/20">
                <div className="text-xs text-[#8EB89C]">Precision</div>
                <div className="text-lg font-bold font-mono tabular-nums text-[#FFFFFF]">
                  {(mlMetrics.randomForest.precision * 100).toFixed(2)}%
                </div>
              </div>
              <div className="p-3 rounded bg-[#0D2215] border border-[#04BF55]/20">
                <div className="text-xs text-[#8EB89C]">Recall</div>
                <div className="text-lg font-bold font-mono tabular-nums text-[#FFFFFF]">
                  {(mlMetrics.randomForest.recall * 100).toFixed(2)}%
                </div>
              </div>
              <div className="p-3 rounded bg-[#0D2215] border border-[#04BF55]/20">
                <div className="text-xs text-[#8EB89C]">F1-Score</div>
                <div className="text-lg font-bold font-mono tabular-nums text-[#12DB69]">
                  {(mlMetrics.randomForest.f1Score * 100).toFixed(2)}%
                </div>
              </div>
              <div className="p-3 rounded bg-[#0D2215] border border-[#04BF55]/20">
                <div className="text-xs text-[#8EB89C]">False Positive Rate</div>
                <div className="text-lg font-bold font-mono tabular-nums text-[#FACC15]">
                  {(mlMetrics.randomForest.falsePositiveRate * 100).toFixed(2)}%
                </div>
              </div>
              <div className="p-3 rounded bg-[#0D2215] border border-[#04BF55]/20">
                <div className="text-xs text-[#8EB89C]">IF Anomaly Recall</div>
                <div className="text-lg font-bold font-mono tabular-nums text-[#12DB69]">
                  {(mlMetrics.isolationForest.anomalyRecall * 100).toFixed(1)}%
                </div>
              </div>
            </div>

            <div className="text-xs text-[#8EB89C]">
              Stratified 75/25 split isolates held-out test vectors from Isolation Forest ({mlMetrics.isolationForest.nTrees}{' '}
              trees) &amp; Random Forest ({mlMetrics.randomForest.nTrees} CART trees) training folds.
            </div>
          </div>

          <div className="xl:col-span-7 p-5 rounded-md bg-[#09180F] border border-[#04BF55]/20 cyber-card-hover space-y-3">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-semibold text-[#FFFFFF]">Held-Out Test Confusion Matrix</h3>
              <span className="text-xs text-[#8EB89C] font-mono">Actual (rows) × Predicted (cols)</span>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-xs font-mono tabular-nums border-collapse">
                <thead>
                  <tr className="bg-[#0D2215] border-b border-[#04BF55]/30 text-[#12DB69]">
                    <th className="py-1.5 px-2 text-left">Actual \ Pred</th>
                    {mlMetrics.classes.map((c) => (
                      <th key={c} className="py-1.5 px-2 text-right truncate max-w-[85px]">
                        {c.replace('_', ' ')}
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#04BF55]/15">
                  {mlMetrics.classes.map((actual) => (
                    <tr key={actual}>
                      <td className="py-1.5 px-2 text-[#FFFFFF] font-semibold">{actual.replace('_', ' ')}</td>
                      {mlMetrics.classes.map((pred) => {
                        const val = mlMetrics.confusionMatrix[actual]?.[pred] ?? 0;
                        const isDiag = actual === pred;
                        return (
                          <td
                            key={pred}
                            className={`py-1.5 px-2 text-right ${
                              isDiag
                                ? 'text-[#12DB69] font-bold bg-[#04BF55]/12'
                                : val > 0
                                  ? 'text-[#FF8A8A] font-semibold'
                                  : 'text-[#8EB89C]/45'
                            }`}
                          >
                            {val}
                          </td>
                        );
                      })}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* Configurable Python Detection Rules Engine */}
      {draftRules.length > 0 && (
        <div className="p-5 rounded-md bg-[#09180F] border border-[#04BF55]/25 space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div>
              <h2 className="text-sm font-bold text-[#FFFFFF] flex items-center gap-2">
                <SlidersHorizontal className="w-4 h-4 text-[#04BF55]" />
                <span>Configurable Python Security Detection Rules (Standalone — No Wazuh Required)</span>
              </h2>
              <p className="text-xs text-[#8EB89C] mt-0.5">
                Tune thresholds, time windows, severities, and toggle Brute-Force, Suspicious Login, Unauthorized Access, Port Scanning &amp; Suspicious File rules.
              </p>
            </div>
            {canMutate && onSaveRules && (
              <button
                type="button"
                disabled={savingRules}
                onClick={handleSaveRules}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold rounded-md bg-[#04A84B] hover:bg-[#05C257] disabled:opacity-50 text-[#FFFFFF] whitespace-nowrap transition-colors"
              >
                <Save className="w-3.5 h-3.5" />
                {savingRules ? 'Saving Rules...' : 'Save Rule Configuration'}
              </button>
            )}
          </div>

          {rulesNotice && (
            <div className="text-xs font-mono font-semibold text-[#12DB69]">{rulesNotice}</div>
          )}

          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="bg-[#0D2215] border-b border-[#04BF55]/30 text-[#12DB69] font-semibold">
                  <th className="py-2 px-3">Active</th>
                  <th className="py-2 px-3">Rule</th>
                  <th className="py-2 px-3">Severity</th>
                  <th className="py-2 px-3">Threshold</th>
                  <th className="py-2 px-3">Window (min)</th>
                  <th className="py-2 px-3">MITRE</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#04BF55]/15">
                {draftRules.map((rule) => (
                  <tr key={rule.id} className="hover:bg-[#0D2215]/70">
                    <td className="py-2.5 px-3">
                      <input
                        type="checkbox"
                        checked={rule.enabled}
                        disabled={!canMutate}
                        aria-label={`Toggle ${rule.name}`}
                        onChange={(e) =>
                          setDraftRules((prev) =>
                            prev.map((r) => (r.id === rule.id ? { ...r, enabled: e.target.checked } : r)),
                          )
                        }
                        className="accent-[#04BF55] w-4 h-4 cursor-pointer"
                      />
                    </td>
                    <td className="py-2.5 px-3">
                      <div className="font-semibold text-[#FFFFFF]">{rule.name}</div>
                      <div className="text-[11px] text-[#8EB89C] max-w-md">{rule.description}</div>
                    </td>
                    <td className="py-2.5 px-3">
                      <select
                        value={rule.severity}
                        disabled={!canMutate}
                        onChange={(e) =>
                          setDraftRules((prev) =>
                            prev.map((r) => (r.id === rule.id ? { ...r, severity: e.target.value as Severity } : r)),
                          )
                        }
                        className="px-2 py-1 bg-[#0D2215] border border-[#04BF55]/30 rounded text-[#FFFFFF] font-semibold uppercase"
                      >
                        <option value="critical">critical</option>
                        <option value="high">high</option>
                        <option value="medium">medium</option>
                        <option value="low">low</option>
                      </select>
                    </td>
                    <td className="py-2.5 px-3">
                      <input
                        type="number"
                        min={1}
                        max={500}
                        disabled={!canMutate}
                        value={rule.threshold}
                        onChange={(e) =>
                          setDraftRules((prev) =>
                            prev.map((r) =>
                              r.id === rule.id ? { ...r, threshold: Math.max(1, Number(e.target.value) || 1) } : r,
                            ),
                          )
                        }
                        className="w-16 px-2 py-1 bg-[#0D2215] border border-[#04BF55]/30 rounded font-mono text-[#FFFFFF]"
                      />
                    </td>
                    <td className="py-2.5 px-3">
                      <input
                        type="number"
                        min={1}
                        max={1440}
                        disabled={!canMutate}
                        value={rule.windowMinutes}
                        onChange={(e) =>
                          setDraftRules((prev) =>
                            prev.map((r) =>
                              r.id === rule.id
                                ? { ...r, windowMinutes: Math.max(1, Number(e.target.value) || 1) }
                                : r,
                            ),
                          )
                        }
                        className="w-16 px-2 py-1 bg-[#0D2215] border border-[#04BF55]/30 rounded font-mono text-[#FFFFFF]"
                      />
                    </td>
                    <td className="py-2.5 px-3 font-mono text-[#12DB69] font-semibold whitespace-nowrap">
                      {rule.mitreTechniqueId}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Brute-Force & Password Spraying Auth Monitor */}
      <div className="p-5 rounded-md bg-[#09180F] border border-[#04BF55]/25 space-y-3">
        <div className="flex items-center justify-between">
          <div>
            <h2 className="text-sm font-bold text-[#FFFFFF]">Real-Time Brute-Force &amp; Authentication Attack Monitor</h2>
            <p className="text-xs text-[#8EB89C]">
              Tracks SSH/RDP/WinLogon brute force, password spraying, and post-failure compromise metadata (zero passwords stored or displayed).
            </p>
          </div>
          <span className="text-xs font-mono text-[#12DB69] tabular-nums">{bruteForceAttacks.length} tracked source(s)</span>
        </div>
        {bruteForceAttacks.length === 0 ? (
          <div className="text-xs text-[#8EB89C]">No authentication attack telemetry recorded yet.</div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="bg-[#0D2215] border-b border-[#04BF55]/30 text-[#12DB69] font-semibold">
                  <th className="py-2 px-3">Source IP</th>
                  <th className="py-2 px-3">Target Host</th>
                  <th className="py-2 px-3">Username</th>
                  <th className="py-2 px-3">Method</th>
                  <th className="py-2 px-3">Failed</th>
                  <th className="py-2 px-3">Pattern</th>
                  <th className="py-2 px-3">Severity</th>
                  <th className="py-2 px-3">Window</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#04BF55]/15">
                {bruteForceAttacks.slice(0, 15).map((bf) => (
                  <tr key={bf.id} className="hover:bg-[#0D2215]/70">
                    <td className="py-2 px-3 font-mono text-[#FFFFFF] font-semibold">{bf.source_ip}</td>
                    <td className="py-2 px-3 font-mono text-[#12DB69]">{bf.target_computer}</td>
                    <td className="py-2 px-3 font-mono text-[#EBF5EE]">{bf.target_username}</td>
                    <td className="py-2 px-3 font-mono text-[#8EB89C]">{bf.auth_method}{bf.wazuh_rule_id ? ` (Wazuh #${bf.wazuh_rule_id})` : ''}</td>
                    <td className="py-2 px-3 font-mono tabular-nums text-[#FDBA74] font-bold">{bf.failed_attempts}</td>
                    <td className="py-2 px-3 text-[#FFFFFF]">
                      {bf.attack_pattern}
                      {bf.successful_after_failures ? <span className="ml-1.5 text-[#FF8A8A] font-bold">· POST-FAIL SUCCESS</span> : null}
                    </td>
                    <td className={`py-2 px-3 uppercase font-bold ${SEV_COLOR[bf.severity] || 'text-[#8EB89C]'}`}>{bf.severity}</td>
                    <td className="py-2 px-3 font-mono text-[11px] text-[#8EB89C]">
                      {bf.first_observed.replace('T', ' ').slice(11, 19)} → {bf.last_observed.replace('T', ' ').slice(11, 19)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Engine Filter Segmented Tabs */}
      <div className="flex flex-wrap items-center gap-1.5 p-1 bg-[#09180F] border border-[#04BF55]/25 rounded-md w-fit">
        {(
          [
            ['all', 'All Engines'],
            ['ML_ISOLATION_FOREST', 'Isolation Forest'],
            ['ML_RANDOM_FOREST', 'Random Forest'],
            ['RULE_BASED', 'Rule-Based'],
            ['CORRELATION', 'Correlation'],
          ] as const
        ).map(([val, label]) => (
          <button
            key={val}
            type="button"
            onClick={() => setEngineFilter(val)}
            className={`px-3 py-1.5 text-xs font-semibold rounded transition-colors whitespace-nowrap ${
              engineFilter === val ? 'bg-[#04A84B] text-[#FFFFFF]' : 'text-[#8EB89C] hover:text-[#FFFFFF]'
            }`}
          >
            {label}
          </button>
        ))}
      </div>

      {/* Detections List */}
      <div className="space-y-3">
        {filteredDetections.length === 0 ? (
          <div className="p-8 rounded-md bg-[#09180F] border border-[#04BF55]/20 text-center text-xs text-[#8EB89C]">
            No detections recorded for this engine filter yet. Run a demo drill or ingest telemetry events to inspect live
            scoring.
          </div>
        ) : (
          filteredDetections.slice(0, 60).map((det) => (
            <div key={det.id} className="p-4 rounded-md bg-[#09180F] border border-[#04BF55]/20 cyber-card-hover space-y-2.5">
              <div className="flex flex-col md:flex-row md:items-center justify-between gap-2">
                <div className="space-y-1">
                  <div className="flex flex-wrap items-center gap-2 text-xs">
                    {(det.severity === 'critical' || det.severity === 'high') && (
                      <span
                        className={`inline-block w-2 h-2 rounded-full animate-pulse ${
                          det.severity === 'critical' ? 'bg-[#FF5252]' : 'bg-[#FB923C]'
                        }`}
                        aria-hidden="true"
                      />
                    )}
                    <span className={`font-bold uppercase ${SEV_COLOR[det.severity]}`}>{det.severity}</span>
                    <span aria-hidden="true" className="text-[#8EB89C]/40">·</span>
                    <span className="text-[#EBF5EE] font-semibold">{ENGINE_LABELS[det.engineType]}</span>
                    <span aria-hidden="true" className="text-[#8EB89C]/40">·</span>
                    <span className="font-mono text-[#12DB69] font-semibold">{det.hostname}</span>
                    {det.isDemo && (
                      <>
                        <span aria-hidden="true" className="text-[#8EB89C]/40">·</span>
                        <span className="text-[#12DB69] font-mono font-semibold">DEMO DATA</span>
                      </>
                    )}
                  </div>
                  <h3 className="text-sm font-semibold text-[#FFFFFF]">{det.threatCategory}</h3>
                </div>

                <div className="flex items-center gap-2.5 shrink-0">
                  <div className="text-right mr-1">
                    <div className="text-xs text-[#8EB89C]">Risk Score</div>
                    <div className="text-base font-bold font-mono tabular-nums text-[#12DB69]">{det.riskScore}/100</div>
                  </div>
                  <button
                    type="button"
                    onClick={() => setAiInspectId((prev) => (prev === det.id ? null : det.id))}
                    className="cyber-btn-tactile inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded bg-[#0D2215] hover:bg-[#04A84B] text-[#EBF5EE] hover:text-[#FFFFFF] border border-[#04BF55]/30 hover:border-[#12DB69] whitespace-nowrap transition-colors"
                  >
                    <Sparkles className="w-3.5 h-3.5" />
                    {aiInspectId === det.id ? 'Hide AI' : 'Explain with AI'}
                  </button>
                  {canMutate && (
                    <button
                      type="button"
                      onClick={() => onCreateIncidentFromDetection(det)}
                      className="cyber-btn-tactile inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded bg-[#04A84B] hover:bg-[#05C257] text-[#FFFFFF] whitespace-nowrap transition-colors"
                    >
                      <ShieldAlert className="w-3.5 h-3.5" />
                      Escalate Incident
                    </button>
                  )}
                </div>
              </div>

              <p className="text-xs text-[#EBF5EE]/85 leading-relaxed">{det.explanation}</p>

              {(det.reasons?.length || (det.evidence && Object.keys(det.evidence).length > 0)) && (
                <div className="p-2.5 rounded bg-[#0D2215] border border-[#04BF55]/20 text-[11px] space-y-1">
                  {det.reasons && det.reasons.length > 0 && (
                    <div className="text-[#8EB89C]">
                      <span className="text-[#12DB69] font-semibold">Risk Reasons: </span>
                      {det.reasons.join(' · ')}
                    </div>
                  )}
                  {det.evidence && Object.keys(det.evidence).length > 0 && (
                    <div className="font-mono text-[#EBF5EE]/80 flex flex-wrap gap-x-3 gap-y-0.5">
                      <span className="text-[#12DB69] font-semibold">Evidence:</span>
                      {Object.entries(det.evidence).map(([k, v]) => (
                        <span key={k}>
                          {k}={Array.isArray(v) ? v.join(',') : String(v)}
                        </span>
                      ))}
                    </div>
                  )}
                </div>
              )}

              <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-[#8EB89C] pt-1 border-t border-[#04BF55]/15">
                <span>
                  Device: <span className="font-mono text-[#FFFFFF] font-semibold">{det.hostname}</span>
                </span>
                <span aria-hidden="true">·</span>
                <span>
                  IP: <span className="font-mono text-[#12DB69] font-semibold">{det.sourceIp || 'local'}</span>
                  {det.destIp ? ` → ${det.destIp}` : ''}
                </span>
                <span aria-hidden="true">·</span>
                <span>
                  Time: <span className="font-mono">{(det.detectedAtIso || '').replace('T', ' ').slice(0, 19) || 'Pending'}</span>
                </span>
                <span aria-hidden="true">·</span>
                <span>
                  MITRE: <span className="font-mono text-[#FFFFFF] font-semibold">{det.mitreTechniqueId || 'N/A'}</span> ({det.mitreTactic || 'Unmapped'})
                </span>
                <span aria-hidden="true">·</span>
                <span>Confidence: <span className="font-mono tabular-nums text-[#12DB69] font-semibold">{(det.confidence * 100).toFixed(1)}%</span></span>
                <span aria-hidden="true">·</span>
                <span>Recommended: <span className="text-[#EBF5EE] font-medium">{det.recommendedAction}</span></span>
              </div>

              {aiInspectId === det.id && (
                <div className="pt-2">
                  <GeminiAssistantPanel
                    title={`Gemini Alert Explanation · ${det.hostname}`}
                    detection={det}
                    relatedEvents={events.filter(
                      (ev) => ev.id === det.eventId || det.relatedEventIds?.includes(ev.id) || ev.hostname === det.hostname,
                    )}
                    defaultMode="explain_detection"
                  />
                </div>
              )}
            </div>
          ))
        )}
      </div>
    </div>
  );
}
