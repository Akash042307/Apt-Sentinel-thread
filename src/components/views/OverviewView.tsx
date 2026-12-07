import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { useState } from 'react';
import { Activity, Cpu, Database, Laptop, Network, Play, Plug, ShieldCheck, SlidersHorizontal, Sparkles } from 'lucide-react';
import type { WazuhConnectorState } from '../../App.tsx';
import type { SystemMetricsHistoryPoint, SystemMetricsSnapshot } from '../../services/api.ts';
import MagicBento, {
  BentoAnalyticsVisual,
  BentoAutomationVisual,
  BentoCollaborationVisual,
  BentoDashboardVisual,
  BentoIntegrationVisual,
  BentoSecurityVisual,
  type MagicBentoItem,
} from '../MagicBento.tsx';
import { GeminiAssistantPanel } from '../GeminiAssistantPanel.tsx';
import { GlobalThreatMap } from '../GlobalThreatMap.tsx';
import { ParticleChart } from '../ParticleChart.tsx';
import { SimpleGraph } from '../SimpleGraph.tsx';
import { WebGLShaderButton } from '../WebGLShaderButton.tsx';
import type {
  AptInvestigationRecord,
  DetectionRecord,
  EndpointRecord,
  IncidentRecord,
  IntegrationStatus,
  NavSection,
  SecurityEventRecord,
  UserRole,
} from '../../types/soc.ts';

interface OverviewViewProps {
  endpoints: EndpointRecord[];
  events: SecurityEventRecord[];
  detections: DetectionRecord[];
  sessionEvents?: SecurityEventRecord[];
  sessionDetections?: DetectionRecord[];
  investigations: AptInvestigationRecord[];
  incidents: IncidentRecord[];
  integrations?: IntegrationStatus[];
  wazuhStatus?: WazuhConnectorState | null;
  systemMetrics?: SystemMetricsSnapshot | null;
  systemHistory?: SystemMetricsHistoryPoint[];
  userRole: UserRole;
  onSeedBaseline: () => Promise<void>;
  onRunQuickDrill: () => Promise<void>;
  onScanHostNow: () => Promise<void>;
  onNavigate: (section: NavSection) => void;
  busyAction: boolean;
}

const SEVERITY_COLORS: Record<string, string> = {
  Critical: '#FF5252',
  High: '#FB923C',
  Medium: '#FACC15',
  Low: '#04BF55',
};

const INCIDENT_COLORS: Record<string, string> = {
  New: '#FF5252',
  Investigating: '#FB923C',
  Contained: '#FACC15',
  Resolved: '#04BF55',
  'False Positive': '#8EB89C',
};

export function OverviewView({
  endpoints,
  events,
  detections,
  sessionEvents,
  sessionDetections,
  investigations,
  incidents,
  integrations = [],
  wazuhStatus,
  systemMetrics,
  systemHistory = [],
  userRole,
  onSeedBaseline,
  onRunQuickDrill,
  onScanHostNow,
  onNavigate,
  busyAction,
}: OverviewViewProps) {
  const canMutate = userRole !== 'Read-Only Viewer';
  const [bentoGuardrails, setBentoGuardrails] = useState({ sso: true, mfa: true });
  const [bentoEffects, setBentoEffects] = useState({ spotlight: true, tilt: true, stars: true });
  const [aiAlertId, setAiAlertId] = useState<string | null>(null);
  const wazuhIntegration = integrations.find((i) => i.provider === 'wazuh');
  const isWazuhConnected = Boolean(wazuhStatus?.connected || wazuhIntegration?.status === 'connected');
  const activeEndpoints = endpoints.filter((e) => e.status === 'active').length;
  const staleEndpoints = endpoints.filter((e) => e.status === 'stale').length;
  const offlineEndpoints = endpoints.filter((e) => e.status === 'offline').length;
  const isolatedEndpoints = endpoints.filter((e) => e.status === 'isolated').length;

  const criticalAlerts = detections.filter((d) => d.severity === 'critical').length;
  const highAlerts = detections.filter((d) => d.severity === 'high').length;
  const mediumAlerts = detections.filter((d) => d.severity === 'medium').length;
  const lowAlerts = detections.filter((d) => d.severity === 'low').length;

  const kpiEvents = events;
  const kpiDetections = detections;
  const kpiCriticalAlerts = criticalAlerts;
  const kpiHighAlerts = highAlerts;
  const kpiMediumAlerts = mediumAlerts;
  const kpiLowAlerts = lowAlerts;
  const kpiDemoCount = kpiEvents.filter((e) => e.isDemo).length;
  const kpiLiveCount = kpiEvents.length - kpiDemoCount;

  const openIncidents = incidents.filter((i) => !['Resolved', 'False Positive'].includes(i.status)).length;
  const resolvedIncidents = incidents.filter((i) => i.status === 'Resolved').length;
  const demoCount = events.filter((e) => e.isDemo).length;
  const liveCount = events.length - demoCount;
  const liveDetections = detections.filter((d) => !d.isDemo);

  // 1. Daily Detected Threats (grouped by date)
  const dailyMap = new Map<string, { date: string; detections: number; events: number }>();
  for (const ev of events) {
    const d = (ev.timestampIso || new Date().toISOString()).slice(0, 10);
    const cur = dailyMap.get(d) || { date: d, detections: 0, events: 0 };
    cur.events += 1;
    dailyMap.set(d, cur);
  }
  for (const det of detections) {
    const d = (det.detectedAtIso || new Date().toISOString()).slice(0, 10);
    const cur = dailyMap.get(d) || { date: d, detections: 0, events: 0 };
    cur.detections += 1;
    dailyMap.set(d, cur);
  }
  const dailySeries = Array.from(dailyMap.values()).sort((a, b) => a.date.localeCompare(b.date));

  // 2. Attack Categories
  const catMap = new Map<string, number>();
  for (const det of detections) {
    const key = det.mitreTactic || det.threatCategory;
    catMap.set(key, (catMap.get(key) || 0) + 1);
  }
  const categorySeries = Array.from(catMap.entries())
    .map(([name, count]) => ({ name, count }))
    .sort((a, b) => b.count - a.count)
    .slice(0, 6);

  // 3. Severity Distribution
  const severitySeries = [
    { name: 'Critical', value: criticalAlerts },
    { name: 'High', value: highAlerts },
    { name: 'Medium', value: mediumAlerts },
    { name: 'Low', value: lowAlerts },
  ].filter((s) => s.value > 0);

  // 4. Network Activity Overview
  const netEvents = events.filter((e) => e.category === 'network' || e.category === 'dns');
  const netVolumeSeries = netEvents.slice(0, 12).reverse().map((e, i) => ({
    label: e.hostname || `#${i + 1}`,
    kb: Math.round((e.bytesTransferred || 12800) / 1024),
  }));

  // 5. Endpoint Health
  const endpointHealthSeries = endpoints.map((e) => ({
    hostname: e.hostname,
    health: e.healthScore,
  }));

  // 6. Incident Status
  const incidentStatusSeries = (['New', 'Investigating', 'Contained', 'Resolved', 'False Positive'] as const)
    .map((status) => ({
      name: status,
      count: incidents.filter((i) => i.status === status).length,
    }))
    .filter((item) => item.count > 0);

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-[#FFFFFF]">Security Overview Dashboard</h1>
          <p className="text-xs text-[#8EB89C] mt-1">
            Live Telemetry: <span className="font-mono tabular-nums text-[#12DB69] font-semibold">{liveCount}</span> · Labeled Demo
            Data: <span className="font-mono tabular-nums text-[#FFFFFF] font-semibold">{demoCount}</span> · Correlated APT
            Dossiers: <span className="font-mono tabular-nums text-[#12DB69] font-semibold">{investigations.length}</span>
          </p>
        </div>

        {canMutate && (
          <div className="flex flex-wrap items-center gap-2.5">
            <button
              type="button"
              onClick={() => onNavigate('endpoints')}
              className="cyber-btn-tactile inline-flex items-center gap-2 px-3.5 py-2 text-xs font-semibold rounded-md bg-[#09180F] hover:bg-[#04A84B] text-[#EBF5EE] hover:text-[#FFFFFF] border border-[#04BF55]/30 hover:border-[#12DB69] transition-colors whitespace-nowrap"
            >
              <Laptop className="w-3.5 h-3.5 text-[#04BF55] group-hover:text-[#FFFFFF]" />
              Connect Any Computer
            </button>
            <WebGLShaderButton
              type="button"
              disabled={busyAction}
              onClick={onScanHostNow}
              className="px-3.5 py-2 text-xs font-medium"
            >
              <Activity className="w-3.5 h-3.5" />
              Scan Host Now
            </WebGLShaderButton>
            {endpoints.length === 0 && (
              <button
                type="button"
                disabled={busyAction}
                onClick={onSeedBaseline}
                className="cyber-btn-tactile inline-flex items-center gap-2 px-3.5 py-2 text-xs font-semibold rounded-md bg-[#09180F] hover:bg-[#04A84B] text-[#EBF5EE] hover:text-[#FFFFFF] border border-[#04BF55]/30 hover:border-[#12DB69] transition-colors whitespace-nowrap"
              >
                <Database className="w-3.5 h-3.5" />
                Load Demo Fleet
              </button>
            )}
            <WebGLShaderButton
              type="button"
              disabled={busyAction}
              onClick={onRunQuickDrill}
              className="px-3.5 py-2 text-xs font-medium"
            >
              <Play className="w-3.5 h-3.5" />
              {busyAction ? 'Running ML Pipeline...' : 'Run Demo Drill'}
            </WebGLShaderButton>
          </div>
        )}
      </div>

      {/* Primary KPI Grid */}
      <div className="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 gap-4">
        <div className="p-4 rounded-md bg-[#09180F] border border-[#04BF55]/20 cyber-card-hover space-y-1">
          <div className="text-xs text-[#8EB89C] font-medium">Monitored Endpoints</div>
          <div className="text-2xl font-bold font-mono tabular-nums text-[#FFFFFF]">{endpoints.length}</div>
          <div className="text-xs text-[#8EB89C] font-mono tabular-nums">
            <span className="text-[#12DB69] font-semibold">{activeEndpoints} online</span>
            {staleEndpoints > 0 ? <span className="text-[#FACC15]"> · {staleEndpoints} stale</span> : null} ·{' '}
            <span className="text-[#8EB89C]/75">{offlineEndpoints} offline</span>
            {isolatedEndpoints > 0 ? ` · ${isolatedEndpoints} isolated` : ''}
          </div>
        </div>

        <div className="p-4 rounded-md bg-[#09180F] border border-[#04BF55]/20 cyber-card-hover space-y-1">
          <div className="text-xs text-[#8EB89C] font-medium">Security Events</div>
          <div className="text-2xl font-bold font-mono tabular-nums text-[#FFFFFF]">{kpiEvents.length}</div>
          <div className="text-xs text-[#8EB89C] font-mono tabular-nums">
            {kpiEvents.length === 0 ? 'No telemetry received' : `${kpiLiveCount} live · ${kpiDemoCount} demo`}
          </div>
        </div>

        <div className="p-4 rounded-md bg-[#09180F] border border-[#04BF55]/20 cyber-card-hover space-y-1">
          <div className="flex items-center justify-between text-xs text-[#8EB89C] font-medium">
            <span>Critical Alerts</span>
            {kpiCriticalAlerts > 0 && (
              <span className="inline-block w-2 h-2 rounded-full bg-[#FF5252] animate-pulse" aria-label="Active critical alert" />
            )}
          </div>
          <div className="text-2xl font-bold font-mono tabular-nums text-[#FF8A8A]">{kpiCriticalAlerts}</div>
          <div className="text-xs text-[#8EB89C] font-mono tabular-nums">High-risk: {kpiHighAlerts}</div>
        </div>

        <div className="p-4 rounded-md bg-[#09180F] border border-[#04BF55]/20 cyber-card-hover space-y-1">
          <div className="text-xs text-[#8EB89C] font-medium">Medium / Low Alerts</div>
          <div className="text-2xl font-bold font-mono tabular-nums text-[#FACC15]">
            {kpiMediumAlerts + kpiLowAlerts}
          </div>
          <div className="text-xs text-[#8EB89C] font-mono tabular-nums">
            {kpiMediumAlerts} medium · {kpiLowAlerts} low
          </div>
        </div>

        <div className="p-4 rounded-md bg-[#09180F] border border-[#04BF55]/20 cyber-card-hover space-y-1">
          <div className="text-xs text-[#8EB89C] font-medium">Suspicious Activities</div>
          <div className="text-2xl font-bold font-mono tabular-nums text-[#12DB69]">{kpiDetections.length}</div>
          <div className="text-xs text-[#8EB89C] font-mono tabular-nums">
            {investigations.length} correlated APTs
          </div>
        </div>

        <div className="p-4 rounded-md bg-[#09180F] border border-[#04BF55]/20 cyber-card-hover space-y-1">
          <div className="text-xs text-[#8EB89C] font-medium">Security Incidents</div>
          <div className="text-2xl font-bold font-mono tabular-nums text-[#FFFFFF]">{openIncidents}</div>
          <div className="text-xs text-[#8EB89C] font-mono tabular-nums">
            Open: {openIncidents} · Resolved: {resolvedIncidents}
          </div>
        </div>
      </div>

      {/* Standalone Python Engine vs Optional Wazuh Connector Status Strip */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        <div className="p-4 rounded-md bg-[#09180F] border border-[#04BF55]/35 flex items-center justify-between gap-3">
          <div className="space-y-0.5 text-xs">
            <div className="font-bold text-[#FFFFFF] flex items-center gap-2">
              <Cpu className="w-4 h-4 text-[#04BF55]" />
              <span>Internal Python Security &amp; AI Engine</span>
            </div>
            <div className="text-[#8EB89C]">
              Standalone 5-rule behavioral engine (Brute-Force, Suspicious Login, Unauthorized Access, Port Scan, Suspicious File) + Isolation Forest &amp; Random Forest active.
            </div>
          </div>
          <span className="px-2.5 py-1 rounded bg-[#04BF55]/15 border border-[#04BF55]/45 text-[#12DB69] text-[11px] font-bold whitespace-nowrap">
            ACTIVE
          </span>
        </div>

        <div className="p-4 rounded-md bg-[#09180F] border border-[#04BF55]/25 flex items-center justify-between gap-3">
          <div className="space-y-0.5 text-xs">
            <div className="font-bold text-[#FFFFFF] flex items-center gap-2">
              <Plug className="w-4 h-4 text-[#04BF55]" />
              <span>Wazuh SIEM Connector (Optional)</span>
            </div>
            <div className="text-[#8EB89C]">
              {wazuhStatus?.message ||
                'NOT CONNECTED — Platform operates independently without Wazuh installed. Connect a Wazuh Manager anytime in Settings.'}
            </div>
          </div>
          <button
            type="button"
            onClick={() => onNavigate('settings')}
            className={`px-2.5 py-1 rounded text-[11px] font-bold whitespace-nowrap border transition-colors ${
              isWazuhConnected
                ? 'bg-[#04BF55]/15 border-[#04BF55]/45 text-[#12DB69]'
                : 'bg-[#0D2215] border-[#04BF55]/35 text-[#EBF5EE] hover:bg-[#04A84B] hover:text-[#FFFFFF]'
            }`}
          >
            {isWazuhConnected ? 'CONNECTED' : 'NOT CONNECTED'}
          </button>
        </div>
      </div>

      {/* Interactive MagicBento SOC Command Matrix */}
      <div className="space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold text-[#FFFFFF]">Interactive SOC Command Grid</h2>
            <p className="text-xs text-[#8EB89C]">
              Scrub telemetry curves, replay the ML pipeline, toggle security guardrails, or click any card to jump to its module.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="inline-flex items-center gap-1 text-xs text-[#8EB89C] mr-1">
              <SlidersHorizontal className="w-3.5 h-3.5 text-[#04BF55]" />
              Effects:
            </span>
            {(
              [
                ['spotlight', 'Spotlight'],
                ['tilt', '3D Tilt'],
                ['stars', 'Particles'],
              ] as const
            ).map(([key, label]) => (
              <button
                key={key}
                type="button"
                onClick={() => setBentoEffects((prev) => ({ ...prev, [key]: !prev[key] }))}
                className={`px-2.5 py-1 text-xs font-semibold rounded-md border transition-colors whitespace-nowrap ${
                  bentoEffects[key]
                    ? 'bg-[#04A84B] text-[#FFFFFF] border-[#12DB69]/60'
                    : 'bg-[#09180F] text-[#EBF5EE] border-[#04BF55]/30 hover:bg-[#0D2215]'
                }`}
              >
                {label}
              </button>
            ))}
          </div>
        </div>

        {(() => {
          const avgHealth =
            endpoints.length > 0
              ? Math.round(endpoints.reduce((acc, e) => acc + e.healthScore, 0) / endpoints.length)
              : 0;
          const trendNumbers =
            dailySeries.length >= 2
              ? dailySeries.map((d) => Math.max(1, d.events + d.detections * 2))
              : dailySeries.length === 1
                ? [dailySeries[0].events, dailySeries[0].events + dailySeries[0].detections]
                : [0, 0];
          const endpointBars =
            endpoints.length > 0
              ? endpoints.slice(0, 7).map((e) => Math.max(12, e.healthScore))
              : [0];

          const bentoItems: MagicBentoItem[] = [
            {
              id: 'bento-analytics',
              icon: <Activity className="w-3.5 h-3.5 text-[#04BF55]" />,
              label: 'Analytics',
              title: 'Threat Telemetry',
              description: `${kpiDetections.length} detections across ${kpiEvents.length} events`,
              visual: (
                <BentoAnalyticsVisual
                  valueLabel={`${kpiEvents.length}`}
                  noteLabel={`${kpiDetections.length} alerts`}
                  series={trendNumbers}
                />
              ),
              onClick: () => onNavigate('threat-detection'),
            },
            {
              id: 'bento-dashboard',
              icon: <Laptop className="w-3.5 h-3.5 text-[#04BF55]" />,
              label: 'Fleet View',
              title: 'Endpoint Health',
              description: `${activeEndpoints} active of ${endpoints.length} monitored hosts`,
              visual: (
                <BentoDashboardVisual
                  valueLabel={`${avgHealth}%`}
                  noteLabel={`${endpoints.length} hosts`}
                  bars={endpointBars}
                />
              ),
              onClick: () => onNavigate('endpoints'),
            },
            {
              id: 'bento-collaboration',
              icon: <Network className="w-3.5 h-3.5 text-[#04BF55]" />,
              label: 'APT Investigation',
              title: 'Multi-Stage Kill-Chain Workspace',
              description: `Correlate ${investigations.length} APT dossier(s) across MITRE ATT&CK and ${openIncidents} active incident(s).`,
              visual: (
                <BentoCollaborationVisual
                  docTitle={investigations[0]?.title || 'APT Kill-Chain Dossier'}
                  primaryUser="SOC Analyst"
                  secondaryUser="IR Lead"
                />
              ),
              colSpan: 2,
              rowSpan: 2,
              onClick: () => onNavigate('apt-investigation'),
            },
            {
              id: 'bento-automation',
              icon: <Cpu className="w-3.5 h-3.5 text-[#04BF55]" />,
              label: 'Python ML Engine',
              title: 'Automated Detection & Correlation',
              description: 'Real-time ingestion through Isolation Forest, Random Forest & MITRE mapping.',
              visual: (
                <BentoAutomationVisual
                  triggerName="Python Engine · Endpoints · Collectors"
                  triggerMeta={`${liveCount} live / ${demoCount} demo`}
                  steps={[
                    { label: 'Collect Logs', time: '0.2s' },
                    { label: 'Normalize', time: '0.3s' },
                    { label: 'ML Classify', time: '0.8s' },
                    { label: 'MITRE Map', time: '0.4s' },
                  ]}
                />
              ),
              colSpan: 2,
              rowSpan: 2,
              onClick: () => onNavigate('live-monitoring'),
            },
            {
              id: 'bento-integration',
              icon: <Plug className="w-3.5 h-3.5 text-[#04BF55]" />,
              label: 'Collectors',
              title: 'Security Hub',
              description: 'Wazuh, Suricata, Zeek & OpenCTI sync',
              visual: <BentoIntegrationVisual secOps={true} />,
              onClick: () => onNavigate('settings'),
            },
            {
              id: 'bento-security',
              icon: <ShieldCheck className="w-3.5 h-3.5 text-[#04BF55]" />,
              label: 'Guardrails',
              title: 'Zero-Trust Access',
              description: 'Toggle RBAC & containment guardrails',
              visual: (
                <BentoSecurityVisual
                  settings={[
                    { id: 'sso', label: 'RBAC', enabled: bentoGuardrails.sso, kind: 'key' },
                    { id: 'mfa', label: 'Audit', enabled: bentoGuardrails.mfa, kind: 'fingerprint' },
                  ]}
                  onToggle={(id) =>
                    setBentoGuardrails((prev) => ({
                      ...prev,
                      [id]: !prev[id as keyof typeof prev],
                    }))
                  }
                />
              ),
              onClick: () => onNavigate('incident-response'),
            },
          ];

          return (
            <MagicBento
              items={bentoItems}
              columns={4}
              rowHeight={198}
              gap={12}
              radius={16}
              theme="dark"
              glowColor="#04BF55"
              textAutoHide={false}
              enableBorderGlow={bentoEffects.spotlight}
              enableSpotlight={bentoEffects.spotlight}
              spotlightRadius={300}
              enableStars={bentoEffects.stars}
              particleCount={20}
              enableTilt={bentoEffects.tilt}
              enableMagnetism={true}
              clickEffect={true}
              intro={true}
            />
          );
        })()}
      </div>

      {/* Global Cybersecurity Threat Map */}
      <GlobalThreatMap events={events} detections={detections} />

      {/* Live Security Alerts Table (Alerts, Severity, Timestamps, IP Addresses, Affected Devices) */}
      {detections.length > 0 && (
        <div className="p-5 rounded-md bg-[#09180F] border border-[#04BF55]/30 cyber-card-hover space-y-3">
          <div className="flex items-center justify-between gap-3">
            <div>
              <h2 className="text-sm font-semibold text-[#FFFFFF] flex items-center gap-2">
                <span className="inline-block w-2 h-2 rounded-full bg-[#04BF55] animate-pulse" aria-hidden="true" />
                Real-Time Security Alerts ({liveDetections.length} live · {detections.length - liveDetections.length} demo)
              </h2>
              <p className="text-xs text-[#8EB89C]">
                Alerts scored by the independent Python Rule Engine, Isolation Forest, and Random Forest pipeline.
              </p>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('threat-detection')}
              className="text-xs font-semibold text-[#12DB69] hover:text-[#FFFFFF] underline whitespace-nowrap"
            >
              Configure Rules &amp; Inspect All →
            </button>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="bg-[#0D2215] border-b border-[#04BF55]/30 text-[#12DB69] font-semibold">
                  <th className="py-2 px-3">Timestamp</th>
                  <th className="py-2 px-3">Severity</th>
                  <th className="py-2 px-3">Alert</th>
                  <th className="py-2 px-3">Affected Device</th>
                  <th className="py-2 px-3">IP Address(es)</th>
                  <th className="py-2 px-3 text-right">AI Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#04BF55]/15">
                {detections.slice(0, 8).map((det) => {
                  const matchedEv = events.find((e) => e.id === det.eventId);
                  const srcIp = det.sourceIp || matchedEv?.sourceIp || 'local';
                  const dstIp = det.destIp || matchedEv?.destIp;
                  return (
                    <tr key={det.id} className="hover:bg-[#0D2215]/80">
                      <td className="py-2.5 px-3 font-mono tabular-nums text-[#8EB89C] whitespace-nowrap">
                        {(det.detectedAtIso || '').replace('T', ' ').slice(0, 19) || 'Pending'}
                      </td>
                      <td
                        className={`py-2.5 px-3 font-bold uppercase whitespace-nowrap ${
                          det.severity === 'critical'
                            ? 'text-[#FF8A8A]'
                            : det.severity === 'high'
                              ? 'text-[#FDBA74]'
                              : det.severity === 'medium'
                                ? 'text-[#FDE047]'
                                : 'text-[#12DB69]'
                        }`}
                      >
                        {det.severity}
                      </td>
                      <td className="py-2.5 px-3">
                        <div className="font-semibold text-[#FFFFFF]">
                          {det.threatCategory}
                          {det.isDemo && (
                            <span className="ml-2 text-[10px] font-mono text-[#12DB69]">[DEMO DATA]</span>
                          )}
                        </div>
                        <div className="text-[11px] text-[#8EB89C] truncate max-w-md">{det.explanation}</div>
                      </td>
                      <td className="py-2.5 px-3 font-mono font-semibold text-[#12DB69] whitespace-nowrap">
                        {det.hostname}
                      </td>
                      <td className="py-2.5 px-3 font-mono text-[#EBF5EE] whitespace-nowrap">
                        {srcIp}
                        {dstIp && dstIp !== srcIp ? ` → ${dstIp}` : ''}
                      </td>
                      <td className="py-2.5 px-3 text-right whitespace-nowrap">
                        <button
                          type="button"
                          onClick={() => setAiAlertId((prev) => (prev === det.id ? null : det.id))}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-[#0D2215] hover:bg-[#04A84B] text-[#12DB69] hover:text-[#FFFFFF] border border-[#04BF55]/35 text-[11px] font-semibold transition-colors"
                        >
                          <Sparkles className="w-3 h-3" />
                          {aiAlertId === det.id ? 'Hide AI' : 'Investigate'}
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
          {aiAlertId && (() => {
            const activeDet = detections.find((d) => d.id === aiAlertId);
            if (!activeDet) return null;
            return (
              <GeminiAssistantPanel
                title={`AI Investigation · ${activeDet.threatCategory} (${activeDet.hostname})`}
                detection={activeDet}
                relatedEvents={events.filter(
                  (e) => e.id === activeDet.eventId || activeDet.relatedEventIds?.includes(e.id) || e.hostname === activeDet.hostname,
                )}
                defaultMode="explain_detection"
              />
            );
          })()}
        </div>
      )}

      {/* Empty State Banner if no telemetry yet */}
      {events.length === 0 && detections.length === 0 && (
        <div className="p-6 rounded-md bg-[#09180F] border border-[#04BF55]/25 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4">
          <div className="space-y-1">
            <h3 className="text-sm font-semibold text-[#FFFFFF]">No Security Telemetry Ingested Yet</h3>
            <p className="text-xs text-[#8EB89C] max-w-2xl">
              Connect any device using the lightweight Python sensor or send device events to{' '}
              <code className="text-[#12DB69] bg-[#0D2215] px-1 py-0.5 rounded font-semibold">/api/devices/events</code>{' '}
              — no Wazuh installation required. Optional Wazuh connector remains ready in Settings when needed.
            </p>
          </div>
          <button
            type="button"
            onClick={() => onNavigate('endpoints')}
            className="px-3.5 py-2 text-xs font-semibold rounded-md bg-[#04A84B] hover:bg-[#05C257] text-[#FFFFFF] whitespace-nowrap transition-colors"
          >
            Connect Devices / Scan Host
          </button>
        </div>
      )}

      {/* Analytics Charts Grid (All 6 requested charts backed by actual live state) */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* 1. Daily Detected Threats */}
        <div className="p-5 rounded-md bg-[#09180F] border border-[#04BF55]/20 cyber-card-hover space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-[#FFFFFF]">Daily Detected Threats &amp; Event Volume</h3>
            <span className="text-xs text-[#8EB89C] font-mono tabular-nums">{dailySeries.length} days</span>
          </div>
          <div className="h-60">
            {dailySeries.length === 0 ? (
              <div className="h-full flex items-center justify-center text-xs text-[#8EB89C]/70">
                Awaiting telemetry events for trend analysis.
              </div>
            ) : (
              <SimpleGraph
                data={dailySeries.map((d) => ({
                  label: d.date,
                  value: d.events,
                  secondaryValue: d.detections,
                }))}
                primaryLabel="Events"
                secondaryLabel="Detections"
                lineColor="#04BF55"
                dotColor="#12DB69"
                secondaryLineColor="#FFFFFF"
                curved={true}
                gradientFade={true}
                showGrid={true}
                gridStyle="dashed"
                gridLines="both"
                gridColor="rgba(4, 191, 85, 0.14)"
                showDots={true}
                dotSize={6}
                dotHoverGlow={true}
                graphLineThickness={2.5}
                animationDuration={1.4}
              />
            )}
          </div>
        </div>

        {/* 2. Attack Categories */}
        <div className="p-5 rounded-md bg-[#09180F] border border-[#04BF55]/20 cyber-card-hover space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-[#FFFFFF]">Attack Categories by MITRE Tactic</h3>
            <span className="text-xs text-[#8EB89C] font-mono tabular-nums">{detections.length} findings</span>
          </div>
          <div className="h-60">
            {categorySeries.length === 0 ? (
              <div className="h-full flex items-center justify-center text-xs text-[#8EB89C]/70">
                No classified threat detections yet.
              </div>
            ) : (
              <ParticleChart
                data={categorySeries.map((c, idx) => ({
                  label: c.name,
                  value: c.count,
                  color: ['#04BF55', '#FFFFFF', '#059644', '#12DB69', '#8EB89C', '#04BF55'][idx % 6],
                }))}
                unit="findings"
                accentColor="#04BF55"
                secondaryColor="#8EB89C"
              />
            )}
          </div>
        </div>

        {/* 3. Severity Distribution */}
        <div className="p-5 rounded-md bg-[#09180F] border border-[#04BF55]/20 cyber-card-hover space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-[#FFFFFF]">Alert Severity Distribution</h3>
            <span className="text-xs text-[#8EB89C] font-mono tabular-nums">Critical · High · Medium · Low</span>
          </div>
          <div className="h-60 flex items-center">
            {severitySeries.length === 0 ? (
              <div className="w-full text-center text-xs text-[#8EB89C]/70">No severity records available.</div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={severitySeries}
                    dataKey="value"
                    nameKey="name"
                    cx="50%"
                    cy="50%"
                    innerRadius={52}
                    outerRadius={84}
                    paddingAngle={3}
                  >
                    {severitySeries.map((entry) => (
                      <Cell key={entry.name} fill={SEVERITY_COLORS[entry.name] || '#04BF55'} />
                    ))}
                  </Pie>
                  <Tooltip
                    contentStyle={{ backgroundColor: '#09180F', borderColor: '#04BF55', color: '#FFFFFF', fontSize: 12 }}
                  />
                </PieChart>
              </ResponsiveContainer>
            )}
          </div>
        </div>

        {/* 4. Network Activity */}
        <div className="p-5 rounded-md bg-[#09180F] border border-[#04BF55]/20 cyber-card-hover space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-[#FFFFFF]">Network Traffic Volume (KB)</h3>
            <span className="text-xs text-[#8EB89C] font-mono tabular-nums">{netEvents.length} flows</span>
          </div>
          <div className="h-60">
            {netVolumeSeries.length === 0 ? (
              <div className="h-full flex items-center justify-center text-xs text-[#8EB89C]/70">
                No Suricata/Zeek network flows captured yet.
              </div>
            ) : (
              <ParticleChart
                data={netVolumeSeries.map((n, idx) => ({
                  label: n.label,
                  value: n.kb,
                  color: idx % 2 === 0 ? '#04BF55' : '#FFFFFF',
                }))}
                unit="KB"
                accentColor="#04BF55"
                secondaryColor="#8EB89C"
              />
            )}
          </div>
        </div>

        {/* 5. Endpoint Health */}
        <div className="p-5 rounded-md bg-[#09180F] border border-[#04BF55]/20 cyber-card-hover space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-[#FFFFFF]">Endpoint Health Score (%)</h3>
            <span className="text-xs text-[#8EB89C] font-mono tabular-nums">{endpoints.length} hosts</span>
          </div>
          <div className="h-60">
            {endpointHealthSeries.length === 0 ? (
              <div className="h-full flex items-center justify-center text-xs text-[#8EB89C]/70">
                Register endpoints or load demo fleet to inspect health.
              </div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={endpointHealthSeries}>
                  <CartesianGrid strokeDasharray="3 3" stroke="rgba(4, 191, 85, 0.14)" />
                  <XAxis dataKey="hostname" stroke="#8EB89C" fontSize={11} />
                  <YAxis stroke="#8EB89C" fontSize={11} domain={[0, 100]} />
                  <Tooltip
                    contentStyle={{ backgroundColor: '#09180F', borderColor: '#04BF55', color: '#FFFFFF', fontSize: 12 }}
                  />
                  <Bar dataKey="health" name="Health %" fill="#04BF55" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            )}
          </div>
        </div>

        {/* 6. Incident Status */}
        <div className="p-5 rounded-md bg-[#09180F] border border-[#04BF55]/20 cyber-card-hover space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-[#FFFFFF]">Incident Status Breakdown</h3>
            <span className="text-xs text-[#8EB89C] font-mono tabular-nums">{incidents.length} total</span>
          </div>
          <div className="h-60">
            {incidentStatusSeries.length === 0 ? (
              <div className="h-full flex items-center justify-center text-xs text-[#8EB89C]/70">
                No security incidents opened yet.
              </div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={incidentStatusSeries}>
                  <CartesianGrid strokeDasharray="3 3" stroke="rgba(4, 191, 85, 0.14)" />
                  <XAxis dataKey="name" stroke="#8EB89C" fontSize={11} />
                  <YAxis stroke="#8EB89C" fontSize={11} allowDecimals={false} />
                  <Tooltip
                    contentStyle={{ backgroundColor: '#09180F', borderColor: '#04BF55', color: '#FFFFFF', fontSize: 12 }}
                  />
                  <Bar dataKey="count" name="Incidents" radius={[4, 4, 0, 0]}>
                    {incidentStatusSeries.map((entry) => (
                      <Cell key={entry.name} fill={INCIDENT_COLORS[entry.name] || '#04BF55'} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            )}
          </div>
        </div>
      </div>

      {/* Live Windows / Host System Monitoring Strip */}
      {systemMetrics && (
        <div className="p-5 rounded-md bg-[#09180F] border border-[#04BF55]/20 cyber-card-hover space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
            <div>
              <h3 className="text-sm font-semibold text-[#FFFFFF]">
                Live System Resource Telemetry ({systemMetrics.hostname} · {systemMetrics.osFamily})
              </h3>
              <p className="text-xs text-[#8EB89C]">
                IP {systemMetrics.ipAddress} · {systemMetrics.processCount} processes · {systemMetrics.connectionCount} sockets · Uptime {systemMetrics.uptimeHours}h
              </p>
            </div>
            <div className="flex flex-wrap gap-3 text-xs font-mono tabular-nums">
              <span className="px-2.5 py-1 rounded bg-[#0D2215] border border-[#04BF55]/30 text-[#12DB69]">
                CPU: {systemMetrics.cpuPercent}%
              </span>
              <span className="px-2.5 py-1 rounded bg-[#0D2215] border border-[#04BF55]/30 text-[#FFFFFF]">
                RAM: {systemMetrics.ramPercent}% ({Math.round(systemMetrics.ramUsedMb)} / {Math.round(systemMetrics.ramTotalMb)} MB)
              </span>
              <span className="px-2.5 py-1 rounded bg-[#0D2215] border border-[#04BF55]/30 text-[#EBF5EE]">
                Disk: {systemMetrics.diskPercent}% ({systemMetrics.diskUsedGb} / {systemMetrics.diskTotalGb} GB)
              </span>
            </div>
          </div>

          {systemHistory.length > 0 && (
            <div className="h-44">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={systemHistory.slice(-12).map((h) => ({ ...h, time: h.recordedAt.slice(11, 19) }))}>
                  <CartesianGrid strokeDasharray="3 3" stroke="rgba(4, 191, 85, 0.14)" />
                  <XAxis dataKey="time" stroke="#8EB89C" fontSize={10} />
                  <YAxis stroke="#8EB89C" fontSize={10} domain={[0, 100]} />
                  <Tooltip contentStyle={{ backgroundColor: '#09180F', borderColor: '#04BF55', color: '#FFFFFF', fontSize: 12 }} />
                  <Bar dataKey="cpuPercent" name="CPU %" fill="#04BF55" radius={[3, 3, 0, 0]} />
                  <Bar dataKey="ramPercent" name="RAM %" fill="#12DB69" radius={[3, 3, 0, 0]} />
                  <Bar dataKey="diskPercent" name="Disk %" fill="#8EB89C" radius={[3, 3, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
