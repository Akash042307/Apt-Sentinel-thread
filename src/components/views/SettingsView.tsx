import { useEffect, useState } from 'react';
import { CheckCircle2, Cpu, Download, Play, Plug, RefreshCw, Shield, ShieldCheck, Terminal, Users, AlertCircle } from 'lucide-react';
import { safeFetchJson } from '../../lib/apiClient.ts';
import { API_BASE_URL, getJwtToken } from '../../lib/http.ts';
import { EnterpriseGovernancePanel } from './EnterpriseGovernancePanel.tsx';
import MagicBento, {
  BentoAutomationVisual,
  BentoIntegrationVisual,
  BentoSecurityVisual,
  type MagicBentoItem,
} from '../MagicBento.tsx';
import type {
  AnalystDirectoryEntry,
  AuditLogRecord,
  IntegrationStatus,
  SocUser,
  UserRole,
} from '../../types/soc.ts';

interface SettingsViewProps {
  currentUser: SocUser;
  integrations: IntegrationStatus[];
  analysts: AnalystDirectoryEntry[];
  auditLogs: AuditLogRecord[];
  demoScenarios: Array<{ id: string; label: string; description: string; stepCount: number }>;
  onTestIntegration: (
    provider: IntegrationStatus['provider'],
    url: string,
    credentials?: { username?: string; password?: string; token?: string },
  ) => Promise<IntegrationStatus>;
  onPullLocalCollectors: () => Promise<{ sourcesRead: string[]; ingested: number; detectionCount: number; errors: string[] }>;
  onRunDemoScenario: (scenarioId: string) => Promise<void>;
  onUpdateRole: (targetUid: string, role: UserRole) => Promise<void>;
  onSeedBaseline: () => Promise<void>;
}

const ROLES: UserRole[] = [
  'Super Administrator',
  'Company Owner',
  'Security Administrator',
  'IT Operator',
  'Security Analyst',
  'Read-Only Viewer',
  'Device User',
  'CEO',
  'IT Manager',
  'Analyst',
  'Viewer',
];

const STATUS_DISPLAY: Record<IntegrationStatus['status'], { label: string; color: string }> = {
  connected: { label: 'Connected', color: 'text-[#12DB69]' },
  disconnected: { label: 'Disconnected', color: 'text-[#FF8A8A]' },
  auth_failed: { label: 'Authentication Failed', color: 'text-[#FF8A8A]' },
  not_configured: { label: 'Not Configured', color: 'text-[#8EB89C]' },
  unconfigured: { label: 'Not Configured', color: 'text-[#8EB89C]' },
  unreachable: { label: 'Disconnected', color: 'text-[#FF8A8A]' },
  error: { label: 'Error', color: 'text-[#FF8A8A]' },
};

export function SettingsView({
  currentUser,
  integrations,
  analysts,
  auditLogs,
  demoScenarios,
  onTestIntegration,
  onPullLocalCollectors,
  onRunDemoScenario,
  onUpdateRole,
  onSeedBaseline,
}: SettingsViewProps) {
  const [urlInputs, setUrlInputs] = useState<Record<string, string>>({});
  const [wazuhUser, setWazuhUser] = useState('');
  const [wazuhPass, setWazuhPass] = useState('');
  const [openctiToken, setOpenctiToken] = useState('');
  const [testingProvider, setTestingProvider] = useState<string | null>(null);
  const [pullingLocal, setPullingLocal] = useState(false);
  const [localPullMessage, setLocalPullMessage] = useState<string | null>(null);
  const [runningScenario, setRunningScenario] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<'integrations' | 'demo' | 'rbac' | 'audit'>('integrations');
  const [auditSearch, setAuditSearch] = useState('');
  const [auditActionFilter, setAuditActionFilter] = useState('ALL');
  const [serverAuditLogs, setServerAuditLogs] = useState<AuditLogRecord[] | null>(null);
  const [auditDigest, setAuditDigest] = useState<string | null>(null);

  useEffect(() => {
    if (activeTab !== 'audit') return;
    const qs = new URLSearchParams({ limit: '120' });
    if (auditActionFilter !== 'ALL') qs.set('action', auditActionFilter);
    if (auditSearch.trim()) qs.set('search', auditSearch.trim());
    void safeFetchJson<{ logs?: AuditLogRecord[]; integrityDigest?: string }>(`/api/audit-logs?${qs.toString()}`)
      .then((res) => {
        if (Array.isArray(res?.logs)) setServerAuditLogs(res.logs);
        if (res?.integrityDigest) setAuditDigest(res.integrityDigest);
      })
      .catch(() => {
        setServerAuditLogs(null);
      });
  }, [activeTab, auditSearch, auditActionFilter, auditLogs.length]);

  const handleExportAuditCsv = async () => {
    const qs = new URLSearchParams({ limit: '500' });
    if (auditActionFilter !== 'ALL') qs.set('action', auditActionFilter);
    if (auditSearch.trim()) qs.set('search', auditSearch.trim());
    const token = getJwtToken();
    const resp = await fetch(`${API_BASE_URL}/api/audit-logs/export?${qs.toString()}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!resp.ok) return;
    const blob = await resp.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'apt_sentinel_audit_logs.csv';
    a.click();
    URL.revokeObjectURL(url);
  };

  const displayedAuditLogs = serverAuditLogs ?? auditLogs.filter((l) => {
    if (auditActionFilter !== 'ALL' && !l.action.toUpperCase().includes(auditActionFilter)) return false;
    if (auditSearch.trim()) {
      const q = auditSearch.toLowerCase();
      return `${l.actorName} ${l.action} ${l.details}`.toLowerCase().includes(q);
    }
    return true;
  });
  const [securityToggles, setSecurityToggles] = useState(() => {
    try {
      const saved = localStorage.getItem('apt_sentinel_guardrails');
      if (saved) {
        const parsed = JSON.parse(saved) as Partial<{ rbac: boolean; adminGate: boolean }>;
        return {
          rbac: parsed.rbac ?? true,
          adminGate: parsed.adminGate ?? true,
        };
      }
    } catch {
      // ignore storage errors
    }
    return { rbac: true, adminGate: true };
  });

  const handleToggleGuardrail = (id: string) => {
    setSecurityToggles((prev) => {
      const next = { ...prev, [id]: !prev[id as keyof typeof prev] };
      try {
        localStorage.setItem('apt_sentinel_guardrails', JSON.stringify(next));
      } catch {
        // ignore storage errors
      }
      return next;
    });
  };

  const isSuperAdmin = currentUser.role === 'Super Administrator';
  const canOperate = currentUser.role !== 'Read-Only Viewer';

  const handleTest = async (provider: IntegrationStatus['provider']) => {
    const val = urlInputs[provider] ?? integrations.find((i) => i.provider === provider)?.endpointUrl ?? '';
    setTestingProvider(provider);
    try {
      const creds =
        provider === 'wazuh'
          ? { username: wazuhUser || undefined, password: wazuhPass || undefined }
          : provider === 'opencti'
            ? { token: openctiToken || undefined }
            : undefined;
      await onTestIntegration(provider, val, creds);
      // Clear transient credentials from UI memory immediately after probe
      if (provider === 'wazuh') {
        setWazuhPass('');
      } else if (provider === 'opencti') {
        setOpenctiToken('');
      }
    } finally {
      setTestingProvider(null);
    }
  };

  const handlePullLocal = async () => {
    setPullingLocal(true);
    setLocalPullMessage(null);
    try {
      const res = await onPullLocalCollectors();
      if (res.sourcesRead.length === 0) {
        setLocalPullMessage(
          'No configured local server logs found (WAZUH_ALERTS_JSON_PATH / SURICATA_EVE_LOG_PATH / ZEEK_LOG_DIR). Use sentinel_agent.py on remote hosts or configure paths on your Ubuntu server.',
        );
      } else {
        setLocalPullMessage(
          `Read ${res.sourcesRead.join(', ')}: ingested ${res.ingested} new event(s), generated ${res.detectionCount} AI/rule alert(s).`,
        );
      }
    } catch (err) {
      setLocalPullMessage(err instanceof Error ? err.message : 'Local collector pull failed.');
    } finally {
      setPullingLocal(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold text-[#FFFFFF]">Integration Management, Ubuntu Collectors &amp; Governance</h1>
        <p className="text-xs text-[#8EB89C] mt-1">
          Configure and verify real connections to Wazuh, Suricata, Zeek, OpenCTI, Python FastAPI detection, and
          Elasticsearch. Credentials remain strictly server-side.
        </p>
      </div>

      {/* Interactive MagicBento Quick Settings & Pipeline Controls */}
      {(() => {
        const connectedCount = integrations.filter((i) => i.status === 'connected').length;
        const settingsBentoItems: MagicBentoItem[] = [
          {
            id: 'settings-security',
            icon: <ShieldCheck className="w-3.5 h-3.5 text-[#04BF55]" />,
            label: 'Access Policy',
            title: 'Zero-Trust Guardrails',
            description: 'Toggle live RBAC & Admin Gate enforcement',
            visual: (
              <BentoSecurityVisual
                settings={[
                  { id: 'rbac', label: 'RBAC', enabled: securityToggles.rbac, kind: 'key' },
                  { id: 'adminGate', label: 'Admin Gate', enabled: securityToggles.adminGate, kind: 'fingerprint' },
                ]}
                onToggle={handleToggleGuardrail}
              />
            ),
            onClick: () => setActiveTab('rbac'),
          },
          {
            id: 'settings-pipeline',
            icon: <Cpu className="w-3.5 h-3.5 text-[#04BF55]" />,
            label: 'Collector Sync',
            title: pullingLocal ? 'Syncing Ubuntu Logs...' : 'Pull Ubuntu Server Logs',
            description: 'Click to synchronize Wazuh, Suricata & Zeek collectors',
            visual: (
              <BentoAutomationVisual
                triggerName="Ubuntu Server Sync"
                triggerMeta="wazuh · suricata · zeek"
                steps={[
                  { label: 'Read Logs', time: 'live' },
                  { label: 'ML Score', time: 'auto' },
                ]}
              />
            ),
            onClick: () => {
              setActiveTab('integrations');
              if (!pullingLocal) void handlePullLocal();
            },
          },
          {
            id: 'settings-mesh',
            icon: <Plug className="w-3.5 h-3.5 text-[#04BF55]" />,
            label: 'Tool Mesh',
            title: `${connectedCount} / ${integrations.length} Connected`,
            description: 'Inspect Wazuh, Suricata, Zeek, OpenCTI & FastAPI',
            visual: <BentoIntegrationVisual secOps={true} />,
            onClick: () => setActiveTab('integrations'),
          },
        ];

        return (
          <MagicBento
            items={settingsBentoItems}
            columns={3}
            rowHeight={210}
            gap={12}
            radius={16}
            theme="dark"
            glowColor="#04BF55"
            textAutoHide={false}
            enableBorderGlow={true}
            enableSpotlight={true}
            spotlightRadius={280}
            enableStars={true}
            particleCount={18}
            enableTilt={true}
            enableMagnetism={true}
            clickEffect={true}
            intro={true}
          />
        );
      })()}

      {/* Sub-navigation tabs */}
      <div className="flex flex-wrap items-center gap-1.5 p-1 bg-[#09180F] border border-[#04BF55]/25 rounded-md w-fit">
        {(
          [
            ['integrations', 'Integration Management'],
            ['demo', 'Controlled Demo Lab'],
            ['rbac', 'RBAC & Operators'],
            ['audit', 'Audit Logs'],
          ] as const
        ).map(([id, label]) => (
          <button
            key={id}
            type="button"
            onClick={() => setActiveTab(id)}
            className={`px-3.5 py-1.5 text-xs font-semibold rounded transition-colors whitespace-nowrap ${
              activeTab === id ? 'bg-[#04A84B] text-[#FFFFFF]' : 'text-[#8EB89C] hover:text-[#FFFFFF] hover:bg-[#0D2215]'
            }`}
          >
            {label}
          </button>
        ))}
      </div>

      {activeTab === 'integrations' && (
        <div className="cyber-tab-enter space-y-5">
          <div className="p-4 rounded-md bg-[#09180F] border border-[#04BF55]/25 cyber-card-hover flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="text-xs space-y-1">
              <div className="font-semibold text-[#FFFFFF]">Server-Side Collector Synchronization</div>
              <div className="text-[#8EB89C]">
                Test live server credentials (from <code className="text-[#12DB69] font-semibold">.env</code> / Secrets) or pull configured Ubuntu Wazuh/Suricata/Zeek
                logs immediately.
              </div>
              {localPullMessage && <div className="text-[#12DB69] font-mono font-medium pt-1">{localPullMessage}</div>}
            </div>
            <button
              type="button"
              disabled={pullingLocal}
              onClick={handlePullLocal}
              className="cyber-btn-tactile inline-flex items-center gap-2 px-3.5 py-2 text-xs font-semibold rounded-md bg-[#04A84B] hover:bg-[#05C257] disabled:opacity-50 text-[#FFFFFF] whitespace-nowrap shrink-0 transition-colors"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${pullingLocal ? 'animate-spin' : ''}`} />
              {pullingLocal ? 'Syncing Local Logs...' : 'Pull Ubuntu Server Logs Now'}
            </button>
          </div>

          <div className="space-y-3">
            {integrations.map((item) => {
              const disp =
                item.provider === 'wazuh' &&
                (item.status === 'not_configured' || item.status === 'unconfigured' || item.status === 'disconnected')
                  ? { label: 'NOT CONNECTED', color: 'text-[#FDBA74]' }
                  : STATUS_DISPLAY[item.status] || { label: item.status, color: 'text-[#8EB89C]' };
              return (
                <div key={item.provider} className="p-4 rounded-md bg-[#09180F] border border-[#04BF55]/25 cyber-card-hover space-y-3">
                  <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <Plug className="w-4 h-4 text-[#04BF55]" />
                      <span className="text-sm font-semibold text-[#FFFFFF]">{item.name}</span>
                    </div>
                    <div className="flex items-center gap-3 text-xs font-semibold">
                      {item.lastSyncedAt && (
                        <span className="text-[#8EB89C] font-mono font-normal tabular-nums">
                          Last Sync: {item.lastSyncedAt.replace('T', ' ').slice(0, 19)}
                        </span>
                      )}
                      <span className="inline-flex items-center gap-1.5">
                        {item.status === 'connected' ? (
                          <CheckCircle2 className="w-3.5 h-3.5 text-[#12DB69]" />
                        ) : (
                          <AlertCircle className={`w-3.5 h-3.5 ${disp.color}`} />
                        )}
                        <span className={`${disp.color} uppercase`}>{disp.label}</span>
                      </span>
                    </div>
                  </div>

                  <p className="text-xs text-[#8EB89C]">{item.message}</p>

                  <div className="flex flex-col sm:flex-row gap-2">
                    <input
                      type="text"
                      value={urlInputs[item.provider] ?? item.endpointUrl}
                      onChange={(e) => setUrlInputs((prev) => ({ ...prev, [item.provider]: e.target.value }))}
                      placeholder={
                        item.provider === 'suricata'
                          ? '/var/log/suricata/eve.json or https://collector.example'
                          : item.provider === 'zeek'
                            ? '/usr/local/zeek/logs/current or https://collector.example'
                            : `https://${item.provider.replace('_', '-')}.your-server.example`
                      }
                      className="flex-1 px-3 py-2 text-xs bg-[#0D2215] border border-[#04BF55]/30 rounded-md text-[#FFFFFF] font-mono placeholder:text-[#8EB89C]/60 focus:outline-none focus:border-[#04BF55]"
                    />
                    <button
                      type="button"
                      disabled={testingProvider === item.provider}
                      onClick={() => handleTest(item.provider)}
                      className="px-4 py-2 text-xs font-semibold rounded-md bg-[#0D2215] hover:bg-[#04A84B] text-[#FFFFFF] border border-[#04BF55]/30 hover:border-[#12DB69] whitespace-nowrap transition-colors"
                    >
                      {testingProvider === item.provider ? 'Testing...' : 'Test Connection'}
                    </button>
                  </div>

                  {item.provider === 'wazuh' && (
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                      <input
                        type="text"
                        value={wazuhUser}
                        onChange={(e) => setWazuhUser(e.target.value)}
                        placeholder="Wazuh API Username (optional if set in server env)"
                        className="px-3 py-1.5 text-xs bg-[#0D2215] border border-[#04BF55]/30 rounded text-[#FFFFFF] placeholder:text-[#8EB89C]/60 focus:outline-none focus:border-[#04BF55]"
                      />
                      <input
                        type="password"
                        value={wazuhPass}
                        onChange={(e) => setWazuhPass(e.target.value)}
                        placeholder="Wazuh API Password (never saved to browser)"
                        className="px-3 py-1.5 text-xs bg-[#0D2215] border border-[#04BF55]/30 rounded text-[#FFFFFF] placeholder:text-[#8EB89C]/60 focus:outline-none focus:border-[#04BF55]"
                      />
                    </div>
                  )}

                  {item.provider === 'opencti' && (
                    <input
                      type="password"
                      value={openctiToken}
                      onChange={(e) => setOpenctiToken(e.target.value)}
                      placeholder="OpenCTI GraphQL Bearer Token (optional if set in server env; never saved to browser)"
                      className="w-full px-3 py-1.5 text-xs bg-[#0D2215] border border-[#04BF55]/30 rounded text-[#FFFFFF] placeholder:text-[#8EB89C]/60 focus:outline-none focus:border-[#04BF55]"
                    />
                  )}
                </div>
              );
            })}
          </div>

          {/* Ubuntu Server Setup & Collector Instructions */}
          <div className="p-5 rounded-md bg-[#09180F] border border-[#04BF55]/25 space-y-3">
            <div className="flex items-center gap-2 text-sm font-semibold text-[#FFFFFF]">
              <Terminal className="w-4 h-4 text-[#04BF55]" />
              Ubuntu Security Server Setup (Wazuh, Suricata EVE, Zeek JSON &amp; Python FastAPI Service)
            </div>
            <pre className="p-3.5 rounded bg-[#0D2215] border border-[#04BF55]/25 text-[11px] font-mono text-[#EBF5EE] overflow-x-auto">{`# 1. Install Ubuntu collectors + Python FastAPI AI service (included in deployment/install_ubuntu_tools.sh):
sudo bash deployment/install_ubuntu_tools.sh

# 2. Or connect ANY Ubuntu / Windows / macOS host in real time via Endpoints -> Connect Any Computer:
#    sentinel_agent.py automatically captures OS processes, sockets, auth logs, FIM AND tails:
#      - /var/ossec/logs/alerts/alerts.json (Wazuh)
#      - /var/log/suricata/eve.json (Suricata)
#      - /usr/local/zeek/logs/current/{notice.log,dns.log} (Zeek)

# 3. Direct Webhook / Collector API Endpoints:
#    POST ${typeof window !== 'undefined' ? window.location.origin : ''}/api/wazuh/alerts
#    POST ${typeof window !== 'undefined' ? window.location.origin : ''}/api/suricata/ingest
#    POST ${typeof window !== 'undefined' ? window.location.origin : ''}/api/zeek/ingest`}</pre>
          </div>
        </div>
      )}

      {activeTab === 'demo' && (
        <div className="cyber-tab-enter space-y-4">
          <div className="p-4 rounded-md bg-[#09180F] border border-[#04BF55]/30 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="space-y-1 text-xs">
              <div className="font-semibold text-[#FFFFFF]">Controlled Demonstration &amp; Testing Environment</div>
              <p className="text-[#8EB89C]">
                All events produced here are explicitly tagged <code className="text-[#12DB69] font-semibold">DEMO DATA</code> (<code className="text-[#12DB69] font-semibold">isDemo: true</code>) and processed
                through the real Python ML + Rule + Correlation pipeline.
              </p>
            </div>
            {canOperate && (
              <button
                type="button"
                onClick={onSeedBaseline}
                className="cyber-btn-tactile px-3.5 py-2 text-xs font-semibold rounded-md bg-[#0D2215] hover:bg-[#04A84B] text-[#FFFFFF] border border-[#04BF55]/30 hover:border-[#12DB69] whitespace-nowrap shrink-0 transition-colors"
              >
                Seed Demo Endpoints &amp; IOCs
              </button>
            )}
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {demoScenarios.map((sc) => (
              <div key={sc.id} className="p-4 rounded-md bg-[#09180F] border border-[#04BF55]/25 cyber-card-hover flex flex-col justify-between gap-4">
                <div className="space-y-1">
                  <div className="flex items-center justify-between text-xs">
                    <span className="font-semibold text-[#FFFFFF] text-sm">{sc.label}</span>
                    <span className="font-mono text-[#FDBA74] font-semibold">DEMO DATA · {sc.stepCount} step(s)</span>
                  </div>
                  <p className="text-xs text-[#8EB89C]">{sc.description}</p>
                </div>
                {canOperate && (
                  <button
                    type="button"
                    disabled={runningScenario === sc.id}
                    onClick={async () => {
                      setRunningScenario(sc.id);
                      try {
                        await onRunDemoScenario(sc.id);
                      } finally {
                        setRunningScenario(null);
                      }
                    }}
                    className="inline-flex items-center justify-center gap-2 px-3.5 py-2 text-xs font-semibold rounded-md bg-[#04A84B] hover:bg-[#05C257] disabled:opacity-50 text-[#FFFFFF] transition-colors"
                  >
                    <Play className="w-3.5 h-3.5" />
                    {runningScenario === sc.id ? 'Executing Pipeline...' : 'Execute Scenario'}
                  </button>
                )}
              </div>
            ))}
          </div>
        </div>
      )}

      {activeTab === 'rbac' && (
        <div className="cyber-tab-enter p-5 rounded-md bg-[#09180F] border border-[#04BF55]/25 space-y-4">
          <div className="flex items-center justify-between flex-wrap gap-2">
            <div className="flex items-center gap-2 text-sm font-semibold text-[#FFFFFF]">
              <Users className="w-4 h-4 text-[#04BF55]" />
              SOC Operator Role-Based Access Control
            </div>
            <div className="flex items-center gap-3">
              <a
                href={import.meta.env.VITE_PHP_ADMIN_URL || 'http://localhost:8080'}
                target="_blank"
                rel="noopener noreferrer"
                className="px-3 py-1.5 text-xs font-semibold rounded bg-[#04A84B] hover:bg-[#05C257] text-[#FFFFFF] border border-[#12DB69]/60 transition-colors"
              >
                Open PHP Admin Portal
              </a>
              <span className="text-xs text-[#8EB89C]">Your Role: <span className="text-[#12DB69] font-semibold">{currentUser.role}</span></span>
            </div>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-[#04BF55]/30 bg-[#0D2215] text-[#12DB69] font-semibold">
                  <th className="py-2.5 px-3">Operator</th>
                  <th className="py-2.5 px-3">Department</th>
                  <th className="py-2.5 px-3">Assigned Role</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#04BF55]/15">
                {analysts.map((op) => (
                  <tr key={op.uid} className="hover:bg-[#0D2215]/80 transition-colors">
                    <td className="py-2.5 px-3 text-[#FFFFFF] font-medium">{op.displayName}</td>
                    <td className="py-2.5 px-3 text-[#8EB89C]">{op.department || 'SOC'}</td>
                    <td className="py-2.5 px-3">
                      {isSuperAdmin && op.uid !== currentUser.uid ? (
                        <select
                          value={op.role}
                          onChange={(e) => onUpdateRole(op.uid, e.target.value as UserRole)}
                          className="px-2.5 py-1.5 bg-[#0D2215] border border-[#04BF55]/30 rounded text-[#FFFFFF] focus:outline-none focus:border-[#04BF55]"
                        >
                          {ROLES.map((r) => (
                            <option key={r} value={r}>
                              {r}
                            </option>
                          ))}
                        </select>
                      ) : (
                        <span className="text-[#12DB69] font-semibold">{op.role}</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {activeTab === 'audit' && (
        <div className="cyber-tab-enter rounded-md bg-[#09180F] border border-[#04BF55]/25 overflow-hidden">
          <div className="px-4 py-3 border-b border-[#04BF55]/20 flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Shield className="w-4 h-4 text-[#04BF55]" />
              <h3 className="text-sm font-semibold text-[#FFFFFF]">Immutable Security Audit Trail</h3>
              {auditDigest && (
                <span className="text-[10px] font-mono text-[#12DB69] bg-[#0D2215] px-2 py-0.5 rounded border border-[#04BF55]/25" title={`SHA-256 Chain Digest: ${auditDigest}`}>
                  Digest: {auditDigest.slice(0, 12)}...
                </span>
              )}
            </div>
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <input
                type="text"
                value={auditSearch}
                onChange={(e) => setAuditSearch(e.target.value)}
                placeholder="Search actor, action, target..."
                className="px-2.5 py-1 bg-[#0D2215] border border-[#04BF55]/25 rounded text-[#FFFFFF] placeholder:text-[#8EB89C]/60 focus:outline-none focus:border-[#04BF55]"
              />
              <select
                value={auditActionFilter}
                onChange={(e) => setAuditActionFilter(e.target.value)}
                className="px-2.5 py-1 bg-[#0D2215] border border-[#04BF55]/25 rounded text-[#FFFFFF] focus:outline-none focus:border-[#04BF55]"
              >
                <option value="ALL">All Actions</option>
                <option value="AUTH">Auth / Login</option>
                <option value="ENDPOINT">Endpoints</option>
                <option value="USB">USB Policy</option>
                <option value="RESPONSE">Containment</option>
                <option value="REPORT">Reports</option>
              </select>
              {canOperate && (
                <button
                  type="button"
                  onClick={() => void handleExportAuditCsv()}
                  className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-[#04A84B] hover:bg-[#05C257] text-[#FFFFFF] font-semibold cursor-pointer"
                >
                  <Download className="w-3 h-3" />
                  Export CSV
                </button>
              )}
            </div>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-[#04BF55]/30 bg-[#0D2215] text-[#12DB69] font-semibold">
                  <th className="py-2.5 px-3">Timestamp</th>
                  <th className="py-2.5 px-3">Actor</th>
                  <th className="py-2.5 px-3">Role</th>
                  <th className="py-2.5 px-3">Action</th>
                  <th className="py-2.5 px-3">Details</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#04BF55]/15">
                {displayedAuditLogs.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="py-8 text-center text-[#8EB89C]">
                      No audit entries match current filters.
                    </td>
                  </tr>
                ) : (
                  displayedAuditLogs.slice(0, 100).map((log) => (
                    <tr key={log.id} className="hover:bg-[#0D2215]/80 transition-colors">
                      <td className="py-2.5 px-3 font-mono tabular-nums text-[#8EB89C] whitespace-nowrap">
                        {(log.createdAtIso || '').replace('T', ' ').slice(0, 19) || 'Pending'}
                      </td>
                      <td className="py-2.5 px-3 text-[#FFFFFF] font-medium">{log.actorName}</td>
                      <td className="py-2.5 px-3 text-[#12DB69] font-semibold">{log.actorRole}</td>
                      <td className="py-2.5 px-3 font-mono text-[#EBF5EE]">{log.action}</td>
                      <td className="py-2.5 px-3 text-[#8EB89C]">{log.details}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      <EnterpriseGovernancePanel userRole={currentUser.role} />
    </div>
  );
}
