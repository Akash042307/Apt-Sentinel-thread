import { useEffect, useState } from 'react';
import { Activity, Check, Copy, Download, Laptop, Plus, RefreshCw, Search, Server, ShieldAlert, Terminal } from 'lucide-react';
import { safeFetchJson } from '../../lib/apiClient.ts';
import { MultiEndpointMonitoringPanel } from './MultiEndpointMonitoringPanel.tsx';
import { OrganizationEnrollmentPanel } from './OrganizationEnrollmentPanel.tsx';
import type { EnrolledComputerInfo, HostScanResult, WazuhSyncResult } from '../../App.tsx';
import type { DetectionRecord, EndpointRecord, IncidentRecord, SecurityEventRecord, UserRole } from '../../types/soc.ts';

interface EndpointDetailResponse {
  endpoint: EndpointRecord;
  recent_activity: {
    logins: SecurityEventRecord[];
    processes: SecurityEventRecord[];
    network: SecurityEventRecord[];
    files: SecurityEventRecord[];
    usb?: SecurityEventRecord[];
    alerts: SecurityEventRecord[];
    detections: Array<{
      id: string;
      event_id: string;
      threat_category: string;
      engine_type: string;
      risk_score: number;
      severity: string;
      confidence: number;
      mitre_technique?: string;
      explanation: string;
      detected_at: string;
    }>;
    incidents: Array<{ id: string; title: string; severity: string; status: string; created_at: string }>;
  };
}

interface TelemetryPipelineStats {
  totalRecords: number;
  lastHourRecords: number;
  byCategory: Record<string, number>;
  deduplicationWindowSeconds: number;
  perAgentRateLimitPerMin: number;
  schemaVersion: string;
}

interface IpInvestigationResponse {
  ip: string;
  classification: 'REGISTERED_ENDPOINT' | 'EXTERNAL_UNMANAGED_IP';
  telemetry_available: boolean;
  message: string;
  endpoint?: EndpointRecord | null;
  threat_intelligence?: {
    reputation?: string;
    threatContext?: string;
    networkScope?: string;
  };
}

function getHeartbeatDisplay(ep: EndpointRecord): 'ONLINE' | 'STALE' | 'OFFLINE' | 'ISOLATED' | 'DISABLED' {
  if (ep.heartbeatState) return ep.heartbeatState;
  if (ep.status === 'disabled') return 'DISABLED';
  if (ep.status === 'isolated') return 'ISOLATED';
  if (ep.status === 'offline') return 'OFFLINE';
  if (ep.status === 'stale' || ep.status === 'warning') return 'STALE';
  return 'ONLINE';
}

function formatSecondsAgo(seconds?: number | null, iso?: string): string {
  if (typeof seconds === 'number') {
    if (seconds < 60) return `${seconds} seconds ago`;
    if (seconds < 3600) return `${Math.floor(seconds / 60)}m ${seconds % 60}s ago`;
    return `${Math.floor(seconds / 3600)}h ago`;
  }
  if (!iso) return 'Never';
  const diff = Math.max(0, Math.floor((Date.now() - new Date(iso).getTime()) / 1000));
  if (Number.isNaN(diff)) return iso;
  if (diff < 60) return `${diff} seconds ago`;
  return `${Math.floor(diff / 60)}m ago`;
}

interface EndpointsViewProps {
  endpoints: EndpointRecord[];
  events: SecurityEventRecord[];
  detections: DetectionRecord[];
  incidents: IncidentRecord[];
  userRole: UserRole;
  onEnrollComputer: (hostname: string) => Promise<EnrolledComputerInfo>;
  onScanRuntimeHost: () => Promise<HostScanResult>;
  onSyncWazuhAgents: (params: { baseUrl?: string; username?: string; password?: string }) => Promise<WazuhSyncResult>;
  onRegisterEndpoint: (ep: {
    hostname: string;
    ipAddress: string;
    ipAddresses?: string[];
    os: 'Linux' | 'Windows' | 'macOS';
    osVersion: string;
    wazuhAgentId: string;
  }) => Promise<void>;
  onChangeEndpointStatus: (endpointId: string, status: EndpointRecord['status']) => Promise<void>;
  onRemoveEndpoint?: (endpointId: string) => Promise<void>;
}

export function EndpointsView({
  endpoints,
  events,
  detections,
  incidents,
  userRole,
  onEnrollComputer,
  onScanRuntimeHost,
  onSyncWazuhAgents,
  onRegisterEndpoint,
  onChangeEndpointStatus,
  onRemoveEndpoint,
}: EndpointsViewProps) {
  const [selectedId, setSelectedId] = useState<string | null>(endpoints[0]?.id || null);
  const [showAdd, setShowAdd] = useState(false);
  const [showSetup, setShowSetup] = useState(false);
  const [showConnectComputer, setShowConnectComputer] = useState(true);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [pendingIsolation, setPendingIsolation] = useState<EndpointRecord | null>(null);

  // Real Computer Sensor Enrollment state
  const [sensorHostname, setSensorHostname] = useState('');
  const [enrolling, setEnrolling] = useState(false);
  const [enrolledInfo, setEnrolledInfo] = useState<EnrolledComputerInfo | null>(null);
  const [enrollError, setEnrollError] = useState<string | null>(null);

  // Live Runtime Host Scan state
  const [scanningHost, setScanningHost] = useState(false);
  const [lastScan, setLastScan] = useState<HostScanResult | null>(null);

  // Wazuh Manager REST API Sync state
  const [wazuhUrl, setWazuhUrl] = useState('');
  const [wazuhUser, setWazuhUser] = useState('');
  const [wazuhPass, setWazuhPass] = useState('');
  const [syncingWazuh, setSyncingWazuh] = useState(false);
  const [wazuhSyncStatus, setWazuhSyncStatus] = useState<string | null>(null);

  const [hostname, setHostname] = useState('');
  const [ipAddress, setIpAddress] = useState('');
  const [os, setOs] = useState<'Linux' | 'Windows' | 'macOS'>('Linux');
  const [osVersion, setOsVersion] = useState('Ubuntu 24.04 LTS');
  const [wazuhAgentId, setWazuhAgentId] = useState('010');

  // Database-backed Endpoint Detail & Unmanaged IP Investigation state
  const [endpointDetail, setEndpointDetail] = useState<EndpointDetailResponse | null>(null);
  const [pipelineStats, setPipelineStats] = useState<TelemetryPipelineStats | null>(null);
  const [activityTab, setActivityTab] = useState<'all' | 'logins' | 'processes' | 'network' | 'files' | 'usb' | 'detections'>('all');
  const [investigateIp, setInvestigateIp] = useState('');
  const [ipResult, setIpResult] = useState<IpInvestigationResponse | null>(null);
  const [ipError, setIpError] = useState<string | null>(null);
  const [investigatingIp, setInvestigatingIp] = useState(false);

  const isAdmin = userRole === 'Super Administrator' || userRole === 'Security Administrator';
  const canCreate = userRole !== 'Read-Only Viewer';
  const selected = endpoints.find((e) => e.id === selectedId) || endpoints[0] || null;

  useEffect(() => {
    if (!selected?.id) {
      setEndpointDetail(null);
      return;
    }
    let cancelled = false;
    void safeFetchJson<EndpointDetailResponse>(`/api/endpoints/${encodeURIComponent(selected.id)}`)
      .then((res) => {
        if (!cancelled && res?.endpoint) setEndpointDetail(res);
      })
      .catch(() => {
        if (!cancelled) setEndpointDetail(null);
      });
    return () => {
      cancelled = true;
    };
  }, [selected?.id, events.length, detections.length]);

  useEffect(() => {
    let cancelled = false;
    void safeFetchJson<TelemetryPipelineStats>('/api/telemetry/pipeline/stats')
      .then((res) => {
        if (!cancelled && res && typeof res.totalRecords === 'number') setPipelineStats(res);
      })
      .catch(() => {
        if (!cancelled) setPipelineStats(null);
      });
    return () => {
      cancelled = true;
    };
  }, [events.length, selected?.id]);

  const handleInvestigateIp = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!investigateIp.trim()) return;
    setInvestigatingIp(true);
    setIpError(null);
    try {
      const res = await safeFetchJson<IpInvestigationResponse>(
        `/api/endpoints/investigate-ip?ip=${encodeURIComponent(investigateIp.trim())}`,
      );
      setIpResult(res);
      if (res.endpoint?.id) {
        setSelectedId(res.endpoint.id);
      }
    } catch (err) {
      setIpResult(null);
      setIpError(err instanceof Error ? err.message : 'IP investigation failed.');
    } finally {
      setInvestigatingIp(false);
    }
  };

  const detailEp = endpointDetail?.endpoint || selected;
  const hostEvents = selected
    ? events.filter((e) => e.endpointId === selected.id || e.hostname === selected.hostname)
    : [];
  const hostDetections = selected
    ? detections.filter((d) => d.endpointId === selected.id || d.hostname === selected.hostname)
    : [];
  const hostIncidents = selected ? incidents.filter((i) => i.endpointId === selected.id) : [];

  const appOrigin = typeof window !== 'undefined' ? window.location.origin : 'https://your-apt-sentinel-url';

  const wazuhWebhookConfig = `<!-- Add to Wazuh Manager /var/ossec/etc/ossec.conf -->
<integration>
  <name>custom-apt-sentinel</name>
  <hook_url>${appOrigin}/api/wazuh/alerts</hook_url>
  <alert_format>json</alert_format>
  <level>3</level>
</integration>`;

  const linuxSetup = `# Ubuntu / Debian Wazuh Agent Enrollment
curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --no-default-keyring --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg --import
echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" | sudo tee /etc/apt/sources.list.d/wazuh.list
sudo apt-get update && sudo WAZUH_MANAGER="wazuh.internal.soc" WAZUH_AGENT_NAME="$(hostname)" apt-get install -y wazuh-agent
sudo systemctl daemon-reload && sudo systemctl enable --now wazuh-agent`;

  const windowsSetup = `# Windows PowerShell (Run as Administrator)
Invoke-WebRequest -Uri https://packages.wazuh.com/4.x/windows/wazuh-agent-4.9.1-1.msi -OutFile $env:TEMP\\wazuh-agent.msi
msiexec.exe /i $env:TEMP\\wazuh-agent.msi /q WAZUH_MANAGER="wazuh.internal.soc" WAZUH_AGENT_NAME="$env:COMPUTERNAME" WAZUH_REGISTRATION_SERVER="wazuh.internal.soc"
NET START WazuhSvc`;

  const handleCopy = (label: string, text: string) => {
    navigator.clipboard.writeText(text);
    setCopiedKey(label);
    setTimeout(() => setCopiedKey(null), 1800);
  };

  const handleEnroll = async (e: React.FormEvent) => {
    e.preventDefault();
    setEnrolling(true);
    setEnrollError(null);
    try {
      const info = await onEnrollComputer(sensorHostname.trim() || 'my-computer');
      setEnrolledInfo(info);
    } catch (err) {
      setEnrollError(err instanceof Error ? err.message : 'Failed to generate sensor key.');
    } finally {
      setEnrolling(false);
    }
  };

  const handleHostScan = async () => {
    setScanningHost(true);
    try {
      const result = await onScanRuntimeHost();
      setLastScan(result);
      setSelectedId(result.endpoint.id);
    } finally {
      setScanningHost(false);
    }
  };

  const handleWazuhSync = async (e: React.FormEvent) => {
    e.preventDefault();
    setSyncingWazuh(true);
    setWazuhSyncStatus(null);
    try {
      const res = await onSyncWazuhAgents({
        baseUrl: wazuhUrl.trim() || undefined,
        username: wazuhUser.trim() || undefined,
        password: wazuhPass.trim() || undefined,
      });
      if (res.connected) {
        setWazuhSyncStatus(`Synced ${res.agents.length} Wazuh agent(s) into fleet.`);
      } else {
        setWazuhSyncStatus(res.error || 'Wazuh Manager unreachable or unconfigured.');
      }
    } catch (err) {
      setWazuhSyncStatus(err instanceof Error ? err.message : 'Wazuh sync failed.');
    } finally {
      setSyncingWazuh(false);
    }
  };

  const handleRegister = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!hostname.trim() || !ipAddress.trim()) return;
    const ipList = ipAddress
      .split(/[\s,;]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    await onRegisterEndpoint({
      hostname: hostname.trim(),
      ipAddress: ipList[0] || ipAddress.trim(),
      ipAddresses: ipList,
      os,
      osVersion: osVersion.trim(),
      wazuhAgentId: wazuhAgentId.trim(),
    });
    setHostname('');
    setIpAddress('');
    setShowAdd(false);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-[#FFFFFF]">Endpoint Management, Real OS Sensors &amp; Wazuh</h1>
          <p className="text-xs text-[#8EB89C] mt-1">
            Monitor any user computer (Windows, Linux, macOS) in real time via our lightweight Python sensor or forward
            Wazuh Manager alerts directly into the Python AI detection engine.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          {canCreate && (
            <button
              type="button"
              disabled={scanningHost}
              onClick={handleHostScan}
              className="cyber-btn-tactile inline-flex items-center gap-2 px-3.5 py-2 text-xs font-semibold rounded-md bg-[#04A84B] hover:bg-[#05C257] disabled:opacity-50 text-[#FFFFFF] whitespace-nowrap transition-colors"
            >
              <Activity className="w-3.5 h-3.5" />
              {scanningHost ? 'Scanning Host...' : 'Scan Runtime Host Now'}
            </button>
          )}
          <button
            type="button"
            onClick={() => setShowConnectComputer((v) => !v)}
            className="cyber-btn-tactile inline-flex items-center gap-2 px-3.5 py-2 text-xs font-semibold rounded-md bg-[#0D2215] hover:bg-[#04A84B] text-[#FFFFFF] border border-[#04BF55]/35 hover:border-[#12DB69] whitespace-nowrap transition-colors"
          >
            <Laptop className="w-3.5 h-3.5" />
            Connect Any Computer
          </button>
          <button
            type="button"
            onClick={() => setShowSetup((v) => !v)}
            className="cyber-btn-tactile inline-flex items-center gap-2 px-3.5 py-2 text-xs font-medium rounded-md bg-[#09180F] hover:bg-[#04A84B] text-[#FFFFFF] border border-[#04BF55]/30 hover:border-[#12DB69] whitespace-nowrap transition-colors"
          >
            <Terminal className="w-3.5 h-3.5" />
            Wazuh Setup &amp; Sync
          </button>
          {canCreate && (
            <button
              type="button"
              onClick={() => setShowAdd((v) => !v)}
              className="cyber-btn-tactile inline-flex items-center gap-2 px-3.5 py-2 text-xs font-medium rounded-md bg-[#09180F] hover:bg-[#04A84B] text-[#FFFFFF] border border-[#04BF55]/30 hover:border-[#12DB69] whitespace-nowrap transition-colors"
            >
              <Plus className="w-3.5 h-3.5" />
              Manual Entry
            </button>
          )}
        </div>
      </div>

      {lastScan && (
        <div className="p-4 rounded-md bg-[#09180F] border border-[#04BF55]/45 flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs">
          <div>
            <span className="font-semibold text-[#12DB69]">Live Host Scan Completed:</span>{' '}
            <span className="font-mono text-[#FFFFFF] font-semibold">{lastScan.endpoint.hostname}</span>{' '}
            <span className="text-[#8EB89C]">({lastScan.endpoint.ipAddress})</span>
            <div className="text-[#8EB89C] font-mono tabular-nums mt-0.5">
              Processes: {lastScan.snapshot.processCount} · Network Sockets: {lastScan.snapshot.socketCount} · Memory:{' '}
              {lastScan.snapshot.memUsedPct}% · Uptime: {lastScan.snapshot.uptimeHours}h · AI Alerts Triggered:{' '}
              <span className={lastScan.detections.length > 0 ? 'text-[#FF8A8A] font-bold' : 'text-[#12DB69] font-semibold'}>
                {lastScan.detections.length}
              </span>
            </div>
          </div>
          <span className="text-[#12DB69] font-mono font-semibold">Processed by Python AI Engine</span>
        </div>
      )}

      <OrganizationEnrollmentPanel
        userRole={userRole}
        onSelectEndpoint={(epId) => setSelectedId(epId)}
      />

      {showConnectComputer && (
        <div className="cyber-tab-enter p-5 rounded-md bg-[#09180F] border border-[#04BF55]/25 cyber-card-hover space-y-4">
          <div className="flex flex-col md:flex-row md:items-center justify-between gap-2">
            <div>
              <h2 className="text-sm font-bold text-[#FFFFFF]">
                Connect Any Computer — Zero-Dependency Real OS Telemetry Sensor
              </h2>
              <p className="text-xs text-[#8EB89C] mt-0.5">
                Monitors running processes &amp; command lines, outbound/listening network ports, OS authentication logs
                (failed logins / sudo / Windows Security 4625 &amp; 4672), SHA-256 file integrity changes, and CPU/RAM
                health — streaming live to the Python AI engine.
              </p>
            </div>
          </div>

          <form onSubmit={handleEnroll} className="flex flex-col sm:flex-row gap-2.5">
            <input
              type="text"
              value={sensorHostname}
              onChange={(e) => setSensorHostname(e.target.value)}
              placeholder="Computer name (e.g. rahul-laptop, office-win11, prod-ubuntu)"
              className="flex-1 px-3 py-2 text-xs bg-[#0D2215] border border-[#04BF55]/30 rounded-md text-[#FFFFFF] font-mono placeholder:text-[#8EB89C]/60 focus:outline-none focus:border-[#04BF55]"
            />
            <button
              type="submit"
              disabled={enrolling}
              className="px-4 py-2 text-xs font-semibold rounded-md bg-[#04A84B] hover:bg-[#05C257] disabled:opacity-50 text-[#FFFFFF] whitespace-nowrap transition-colors"
            >
              {enrolling ? 'Generating Token...' : 'Generate Sensor & Enrollment Key'}
            </button>
          </form>

          {enrollError && <div className="text-xs text-[#FF8A8A] font-semibold">{enrollError}</div>}

          {enrolledInfo && (
            <div className="p-4 rounded-md bg-[#0D2215] border border-[#04BF55]/30 space-y-4">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-[#04BF55]/20 pb-3">
                <div className="text-xs space-y-1">
                  <div className="text-[#12DB69] font-bold">
                    Sensor Enrollment Ready for {enrolledInfo.hostname} ({enrolledInfo.endpointId})
                  </div>
                  <div className="text-[#8EB89C] font-mono">
                    Token issued once (hashed with scrypt on server) · Keep this terminal command private
                  </div>
                </div>
                <a
                  href={enrolledInfo.downloadUrl}
                  download="sentinel_agent.py"
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold rounded-md bg-[#04A84B] hover:bg-[#05C257] text-[#FFFFFF] whitespace-nowrap transition-colors"
                >
                  <Download className="w-3.5 h-3.5" />
                  Download sentinel_agent.py
                </a>
              </div>

              <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                <div className="space-y-1.5">
                  <div className="flex items-center justify-between text-xs">
                    <span className="font-semibold text-[#FFFFFF]">Linux / macOS Terminal (One-Line Run)</span>
                    <button
                      type="button"
                      onClick={() => handleCopy('sensor-unix', enrolledInfo.linuxMacCommand)}
                      className="inline-flex items-center gap-1 text-[#12DB69] hover:text-[#FFFFFF] font-semibold"
                    >
                      {copiedKey === 'sensor-unix' ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                      {copiedKey === 'sensor-unix' ? 'Copied' : 'Copy'}
                    </button>
                  </div>
                  <pre className="p-3 rounded bg-[#040B06] border border-[#04BF55]/25 text-[11px] font-mono text-[#EBF5EE] overflow-x-auto">
                    {enrolledInfo.linuxMacCommand}
                  </pre>
                </div>

                <div className="space-y-1.5">
                  <div className="flex items-center justify-between text-xs">
                    <span className="font-semibold text-[#FFFFFF]">Windows PowerShell (Run on Any PC)</span>
                    <button
                      type="button"
                      onClick={() => handleCopy('sensor-win', enrolledInfo.windowsCommand)}
                      className="inline-flex items-center gap-1 text-[#12DB69] hover:text-[#FFFFFF] font-semibold"
                    >
                      {copiedKey === 'sensor-win' ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                      {copiedKey === 'sensor-win' ? 'Copied' : 'Copy'}
                    </button>
                  </div>
                  <pre className="p-3 rounded bg-[#040B06] border border-[#04BF55]/25 text-[11px] font-mono text-[#EBF5EE] overflow-x-auto">
                    {enrolledInfo.windowsCommand}
                  </pre>
                </div>
              </div>
            </div>
          )}
        </div>
      )}

      {showSetup && (
        <div className="cyber-tab-enter p-5 rounded-md bg-[#09180F] border border-[#04BF55]/25 space-y-5">
          {/* Wazuh Manager REST API Agent Sync */}
          <form onSubmit={handleWazuhSync} className="space-y-3 border-b border-[#04BF55]/20 pb-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
              <div>
                <h3 className="text-xs font-semibold text-[#FFFFFF]">
                  Sync Agents from Wazuh Manager REST API
                </h3>
                <p className="text-xs text-[#8EB89C]">
                  Leave blank to use server environment variables (<code className="text-[#12DB69] font-semibold">WAZUH_API_URL</code>,{' '}
                  <code className="text-[#12DB69] font-semibold">WAZUH_API_USER</code>, <code className="text-[#12DB69] font-semibold">WAZUH_API_PASSWORD</code>), or enter a reachable Wazuh Manager URL.
                </p>
              </div>
              <button
                type="submit"
                disabled={syncingWazuh}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold rounded-md bg-[#04A84B] hover:bg-[#05C257] disabled:opacity-50 text-[#FFFFFF] whitespace-nowrap transition-colors"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${syncingWazuh ? 'animate-spin' : ''}`} />
                {syncingWazuh ? 'Syncing Wazuh...' : 'Sync Wazuh Agents'}
              </button>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
              <input
                type="url"
                value={wazuhUrl}
                onChange={(e) => setWazuhUrl(e.target.value)}
                placeholder="https://wazuh-manager.example:55000 (optional)"
                className="px-3 py-2 text-xs bg-[#0D2215] border border-[#04BF55]/30 rounded-md text-[#FFFFFF] font-mono placeholder:text-[#8EB89C]/60 focus:outline-none focus:border-[#04BF55]"
              />
              <input
                type="text"
                value={wazuhUser}
                onChange={(e) => setWazuhUser(e.target.value)}
                placeholder="Wazuh API Username (optional)"
                className="px-3 py-2 text-xs bg-[#0D2215] border border-[#04BF55]/30 rounded-md text-[#FFFFFF] placeholder:text-[#8EB89C]/60 focus:outline-none focus:border-[#04BF55]"
              />
              <input
                type="password"
                value={wazuhPass}
                onChange={(e) => setWazuhPass(e.target.value)}
                placeholder="Wazuh API Password (optional)"
                className="px-3 py-2 text-xs bg-[#0D2215] border border-[#04BF55]/30 rounded-md text-[#FFFFFF] placeholder:text-[#8EB89C]/60 focus:outline-none focus:border-[#04BF55]"
              />
            </div>
            {wazuhSyncStatus && <div className="text-xs text-[#12DB69] font-mono font-medium">{wazuhSyncStatus}</div>}
          </form>

          {/* Native Wazuh Webhook Configuration */}
          <div className="space-y-2">
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold text-[#FFFFFF]">
                Wazuh Integrator Real-Time Alert Webhook (Native alerts.json → Python AI Engine)
              </span>
              <button
                type="button"
                onClick={() => handleCopy('wazuh-xml', wazuhWebhookConfig)}
                className="inline-flex items-center gap-1 text-xs text-[#12DB69] hover:text-[#FFFFFF] font-semibold"
              >
                {copiedKey === 'wazuh-xml' ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                {copiedKey === 'wazuh-xml' ? 'Copied' : 'Copy XML'}
              </button>
            </div>
            <pre className="p-3 rounded bg-[#0D2215] border border-[#04BF55]/25 text-[11px] font-mono text-[#EBF5EE] overflow-x-auto">
              {wazuhWebhookConfig}
            </pre>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
            <div className="space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold text-[#FFFFFF]">Linux Wazuh Agent Setup (Ubuntu / Debian)</span>
                <button
                  type="button"
                  onClick={() => handleCopy('linux', linuxSetup)}
                  className="inline-flex items-center gap-1 text-xs text-[#12DB69] hover:text-[#FFFFFF] font-semibold"
                >
                  {copiedKey === 'linux' ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                  {copiedKey === 'linux' ? 'Copied' : 'Copy'}
                </button>
              </div>
              <pre className="p-3 rounded bg-[#0D2215] border border-[#04BF55]/25 text-[11px] font-mono text-[#EBF5EE] overflow-x-auto">
                {linuxSetup}
              </pre>
            </div>
            <div className="space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold text-[#FFFFFF]">Windows Wazuh Agent Setup (PowerShell)</span>
                <button
                  type="button"
                  onClick={() => handleCopy('windows', windowsSetup)}
                  className="inline-flex items-center gap-1 text-xs text-[#12DB69] hover:text-[#FFFFFF] font-semibold"
                >
                  {copiedKey === 'windows' ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                  {copiedKey === 'windows' ? 'Copied' : 'Copy'}
                </button>
              </div>
              <pre className="p-3 rounded bg-[#0D2215] border border-[#04BF55]/25 text-[11px] font-mono text-[#EBF5EE] overflow-x-auto">
                {windowsSetup}
              </pre>
            </div>
          </div>
        </div>
      )}

      {showAdd && canCreate && (
        <form onSubmit={handleRegister} className="cyber-tab-enter p-5 rounded-md bg-[#09180F] border border-[#04BF55]/25 space-y-4">
          <h3 className="text-sm font-semibold text-[#FFFFFF]">Register New Monitored Endpoint</h3>
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3">
            <input
              type="text"
              value={hostname}
              onChange={(e) => setHostname(e.target.value)}
              placeholder="Hostname (e.g. web-prod-03)"
              className="px-3 py-2 text-xs bg-[#0D2215] border border-[#04BF55]/30 rounded-md text-[#FFFFFF] placeholder:text-[#8EB89C]/60 focus:outline-none focus:border-[#04BF55]"
              required
            />
            <input
              type="text"
              value={ipAddress}
              onChange={(e) => setIpAddress(e.target.value)}
              placeholder="IPv4 / IPv6 Address(es), comma-separated"
              className="px-3 py-2 text-xs bg-[#0D2215] border border-[#04BF55]/30 rounded-md text-[#FFFFFF] font-mono placeholder:text-[#8EB89C]/60 focus:outline-none focus:border-[#04BF55]"
              required
            />
            <select
              value={os}
              onChange={(e) => setOs(e.target.value as 'Linux' | 'Windows' | 'macOS')}
              className="px-3 py-2 text-xs bg-[#0D2215] border border-[#04BF55]/30 rounded-md text-[#FFFFFF] focus:outline-none focus:border-[#04BF55]"
            >
              <option value="Linux">Linux</option>
              <option value="Windows">Windows</option>
              <option value="macOS">macOS</option>
            </select>
            <input
              type="text"
              value={osVersion}
              onChange={(e) => setOsVersion(e.target.value)}
              placeholder="OS Version"
              className="px-3 py-2 text-xs bg-[#0D2215] border border-[#04BF55]/30 rounded-md text-[#FFFFFF] placeholder:text-[#8EB89C]/60 focus:outline-none focus:border-[#04BF55]"
            />
            <input
              type="text"
              value={wazuhAgentId}
              onChange={(e) => setWazuhAgentId(e.target.value)}
              placeholder="Wazuh Agent ID"
              className="px-3 py-2 text-xs bg-[#0D2215] border border-[#04BF55]/30 rounded-md text-[#FFFFFF] font-mono placeholder:text-[#8EB89C]/60 focus:outline-none focus:border-[#04BF55]"
            />
          </div>
          <div className="flex justify-end gap-2">
            <button
              type="button"
              onClick={() => setShowAdd(false)}
              className="px-3.5 py-2 text-xs rounded-md bg-[#0D2215] text-[#EBF5EE] border border-[#04BF55]/30 hover:border-[#04BF55]"
            >
              Cancel
            </button>
            <button type="submit" className="px-4 py-2 text-xs font-semibold rounded-md bg-[#04A84B] hover:bg-[#05C257] text-[#FFFFFF] transition-colors">
              Save Endpoint
            </button>
          </div>
        </form>
      )}

      {/* Registered Endpoint vs External/Unmanaged IP Check */}
      <form onSubmit={handleInvestigateIp} className="p-4 rounded-md bg-[#09180F] border border-[#04BF55]/25 space-y-3">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div>
            <h3 className="text-xs font-bold text-[#FFFFFF]">Investigate Computer IP (Registered Endpoint vs Unmanaged IP)</h3>
            <p className="text-[11px] text-[#8EB89C]">
              Entering an IP without an installed APT Sentinel Agent returns network/TI context only — never fabricated endpoint processes.
            </p>
          </div>
          <div className="flex items-center gap-2">
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-[#8EB89C] absolute left-2.5 top-2" />
              <input
                type="text"
                value={investigateIp}
                onChange={(e) => setInvestigateIp(e.target.value)}
                placeholder="Enter IP (e.g. 192.168.1.25)"
                className="pl-8 pr-3 py-1.5 text-xs bg-[#0D2215] border border-[#04BF55]/30 rounded-md text-[#FFFFFF] font-mono placeholder:text-[#8EB89C]/60 focus:outline-none focus:border-[#04BF55]"
              />
            </div>
            <button
              type="submit"
              disabled={investigatingIp}
              className="px-3 py-1.5 text-xs font-semibold rounded-md bg-[#04A84B] hover:bg-[#05C257] disabled:opacity-50 text-[#FFFFFF] whitespace-nowrap"
            >
              {investigatingIp ? 'Checking...' : 'Check IP'}
            </button>
          </div>
        </div>
        {ipError && <div className="text-xs text-[#FF8A8A]">{ipError}</div>}
        {ipResult && (
          <div className="p-3 rounded bg-[#0D2215] border border-[#04BF55]/25 text-xs space-y-1">
            <div className="flex items-center justify-between gap-2">
              <span className="font-mono font-semibold text-[#FFFFFF]">{ipResult.ip}</span>
              <span className={ipResult.telemetry_available ? 'text-[#12DB69] font-bold' : 'text-[#FACC15] font-bold'}>
                {ipResult.classification === 'REGISTERED_ENDPOINT' ? 'REGISTERED ENDPOINT' : 'EXTERNAL / UNMANAGED IP'}
              </span>
            </div>
            <div className={ipResult.telemetry_available ? 'text-[#12DB69]' : 'text-[#FDE047] font-semibold'}>
              {ipResult.message}
            </div>
            {ipResult.threat_intelligence && (
              <div className="text-[#8EB89C]">
                Threat Intel: <span className="uppercase font-semibold text-[#FFFFFF]">{ipResult.threat_intelligence.reputation || 'unknown'}</span>
                {ipResult.threat_intelligence.networkScope ? ` · ${ipResult.threat_intelligence.networkScope}` : ''}
                {ipResult.threat_intelligence.threatContext ? ` · ${ipResult.threat_intelligence.threatContext}` : ''}
              </div>
            )}
          </div>
        )}
      </form>

      {/* Host Fleet & Detail Split */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-5 space-y-2.5">
          {endpoints.length === 0 ? (
            <div className="p-8 rounded-md bg-[#09180F] border border-[#04BF55]/25 text-center text-xs text-[#8EB89C]">
              No telemetry received — register an authorized endpoint agent above.
            </div>
          ) : (
            endpoints.map((ep) => {
              const active = selected?.id === ep.id;
              const hbState = getHeartbeatDisplay(ep);
              return (
                <button
                  key={ep.id}
                  type="button"
                  onClick={() => setSelectedId(ep.id)}
                  className={`cyber-card-hover w-full text-left p-4 rounded-md border transition-colors ${
                    active ? 'bg-[#04A84B] border-[#12DB69]/70 text-[#FFFFFF]' : 'bg-[#09180F] border-[#04BF55]/25 hover:border-[#04BF55]'
                  }`}
                >
                  <div className="flex items-center justify-between text-xs">
                    <span className="font-mono font-semibold text-[#FFFFFF]">{ep.hostname}</span>
                    <span
                      className={`font-bold uppercase ${
                        active
                          ? 'text-[#FFFFFF]'
                          : hbState === 'ONLINE'
                            ? 'text-[#12DB69]'
                            : hbState === 'ISOLATED'
                              ? 'text-[#FF8A8A]'
                              : hbState === 'STALE'
                                ? 'text-[#FACC15]'
                                : 'text-[#8EB89C]'
                      }`}
                    >
                      {hbState}
                    </span>
                  </div>
                  <div className={`text-xs font-mono mt-1 ${active ? 'text-[#EBF5EE]' : 'text-[#8EB89C]'}`}>
                    {ep.ipAddress} · {ep.osVersion || ep.os} · {ep.id} · Health {ep.healthScore}%
                  </div>
                </button>
              );
            })
          )}
        </div>

        {selected && detailEp && (
          <div className="lg:col-span-7 p-6 rounded-md bg-[#09180F] border border-[#04BF55]/25 space-y-5">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 border-b border-[#04BF55]/20 pb-4">
              <div className="flex items-center gap-3">
                <Server className="w-5 h-5 text-[#04BF55]" />
                <div>
                  <div className="flex items-center gap-2">
                    <h2 className="text-base font-bold font-mono text-[#FFFFFF]">{detailEp.hostname}</h2>
                    <span
                      className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase ${
                        getHeartbeatDisplay(detailEp) === 'ONLINE'
                          ? 'bg-[#04BF55]/20 text-[#12DB69] border border-[#04BF55]/45'
                          : getHeartbeatDisplay(detailEp) === 'STALE'
                            ? 'bg-[#FACC15]/15 text-[#FACC15] border border-[#FACC15]/40'
                            : 'bg-[#FF5252]/15 text-[#FF8A8A] border border-[#FF5252]/40'
                      }`}
                    >
                      {getHeartbeatDisplay(detailEp)}
                    </span>
                  </div>
                  <div className="text-xs text-[#8EB89C] mt-0.5">
                    ID: <span className="font-mono text-[#FFFFFF]">{detailEp.id}</span> · {detailEp.osVersion || detailEp.os} ·{' '}
                    <span className="font-mono text-[#12DB69]">
                      {(detailEp.ipAddresses && detailEp.ipAddresses.length > 0 ? detailEp.ipAddresses : [detailEp.ipAddress]).join(', ')}
                    </span>
                  </div>
                  <div className="text-[11px] text-[#8EB89C] font-mono mt-0.5">
                    Last heartbeat: {formatSecondsAgo(detailEp.lastHeartbeatSecondsAgo, detailEp.lastHeartbeat)} ·{' '}
                    Agent: {detailEp.agentVersion || 'APT Sentinel Agent'}
                  </div>
                </div>
              </div>

              {isAdmin && (
                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    onClick={() => setPendingIsolation(selected)}
                    className={`px-3 py-1.5 text-xs font-semibold rounded-md whitespace-nowrap transition-colors ${
                      selected.status === 'isolated'
                        ? 'bg-[#04A84B] hover:bg-[#05C257] text-[#FFFFFF]'
                        : 'bg-[#DC2626] hover:bg-[#EF4444] text-[#FFFFFF]'
                    }`}
                  >
                    {selected.status === 'isolated' ? 'Restore Host' : 'Isolate Host'}
                  </button>
                  <button
                    type="button"
                    onClick={() =>
                      void onChangeEndpointStatus(selected.id, selected.status === 'disabled' ? 'active' : 'disabled')
                    }
                    className="px-3 py-1.5 text-xs font-semibold rounded-md bg-[#0D2215] hover:bg-[#163823] text-[#FACC15] border border-[#FACC15]/35 whitespace-nowrap transition-colors"
                  >
                    {selected.status === 'disabled' ? 'Enable' : 'Disable'}
                  </button>
                  {onRemoveEndpoint && (
                    <button
                      type="button"
                      onClick={() => void onRemoveEndpoint(selected.id)}
                      className="px-3 py-1.5 text-xs font-semibold rounded-md bg-[#0D2215] hover:bg-[#FF5252]/20 text-[#FF8A8A] border border-[#FF5252]/35 whitespace-nowrap transition-colors"
                    >
                      Remove
                    </button>
                  )}
                </div>
              )}
            </div>

            {detailEp.windowsEventLogStatus?.status && (
              <div className="px-3 py-2 rounded bg-[#0D2215] border border-[#04BF55]/20 text-xs flex items-center justify-between gap-2">
                <span className="text-[#8EB89C]">Windows Security Event Log:</span>
                <span
                  className={`font-mono font-semibold ${
                    detailEp.windowsEventLogStatus.available ? 'text-[#12DB69]' : 'text-[#FACC15]'
                  }`}
                >
                  {detailEp.windowsEventLogStatus.status}
                  {detailEp.windowsEventLogStatus.reason ? ` — ${detailEp.windowsEventLogStatus.reason}` : ''}
                </span>
              </div>
            )}

            <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-2.5 text-xs">
              <div className="p-2.5 rounded bg-[#0D2215] border border-[#04BF55]/20">
                <div className="text-[#8EB89C]">CPU</div>
                <div className="text-base font-bold font-mono tabular-nums text-[#FFFFFF] mt-0.5">
                  {detailEp.cpuUsage ?? 0}%
                </div>
              </div>
              <div className="p-2.5 rounded bg-[#0D2215] border border-[#04BF55]/20">
                <div className="text-[#8EB89C]">Memory</div>
                <div className="text-base font-bold font-mono tabular-nums text-[#FFFFFF] mt-0.5">
                  {detailEp.memUsage ?? 0}%
                </div>
              </div>
              <div className="p-2.5 rounded bg-[#0D2215] border border-[#04BF55]/20">
                <div className="text-[#8EB89C]">Events</div>
                <div className="text-base font-bold font-mono tabular-nums text-[#FFFFFF] mt-0.5">
                  {detailEp.eventCount ?? hostEvents.length}
                </div>
              </div>
              <div className="p-2.5 rounded bg-[#0D2215] border border-[#04BF55]/20">
                <div className="text-[#8EB89C]">Detections</div>
                <div className="text-base font-bold font-mono tabular-nums text-[#12DB69] mt-0.5">
                  {detailEp.detectionCount ?? hostDetections.length}
                </div>
              </div>
              <div className="p-2.5 rounded bg-[#0D2215] border border-[#04BF55]/20">
                <div className="text-[#8EB89C]">Incidents</div>
                <div className="text-base font-bold font-mono tabular-nums text-[#FFFFFF] mt-0.5">
                  {detailEp.incidentCount ?? hostIncidents.length}
                </div>
              </div>
              <div className="p-2.5 rounded bg-[#0D2215] border border-[#04BF55]/20">
                <div className="text-[#8EB89C]">Risk</div>
                <div className="text-base font-bold font-mono tabular-nums text-[#FDBA74] mt-0.5">
                  {detailEp.riskScore ?? 0}/100
                </div>
              </div>
            </div>

            <div className="space-y-2.5">
              {pipelineStats && (
                <div className="px-3 py-2 rounded bg-[#0D2215] border border-[#04BF55]/20 flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono">
                  <span className="text-[#12DB69] font-semibold">
                    Telemetry Pipeline v{pipelineStats.schemaVersion}: {pipelineStats.totalRecords} normalized ({pipelineStats.lastHourRecords}/hr)
                  </span>
                  <span className="text-[#8EB89C]">
                    Health {pipelineStats.byCategory.system_health ?? 0} · Proc {pipelineStats.byCategory.process ?? 0} · Auth{' '}
                    {pipelineStats.byCategory.authentication ?? 0} · Net {pipelineStats.byCategory.network ?? 0} · FIM{' '}
                    {pipelineStats.byCategory.file_integrity ?? 0} · USB {pipelineStats.byCategory.usb ?? 0} · Dedup{' '}
                    {pipelineStats.deduplicationWindowSeconds}s
                  </span>
                </div>
              )}

              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3 className="text-xs font-semibold text-[#FFFFFF]">Recent Endpoint Activity (Database-Backed)</h3>
                <div className="flex flex-wrap gap-1">
                  {(
                    [
                      ['all', 'All'],
                      ['logins', 'Logins'],
                      ['processes', 'Processes'],
                      ['network', 'Network'],
                      ['files', 'Files'],
                      ['usb', 'USB'],
                      ['detections', 'Detections'],
                    ] as const
                  ).map(([tabKey, tabLabel]) => (
                    <button
                      key={tabKey}
                      type="button"
                      onClick={() => setActivityTab(tabKey)}
                      className={`px-2 py-1 text-[11px] font-semibold rounded border ${
                        activityTab === tabKey
                          ? 'bg-[#04A84B] text-[#FFFFFF] border-[#12DB69]/60'
                          : 'bg-[#0D2215] text-[#8EB89C] border-[#04BF55]/20 hover:text-[#FFFFFF]'
                      }`}
                    >
                      {tabLabel}
                    </button>
                  ))}
                </div>
              </div>

              {activityTab === 'detections' ? (
                (endpointDetail?.recent_activity?.detections || []).length === 0 ? (
                  <div className="text-xs text-[#8EB89C]">No detections recorded for {detailEp.hostname} yet.</div>
                ) : (
                  <div className="space-y-2 max-h-64 overflow-y-auto">
                    {endpointDetail!.recent_activity.detections.map((d) => (
                      <div key={d.id} className="p-3 rounded bg-[#0D2215] border border-[#04BF55]/20 text-xs space-y-1">
                        <div className="flex justify-between text-[#8EB89C] font-mono">
                          <span className="text-[#12DB69] font-semibold">
                            {d.threat_category} ({d.mitre_technique || 'UNMAPPED'})
                          </span>
                          <span>Risk {d.risk_score}/100 · {(d.detected_at || '').replace('T', ' ').slice(0, 19)}</span>
                        </div>
                        <div className="text-[#EBF5EE]">{d.explanation}</div>
                      </div>
                    ))}
                  </div>
                )
              ) : (
                (() => {
                  const list =
                    activityTab === 'logins'
                      ? endpointDetail?.recent_activity?.logins || hostEvents.filter((e) => e.category === 'authentication')
                      : activityTab === 'processes'
                        ? endpointDetail?.recent_activity?.processes || hostEvents.filter((e) => e.category === 'process')
                        : activityTab === 'network'
                          ? endpointDetail?.recent_activity?.network || hostEvents.filter((e) => e.category === 'network' || e.category === 'dns')
                          : activityTab === 'files'
                            ? endpointDetail?.recent_activity?.files || hostEvents.filter((e) => e.category === 'file_integrity')
                            : activityTab === 'usb'
                              ? endpointDetail?.recent_activity?.usb || hostEvents.filter((e) => e.category === 'usb')
                              : hostEvents;
                  return list.length === 0 ? (
                    <div className="text-xs text-[#8EB89C]">No telemetry received for this category on {detailEp.hostname}.</div>
                  ) : (
                    <div className="space-y-2 max-h-64 overflow-y-auto">
                      {list.slice(0, 15).map((ev) => (
                        <div key={ev.id} className="p-3 rounded bg-[#0D2215] border border-[#04BF55]/20 text-xs space-y-1">
                          <div className="flex justify-between text-[#8EB89C] font-mono">
                            <span className="text-[#12DB69] font-semibold">{ev.action}</span>
                            <span>{(ev.timestampIso || '').replace('T', ' ').slice(0, 19)}</span>
                          </div>
                          <div className="text-[#EBF5EE]">{ev.summary}</div>
                        </div>
                      ))}
                    </div>
                  );
                })()
              )}
            </div>
          </div>
        )}
      </div>

      {/* Explicit Administrator Approval Modal for Host Isolation */}
      {pendingIsolation && (
        <div className="cyber-backdrop-enter fixed inset-0 z-50 bg-[#040B06]/80 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="cyber-modal-enter max-w-md w-full p-6 rounded-lg bg-[#09180F] border border-[#04BF55]/50 space-y-4 shadow-xl">
            <div className="flex items-center gap-2.5 text-[#12DB69]">
              <ShieldAlert className="w-5 h-5" />
              <h3 className="text-base font-bold text-[#FFFFFF]">Explicit Administrator Approval Required</h3>
            </div>
            <p className="text-xs text-[#EBF5EE]/85 leading-relaxed">
              You are authorizing a high-impact containment state change for{' '}
              <span className="font-mono text-[#12DB69] font-bold">{pendingIsolation.hostname}</span> (
              <span className="font-mono">{pendingIsolation.ipAddress}</span>). This action is logged to the immutable
              SOC audit trail.
            </p>
            <div className="flex justify-end gap-2.5 pt-2">
              <button
                type="button"
                onClick={() => setPendingIsolation(null)}
                className="cyber-btn-tactile px-4 py-2 text-xs font-medium rounded-md bg-[#0D2215] text-[#EBF5EE] border border-[#04BF55]/30 hover:border-[#04BF55]"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={async () => {
                  const target = pendingIsolation;
                  setPendingIsolation(null);
                  await onChangeEndpointStatus(target.id, target.status === 'isolated' ? 'active' : 'isolated');
                }}
                className="cyber-btn-tactile px-4 py-2 text-xs font-semibold rounded-md bg-[#04A84B] hover:bg-[#05C257] text-[#FFFFFF]"
              >
                Confirm {pendingIsolation.status === 'isolated' ? 'Restore Host' : 'Isolate Host'}
              </button>
            </div>
          </div>
        </div>
      )}

      <MultiEndpointMonitoringPanel userRole={userRole} />
    </div>
  );
}
