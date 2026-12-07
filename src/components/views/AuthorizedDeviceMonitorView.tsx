import { useCallback, useEffect, useRef, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  BellRing,
  CheckCircle2,
  Copy,
  KeyRound,
  Laptop,
  Plus,
  RefreshCw,
  Server,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Volume2,
  VolumeX,
} from 'lucide-react';
import { safeFetchJson } from '../../lib/apiClient.ts';
import { armAlertAudio, playThreatAlertTone, startCriticalSiren, stopCriticalSiren } from '../../lib/alertAudio.ts';
import { getBackendOrigin, getJwtToken, getWsBaseUrl } from '../../lib/http.ts';
import type { UserRole } from '../../types/soc.ts';

interface MonitoredDevice {
  id: string;
  hostname: string;
  ipAddress: string;
  ipAddresses?: string[];
  os: string;
  osName?: string;
  osVersion?: string;
  wazuhAgentId?: string | null;
  status: string;
  heartbeatState: 'ONLINE' | 'STALE' | 'OFFLINE' | 'ISOLATED' | 'DISABLED' | string;
  isAuthorized: boolean;
  healthScore: number;
  cpuUsage: number;
  ramUsage: number;
  diskUsage: number;
  lastHeartbeat?: string | null;
  lastHeartbeatSecondsAgo?: number | null;
}

interface WazuhStatusSnapshot {
  provider: string;
  configured: boolean;
  connected: boolean;
  status: string;
  endpointUrl?: string;
  agentsTotal: number;
  agentsActive: number;
  lastSyncedAt?: string | null;
  message: string;
}

interface WazuhAgentItem {
  id: string;
  name: string;
  ip: string;
  os: string;
  version: string;
  status: string;
  vulnerabilitiesCount: number;
  lastKeepAlive?: string | null;
}

interface ThreatAlertRow {
  id: string;
  hostname: string;
  sourceIp?: string | null;
  destIp?: string | null;
  eventType: string;
  category: string;
  severity: 'low' | 'medium' | 'high' | 'critical' | string;
  status: string;
  title: string;
  description: string;
  source: string;
  detectedAt: string;
  acknowledgedBy?: string | null;
  acknowledgedAt?: string | null;
  acknowledgementNote?: string | null;
}

export function AuthorizedDeviceMonitorView({ userRole }: { userRole: UserRole }) {
  const [devices, setDevices] = useState<MonitoredDevice[]>([]);
  const [summary, setSummary] = useState({ totalDevices: 0, onlineCount: 0, offlineCount: 0, authorizedCount: 0 });
  const [wazuhStatus, setWazuhStatus] = useState<WazuhStatusSnapshot | null>(null);
  const [wazuhAgents, setWazuhAgents] = useState<WazuhAgentItem[]>([]);
  const [alerts, setAlerts] = useState<ThreatAlertRow[]>([]);
  const [selectedDeviceId, setSelectedDeviceId] = useState<string | null>(null);
  const [deviceEvents, setDeviceEvents] = useState<ThreatAlertRow[]>([]);

  // Add Device form
  const [hostname, setHostname] = useState('');
  const [ipAddress, setIpAddress] = useState('');
  const [osName, setOsName] = useState<'Windows' | 'Linux' | 'macOS'>('Windows');
  const [osVersion, setOsVersion] = useState('Windows 11');
  const [wazuhAgentId, setWazuhAgentId] = useState('');
  const [registering, setRegistering] = useState(false);
  const [issuedTokenInfo, setIssuedTokenInfo] = useState<{ deviceId: string; hostname: string; token: string } | null>(null);

  // Wazuh sync state (never persists credentials in frontend)
  const [syncingWazuh, setSyncingWazuh] = useState(false);
  const [wazuhError, setWazuhError] = useState<string | null>(null);

  // Alert sound & critical siren state
  const [audioArmed, setAudioArmed] = useState(false);
  const [sirenEnabledForCritical, setSirenEnabledForCritical] = useState(true);
  const [sirenPlaying, setSirenPlaying] = useState(false);
  const [muted, setMuted] = useState(false);
  const seenAlertIdsRef = useRef<Set<string>>(new Set());

  const [loading, setLoading] = useState(true);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const isAdmin = userRole === 'Super Administrator' || userRole === 'Security Administrator';
  const canOperate = userRole !== 'Read-Only Viewer';

  const loadAll = useCallback(async () => {
    setError(null);
    try {
      const [devRes, wazuhAgentsRes, alertsRes] = await Promise.all([
        safeFetchJson<{
          devices: MonitoredDevice[];
          summary: { totalDevices: number; onlineCount: number; offlineCount: number; authorizedCount: number };
          wazuhStatus: WazuhStatusSnapshot;
        }>('/api/devices/monitor/summary'),
        safeFetchJson<{ agents: WazuhAgentItem[] }>('/api/wazuh/agents'),
        safeFetchJson<{ alerts: ThreatAlertRow[] }>('/api/alerts?limit=100'),
      ]);
      setDevices(devRes.devices || []);
      setSummary(devRes.summary || { totalDevices: 0, onlineCount: 0, offlineCount: 0, authorizedCount: 0 });
      setWazuhStatus(devRes.wazuhStatus || null);
      setWazuhAgents(wazuhAgentsRes.agents || []);
      const alertList = alertsRes.alerts || [];
      setAlerts(alertList);
      if (seenAlertIdsRef.current.size === 0) {
        alertList.forEach((a) => seenAlertIdsRef.current.add(a.id));
      }
      if (!selectedDeviceId && (devRes.devices || []).length > 0) {
        setSelectedDeviceId(devRes.devices[0].id);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load authorized device monitoring data.');
    } finally {
      setLoading(false);
    }
  }, [selectedDeviceId]);

  useEffect(() => {
    void loadAll();
    const timer = window.setInterval(() => void loadAll(), 10000);
    return () => window.clearInterval(timer);
  }, [loadAll]);

  // Selected device security events
  useEffect(() => {
    if (!selectedDeviceId) {
      setDeviceEvents([]);
      return;
    }
    let cancelled = false;
    void safeFetchJson<{ events: ThreatAlertRow[] }>(`/api/devices/${encodeURIComponent(selectedDeviceId)}/events?limit=40`)
      .then((res) => {
        if (!cancelled) setDeviceEvents(res.events || []);
      })
      .catch(() => {
        if (!cancelled) setDeviceEvents([]);
      });
    return () => {
      cancelled = true;
    };
  }, [selectedDeviceId, alerts]);

  // Live WebSocket subscription for real-time alerts & HIGH/CRITICAL sound/siren
  useEffect(() => {
    const token = getJwtToken();
    const wsUrl = `${getWsBaseUrl()}/ws/monitoring${token ? `?token=${encodeURIComponent(token)}` : ''}`;
    let ws: WebSocket | null = null;
    try {
      ws = new WebSocket(wsUrl);
      ws.onmessage = (evt) => {
        try {
          const msg = JSON.parse(evt.data) as { type?: string; payload?: ThreatAlertRow };
          if (msg.type === 'telemetry:alert' && msg.payload) {
            const incoming = msg.payload;
            if (!seenAlertIdsRef.current.has(incoming.id)) {
              seenAlertIdsRef.current.add(incoming.id);
              const sev = (incoming.severity || '').toLowerCase();
              if (audioArmed && !muted) {
                if (sev === 'critical') {
                  if (sirenEnabledForCritical) {
                    startCriticalSiren();
                    setSirenPlaying(true);
                  } else {
                    playThreatAlertTone('critical');
                  }
                } else if (sev === 'high') {
                  playThreatAlertTone('high');
                }
              }
            }
            void loadAll();
          } else if (msg.type === 'telemetry:alert_acknowledged' || msg.type === 'telemetry:endpoint') {
            void loadAll();
          }
        } catch {
          // ignore malformed WS frames
        }
      };
    } catch {
      // ignore WS startup failure
    }
    return () => {
      if (ws) ws.close();
      stopCriticalSiren();
    };
  }, [audioArmed, muted, sirenEnabledForCritical, loadAll]);

  const handleRegisterDevice = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!hostname.trim() || !ipAddress.trim()) return;
    setRegistering(true);
    setError(null);
    setNotice(null);
    try {
      const res = await safeFetchJson<{ device: MonitoredDevice; agentToken: string }>('/api/devices/register', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          hostname: hostname.trim(),
          ip_address: ipAddress.trim(),
          os_name: osName,
          os_version: osVersion.trim() || osName,
          wazuh_agent_id: wazuhAgentId.trim() || null,
          tags: ['authorized-device'],
        }),
      });
      setIssuedTokenInfo({
        deviceId: res.device.id,
        hostname: res.device.hostname,
        token: res.agentToken,
      });
      setSelectedDeviceId(res.device.id);
      setHostname('');
      setIpAddress('');
      setWazuhAgentId('');
      setNotice(`Authorized device ${res.device.hostname} registered. Copy the one-time enrollment token below to start the monitoring agent.`);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Device registration failed.');
    } finally {
      setRegistering(false);
    }
  };

  const handleRotateToken = async (device: MonitoredDevice) => {
    setError(null);
    setNotice(null);
    try {
      const res = await safeFetchJson<{ device: MonitoredDevice; agentToken: string }>(
        `/api/devices/${encodeURIComponent(device.id)}/rotate-token`,
        { method: 'POST' },
      );
      setIssuedTokenInfo({
        deviceId: res.device.id,
        hostname: res.device.hostname,
        token: res.agentToken,
      });
      setNotice(`Generated a new enrollment token for ${device.hostname}. Previous token is now invalid.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to rotate device token.');
    }
  };

  const handleToggleAuthorization = async (device: MonitoredDevice) => {
    setError(null);
    try {
      await safeFetchJson(`/api/devices/${encodeURIComponent(device.id)}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ is_authorized: !device.isAuthorized }),
      });
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to update device authorization.');
    }
  };

  const handleSyncWazuh = async () => {
    setSyncingWazuh(true);
    setWazuhError(null);
    try {
      const res = await safeFetchJson<{ connected: boolean; error?: string; agents?: WazuhAgentItem[] }>(
        '/api/wazuh/sync',
        { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({}) },
      );
      if (!res.connected) {
        setWazuhError(res.error || 'Wazuh Manager is not configured or unreachable.');
      } else {
        setNotice(`Wazuh Manager synced (${(res.agents || []).length} agent(s)).`);
      }
      await loadAll();
    } catch (err) {
      setWazuhError(err instanceof Error ? err.message : 'Wazuh Manager connection failed.');
    } finally {
      setSyncingWazuh(false);
    }
  };

  const handleAcknowledgeAlert = async (alertId: string) => {
    setError(null);
    try {
      await safeFetchJson(`/api/alerts/${encodeURIComponent(alertId)}/acknowledge`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ note: 'Acknowledged from Authorized Device Monitor' }),
      });
      stopCriticalSiren();
      setSirenPlaying(false);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to acknowledge alert.');
    }
  };

  const handleArmAudio = () => {
    const ok = armAlertAudio();
    setAudioArmed(ok);
    setMuted(false);
    setNotice(ok ? 'Alert chime (HIGH) and siren (CRITICAL) armed for live threats.' : 'Browser blocked audio context.');
  };

  const selectedDevice = devices.find((d) => d.id === selectedDeviceId) || devices[0] || null;
  const backendOrigin = getBackendOrigin();

  return (
    <div className="space-y-6">
      {/* Header + Audio/Siren Controls */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold text-[#FFFFFF] flex items-center gap-2">
            <Laptop className="w-5 h-5 text-[#12DB69]" />
            Authorized Device Monitor
          </h1>
          <p className="text-xs text-[#8EB89C] mt-0.5">
            Register authorized computers, issue hashed enrollment tokens, sync Wazuh Manager agents, and triage real-time APT threats with alert audio &amp; critical siren.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs font-mono">
          {!audioArmed ? (
            <button
              type="button"
              onClick={handleArmAudio}
              className="cyber-btn-tactile inline-flex items-center gap-1.5 px-3 py-2 rounded bg-[#04A84B] hover:bg-[#05C257] text-[#FFFFFF] font-semibold cursor-pointer"
            >
              <Volume2 className="w-3.5 h-3.5" />
              Arm Alert Audio / Siren
            </button>
          ) : (
            <>
              <button
                type="button"
                onClick={() => {
                  setMuted((m) => !m);
                  if (!muted) {
                    stopCriticalSiren();
                    setSirenPlaying(false);
                  }
                }}
                className="inline-flex items-center gap-1.5 px-3 py-2 rounded bg-[#09180F] border border-[#04BF55]/40 text-[#12DB69] cursor-pointer"
              >
                {muted ? <VolumeX className="w-3.5 h-3.5 text-[#FF8A8A]" /> : <Volume2 className="w-3.5 h-3.5" />}
                {muted ? 'Audio Muted' : 'Audio Armed'}
              </button>
              <label className="inline-flex items-center gap-1.5 px-2.5 py-2 rounded bg-[#09180F] border border-[#04BF55]/30 text-[#EBF5EE] cursor-pointer">
                <input
                  type="checkbox"
                  checked={sirenEnabledForCritical}
                  onChange={(e) => {
                    setSirenEnabledForCritical(e.target.checked);
                    if (!e.target.checked) {
                      stopCriticalSiren();
                      setSirenPlaying(false);
                    }
                  }}
                  className="accent-[#04BF55]"
                />
                <span>Critical Siren</span>
              </label>
              {sirenPlaying && (
                <button
                  type="button"
                  onClick={() => {
                    stopCriticalSiren();
                    setSirenPlaying(false);
                  }}
                  className="px-3 py-2 rounded bg-[#FF5252] text-[#FFFFFF] font-bold cursor-pointer animate-pulse"
                >
                  Stop Siren
                </button>
              )}
            </>
          )}
          <button
            type="button"
            onClick={() => void loadAll()}
            disabled={loading}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded bg-[#09180F] border border-[#04BF55]/40 text-[#12DB69] cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </button>
        </div>
      </div>

      {error && (
        <div className="p-3 rounded-md bg-[#FF5252]/15 border border-[#FF5252]/40 text-xs font-mono text-[#FF8A8A]">
          {error}
        </div>
      )}
      {notice && (
        <div className="p-3 rounded-md bg-[#04BF55]/15 border border-[#04BF55]/40 text-xs font-mono text-[#12DB69]">
          {notice}
        </div>
      )}

      {/* KPI Row */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4 text-xs font-mono">
        <div className="p-4 rounded-lg bg-[#09180F] border border-[#04BF55]/25">
          <div className="text-[#8EB89C]">Registered Devices</div>
          <div className="text-2xl font-bold text-[#FFFFFF] mt-1">{summary.totalDevices}</div>
        </div>
        <div className="p-4 rounded-lg bg-[#09180F] border border-[#04BF55]/25">
          <div className="text-[#8EB89C]">Online Agents</div>
          <div className="text-2xl font-bold text-[#12DB69] mt-1">{summary.onlineCount}</div>
        </div>
        <div className="p-4 rounded-lg bg-[#09180F] border border-[#FACC15]/30">
          <div className="text-[#8EB89C]">Offline / Stale</div>
          <div className="text-2xl font-bold text-[#FDE047] mt-1">{summary.offlineCount}</div>
        </div>
        <div className="p-4 rounded-lg bg-[#09180F] border border-[#38BDF8]/30">
          <div className="text-[#8EB89C]">Wazuh Manager</div>
          <div className={`text-sm font-bold mt-2 ${wazuhStatus?.connected ? 'text-[#12DB69]' : 'text-[#FF8A8A]'}`}>
            {wazuhStatus?.connected ? `CONNECTED (${wazuhStatus.agentsActive}/${wazuhStatus.agentsTotal} active)` : (wazuhStatus?.status || 'NOT_CONFIGURED').toUpperCase()}
          </div>
        </div>
      </div>

      {/* Add Device Section + Wazuh Integration */}
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-5">
        <form onSubmit={handleRegisterDevice} className="p-4 rounded-lg bg-[#09180F] border border-[#04BF55]/35 space-y-3 text-xs">
          <div className="flex items-center justify-between border-b border-[#04BF55]/20 pb-2">
            <h2 className="text-sm font-bold text-[#FFFFFF] flex items-center gap-2">
              <Plus className="w-4 h-4 text-[#12DB69]" />
              Add Authorized Device
            </h2>
            <span className="text-[11px] font-mono text-[#8EB89C]">Explicit authorization required</span>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
            <input
              type="text"
              value={hostname}
              onChange={(e) => setHostname(e.target.value)}
              placeholder="Device Name / Hostname (e.g. corp-win11-01)"
              required
              disabled={!canOperate}
              className="px-3 py-2 rounded bg-[#06110A] border border-[#04BF55]/30 text-[#FFFFFF] font-mono"
            />
            <input
              type="text"
              value={ipAddress}
              onChange={(e) => setIpAddress(e.target.value)}
              placeholder="IP Address (e.g. 10.20.14.54)"
              required
              disabled={!canOperate}
              className="px-3 py-2 rounded bg-[#06110A] border border-[#04BF55]/30 text-[#FFFFFF] font-mono"
            />
            <select
              value={osName}
              onChange={(e) => setOsName(e.target.value as 'Windows' | 'Linux' | 'macOS')}
              disabled={!canOperate}
              className="px-3 py-2 rounded bg-[#06110A] border border-[#04BF55]/30 text-[#FFFFFF] font-mono"
            >
              <option value="Windows">Windows</option>
              <option value="Linux">Linux</option>
              <option value="macOS">macOS</option>
            </select>
            <input
              type="text"
              value={osVersion}
              onChange={(e) => setOsVersion(e.target.value)}
              placeholder="OS Version (e.g. Windows 11 Pro)"
              disabled={!canOperate}
              className="px-3 py-2 rounded bg-[#06110A] border border-[#04BF55]/30 text-[#FFFFFF] font-mono"
            />
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <input
              type="text"
              value={wazuhAgentId}
              onChange={(e) => setWazuhAgentId(e.target.value)}
              placeholder="Optional Wazuh Agent ID (e.g. 001)"
              disabled={!canOperate}
              className="flex-1 min-w-44 px-3 py-2 rounded bg-[#06110A] border border-[#04BF55]/30 text-[#FFFFFF] font-mono"
            />
            <button
              type="submit"
              disabled={!canOperate || registering}
              className="cyber-btn-tactile px-4 py-2 rounded bg-[#04A84B] hover:bg-[#05C257] disabled:opacity-50 text-[#FFFFFF] font-semibold cursor-pointer"
            >
              {registering ? 'Registering...' : 'Register & Generate Token'}
            </button>
          </div>

          {issuedTokenInfo && (
            <div className="p-3 rounded bg-[#06110A] border border-[#12DB69]/50 space-y-2 font-mono text-[11px]">
              <div className="text-[#12DB69] font-bold flex items-center gap-1.5">
                <KeyRound className="w-3.5 h-3.5" />
                One-Time Enrollment Token for {issuedTokenInfo.hostname} ({issuedTokenInfo.deviceId})
              </div>
              <div className="text-[#8EB89C]">
                Stored as a SHA-256 hash on the server. Copy the agent install/run command now:
              </div>
              <div className="p-2 rounded bg-[#0D2215] text-[#FFFFFF] break-all">
                python backend/agent/windows_monitor_agent.py --server {backendOrigin} --endpoint-id {issuedTokenInfo.deviceId} --token {issuedTokenInfo.token}
              </div>
              <button
                type="button"
                onClick={() =>
                  void navigator.clipboard.writeText(
                    `python backend/agent/windows_monitor_agent.py --server ${backendOrigin} --endpoint-id ${issuedTokenInfo.deviceId} --token ${issuedTokenInfo.token}`,
                  )
                }
                className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-[#04A84B]/20 border border-[#04BF55]/40 text-[#12DB69] cursor-pointer"
              >
                <Copy className="w-3 h-3" /> Copy Agent Command
              </button>
            </div>
          )}
        </form>

        {/* Wazuh Manager & Agent Integration */}
        <div className="p-4 rounded-lg bg-[#09180F] border border-[#04BF55]/35 space-y-3 text-xs">
          <div className="flex items-center justify-between border-b border-[#04BF55]/20 pb-2">
            <h2 className="text-sm font-bold text-[#FFFFFF] flex items-center gap-2">
              <Server className="w-4 h-4 text-[#38BDF8]" />
              Wazuh Manager &amp; Agent Integration
            </h2>
            <button
              type="button"
              onClick={() => void handleSyncWazuh()}
              disabled={syncingWazuh || !canOperate}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-[#0D2215] border border-[#04BF55]/40 text-[#12DB69] font-mono cursor-pointer disabled:opacity-50"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${syncingWazuh ? 'animate-spin' : ''}`} />
              Sync Wazuh Manager
            </button>
          </div>

          <div className="p-3 rounded bg-[#06110A] border border-[#04BF55]/25 font-mono space-y-1">
            <div>
              Status:{' '}
              <span className={wazuhStatus?.connected ? 'text-[#12DB69] font-bold' : 'text-[#FF8A8A] font-bold'}>
                {wazuhStatus?.connected ? 'CONNECTED' : (wazuhStatus?.status || 'NOT_CONFIGURED').toUpperCase()}
              </span>
            </div>
            <div className="text-[#8EB89C]">{wazuhStatus?.message || 'Configure WAZUH_API_URL, WAZUH_API_USER, and WAZUH_API_PASSWORD in backend environment variables.'}</div>
            <div className="text-[11px] text-[#8EB89C]">
              Credentials are stored strictly in backend environment variables and never exposed in frontend code.
            </div>
          </div>

          {wazuhError && (
            <div className="p-2.5 rounded bg-[#FF5252]/15 border border-[#FF5252]/40 font-mono text-[#FF8A8A]">
              Wazuh Connection Error: {wazuhError}
            </div>
          )}

          <div className="max-h-36 overflow-y-auto rounded bg-[#06110A] border border-[#04BF55]/20">
            <table className="w-full text-left border-collapse font-mono text-[11px]">
              <thead>
                <tr className="border-b border-[#04BF55]/20 text-[#8EB89C]">
                  <th className="py-1.5 px-2.5">Agent ID</th>
                  <th className="py-1.5 px-2.5">Name / IP</th>
                  <th className="py-1.5 px-2.5">OS</th>
                  <th className="py-1.5 px-2.5">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#04BF55]/10">
                {wazuhAgents.length === 0 ? (
                  <tr>
                    <td colSpan={4} className="py-3 text-center text-[#8EB89C]">
                      No Wazuh agents synced yet.
                    </td>
                  </tr>
                ) : (
                  wazuhAgents.map((a) => (
                    <tr key={a.id}>
                      <td className="py-1.5 px-2.5 text-[#FFFFFF]">{a.id}</td>
                      <td className="py-1.5 px-2.5 text-[#EBF5EE]">{a.name} ({a.ip})</td>
                      <td className="py-1.5 px-2.5 text-[#8EB89C]">{a.os}</td>
                      <td className={`py-1.5 px-2.5 font-bold ${a.status === 'active' ? 'text-[#12DB69]' : 'text-[#FDE047]'}`}>
                        {a.status.toUpperCase()}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {/* Authorized Devices Table */}
      <div className="rounded-lg bg-[#09180F] border border-[#04BF55]/30 overflow-hidden">
        <div className="px-4 py-3 bg-[#0D2215] border-b border-[#04BF55]/20 flex items-center justify-between">
          <div className="text-sm font-semibold text-[#FFFFFF] flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-[#12DB69]" />
            Registered Authorized Computers
          </div>
          <div className="text-xs font-mono text-[#8EB89C]">Click a device row to inspect its security events</div>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs font-mono">
            <thead>
              <tr className="border-b border-[#04BF55]/25 text-[#12DB69] bg-[#06110A]">
                <th className="py-2.5 px-3">Device Name</th>
                <th className="py-2.5 px-3">IP Address</th>
                <th className="py-2.5 px-3">Operating System</th>
                <th className="py-2.5 px-3">Registration</th>
                <th className="py-2.5 px-3">Online / Offline</th>
                <th className="py-2.5 px-3">Last Seen</th>
                <th className="py-2.5 px-3">Telemetry</th>
                {isAdmin && <th className="py-2.5 px-3 text-right">Controls</th>}
              </tr>
            </thead>
            <tbody className="divide-y divide-[#04BF55]/15">
              {devices.length === 0 ? (
                <tr>
                  <td colSpan={isAdmin ? 8 : 7} className="py-6 text-center text-[#8EB89C]">
                    No authorized devices registered yet. Add your first computer above.
                  </td>
                </tr>
              ) : (
                devices.map((d) => (
                  <tr
                    key={d.id}
                    onClick={() => setSelectedDeviceId(d.id)}
                    className={`cursor-pointer transition-colors ${
                      selectedDevice?.id === d.id ? 'bg-[#04BF55]/10' : 'hover:bg-[#0D2215]/50'
                    }`}
                  >
                    <td className="py-2.5 px-3">
                      <div className="text-[#FFFFFF] font-semibold">{d.hostname}</div>
                      <div className="text-[10px] text-[#8EB89C]">{d.id}</div>
                    </td>
                    <td className="py-2.5 px-3 text-[#38BDF8]">{d.ipAddress}</td>
                    <td className="py-2.5 px-3 text-[#EBF5EE]">{d.osVersion || d.osName || d.os}</td>
                    <td className="py-2.5 px-3">
                      <span
                        className={`px-2 py-0.5 rounded font-bold ${
                          d.isAuthorized ? 'bg-[#04BF55]/20 text-[#12DB69]' : 'bg-[#FF5252]/20 text-[#FF8A8A]'
                        }`}
                      >
                        {d.isAuthorized ? 'AUTHORIZED' : 'DISABLED'}
                      </span>
                    </td>
                    <td className="py-2.5 px-3">
                      <span
                        className={`inline-flex items-center gap-1 px-2 py-0.5 rounded font-bold ${
                          d.heartbeatState === 'ONLINE'
                            ? 'bg-[#04BF55]/20 text-[#12DB69]'
                            : d.heartbeatState === 'STALE'
                              ? 'bg-[#FACC15]/20 text-[#FDE047]'
                              : 'bg-[#FF5252]/20 text-[#FF8A8A]'
                        }`}
                      >
                        <Activity className="w-3 h-3" />
                        {d.heartbeatState}
                      </span>
                    </td>
                    <td className="py-2.5 px-3 text-[#8EB89C]">
                      {d.lastHeartbeat ? new Date(d.lastHeartbeat).toLocaleString() : 'Never'}
                    </td>
                    <td className="py-2.5 px-3 text-[#EBF5EE]">
                      CPU {d.cpuUsage ?? 0}% · RAM {d.ramUsage ?? 0}%
                    </td>
                    {isAdmin && (
                      <td className="py-2.5 px-3 text-right space-x-1.5" onClick={(e) => e.stopPropagation()}>
                        <button
                          type="button"
                          onClick={() => void handleRotateToken(d)}
                          className="px-2 py-1 rounded bg-[#0D2215] border border-[#04BF55]/35 text-[#12DB69] cursor-pointer"
                          title="Generate new enrollment token"
                        >
                          Rotate Token
                        </button>
                        <button
                          type="button"
                          onClick={() => void handleToggleAuthorization(d)}
                          className="px-2 py-1 rounded bg-[#0D2215] border border-[#FACC15]/35 text-[#FDE047] cursor-pointer"
                        >
                          {d.isAuthorized ? 'Revoke' : 'Authorize'}
                        </button>
                      </td>
                    )}
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Selected Device Security Events + Real-Time APT Alert & Acknowledgement Table */}
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-5">
        {/* Selected Device Events */}
        <div className="rounded-lg bg-[#09180F] border border-[#04BF55]/30 overflow-hidden">
          <div className="px-4 py-3 bg-[#0D2215] border-b border-[#04BF55]/20 flex items-center justify-between">
            <div className="text-sm font-semibold text-[#FFFFFF] flex items-center gap-2">
              <Terminal className="w-4 h-4 text-[#12DB69]" />
              Device Security Events {selectedDevice ? `— ${selectedDevice.hostname}` : ''}
            </div>
            <span className="text-xs font-mono text-[#8EB89C]">{deviceEvents.length} event(s)</span>
          </div>
          <div className="max-h-96 overflow-y-auto divide-y divide-[#04BF55]/15 text-xs font-mono">
            {deviceEvents.length === 0 ? (
              <div className="p-6 text-center text-[#8EB89C]">
                No security events recorded for this device yet. Start the enrolled agent to stream real failed logins, processes, malware alerts, and network events.
              </div>
            ) : (
              deviceEvents.map((ev) => (
                <div key={ev.id} className="p-3 space-y-1">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[#FFFFFF] font-semibold">{ev.title}</span>
                    <span
                      className={`px-2 py-0.5 rounded font-bold uppercase ${
                        ev.severity === 'critical' || ev.severity === 'high'
                          ? 'bg-[#FF5252]/20 text-[#FF8A8A]'
                          : ev.severity === 'medium'
                            ? 'bg-[#FACC15]/20 text-[#FDE047]'
                            : 'bg-[#04BF55]/20 text-[#12DB69]'
                      }`}
                    >
                      {ev.severity}
                    </span>
                  </div>
                  <div className="text-[#8EB89C]">{ev.description}</div>
                  <div className="text-[11px] text-[#38BDF8]">
                    {ev.eventType} · {ev.sourceIp || 'local'} · {new Date(ev.detectedAt).toLocaleString()}
                  </div>
                </div>
              ))
            )}
          </div>
        </div>

        {/* Real-Time Threat Alerts & Acknowledgement History */}
        <div className="rounded-lg bg-[#09180F] border border-[#04BF55]/30 overflow-hidden">
          <div className="px-4 py-3 bg-[#0D2215] border-b border-[#04BF55]/20 flex items-center justify-between">
            <div className="text-sm font-semibold text-[#FFFFFF] flex items-center gap-2">
              <BellRing className="w-4 h-4 text-[#FF8A8A]" />
              Real-Time Threat Alerts &amp; Acknowledgement History
            </div>
            <span className="text-xs font-mono text-[#8EB89C]">{alerts.length} alert(s)</span>
          </div>
          <div className="max-h-96 overflow-y-auto divide-y divide-[#04BF55]/15 text-xs font-mono">
            {alerts.length === 0 ? (
              <div className="p-6 text-center text-[#8EB89C]">No threat alerts recorded yet.</div>
            ) : (
              alerts.map((a) => (
                <div key={a.id} className="p-3 space-y-1.5">
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2 min-w-0">
                      {a.severity === 'critical' ? (
                        <ShieldAlert className="w-4 h-4 text-[#FF8A8A] shrink-0" />
                      ) : (
                        <AlertTriangle className="w-4 h-4 text-[#FDE047] shrink-0" />
                      )}
                      <span className="text-[#FFFFFF] font-semibold truncate">{a.title}</span>
                    </div>
                    <span
                      className={`px-2 py-0.5 rounded font-bold uppercase shrink-0 ${
                        a.severity === 'critical'
                          ? 'bg-[#FF5252]/25 text-[#FF8A8A]'
                          : a.severity === 'high'
                            ? 'bg-[#FB923C]/20 text-[#FDBA74]'
                            : a.severity === 'medium'
                              ? 'bg-[#FACC15]/20 text-[#FDE047]'
                              : 'bg-[#04BF55]/20 text-[#12DB69]'
                      }`}
                    >
                      {a.severity}
                    </span>
                  </div>
                  <div className="text-[11px] text-[#EBF5EE]">
                    Device: <span className="text-[#12DB69]">{a.hostname}</span> · IP:{' '}
                    <span className="text-[#38BDF8]">{a.sourceIp || a.destIp || 'N/A'}</span> · Type:{' '}
                    <span className="text-[#FFFFFF]">{a.eventType}</span>
                  </div>
                  <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-[#8EB89C]">
                    <span>{new Date(a.detectedAt).toLocaleString()}</span>
                    {a.acknowledgedBy ? (
                      <span className="inline-flex items-center gap-1 text-[#12DB69]">
                        <CheckCircle2 className="w-3.5 h-3.5" />
                        Ack by {a.acknowledgedBy} ({a.acknowledgedAt ? new Date(a.acknowledgedAt).toLocaleTimeString() : ''})
                      </span>
                    ) : (
                      canOperate && (
                        <button
                          type="button"
                          onClick={() => void handleAcknowledgeAlert(a.id)}
                          className="px-2.5 py-1 rounded bg-[#04A84B]/25 border border-[#04BF55]/50 text-[#12DB69] hover:bg-[#04A84B] hover:text-[#FFFFFF] cursor-pointer"
                        >
                          Acknowledge Alert
                        </button>
                      )
                    )}
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
