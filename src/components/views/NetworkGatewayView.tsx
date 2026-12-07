import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Copy,
  Laptop,
  Network,
  Plus,
  Radar,
  RefreshCw,
  Router,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
  Terminal,
  Wifi,
  XCircle,
} from 'lucide-react';
import { safeFetchJson } from '../../lib/apiClient.ts';
import { API_BASE_URL, getBackendOrigin, getJwtToken } from '../../lib/http.ts';
import type { UserRole } from '../../types/soc.ts';

interface GatewayNodeItem {
  gatewayUid: string;
  gatewayName: string;
  gatewayMode: string;
  lanInterface?: string | null;
  wanInterface?: string | null;
  wanSourceType: string;
  localIp?: string | null;
  publicIp?: string | null;
  capturePermitted: boolean;
  zeekRunning: boolean;
  suricataRunning: boolean;
  packetCaptureRunning: boolean;
  trafficBytesObserved: number;
  status: string;
  lastHeartbeat?: string | null;
}

interface GatewayDeviceItem {
  deviceUid: string;
  gatewayUid?: string | null;
  deviceName: string;
  deviceType: string;
  ipAddress: string;
  macAddress?: string | null;
  vendor?: string | null;
  osName?: string | null;
  approvalStatus: 'PENDING_APPROVAL' | 'APPROVED' | 'REVOKED' | string;
  approvedBy?: string | null;
  approvedAt?: string | null;
  onlineStatus: string;
  uploadBytesTotal: number;
  downloadBytesTotal: number;
  firstSeenAt?: string | null;
  lastSeenAt?: string | null;
}

interface GatewayFlowItem {
  flowUid: string;
  gatewayUid: string;
  deviceUid: string;
  sourceIp: string;
  sourceMac?: string | null;
  sourcePort: number;
  sourceDeviceName: string;
  sourceLocation: string;
  destinationIp: string;
  destinationPort: number;
  destinationDomain?: string | null;
  destinationLocation: string;
  protocol: string;
  networkInterface?: string | null;
  sensorSource: string;
  connectionStatus: string;
  connectionState?: string | null;
  uploadBytes: number;
  downloadBytes: number;
  durationSeconds: number;
  securityStatus: string;
  severity: string;
  alertReason?: string | null;
  startedAt?: string | null;
  endedAt?: string | null;
}

interface GatewayOverviewResponse {
  monitoringState: 'ACTIVE' | 'NOT CONFIGURED' | 'SENSOR OFFLINE' | 'PARTIAL VISIBILITY' | string;
  statusReason: string;
  directHotspotLimitationDetected: boolean;
  hostNetworkContext?: {
    networkName?: string;
    connectionType?: string;
    interfaceName?: string;
    localIp?: string;
    gatewayIp?: string | null;
    publicIp?: string | null;
  };
  checks: {
    gatewayDeployed: boolean;
    trafficPassing: boolean;
    capturePermitted: boolean;
    zeekAndSuricataRunning: boolean;
    authorizedDevicesConnected: boolean;
    realTrafficReceived: boolean;
  };
  counts: {
    totalAuthorizedDevices: number;
    activeDevices: number;
    offlineDevices: number;
    pendingApprovalDevices: number;
    totalFlows: number;
  };
  gateways: GatewayNodeItem[];
  devices: GatewayDeviceItem[];
  recentFlows: GatewayFlowItem[];
}

function formatBytes(b: number): string {
  if (!b || b <= 0) return '0 B';
  if (b < 1024) return `${b} B`;
  if (b < 1024 * 1024) return `${(b / 1024).toFixed(1)} KB`;
  if (b < 1024 * 1024 * 1024) return `${(b / (1024 * 1024)).toFixed(2)} MB`;
  return `${(b / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

export function NetworkGatewayView({ userRole }: { userRole: UserRole }) {
  const [overview, setOverview] = useState<GatewayOverviewResponse | null>(null);
  const [selectedDeviceUid, setSelectedDeviceUid] = useState<string>('all');
  const [protocolFilter, setProtocolFilter] = useState<string>('all');
  const [severityFilter, setSeverityFilter] = useState<string>('all');
  const [deviceFlows, setDeviceFlows] = useState<GatewayFlowItem[]>([]);
  const [diagnostics, setDiagnostics] = useState<{
    zeek?: { status?: string; message?: string };
    suricata?: { status?: string; message?: string };
    tshark?: { installed?: boolean; version?: string | null };
  } | null>(null);

  // Register Gateway form
  const [gwName, setGwName] = useState('');
  const [gwMode, setGwMode] = useState<'linux_gateway' | 'ap_bridge' | 'span_tap' | 'hotspot_upstream'>('linux_gateway');
  const [lanIface, setLanIface] = useState('br0');
  const [wanIface, setWanIface] = useState('usb0');
  const [wanType, setWanType] = useState<'ethernet' | 'wifi' | 'android_usb' | 'iphone_usb' | 'hotspot'>('android_usb');
  const [issuedGw, setIssuedGw] = useState<{ gatewayUid: string; token: string } | null>(null);

  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const isAdmin = userRole === 'Super Administrator' || userRole === 'Security Administrator';
  const canDiscover = userRole !== 'Read-Only Viewer';

  const loadOverview = useCallback(async () => {
    try {
      const [res, diag] = await Promise.all([
        safeFetchJson<GatewayOverviewResponse>('/api/gateway/overview'),
        safeFetchJson<NonNullable<typeof diagnostics>>('/api/gateway/diagnostics').catch(() => null),
      ]);
      setOverview(res);
      if (diag) setDiagnostics(diag);
      if (selectedDeviceUid === 'all' && protocolFilter === 'all' && severityFilter === 'all') {
        setDeviceFlows(res.recentFlows || []);
      }
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to fetch Network Gateway status.');
    }
  }, [selectedDeviceUid, protocolFilter, severityFilter]);

  useEffect(() => {
    void loadOverview();
    const id = window.setInterval(() => void loadOverview(), 5000);
    return () => window.clearInterval(id);
  }, [loadOverview]);

  useEffect(() => {
    if (selectedDeviceUid === 'all' && protocolFilter === 'all' && severityFilter === 'all') {
      setDeviceFlows(overview?.recentFlows || []);
      return;
    }
    let cancelled = false;
    const qs = new URLSearchParams({ limit: '150' });
    if (selectedDeviceUid !== 'all') qs.set('device_uid', selectedDeviceUid);
    if (protocolFilter !== 'all') qs.set('protocol', protocolFilter);
    if (severityFilter !== 'all') qs.set('severity', severityFilter);
    void safeFetchJson<{ flows: GatewayFlowItem[] }>(`/api/gateway/traffic/history?${qs.toString()}`)
      .then((res) => {
        if (!cancelled) setDeviceFlows(res.flows || []);
      })
      .catch(() => {
        if (!cancelled) setDeviceFlows([]);
      });
    return () => {
      cancelled = true;
    };
  }, [selectedDeviceUid, protocolFilter, severityFilter, overview?.recentFlows]);

  const handleDeleteGateway = async (gatewayUid: string) => {
    setError(null);
    try {
      await safeFetchJson(`/api/gateway/${encodeURIComponent(gatewayUid)}`, { method: 'DELETE' });
      setNotice(`Gateway ${gatewayUid} removed.`);
      await loadOverview();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to remove gateway.');
    }
  };

  const handleExportFlowsCsv = async () => {
    const qs = new URLSearchParams();
    if (selectedDeviceUid !== 'all') qs.set('device_uid', selectedDeviceUid);
    if (protocolFilter !== 'all') qs.set('protocol', protocolFilter);
    if (severityFilter !== 'all') qs.set('severity', severityFilter);
    const token = getJwtToken();
    const resp = await fetch(`${API_BASE_URL}/api/gateway/traffic/export?${qs.toString()}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!resp.ok) return;
    const blob = await resp.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'apt_sentinel_gateway_traffic.csv';
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleRegisterGateway = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!gwName.trim()) return;
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await safeFetchJson<{ gateway: GatewayNodeItem; gatewayToken: string }>('/api/gateway/register', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          gateway_name: gwName.trim(),
          gateway_mode: gwMode,
          lan_interface: lanIface.trim() || 'br0',
          wan_interface: wanIface.trim() || 'usb0',
          wan_source_type: wanType,
        }),
      });
      setIssuedGw({ gatewayUid: res.gateway.gatewayUid, token: res.gatewayToken });
      setGwName('');
      setNotice(`Monitoring gateway ${res.gateway.gatewayName} registered. Deploy the Linux gateway sensor script below.`);
      await loadOverview();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Gateway registration failed.');
    } finally {
      setBusy(false);
    }
  };

  const handleDiscoverDevices = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await safeFetchJson<{ devices: GatewayDeviceItem[] }>('/api/gateway/devices/discover', { method: 'POST' });
      setNotice(`Discovered ${res.devices.length} network device(s). New devices require Administrator approval before traffic is monitored.`);
      await loadOverview();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Device discovery failed.');
    } finally {
      setBusy(false);
    }
  };

  const handleDeviceDecision = async (deviceUid: string, decision: 'APPROVED' | 'REVOKED') => {
    setError(null);
    try {
      await safeFetchJson(`/api/gateway/devices/${encodeURIComponent(deviceUid)}/approve`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ decision }),
      });
      setNotice(`Device ${deviceUid} monitoring set to ${decision}.`);
      await loadOverview();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Approval update failed.');
    }
  };

  const state = overview?.monitoringState || 'NOT CONFIGURED';
  const stateClass =
    state === 'ACTIVE'
      ? 'bg-[#04BF55]/20 border-[#12DB69] text-[#12DB69]'
      : state === 'PARTIAL VISIBILITY'
        ? 'bg-[#FACC15]/15 border-[#FACC15]/50 text-[#FDE047]'
        : 'bg-[#FF5252]/15 border-[#FF5252]/50 text-[#FF8A8A]';

  const origin = getBackendOrigin();

  return (
    <div className="space-y-6">
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold text-[#FFFFFF] flex items-center gap-2">
            <Router className="w-5 h-5 text-[#12DB69]" />
            Network-Wide Monitoring Gateway
          </h1>
          <p className="text-xs text-[#8EB89C] mt-0.5">
            Monitor explicitly administrator-approved phones, tablets, Windows, and Linux devices through a dedicated Linux gateway, AP bridge, or TAP sensor — including mobile hotspot WAN upstream.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2 font-mono text-xs">
          <span className={`px-3 py-1.5 rounded border font-bold ${stateClass}`}>STATUS: {state}</span>
          <button
            type="button"
            onClick={() => void handleDiscoverDevices()}
            disabled={busy || !canDiscover}
            className="cyber-btn-tactile inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-[#04A84B] hover:bg-[#05C257] disabled:opacity-50 text-[#FFFFFF] font-semibold cursor-pointer"
          >
            <Radar className="w-3.5 h-3.5" />
            Discover LAN Devices
          </button>
          <button
            type="button"
            onClick={() => void loadOverview()}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-[#09180F] border border-[#04BF55]/40 text-[#12DB69] cursor-pointer"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            Refresh
          </button>
        </div>
      </div>

      {error && (
        <div className="p-3 rounded bg-[#FF5252]/15 border border-[#FF5252]/40 text-xs font-mono text-[#FF8A8A]">
          {error}
        </div>
      )}
      {notice && (
        <div className="p-3 rounded bg-[#04BF55]/15 border border-[#04BF55]/40 text-xs font-mono text-[#12DB69]">
          {notice}
        </div>
      )}

      {/* Module 8: Real-World Validation Panel */}
      {overview && (
        <div className="p-4 rounded-lg bg-[#09180F] border border-[#04BF55]/35 space-y-3 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="font-bold text-[#FFFFFF] text-sm">Real-World Gateway &amp; Sensor Validation</div>
            <div className="font-mono text-[#8EB89C]">{overview.statusReason}</div>
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-2 font-mono text-[11px]">
            {[
              ['Gateway Deployed', overview.checks.gatewayDeployed],
              ['Traffic Passing', overview.checks.trafficPassing],
              ['Capture Permitted', overview.checks.capturePermitted],
              ['Zeek & Suricata', overview.checks.zeekAndSuricataRunning],
              ['Approved Devices', overview.checks.authorizedDevicesConnected],
              ['Real Traffic Logged', overview.checks.realTrafficReceived],
            ].map(([label, ok]) => (
              <div
                key={String(label)}
                className={`p-2.5 rounded border flex items-center gap-1.5 ${
                  ok ? 'bg-[#04BF55]/15 border-[#04BF55]/40 text-[#12DB69]' : 'bg-[#06110A] border-[#FF5252]/35 text-[#FF8A8A]'
                }`}
              >
                {ok ? <CheckCircle2 className="w-3.5 h-3.5 shrink-0" /> : <XCircle className="w-3.5 h-3.5 shrink-0" />}
                <span>{label}</span>
              </div>
            ))}
          </div>

          {overview.hostNetworkContext && (
            <div className="p-3 rounded bg-[#06110A] border border-[#04BF55]/25 font-mono text-[11px] flex flex-wrap items-center justify-between gap-2 text-[#8EB89C]">
              <span>
                Active Host Interface:{' '}
                <strong className="text-[#FFFFFF]">
                  {overview.hostNetworkContext.networkName || 'Unknown'} ({overview.hostNetworkContext.connectionType || 'LAN'})
                </strong>{' '}
                · Iface: <span className="text-[#12DB69]">{overview.hostNetworkContext.interfaceName || 'N/A'}</span> · Local IP:{' '}
                <span className="text-[#38BDF8]">{overview.hostNetworkContext.localIp || 'N/A'}</span> · Gateway:{' '}
                <span className="text-[#FFFFFF]">{overview.hostNetworkContext.gatewayIp || 'N/A'}</span>
                {overview.hostNetworkContext.publicIp ? ` · Public: ${overview.hostNetworkContext.publicIp}` : ''}
              </span>
              {diagnostics && (
                <span>
                  Zeek: <strong className="text-[#12DB69]">{(diagnostics.zeek?.status || 'unknown').toUpperCase()}</strong> · Suricata:{' '}
                  <strong className="text-[#12DB69]">{(diagnostics.suricata?.status || 'unknown').toUpperCase()}</strong> · TShark:{' '}
                  <strong className="text-[#FFFFFF]">{diagnostics.tshark?.installed ? 'INSTALLED' : 'MISSING'}</strong>
                </span>
              )}
            </div>
          )}

          {overview.gateways.length > 0 && (
            <div className="flex flex-wrap gap-2 font-mono text-[11px]">
              {overview.gateways.map((gw) => (
                <div
                  key={gw.gatewayUid}
                  className="px-3 py-1.5 rounded bg-[#06110A] border border-[#04BF55]/30 flex items-center gap-2 text-[#EBF5EE]"
                >
                  <span className={gw.status === 'ONLINE' ? 'text-[#12DB69] font-bold' : 'text-[#FF8A8A] font-bold'}>
                    ● {gw.gatewayName} ({gw.status})
                  </span>
                  <span className="text-[#8EB89C]">
                    {gw.gatewayMode} · {gw.lanInterface}/{gw.wanInterface} ({gw.wanSourceType})
                  </span>
                  {isAdmin && (
                    <button
                      type="button"
                      onClick={() => void handleDeleteGateway(gw.gatewayUid)}
                      className="text-[#FF8A8A] hover:underline ml-1 cursor-pointer"
                    >
                      Remove
                    </button>
                  )}
                </div>
              ))}
            </div>
          )}

          {overview.directHotspotLimitationDetected && (
            <div className="p-3 rounded bg-[#FACC15]/15 border border-[#FACC15]/45 font-mono text-[#FDE047] flex items-start gap-2">
              <Wifi className="w-4 h-4 shrink-0 mt-0.5" />
              <div>
                <strong>Mobile Hotspot Limitation Detected:</strong> Your computer is connected directly to a mobile hotspot without an active Linux monitoring gateway. Direct hotspot clients are isolated from each other and cannot expose other phones&apos; traffic. To monitor all authorized devices over hotspot internet, route client devices through a Linux monitoring gateway (Wi-Fi AP / LAN bridge) using Android/iPhone USB tethering or Wi-Fi WAN as upstream.
              </div>
            </div>
          )}
        </div>
      )}

      {/* KPI Summary */}
      {overview && (
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-4 text-xs font-mono">
          <div className="p-4 rounded-lg bg-[#09180F] border border-[#04BF55]/25">
            <div className="text-[#8EB89C]">Total Authorized Devices</div>
            <div className="text-2xl font-bold text-[#FFFFFF] mt-1">{overview.counts.totalAuthorizedDevices}</div>
          </div>
          <div className="p-4 rounded-lg bg-[#09180F] border border-[#04BF55]/25">
            <div className="text-[#8EB89C]">Active Devices</div>
            <div className="text-2xl font-bold text-[#12DB69] mt-1">{overview.counts.activeDevices}</div>
          </div>
          <div className="p-4 rounded-lg bg-[#09180F] border border-[#FF5252]/30">
            <div className="text-[#8EB89C]">Offline Devices</div>
            <div className="text-2xl font-bold text-[#FF8A8A] mt-1">{overview.counts.offlineDevices}</div>
          </div>
          <div className="p-4 rounded-lg bg-[#09180F] border border-[#FACC15]/30">
            <div className="text-[#8EB89C]">Pending Admin Approval</div>
            <div className="text-2xl font-bold text-[#FDE047] mt-1">{overview.counts.pendingApprovalDevices}</div>
          </div>
        </div>
      )}

      {/* Register Gateway + Architecture Diagram */}
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-5">
        <form onSubmit={handleRegisterGateway} className="p-4 rounded-lg bg-[#09180F] border border-[#04BF55]/35 space-y-3 text-xs">
          <div className="flex items-center justify-between border-b border-[#04BF55]/20 pb-2">
            <h2 className="text-sm font-bold text-[#FFFFFF] flex items-center gap-2">
              <Plus className="w-4 h-4 text-[#12DB69]" />
              Register Linux Monitoring Gateway
            </h2>
            <span className="font-mono text-[#8EB89C]">Zeek · Suricata · Packet Capture</span>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
            <input
              type="text"
              value={gwName}
              onChange={(e) => setGwName(e.target.value)}
              placeholder="Gateway Name (e.g. Home-Linux-Gateway)"
              required
              disabled={!isAdmin}
              className="px-3 py-2 rounded bg-[#06110A] border border-[#04BF55]/30 text-[#FFFFFF] font-mono"
            />
            <select
              value={gwMode}
              onChange={(e) => setGwMode(e.target.value as 'linux_gateway' | 'ap_bridge' | 'span_tap' | 'hotspot_upstream')}
              disabled={!isAdmin}
              className="px-3 py-2 rounded bg-[#06110A] border border-[#04BF55]/30 text-[#FFFFFF] font-mono"
            >
              <option value="linux_gateway">Dedicated Linux Gateway (NAT/Router)</option>
              <option value="ap_bridge">Wi-Fi Access Point / Transparent Bridge</option>
              <option value="hotspot_upstream">Mobile Hotspot Upstream Gateway</option>
              <option value="span_tap">Managed Switch Mirror / Network TAP</option>
            </select>
            <input
              type="text"
              value={lanIface}
              onChange={(e) => setLanIface(e.target.value)}
              placeholder="LAN Interface (e.g. br0 / eth0)"
              disabled={!isAdmin}
              className="px-3 py-2 rounded bg-[#06110A] border border-[#04BF55]/30 text-[#FFFFFF] font-mono"
            />
            <select
              value={wanType}
              onChange={(e) => setWanType(e.target.value as 'ethernet' | 'wifi' | 'android_usb' | 'iphone_usb' | 'hotspot')}
              disabled={!isAdmin}
              className="px-3 py-2 rounded bg-[#06110A] border border-[#04BF55]/30 text-[#FFFFFF] font-mono"
            >
              <option value="android_usb">WAN: Android USB Tethering (usb0)</option>
              <option value="iphone_usb">WAN: iPhone USB Tethering (ipheth)</option>
              <option value="hotspot">WAN: Mobile Hotspot Wi-Fi</option>
              <option value="wifi">WAN: Router Wi-Fi</option>
              <option value="ethernet">WAN: Fiber / Ethernet</option>
            </select>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <input
              type="text"
              value={wanIface}
              onChange={(e) => setWanIface(e.target.value)}
              placeholder="WAN Interface (e.g. usb0 / wlan1)"
              disabled={!isAdmin}
              className="flex-1 min-w-40 px-3 py-2 rounded bg-[#06110A] border border-[#04BF55]/30 text-[#FFFFFF] font-mono"
            />
            <button
              type="submit"
              disabled={!isAdmin || busy}
              className="cyber-btn-tactile px-4 py-2 rounded bg-[#04A84B] hover:bg-[#05C257] disabled:opacity-50 text-[#FFFFFF] font-semibold cursor-pointer"
            >
              Register Gateway
            </button>
          </div>

          {issuedGw && (
            <div className="p-3 rounded bg-[#06110A] border border-[#12DB69]/50 space-y-2 font-mono text-[11px]">
              <div className="text-[#12DB69] font-bold">One-Time Gateway Sensor Command ({issuedGw.gatewayUid}):</div>
              <div className="p-2 rounded bg-[#0D2215] text-[#FFFFFF] break-all">
                sudo bash deployment/linux_monitoring_gateway_setup.sh &amp;&amp; python3 backend/agent/gateway_sensor_agent.py --server {origin} --gateway-uid {issuedGw.gatewayUid} --token {issuedGw.token} --lan-iface {lanIface} --wan-iface {wanIface} --wan-type {wanType}
              </div>
              <button
                type="button"
                onClick={() =>
                  void navigator.clipboard.writeText(
                    `python3 backend/agent/gateway_sensor_agent.py --server ${origin} --gateway-uid ${issuedGw.gatewayUid} --token ${issuedGw.token} --lan-iface ${lanIface} --wan-iface ${wanIface} --wan-type ${wanType}`,
                  )
                }
                className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-[#04A84B]/20 border border-[#04BF55]/40 text-[#12DB69] cursor-pointer"
              >
                <Copy className="w-3 h-3" /> Copy Sensor Command
              </button>
            </div>
          )}
        </form>

        {/* Architecture & Mobile Hotspot Routing Topology */}
        <div className="p-4 rounded-lg bg-[#09180F] border border-[#04BF55]/35 space-y-2.5 text-xs">
          <div className="text-sm font-bold text-[#FFFFFF] flex items-center gap-2 border-b border-[#04BF55]/20 pb-2">
            <Network className="w-4 h-4 text-[#38BDF8]" />
            Network-Wide Gateway &amp; Mobile Hotspot Architecture
          </div>
          <pre className="p-3 rounded bg-[#06110A] border border-[#04BF55]/20 font-mono text-[11px] text-[#12DB69] overflow-x-auto leading-relaxed">
{`[Android / iPhone / Windows / Linux / Tablets]
        │  (Wi-Fi AP / LAN Switch / Bridge)
        ▼
┌───────────────────────────────────────────────┐
│  DEDICATED LINUX MONITORING GATEWAY           │
│  • LAN Bridge: br0 / eth0  • Zeek + Suricata  │
│  • Packet Capture + Admin Approval Filter     │
└───────┬──────────────────────────┬────────────┘
        │ HTTPS / WS Telemetry     │ WAN Upstream (NAT)
        ▼                          ▼
[APT Sentinel FastAPI + DB]   [Mobile Hotspot USB/Wi-Fi OR Router]`}
          </pre>
          <p className="text-[11px] text-[#8EB89C]">
            Clients connect to your Access Point/Switch behind the Linux Monitoring Gateway; the gateway forwards internet traffic through Ethernet, Router Wi-Fi, or USB-tethered Android/iPhone hotspot without bypassing phone security or carrier rules.
          </p>
        </div>
      </div>

      {/* Module 1: Discovered & Authorized Devices Table */}
      <div className="rounded-lg bg-[#09180F] border border-[#04BF55]/30 overflow-hidden">
        <div className="px-4 py-3 bg-[#0D2215] border-b border-[#04BF55]/20 flex flex-wrap items-center justify-between gap-2">
          <div className="text-sm font-bold text-[#FFFFFF] flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-[#12DB69]" />
            Authorized Device Registry (Admin Approval Required Before Monitoring)
          </div>
          <div className="text-xs font-mono text-[#8EB89C]">Unapproved devices have zero traffic recorded</div>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse font-mono text-[11px]">
            <thead>
              <tr className="border-b border-[#04BF55]/25 bg-[#06110A] text-[#12DB69]">
                <th className="py-2 px-3">Device / Type</th>
                <th className="py-2 px-3">IP &amp; MAC Address</th>
                <th className="py-2 px-3">OS / Vendor</th>
                <th className="py-2 px-3">Status</th>
                <th className="py-2 px-3">Approval</th>
                <th className="py-2 px-3">Upload / Download</th>
                <th className="py-2 px-3">First / Last Seen</th>
                <th className="py-2 px-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#04BF55]/15">
              {(overview?.devices || []).length === 0 ? (
                <tr>
                  <td colSpan={8} className="py-6 text-center text-[#8EB89C]">
                    No network devices discovered yet. Click &ldquo;Discover LAN Devices&rdquo; or connect your Linux monitoring gateway.
                  </td>
                </tr>
              ) : (
                (overview?.devices || []).map((d) => (
                  <tr key={d.deviceUid} className="hover:bg-[#0D2215]/50">
                    <td className="py-2 px-3">
                      <div className="text-[#FFFFFF] font-semibold flex items-center gap-1.5">
                        {d.deviceType === 'Android' || d.deviceType === 'iPhone' ? (
                          <Smartphone className="w-3.5 h-3.5 text-[#38BDF8]" />
                        ) : (
                          <Laptop className="w-3.5 h-3.5 text-[#12DB69]" />
                        )}
                        {d.deviceName}
                      </div>
                      <div className="text-[10px] text-[#8EB89C]">{d.deviceType}</div>
                    </td>
                    <td className="py-2 px-3">
                      <div className="text-[#38BDF8]">{d.ipAddress}</div>
                      <div className="text-[10px] text-[#8EB89C]">{d.macAddress || 'MAC unavailable'}</div>
                    </td>
                    <td className="py-2 px-3 text-[#EBF5EE]">{d.osName || d.vendor || 'Unknown'}</td>
                    <td className="py-2 px-3">
                      <span className={d.onlineStatus === 'ONLINE' ? 'text-[#12DB69] font-bold' : 'text-[#FF8A8A]'}>
                        {d.onlineStatus}
                      </span>
                    </td>
                    <td className="py-2 px-3">
                      <span
                        className={`px-2 py-0.5 rounded font-bold ${
                          d.approvalStatus === 'APPROVED'
                            ? 'bg-[#04BF55]/20 text-[#12DB69]'
                            : d.approvalStatus === 'REVOKED'
                              ? 'bg-[#FF5252]/20 text-[#FF8A8A]'
                              : 'bg-[#FACC15]/20 text-[#FDE047]'
                        }`}
                      >
                        {d.approvalStatus}
                      </span>
                    </td>
                    <td className="py-2 px-3 text-[#EBF5EE]">
                      ↑ {formatBytes(d.uploadBytesTotal)} / ↓ {formatBytes(d.downloadBytesTotal)}
                    </td>
                    <td className="py-2 px-3 text-[#8EB89C]">
                      <div>1st: {d.firstSeenAt ? new Date(d.firstSeenAt).toLocaleString() : '—'}</div>
                      <div>Last: {d.lastSeenAt ? new Date(d.lastSeenAt).toLocaleString() : '—'}</div>
                    </td>
                    <td className="py-2 px-3 text-right space-x-1.5">
                      <button
                        type="button"
                        onClick={() => setSelectedDeviceUid(d.deviceUid)}
                        className="px-2 py-1 rounded bg-[#0D2215] border border-[#38BDF8]/40 text-[#38BDF8] cursor-pointer"
                      >
                        Traffic
                      </button>
                      {isAdmin && d.approvalStatus !== 'APPROVED' && (
                        <button
                          type="button"
                          onClick={() => void handleDeviceDecision(d.deviceUid, 'APPROVED')}
                          className="px-2 py-1 rounded bg-[#04A84B] text-[#FFFFFF] cursor-pointer"
                        >
                          Approve
                        </button>
                      )}
                      {isAdmin && d.approvalStatus === 'APPROVED' && (
                        <button
                          type="button"
                          onClick={() => void handleDeviceDecision(d.deviceUid, 'REVOKED')}
                          className="px-2 py-1 rounded bg-[#0D2215] border border-[#FF5252]/40 text-[#FF8A8A] cursor-pointer"
                        >
                          Revoke
                        </button>
                      )}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Module 5: Device-Wise Traffic Dashboard */}
      <div className="rounded-lg bg-[#09180F] border border-[#04BF55]/30 overflow-hidden">
        <div className="px-4 py-3 bg-[#0D2215] border-b border-[#04BF55]/20 flex flex-wrap items-center justify-between gap-2 text-xs">
          <div className="text-sm font-bold text-[#FFFFFF] flex items-center gap-2">
            <Activity className="w-4 h-4 text-[#12DB69]" />
            Device-Wise Traffic &amp; Connection Timeline
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <select
              value={selectedDeviceUid}
              onChange={(e) => setSelectedDeviceUid(e.target.value)}
              className="px-3 py-1.5 rounded bg-[#06110A] border border-[#04BF55]/35 text-[#FFFFFF] font-mono"
            >
              <option value="all">All Approved Devices</option>
              {(overview?.devices || [])
                .filter((d) => d.approvalStatus === 'APPROVED')
                .map((d) => (
                  <option key={d.deviceUid} value={d.deviceUid}>
                    {d.deviceName} ({d.ipAddress})
                  </option>
                ))}
            </select>
            <select
              value={protocolFilter}
              onChange={(e) => setProtocolFilter(e.target.value)}
              className="px-2.5 py-1.5 rounded bg-[#06110A] border border-[#04BF55]/35 text-[#FFFFFF] font-mono"
            >
              <option value="all">All Protocols</option>
              <option value="TCP">TCP</option>
              <option value="UDP">UDP</option>
              <option value="ICMP">ICMP</option>
              <option value="DNS">DNS</option>
            </select>
            <select
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
              className="px-2.5 py-1.5 rounded bg-[#06110A] border border-[#04BF55]/35 text-[#FFFFFF] font-mono"
            >
              <option value="all">All Severities</option>
              <option value="CRITICAL">CRITICAL</option>
              <option value="HIGH">HIGH</option>
              <option value="MEDIUM">MEDIUM</option>
              <option value="LOW">LOW</option>
            </select>
            <button
              type="button"
              onClick={() => void handleExportFlowsCsv()}
              className="px-3 py-1.5 rounded bg-[#0D2215] hover:bg-[#04A84B] text-[#12DB69] hover:text-[#FFFFFF] border border-[#04BF55]/35 font-mono font-semibold cursor-pointer"
            >
              Export CSV
            </button>
          </div>
        </div>
        <div className="overflow-x-auto max-h-96">
          <table className="w-full text-left border-collapse font-mono text-[11px]">
            <thead>
              <tr className="border-b border-[#04BF55]/25 bg-[#06110A] text-[#12DB69]">
                <th className="py-2 px-3">Device / Source</th>
                <th className="py-2 px-3">Destination / Domain</th>
                <th className="py-2 px-3">Locations (Src → Dst)</th>
                <th className="py-2 px-3">Proto / Sensor</th>
                <th className="py-2 px-3">Upload / Download</th>
                <th className="py-2 px-3">Duration / Timeline</th>
                <th className="py-2 px-3">Alert Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#04BF55]/15">
              {deviceFlows.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-6 text-center text-[#8EB89C]">
                    No device-wise gateway flows recorded yet. Approve a device and start the Linux gateway sensor.
                  </td>
                </tr>
              ) : (
                deviceFlows.map((f) => (
                  <tr key={f.flowUid} className="hover:bg-[#0D2215]/50">
                    <td className="py-2 px-3">
                      <div className="text-[#FFFFFF] font-semibold">{f.sourceDeviceName}</div>
                      <div className="text-[10px] text-[#8EB89C]">{f.sourceIp}:{f.sourcePort}</div>
                    </td>
                    <td className="py-2 px-3">
                      <div className="text-[#38BDF8]">{f.destinationIp}:{f.destinationPort}</div>
                      {f.destinationDomain && <div className="text-[10px] text-[#12DB69]">{f.destinationDomain}</div>}
                    </td>
                    <td className="py-2 px-3 text-[#8EB89C]">
                      {f.sourceLocation} → {f.destinationLocation}
                    </td>
                    <td className="py-2 px-3 text-[#EBF5EE]">
                      {f.protocol} · {f.sensorSource}
                    </td>
                    <td className="py-2 px-3 text-[#EBF5EE]">
                      ↑ {formatBytes(f.uploadBytes)} / ↓ {formatBytes(f.downloadBytes)}
                    </td>
                    <td className="py-2 px-3 text-[#8EB89C]">
                      <div>{f.durationSeconds}s ({f.connectionStatus})</div>
                      <div className="text-[10px]">{f.startedAt ? new Date(f.startedAt).toLocaleString() : '—'}</div>
                    </td>
                    <td className="py-2 px-3">
                      <span
                        className={`inline-flex items-center gap-1 px-2 py-0.5 rounded font-bold ${
                          f.severity === 'CRITICAL' || f.severity === 'HIGH'
                            ? 'bg-[#FF5252]/20 text-[#FF8A8A]'
                            : f.severity === 'MEDIUM'
                              ? 'bg-[#FACC15]/20 text-[#FDE047]'
                              : 'bg-[#04BF55]/20 text-[#12DB69]'
                        }`}
                        title={f.alertReason || 'Normal'}
                      >
                        {f.securityStatus !== 'NORMAL' && <ShieldAlert className="w-3 h-3" />}
                        {f.securityStatus} ({f.severity})
                      </span>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
