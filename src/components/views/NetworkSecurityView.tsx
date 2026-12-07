import { useCallback, useEffect, useRef, useState } from 'react';
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import {
  Activity,
  AlertTriangle,
  Download,
  Filter,
  Network,
  Pause,
  Play,
  RefreshCw,
  Square,
  Trash2,
  Upload,
  WifiOff,
} from 'lucide-react';
import { apiFetch, safeFetchJson } from '../../lib/apiClient.ts';
import { IpVulnAndConnectionsPanel } from './network/IpVulnAndConnectionsPanel.tsx';
import { UniversalNetworkMonitorTab } from './network/UniversalNetworkMonitorTab.tsx';
import { API_BASE_URL, getJwtToken } from '../../lib/http.ts';
import { GlobalThreatMap } from '../GlobalThreatMap.tsx';
import { fetchSuricataAlerts, fetchZeekConnections } from '../../services/api.ts';
import type { IntegrationStatus, SecurityEventRecord } from '../../types/soc.ts';
import {
  CaptureSettingsTab,
  IpIntelligenceTab,
  LocalDevicesTab,
  NetworkAlertsTab,
  NmapDiscoveryTab,
  PcapAnalyzerTab,
  ProtocolAnalysisTab,
  TrafficAnalyticsTab,
} from './network/NetworkSecondaryTabs.tsx';
import { WiresharkThreePanel } from './network/WiresharkThreePanel.tsx';
import type {
  CapturedPacketItem,
  CaptureStatusSnapshot,
  DiscoveredDeviceItem,
  NetworkAlertItem,
  NetworkInterfaceItem,
  NetworkStatisticsData,
  NmapScanRecord,
  NpcapCheckStatus,
  PacketDetailsTree,
  ToolCheckStatus,
} from './network/types.ts';

interface NetworkSecurityViewProps {
  events: SecurityEventRecord[];
  integrations: IntegrationStatus[];
  onGoToSettings: () => void;
}

type NetworkTabId =
  | 'overview'
  | 'universal-monitor'
  | 'live-capture'
  | 'ip-intel'
  | 'devices'
  | 'nmap'
  | 'protocols'
  | 'analytics'
  | 'pcap'
  | 'alerts'
  | 'settings'
  | 'ids-sensors';

const NETWORK_TABS: Array<{ id: NetworkTabId; label: string }> = [
  { id: 'overview', label: 'Network Overview' },
  { id: 'universal-monitor', label: 'Universal Live Monitor' },
  { id: 'live-capture', label: 'Live Packet Analyzer' },
  { id: 'ip-intel', label: 'IP Intelligence' },
  { id: 'devices', label: 'Local Network Devices' },
  { id: 'nmap', label: 'Nmap Discovery' },
  { id: 'protocols', label: 'Protocol Analysis' },
  { id: 'analytics', label: 'Traffic Analytics' },
  { id: 'pcap', label: 'PCAP Analyzer' },
  { id: 'alerts', label: 'APT Network Alerts' },
  { id: 'settings', label: 'Capture Settings' },
  { id: 'ids-sensors', label: 'Suricata & Zeek IDS' },
];

export function NetworkSecurityView({ events, integrations, onGoToSettings }: NetworkSecurityViewProps) {
  const [activeTab, setActiveTab] = useState<NetworkTabId>('overview');
  const [backendDisconnected, setBackendDisconnected] = useState(false);

  // Wireshark / Npcap / Nmap & Live Capture State
  const [tsharkStatus, setTsharkStatus] = useState<ToolCheckStatus>({ installed: false, error: 'Checking...' });
  const [npcapStatus, setNpcapStatus] = useState<NpcapCheckStatus>({
    installed: false,
    required: true,
    driverPresent: false,
    serviceState: 'unknown',
    message: 'Checking...',
  });
  const [nmapStatus, setNmapStatus] = useState<ToolCheckStatus>({ installed: false, error: 'Checking...' });
  const [authorizedSubnets, setAuthorizedSubnets] = useState<string[]>([]);
  const [interfaces, setInterfaces] = useState<NetworkInterfaceItem[]>([]);
  const [selectedIfaceId, setSelectedIfaceId] = useState<string>('');
  const [captureConsent, setCaptureConsent] = useState(false);
  const [captureFilter, setCaptureFilter] = useState('');
  const [displayFilterInput, setDisplayFilterInput] = useState('');
  const [appliedDisplayFilter, setAppliedDisplayFilter] = useState('');
  const [filterError, setFilterError] = useState<string | null>(null);
  const [filteredCount, setFilteredCount] = useState<number | null>(null);
  const [packetSearch, setPacketSearch] = useState('');
  const [protocolQuickFilter, setProtocolQuickFilter] = useState('');

  const [captureStatus, setCaptureStatus] = useState<CaptureStatusSnapshot | null>(null);
  const [displayPaused, setDisplayPaused] = useState(false);
  const [packets, setPackets] = useState<CapturedPacketItem[]>([]);
  const [packetPage, setPacketPage] = useState(1);
  const [selectedFrame, setSelectedFrame] = useState<number | null>(null);
  const [packetDetails, setPacketDetails] = useState<PacketDetailsTree | null>(null);
  const [detailsLoading, setDetailsLoading] = useState(false);
  const [statistics, setStatistics] = useState<NetworkStatisticsData | null>(null);
  const [captureActionMsg, setCaptureActionMsg] = useState<string | null>(null);
  const [captureActionErr, setCaptureActionErr] = useState<string | null>(null);

  // Secondary Module States
  const [inspectIpTarget, setInspectIpTarget] = useState<string>('');
  const [devices, setDevices] = useState<DiscoveredDeviceItem[]>([]);
  const [deviceDisclaimer, setDeviceDisclaimer] = useState('');
  const [devicesBusy, setDevicesBusy] = useState(false);
  const [nmapScans, setNmapScans] = useState<NmapScanRecord[]>([]);
  const [networkAlerts, setNetworkAlerts] = useState<NetworkAlertItem[]>([]);
  const [cleanupMsg, setCleanupMsg] = useState<string | null>(null);
  const [wsConnected, setWsConnected] = useState(false);

  const wsRef = useRef<WebSocket | null>(null);

  // Legacy Suricata & Zeek states (100% preserved)
  const [suricataRows, setSuricataRows] = useState<
    Array<{ id: number; sourceIp?: string; destIp?: string; sourcePort?: number; destPort?: number; protocol?: string; signature: string; severity: string; observedAt: string }>
  >([]);
  const [zeekRows, setZeekRows] = useState<
    Array<{ id: number; logType: string; sourceIp?: string; destIp?: string; sourcePort?: number; destPort?: number; protocol?: string; service?: string; queryOrHost?: string; bytesIn: number; bytesOut: number; isSuspicious: boolean; suspicionReason?: string; observedAt: string }>
  >([]);
  const [showIngest, setShowIngest] = useState(false);
  const [sensorTool, setSensorTool] = useState<'suricata' | 'zeek'>('zeek');
  const [zeekLogType, setZeekLogType] = useState('dns.log');
  const [rawLogs, setRawLogs] = useState('');
  const [actionBusy, setActionBusy] = useState(false);
  const [sensorNotice, setSensorNotice] = useState<string | null>(null);

  const reloadNetworkSensors = useCallback(() => {
    void fetchSuricataAlerts().then(setSuricataRows).catch(() => undefined);
    void fetchZeekConnections().then(setZeekRows).catch(() => undefined);
  }, []);

  const refreshNetworkEngine = useCallback(async () => {
    try {
      const [statusRes, ifaceRes, statsRes, devRes, scanRes, alertRes] = await Promise.all([
        safeFetchJson<{
          tshark: ToolCheckStatus;
          npcap: NpcapCheckStatus;
          nmap: ToolCheckStatus;
          capture: CaptureStatusSnapshot;
          authorizedSubnets: string[];
        }>('/api/network/status'),
        safeFetchJson<{ interfaces: NetworkInterfaceItem[] }>('/api/network/interfaces'),
        safeFetchJson<{ statistics: NetworkStatisticsData }>('/api/network/statistics'),
        safeFetchJson<{ devices: DiscoveredDeviceItem[]; disclaimer: string }>('/api/network/devices'),
        safeFetchJson<{ scans: NmapScanRecord[] }>('/api/network/discovery/results'),
        safeFetchJson<{ alerts: NetworkAlertItem[] }>('/api/network/alerts'),
      ]);
      setBackendDisconnected(false);
      setTsharkStatus(statusRes.tshark);
      setNpcapStatus(statusRes.npcap);
      setNmapStatus(statusRes.nmap);
      setCaptureStatus(statusRes.capture);
      setAuthorizedSubnets(statusRes.authorizedSubnets || []);
      setInterfaces(ifaceRes.interfaces || []);
      if (!selectedIfaceId && ifaceRes.interfaces?.length) {
        const preferred = ifaceRes.interfaces.find((i) => i.captureAvailable) || ifaceRes.interfaces.find((i) => i.status === 'up') || ifaceRes.interfaces[0];
        if (preferred) setSelectedIfaceId(preferred.interfaceId);
      }
      setStatistics(statsRes.statistics);
      setDevices(devRes.devices || []);
      setDeviceDisclaimer(devRes.disclaimer || '');
      setNmapScans(scanRes.scans || []);
      setNetworkAlerts(alertRes.alerts || []);
    } catch {
      setBackendDisconnected(true);
    }
  }, [selectedIfaceId]);

  useEffect(() => {
    void refreshNetworkEngine();
    reloadNetworkSensors();
  }, [events.length, refreshNetworkEngine, reloadNetworkSensors]);

  // Dedicated Live Packet WebSocket (/ws/network/packets) with reconnect
  useEffect(() => {
    const token = getJwtToken();
    if (!token) return;
    let active = true;
    let reconnectTimer: number | null = null;

    const connectWs = () => {
      if (!active) return;
      const base = API_BASE_URL
        ? API_BASE_URL.replace(/^http/i, 'ws')
        : `${window.location.protocol === 'https:' ? 'wss:' : 'ws:'}//${window.location.host}`;
      const ws = new WebSocket(`${base}/ws/network/packets?token=${encodeURIComponent(token)}`);
      wsRef.current = ws;

      ws.onopen = () => {
        if (!active) return;
        setWsConnected(true);
        setBackendDisconnected(false);
      };
      ws.onclose = () => {
        if (!active) return;
        setWsConnected(false);
        reconnectTimer = window.setTimeout(connectWs, 4000);
      };
      ws.onerror = () => {
        setWsConnected(false);
      };
      ws.onmessage = (evt) => {
        try {
          const msg = JSON.parse(evt.data) as { type: string; payload: unknown };
          if (msg.type === 'capture:status') {
            setCaptureStatus(msg.payload as CaptureStatusSnapshot);
          } else if (msg.type === 'packets:batch') {
            const p = msg.payload as { packets: CapturedPacketItem[]; stats: CaptureStatusSnapshot };
            if (p.stats) setCaptureStatus(p.stats);
            if (Array.isArray(p.packets) && p.packets.length > 0) {
              setPackets((prev) => [...p.packets.slice().reverse(), ...prev].slice(0, 1500));
            }
          } else if (msg.type === 'network:alert') {
            const al = msg.payload as NetworkAlertItem;
            setNetworkAlerts((prev) => [al, ...prev].slice(0, 200));
          } else if (msg.type === 'capture:error') {
            const errObj = msg.payload as { error?: string };
            if (errObj?.error) setCaptureActionErr(errObj.error);
          }
        } catch {
          // ignore malformed frames
        }
      };
    };

    connectWs();
    return () => {
      active = false;
      if (reconnectTimer !== null) window.clearTimeout(reconnectTimer);
      if (wsRef.current) wsRef.current.close();
    };
  }, []);

  const handleStartCapture = async () => {
    setCaptureActionErr(null);
    setCaptureActionMsg(null);
    const chosen = interfaces.find((i) => i.interfaceId === selectedIfaceId);
    try {
      const res = await safeFetchJson<{ capture: CaptureStatusSnapshot }>('/api/network/capture/start', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          interface_id: selectedIfaceId,
          interface_name: chosen?.name || selectedIfaceId,
          capture_filter: captureFilter,
          display_filter: appliedDisplayFilter,
          consent_confirmed: captureConsent,
        }),
      });
      setCaptureStatus(res.capture);
      setPackets([]);
      setDisplayPaused(false);
      setCaptureActionMsg(`Live TShark capture started on ${chosen?.name || selectedIfaceId}.`);
    } catch (err) {
      setCaptureActionErr(err instanceof Error ? err.message : 'Unable to start packet capture.');
    }
  };

  const handleStopCapture = async () => {
    setCaptureActionErr(null);
    try {
      const res = await safeFetchJson<{ capture: CaptureStatusSnapshot }>('/api/network/capture/stop', { method: 'POST' });
      setCaptureStatus(res.capture);
      setCaptureActionMsg(`Capture stopped (${res.capture.totalPackets} packets recorded).`);
      void refreshNetworkEngine();
    } catch (err) {
      setCaptureActionErr(err instanceof Error ? err.message : 'Unable to stop capture.');
    }
  };

  const handleTogglePause = () => {
    const next = !displayPaused;
    setDisplayPaused(next);
    if (wsRef.current && wsRef.current.readyState === WebSocket.OPEN) {
      wsRef.current.send(JSON.stringify({ type: next ? 'pause' : 'resume' }));
    }
  };

  const handleClearPackets = async () => {
    await safeFetchJson('/api/network/capture/clear', { method: 'POST' }).catch(() => undefined);
    setPackets([]);
    setSelectedFrame(null);
    setPacketDetails(null);
    setFilteredCount(null);
  };

  const handleApplyDisplayFilter = async (e: React.FormEvent) => {
    e.preventDefault();
    setFilterError(null);
    try {
      const res = await safeFetchJson<{
        validation: { valid: boolean; filter: string; error?: string | null };
        filteredCount: number;
        packets: CapturedPacketItem[];
      }>('/api/network/filter', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ display_filter: displayFilterInput }),
      });
      setAppliedDisplayFilter(res.validation.filter);
      setFilteredCount(res.filteredCount);
      if (res.packets.length > 0 || res.validation.filter) {
        setPackets(res.packets);
      }
      setPacketPage(1);
    } catch (err) {
      setFilterError(err instanceof Error ? err.message : 'Invalid Wireshark display filter.');
    }
  };

  const handleClearDisplayFilter = () => {
    setDisplayFilterInput('');
    setAppliedDisplayFilter('');
    setFilterError(null);
    setFilteredCount(null);
    void safeFetchJson<{ packets: CapturedPacketItem[] }>('/api/network/capture/packets?page=1&page_size=100')
      .then((res) => setPackets(res.packets || []))
      .catch(() => undefined);
  };

  const handleSelectPacket = async (pkt: CapturedPacketItem) => {
    setSelectedFrame(pkt.frameNumber);
    setDetailsLoading(true);
    try {
      const res = await safeFetchJson<{ details: PacketDetailsTree }>(
        `/api/network/capture/packets/${pkt.frameNumber}?include_bytes=false`,
      );
      setPacketDetails(res.details);
    } catch {
      setPacketDetails({
        frameNumber: pkt.frameNumber,
        layers: [
          {
            name: `Frame ${pkt.frameNumber}`,
            fields: {
              Protocol: pkt.protocol,
              Source: pkt.srcIp || pkt.srcMac || 'N/A',
              Destination: pkt.dstIp || pkt.dstMac || 'N/A',
              Length: `${pkt.length} bytes`,
              Scope: pkt.trafficScope,
              Info: pkt.info,
            },
          },
        ],
        payloadIncluded: false,
      });
    } finally {
      setDetailsLoading(false);
    }
  };

  const handleInspectIpJump = (ip: string) => {
    setInspectIpTarget(ip);
    setActiveTab('ip-intel');
  };

  const handleRefreshArp = async () => {
    setDevicesBusy(true);
    try {
      const res = await safeFetchJson<{ devices: DiscoveredDeviceItem[]; disclaimer: string }>(
        '/api/network/devices/refresh-arp',
        { method: 'POST' },
      );
      setDevices(res.devices || []);
      setDeviceDisclaimer(res.disclaimer || '');
    } finally {
      setDevicesBusy(false);
    }
  };

  const handleUpdateAlertStatus = async (alertId: string, nextStatus: string) => {
    await safeFetchJson(`/api/network/alerts/${encodeURIComponent(alertId)}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ investigation_status: nextStatus }),
    });
    setNetworkAlerts((prev) =>
      prev.map((a) => (a.alertId === alertId ? { ...a, investigationStatus: nextStatus } : a)),
    );
  };

  const handleRetentionCleanup = async () => {
    const res = await safeFetchJson<{ deletedPackets: number; deletedTempPcaps: number }>(
      '/api/network/settings/cleanup',
      { method: 'POST' },
    );
    setCleanupMsg(`Cleanup complete: removed ${res.deletedPackets} expired packet(s) and ${res.deletedTempPcaps} temp PCAP(s).`);
  };

  // Legacy Suricata & Zeek actions
  const handleCollectHostSockets = async () => {
    setActionBusy(true);
    setSensorNotice(null);
    try {
      const res = await safeFetchJson<{ recordedFlows: number; alertsTriggered: number }>('/api/network/collect-local', {
        method: 'POST',
      });
      setSensorNotice(`Collected ${res.recordedFlows} live host socket flow(s); ${res.alertsTriggered} high-risk alert(s) triggered.`);
      reloadNetworkSensors();
    } catch (err) {
      setSensorNotice(err instanceof Error ? err.message : 'Host network collection failed.');
    } finally {
      setActionBusy(false);
    }
  };

  const handleIngestSensorLogs = async (e: React.FormEvent) => {
    e.preventDefault();
    const lines = rawLogs.split('\n').map((l) => l.trim()).filter(Boolean);
    if (lines.length === 0) return;
    setActionBusy(true);
    setSensorNotice(null);
    try {
      if (sensorTool === 'suricata') {
        const parsedEvents = lines.map((ln) => JSON.parse(ln));
        const res = await safeFetchJson<{ ingested: number; portScansDetected: number; detectionCount?: number }>('/api/suricata/ingest', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ events: parsedEvents }),
        });
        setSensorNotice(`Suricata: ingested ${res.ingested} EVE event(s), ${res.portScansDetected} port scan(s), ${res.detectionCount ?? 0} SOC detection(s) created.`);
      } else {
        const res = await safeFetchJson<{
          ingested: number;
          suspicious: number;
          detectionCount?: number;
          createdAlerts?: Array<{ id: string; action: string }>;
        }>('/api/zeek/ingest', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ rawLogLines: lines, logType: zeekLogType }),
        });
        const alertTitle = res.createdAlerts?.[0]?.action ? ` — ${res.createdAlerts[0].action}` : '';
        setSensorNotice(`Zeek: ingested ${res.ingested} record(s), ${res.suspicious} alert(s), ${res.detectionCount ?? 0} SOC detection(s) created${alertTitle}`);
      }
      setRawLogs('');
      reloadNetworkSensors();
    } catch (err) {
      setSensorNotice(err instanceof Error ? err.message : 'Failed to parse/ingest sensor logs.');
    } finally {
      setActionBusy(false);
    }
  };

  // Filtered view of packets for Panel A search / quick protocol filter + pagination
  const visiblePackets = packets.filter((p) => {
    if (protocolQuickFilter && p.protocol.toUpperCase() !== protocolQuickFilter.toUpperCase()) return false;
    if (packetSearch.trim()) {
      const q = packetSearch.trim().toLowerCase();
      return (
        String(p.srcIp || '').toLowerCase().includes(q) ||
        String(p.dstIp || '').toLowerCase().includes(q) ||
        String(p.protocol || '').toLowerCase().includes(q) ||
        String(p.info || '').toLowerCase().includes(q) ||
        String(p.dnsQuery || '').toLowerCase().includes(q)
      );
    }
    return true;
  });
  const pageSize = 50;
  const pagedPackets = visiblePackets.slice((packetPage - 1) * pageSize, packetPage * pageSize);

  const netEvents = events.filter((e) => e.category === 'network' || e.category === 'dns');
  const suricataStatus = integrations.find((i) => i.provider === 'suricata');
  const zeekStatus = integrations.find((i) => i.provider === 'zeek');
  const portScanAlerts = netEvents.filter((e) => /scan|T1046/i.test(`${e.action} ${e.mitreTechniqueId || ''}`));
  const unusualDnsAlerts = netEvents.filter((e) => e.category === 'dns' || /dns|nxdomain|beacon/i.test(`${e.action} ${e.summary}`));
  const intrusionAlerts = netEvents.filter((e) => e.severity === 'critical' || e.severity === 'high');
  const volumeByHost = Array.from(
    netEvents.reduce((acc, ev) => {
      const cur = acc.get(ev.hostname) || 0;
      acc.set(ev.hostname, cur + Math.round((ev.bytesTransferred || 4096) / 1024));
      return acc;
    }, new Map<string, number>()),
  ).map(([hostname, kb]) => ({ hostname, kb }));

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold text-[#FFFFFF]">
            APT Sentinel Network Intelligence (Wireshark TShark · Nmap · Suricata &amp; Zeek)
          </h1>
          <p className="text-xs text-[#8EB89C] mt-1">
            Real packet capture, Wireshark protocol dissection, IPv4/IPv6 classification, LAN/WAN intelligence, and authorized Nmap host discovery.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2 text-xs font-mono">
          <span
            className={`px-2.5 py-1 rounded border ${
              wsConnected ? 'bg-[#04BF55]/15 text-[#12DB69] border-[#04BF55]/40' : 'bg-[#09180F] text-[#8EB89C] border-[#04BF55]/25'
            }`}
          >
            WS: {wsConnected ? 'LIVE' : 'STANDBY'}
          </span>
          <button
            type="button"
            onClick={() => void refreshNetworkEngine()}
            className="cyber-btn-tactile inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-[#0D2215] border border-[#04BF55]/35 text-[#12DB69] hover:border-[#12DB69]"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            Refresh Engine
          </button>
        </div>
      </div>

      {/* Explicit Backend Disconnected Banner (Never fake live packets) */}
      {backendDisconnected && (
        <div className="p-3 rounded-md bg-[#FF5252]/15 border border-[#FF5252]/50 text-xs font-mono text-[#FF8A8A] flex items-center gap-2">
          <WifiOff className="w-4 h-4 shrink-0" />
          <span>
            <strong>Backend Disconnected:</strong> Unable to reach FastAPI network analysis endpoints. No simulated packets are shown.
          </span>
        </div>
      )}

      {/* 11-Tab Sub-Navigation */}
      <div className="flex flex-wrap gap-1.5 p-2 rounded-md bg-[#09180F] border border-[#04BF55]/25">
        {NETWORK_TABS.map((tab) => {
          const isActive = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              type="button"
              onClick={() => setActiveTab(tab.id)}
              className={`px-3 py-1.5 rounded text-xs font-medium transition-colors whitespace-nowrap ${
                isActive
                  ? 'bg-[#04A84B] text-[#FFFFFF] border border-[#12DB69]/60 shadow-sm'
                  : 'bg-[#0D2215]/70 text-[#8EB89C] hover:text-[#FFFFFF] border border-transparent hover:border-[#04BF55]/30'
              }`}
            >
              {tab.label}
            </button>
          );
        })}
      </div>

      {/* TAB 1: NETWORK OVERVIEW */}
      {activeTab === 'overview' && (
        <div className="space-y-5">
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs">
            <div className="p-4 rounded-md bg-[#09180F] border border-[#04BF55]/25 space-y-1">
              <div className="text-[#8EB89C]">Wireshark TShark Engine</div>
              <div className={`font-mono font-bold ${tsharkStatus.installed ? 'text-[#12DB69]' : 'text-[#FDE047]'}`}>
                {tsharkStatus.installed ? tsharkStatus.version || 'Installed' : 'NOT INSTALLED'}
              </div>
              {!tsharkStatus.installed && <div className="text-[#8EB89C]">{tsharkStatus.error}</div>}
            </div>
            <div className="p-4 rounded-md bg-[#09180F] border border-[#04BF55]/25 space-y-1">
              <div className="text-[#8EB89C]">Npcap Capture Driver</div>
              <div className={`font-mono font-bold ${npcapStatus.installed ? 'text-[#12DB69]' : 'text-[#FDE047]'}`}>
                {npcapStatus.installed ? `Installed (${npcapStatus.serviceState})` : 'MISSING'}
              </div>
              <div className="text-[#8EB89C]">{npcapStatus.message}</div>
            </div>
            <div className="p-4 rounded-md bg-[#09180F] border border-[#04BF55]/25 space-y-1">
              <div className="text-[#8EB89C]">Nmap Host Discovery</div>
              <div className={`font-mono font-bold ${nmapStatus.installed ? 'text-[#12DB69]' : 'text-[#FDE047]'}`}>
                {nmapStatus.installed ? nmapStatus.version || 'Installed' : 'NOT INSTALLED'}
              </div>
              <div className="text-[#8EB89C]">Subnets: {authorizedSubnets.join(', ') || 'None detected'}</div>
            </div>
          </div>

          <div className="grid grid-cols-2 lg:grid-cols-4 gap-4 text-xs">
            <div className="p-4 rounded-md bg-[#09180F] border border-[#04BF55]/25">
              <div className="text-[#8EB89C]">Live Capture State</div>
              <div className="text-xl font-bold font-mono text-[#FFFFFF] mt-1">
                {captureStatus?.running ? 'RUNNING' : 'IDLE'}
              </div>
            </div>
            <div className="p-4 rounded-md bg-[#09180F] border border-[#04BF55]/25">
              <div className="text-[#8EB89C]">Captured Packets</div>
              <div className="text-xl font-bold font-mono text-[#12DB69] mt-1">{captureStatus?.totalPackets ?? 0}</div>
            </div>
            <div className="p-4 rounded-md bg-[#09180F] border border-[#04BF55]/25">
              <div className="text-[#8EB89C]">Discovered LAN Devices</div>
              <div className="text-xl font-bold font-mono text-[#FFFFFF] mt-1">{devices.length}</div>
            </div>
            <div className="p-4 rounded-md bg-[#09180F] border border-[#04BF55]/25">
              <div className="text-[#8EB89C]">APT Network Alerts</div>
              <div className="text-xl font-bold font-mono text-[#FF8A8A] mt-1">{networkAlerts.length}</div>
            </div>
          </div>

          <div className="rounded-md bg-[#09180F] border border-[#04BF55]/25 overflow-hidden">
            <div className="px-4 py-2.5 bg-[#0D2215] border-b border-[#04BF55]/20 flex items-center justify-between text-xs">
              <span className="font-semibold text-[#FFFFFF]">Detected Windows Network Interfaces</span>
              <button
                type="button"
                onClick={() => setActiveTab('live-capture')}
                className="text-[#12DB69] font-mono hover:underline"
              >
                Open Live Packet Analyzer →
              </button>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-[#04BF55]/25 text-[#12DB69]">
                    <th className="py-2 px-3">Interface Name</th>
                    <th className="py-2 px-3">Type</th>
                    <th className="py-2 px-3">Local IP</th>
                    <th className="py-2 px-3">MAC Address</th>
                    <th className="py-2 px-3">Gateway / Subnet</th>
                    <th className="py-2 px-3">Capture Availability</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#04BF55]/15">
                  {interfaces.map((iface) => (
                    <tr key={iface.interfaceId}>
                      <td className="py-2 px-3 font-semibold text-[#FFFFFF]">{iface.name}</td>
                      <td className="py-2 px-3 font-mono text-[#8EB89C]">{iface.adapterType} ({iface.status})</td>
                      <td className="py-2 px-3 font-mono text-[#EBF5EE]">{iface.ipv4Address || iface.ipv6Address || 'N/A'}</td>
                      <td className="py-2 px-3 font-mono text-[#8EB89C]">{iface.macAddress || 'N/A'}</td>
                      <td className="py-2 px-3 font-mono text-[#8EB89C]">{iface.gateway || 'N/A'} · {iface.networkPrefix || iface.subnetMask || 'N/A'}</td>
                      <td className="py-2 px-3 font-mono">
                        {iface.captureAvailable ? (
                          <span className="text-[#12DB69]">READY</span>
                        ) : (
                          <span className="text-[#FDE047]">{iface.captureError || 'Unavailable'}</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          {/* Real-World Permission-Gated IP Vulnerability Scanner & Network Connected Point Table */}
          <IpVulnAndConnectionsPanel
            suggestedIps={interfaces
              .map((i) => i.ipv4Address)
              .filter((ip): ip is string => Boolean(ip && !ip.startsWith('169.254.')))}
          />
        </div>
      )}

      {/* TAB 1B: UNIVERSAL LIVE NETWORK TRAFFIC MONITOR */}
      {activeTab === 'universal-monitor' && <UniversalNetworkMonitorTab />}

      {/* TAB 2: LIVE PACKET ANALYZER (Wireshark Controls + Filters + 3-Panel) */}
      {activeTab === 'live-capture' && (
        <div className="space-y-4">
          <div className="p-4 rounded-md bg-[#09180F] border border-[#04BF55]/30 space-y-3 text-xs">
            <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
              <div>
                <label className="block text-[#8EB89C] mb-1">Select Network Interface</label>
                <select
                  value={selectedIfaceId}
                  onChange={(e) => setSelectedIfaceId(e.target.value)}
                  className="w-full px-3 py-2 rounded bg-[#0D2215] border border-[#04BF55]/30 text-[#FFFFFF]"
                >
                  {interfaces.map((i) => (
                    <option key={i.interfaceId} value={i.interfaceId}>
                      {i.name} [{i.adapterType}] {i.ipv4Address ? `(${i.ipv4Address})` : ''} {i.captureAvailable ? '' : '— Capture Unavailable'}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="block text-[#8EB89C] mb-1">BPF Capture Filter (Start-time)</label>
                <input
                  type="text"
                  value={captureFilter}
                  onChange={(e) => setCaptureFilter(e.target.value)}
                  placeholder="e.g. tcp port 443 or udp port 53"
                  className="w-full px-3 py-2 font-mono rounded bg-[#0D2215] border border-[#04BF55]/30 text-[#FFFFFF]"
                />
              </div>
              <div className="flex flex-wrap items-end gap-2">
                {!captureStatus?.running ? (
                  <button
                    type="button"
                    disabled={!captureConsent || !selectedIfaceId}
                    onClick={() => void handleStartCapture()}
                    className="cyber-btn-tactile inline-flex items-center gap-1.5 px-3.5 py-2 font-semibold rounded bg-[#04A84B] hover:bg-[#05C257] disabled:opacity-50 text-[#FFFFFF]"
                  >
                    <Play className="w-3.5 h-3.5" />
                    Start Capture
                  </button>
                ) : (
                  <button
                    type="button"
                    onClick={() => void handleStopCapture()}
                    className="cyber-btn-tactile inline-flex items-center gap-1.5 px-3.5 py-2 font-semibold rounded bg-[#FF5252]/80 hover:bg-[#FF5252] text-[#FFFFFF]"
                  >
                    <Square className="w-3.5 h-3.5" />
                    Stop Capture
                  </button>
                )}
                <button
                  type="button"
                  onClick={handleTogglePause}
                  className="inline-flex items-center gap-1.5 px-3 py-2 rounded bg-[#0D2215] border border-[#04BF55]/35 text-[#EBF5EE] hover:border-[#12DB69]"
                >
                  {displayPaused ? <Play className="w-3.5 h-3.5 text-[#12DB69]" /> : <Pause className="w-3.5 h-3.5 text-[#FACC15]" />}
                  {displayPaused ? 'Resume Display' : 'Pause Display'}
                </button>
                <button
                  type="button"
                  onClick={() => void handleClearPackets()}
                  className="inline-flex items-center gap-1.5 px-3 py-2 rounded bg-[#0D2215] border border-[#04BF55]/35 text-[#8EB89C] hover:text-[#FFFFFF]"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                  Clear
                </button>
                {captureStatus?.sessionUid && (
                  <button
                    type="button"
                    onClick={async () => {
                      const resp = await apiFetch(
                        `/api/network/capture/export?session_uid=${encodeURIComponent(captureStatus.sessionUid!)}&fmt=csv`,
                      );
                      if (!resp.ok) return;
                      const blob = await resp.blob();
                      const url = URL.createObjectURL(blob);
                      const a = document.createElement('a');
                      a.href = url;
                      a.download = `${captureStatus.sessionUid}.csv`;
                      a.click();
                      URL.revokeObjectURL(url);
                    }}
                    className="inline-flex items-center gap-1.5 px-3 py-2 rounded bg-[#0D2215] border border-[#04BF55]/35 text-[#12DB69] hover:border-[#12DB69]"
                  >
                    <Download className="w-3.5 h-3.5" />
                    Export
                  </button>
                )}
              </div>
            </div>

            <label className="flex items-center gap-2 text-[#EBF5EE] cursor-pointer">
              <input
                type="checkbox"
                checked={captureConsent}
                onChange={(e) => setCaptureConsent(e.target.checked)}
                className="accent-[#04BF55]"
              />
              I confirm this Windows 11 network interface belongs to my authorized device/network and consent to metadata packet capture.
            </label>

            {/* Capture Stats Strip */}
            <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-7 gap-2 pt-2 border-t border-[#04BF55]/20 font-mono">
              <div>Status: <span className="text-[#12DB69]">{captureStatus?.running ? 'CAPTURING' : 'STOPPED'}</span></div>
              <div>Packets: <span className="text-[#FFFFFF]">{captureStatus?.totalPackets ?? 0}</span></div>
              <div>PPS: <span className="text-[#FFFFFF]">{captureStatus?.packetsPerSecond ?? 0}/s</span></div>
              <div>Duration: <span className="text-[#FFFFFF]">{captureStatus?.durationSeconds ?? 0}s</span></div>
              <div>In / Out: <span className="text-[#12DB69]">{captureStatus?.incomingPackets ?? 0} / {captureStatus?.outgoingPackets ?? 0}</span></div>
              <div>Dropped: <span className="text-[#FDE047]">{captureStatus?.droppedPackets ?? 0}</span></div>
              <div>Errors: <span className="text-[#FF8A8A]">{captureStatus?.errorCount ?? 0}</span></div>
            </div>
          </div>

          {captureActionMsg && <div className="p-2.5 rounded bg-[#04BF55]/15 border border-[#04BF55]/40 text-xs font-mono text-[#12DB69]">{captureActionMsg}</div>}
          {captureActionErr && <div className="p-2.5 rounded bg-[#FF5252]/15 border border-[#FF5252]/40 text-xs font-mono text-[#FF8A8A]">{captureActionErr}</div>}

          {/* Display Filter Bar (Separate from Capture Filter) */}
          <form onSubmit={handleApplyDisplayFilter} className="p-3 rounded-md bg-[#09180F] border border-[#04BF55]/30 flex flex-wrap items-center gap-2 text-xs">
            <Filter className="w-4 h-4 text-[#04BF55]" />
            <input
              type="text"
              value={displayFilterInput}
              onChange={(e) => setDisplayFilterInput(e.target.value)}
              placeholder="Wireshark Display Filter: tcp, udp, dns, tls, arp, icmp, ipv6, ip.addr == 192.168.1.1, tcp.port == 443"
              className="flex-1 min-w-64 px-3 py-1.5 font-mono rounded bg-[#0D2215] border border-[#04BF55]/30 text-[#FFFFFF]"
            />
            <button type="submit" className="px-3 py-1.5 font-semibold rounded bg-[#04A84B] text-[#FFFFFF]">
              Apply Filter
            </button>
            <button type="button" onClick={handleClearDisplayFilter} className="px-3 py-1.5 rounded bg-[#0D2215] border border-[#04BF55]/30 text-[#8EB89C]">
              Clear Filter
            </button>
            <input
              type="text"
              value={packetSearch}
              onChange={(e) => setPacketSearch(e.target.value)}
              placeholder="Search IP / Info..."
              className="w-40 px-2.5 py-1.5 font-mono rounded bg-[#0D2215] border border-[#04BF55]/30 text-[#FFFFFF]"
            />
            <select
              value={protocolQuickFilter}
              onChange={(e) => setProtocolQuickFilter(e.target.value)}
              className="px-2.5 py-1.5 font-mono rounded bg-[#0D2215] border border-[#04BF55]/30 text-[#FFFFFF]"
            >
              <option value="">All Protocols</option>
              {['TCP', 'UDP', 'DNS', 'TLS', 'HTTP', 'ARP', 'ICMP', 'DHCP', 'QUIC'].map((p) => (
                <option key={p} value={p}>{p}</option>
              ))}
            </select>
            {filteredCount !== null && <span className="font-mono text-[#12DB69]">Filtered: {filteredCount}</span>}
          </form>

          {filterError && <div className="p-2.5 rounded bg-[#FF5252]/15 border border-[#FF5252]/40 text-xs font-mono text-[#FF8A8A]">Filter Error: {filterError}</div>}

          <WiresharkThreePanel
            packets={pagedPackets}
            selectedFrame={selectedFrame}
            onSelectPacket={(p) => void handleSelectPacket(p)}
            details={packetDetails}
            detailsLoading={detailsLoading}
            allowBytesToggle={false}
            page={packetPage}
            pageSize={pageSize}
            totalPackets={visiblePackets.length}
            onPageChange={setPacketPage}
            onInspectIp={handleInspectIpJump}
          />
        </div>
      )}

      {activeTab === 'ip-intel' && <IpIntelligenceTab initialIp={inspectIpTarget} />}
      {activeTab === 'devices' && (
        <LocalDevicesTab
          devices={devices}
          disclaimer={deviceDisclaimer}
          onRefresh={() => void handleRefreshArp()}
          busy={devicesBusy}
        />
      )}
      {activeTab === 'nmap' && (
        <NmapDiscoveryTab
          nmapStatus={nmapStatus}
          authorizedSubnets={authorizedSubnets}
          scans={nmapScans}
          onReload={() => void refreshNetworkEngine()}
        />
      )}
      {activeTab === 'protocols' && <ProtocolAnalysisTab stats={statistics} />}
      {activeTab === 'analytics' && <TrafficAnalyticsTab stats={statistics} />}
      {activeTab === 'pcap' && <PcapAnalyzerTab tsharkStatus={tsharkStatus} onInspectIp={handleInspectIpJump} />}
      {activeTab === 'alerts' && (
        <NetworkAlertsTab alerts={networkAlerts} onUpdateStatus={(id, s) => void handleUpdateAlertStatus(id, s)} />
      )}
      {activeTab === 'settings' && (
        <CaptureSettingsTab
          tshark={tsharkStatus}
          npcap={npcapStatus}
          nmap={nmapStatus}
          authorizedSubnets={authorizedSubnets}
          onCleanup={() => void handleRetentionCleanup()}
          cleanupMsg={cleanupMsg}
        />
      )}

      {/* TAB 11: PRESERVED SURICATA & ZEEK IDS MONITORING */}
      {activeTab === 'ids-sensors' && (
        <div className="space-y-6">
          <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
            <div>
              <h2 className="text-lg font-bold text-[#FFFFFF]">Network Security Monitoring (Suricata &amp; Zeek)</h2>
              <p className="text-xs text-[#8EB89C] mt-1">
                Authorized network segment flow telemetry, Suricata IDS intrusion alerts, port scan indicators, and Zeek DNS inspection.
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                disabled={actionBusy}
                onClick={handleCollectHostSockets}
                className="cyber-btn-tactile inline-flex items-center gap-1.5 px-3 py-2 text-xs font-semibold rounded-md bg-[#0D2215] hover:bg-[#04A84B] disabled:opacity-50 text-[#12DB69] hover:text-[#FFFFFF] border border-[#04BF55]/35 whitespace-nowrap transition-colors"
              >
                <Activity className="w-3.5 h-3.5" />
                Collect Host Sockets
              </button>
              <button
                type="button"
                onClick={() => setShowIngest((v) => !v)}
                className="cyber-btn-tactile inline-flex items-center gap-1.5 px-3 py-2 text-xs font-semibold rounded-md bg-[#09180F] hover:bg-[#04A84B] text-[#FFFFFF] border border-[#04BF55]/30 whitespace-nowrap transition-colors"
              >
                <Upload className="w-3.5 h-3.5" />
                Ingest Suricata / Zeek Logs
              </button>
              <button
                type="button"
                onClick={onGoToSettings}
                className="cyber-btn-tactile px-3.5 py-2 text-xs font-semibold rounded-md bg-[#04A84B] hover:bg-[#05C257] text-[#FFFFFF] border border-[#12DB69]/60 whitespace-nowrap w-fit transition-colors"
              >
                Collector Setup &amp; Status
              </button>
            </div>
          </div>

          {sensorNotice && (
            <div className="p-3 rounded-md bg-[#09180F] border border-[#04BF55]/40 text-xs font-mono text-[#12DB69]">
              {sensorNotice}
            </div>
          )}

          {showIngest && (
            <form onSubmit={handleIngestSensorLogs} className="p-4 rounded-md bg-[#09180F] border border-[#04BF55]/30 space-y-3 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-semibold text-[#FFFFFF]">Ingest Real Suricata EVE JSON or Zeek Logs into Detection Pipeline</span>
                <div className="flex items-center gap-2">
                  <select
                    value={sensorTool}
                    onChange={(e) => setSensorTool(e.target.value as 'suricata' | 'zeek')}
                    className="px-2.5 py-1 bg-[#0D2215] border border-[#04BF55]/30 rounded text-[#FFFFFF]"
                  >
                    <option value="suricata">Suricata EVE JSON Lines</option>
                    <option value="zeek">Zeek TSV / JSON Logs</option>
                  </select>
                  {sensorTool === 'zeek' && (
                    <select
                      value={zeekLogType}
                      onChange={(e) => setZeekLogType(e.target.value)}
                      className="px-2.5 py-1 bg-[#0D2215] border border-[#04BF55]/30 rounded text-[#FFFFFF]"
                    >
                      <option value="conn.log">conn.log</option>
                      <option value="dns.log">dns.log</option>
                      <option value="http.log">http.log</option>
                      <option value="ssl.log">ssl.log</option>
                      <option value="notice.log">notice.log</option>
                    </select>
                  )}
                  <button
                    type="submit"
                    disabled={actionBusy}
                    className="px-3.5 py-1 font-semibold rounded bg-[#04A84B] hover:bg-[#05C257] disabled:opacity-50 text-[#FFFFFF]"
                  >
                    {actionBusy ? 'Processing...' : 'Ingest & Run Detection'}
                  </button>
                </div>
              </div>
              <textarea
                rows={4}
                value={rawLogs}
                onChange={(e) => setRawLogs(e.target.value)}
                placeholder={
                  sensorTool === 'suricata'
                    ? '{"event_type":"alert","src_ip":"198.51.100.50","dest_ip":"10.0.0.10","src_port":55201,"dest_port":4444,"proto":"TCP","alert":{"signature":"ET MALWARE C2 Beacon","signature_id":2024001,"category":"A Network Trojan was detected","severity":1}}'
                    : 'Enter a fake domain/URL (e.g. paypal-verify-login.xyz) OR Zeek dns.log / http.log / conn.log JSON/TSV:\n{"ts":1733200000.0,"uid":"CZeek1","id.orig_h":"10.0.0.15","id.orig_p":51200,"id.resp_h":"8.8.8.8","id.resp_p":53,"proto":"udp","query":"g00gle-verify.xyz"}'
                }
                className="w-full px-3 py-2 bg-[#0D2215] border border-[#04BF55]/30 rounded-md text-[#FFFFFF] font-mono placeholder:text-[#8EB89C]/50 focus:outline-none focus:border-[#04BF55]"
              />
            </form>
          )}

          <GlobalThreatMap events={events} />

          <div className="p-4 rounded-md bg-[#09180F] border border-[#04BF55]/25 cyber-card-hover grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
            <div className="space-y-1">
              <div className="font-semibold text-[#FFFFFF]">
                Suricata IDS:{' '}
                <span className={suricataStatus?.status === 'connected' ? 'text-[#12DB69]' : 'text-[#FACC15]'}>
                  {suricataStatus?.status || 'unconfigured'}
                </span>
              </div>
              <div className="text-[#8EB89C]">{suricataStatus?.message}</div>
            </div>
            <div className="space-y-1">
              <div className="font-semibold text-[#FFFFFF]">
                Zeek Monitor:{' '}
                <span className={zeekStatus?.status === 'connected' ? 'text-[#12DB69]' : 'text-[#FACC15]'}>
                  {zeekStatus?.status || 'unconfigured'}
                </span>
              </div>
              <div className="text-[#8EB89C]">{zeekStatus?.message}</div>
            </div>
          </div>

          <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
            <div className="p-4 rounded-md bg-[#09180F] border border-[#04BF55]/25 cyber-card-hover">
              <div className="text-xs text-[#8EB89C] font-medium">Monitored Network Flows</div>
              <div className="text-2xl font-bold font-mono tabular-nums text-[#FFFFFF] mt-1">{netEvents.length}</div>
            </div>
            <div className="p-4 rounded-md bg-[#09180F] border border-[#04BF55]/25 cyber-card-hover">
              <div className="text-xs text-[#8EB89C] font-medium">Network Intrusion Alerts</div>
              <div className="text-2xl font-bold font-mono tabular-nums text-[#FF8A8A] mt-1">{intrusionAlerts.length}</div>
            </div>
            <div className="p-4 rounded-md bg-[#09180F] border border-[#04BF55]/25 cyber-card-hover">
              <div className="text-xs text-[#8EB89C] font-medium">Port Scan Indicators</div>
              <div className="text-2xl font-bold font-mono tabular-nums text-[#FACC15] mt-1">{portScanAlerts.length}</div>
            </div>
            <div className="p-4 rounded-md bg-[#09180F] border border-[#04BF55]/25 cyber-card-hover">
              <div className="text-xs text-[#8EB89C] font-medium">Unusual DNS Activity</div>
              <div className="text-2xl font-bold font-mono tabular-nums text-[#12DB69] mt-1">{unusualDnsAlerts.length}</div>
            </div>
          </div>

          <div className="p-5 rounded-md bg-[#09180F] border border-[#04BF55]/25 space-y-3">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2 text-sm font-semibold text-[#FFFFFF]">
                <Network className="w-4 h-4 text-[#04BF55]" />
                Network Volume by Host (KB)
              </div>
              <span className="text-xs text-[#8EB89C]">Authorized laboratory &amp; enterprise subnets only</span>
            </div>
            <div className="h-56">
              {volumeByHost.length === 0 ? (
                <div className="h-full flex items-center justify-center text-xs text-[#8EB89C]/70">
                  No Zeek/Suricata flows ingested yet.
                </div>
              ) : (
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={volumeByHost}>
                    <CartesianGrid strokeDasharray="3 3" stroke="rgba(4, 191, 85, 0.14)" />
                    <XAxis dataKey="hostname" stroke="#8EB89C" fontSize={11} />
                    <YAxis stroke="#8EB89C" fontSize={11} />
                    <Tooltip contentStyle={{ backgroundColor: '#09180F', borderColor: '#04BF55', color: '#FFFFFF', fontSize: 12 }} />
                    <Bar dataKey="kb" name="Traffic (KB)" fill="#04BF55" radius={[4, 4, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              )}
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <div className="rounded-md bg-[#09180F] border border-[#04BF55]/25 overflow-hidden">
              <div className="px-4 py-3 border-b border-[#04BF55]/20 flex items-center justify-between">
                <h3 className="text-sm font-semibold text-[#FFFFFF]">Suricata IDS EVE Alerts</h3>
                <span className="text-xs font-mono text-[#12DB69]">{suricataRows.length} stored</span>
              </div>
              <div className="overflow-x-auto max-h-72">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="border-b border-[#04BF55]/30 bg-[#0D2215] text-[#12DB69]">
                      <th className="py-2 px-3">Source → Dest</th>
                      <th className="py-2 px-3">Proto</th>
                      <th className="py-2 px-3">Signature</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#04BF55]/15">
                    {suricataRows.length === 0 ? (
                      <tr><td colSpan={3} className="py-6 text-center text-[#8EB89C]">No Suricata EVE alerts ingested yet.</td></tr>
                    ) : (
                      suricataRows.slice(0, 25).map((r) => (
                        <tr key={r.id}>
                          <td className="py-2 px-3 font-mono text-[#EBF5EE] whitespace-nowrap">{r.sourceIp}:{r.sourcePort ?? 0} → {r.destIp}:{r.destPort ?? 0}</td>
                          <td className="py-2 px-3 font-mono text-[#8EB89C]">{r.protocol}</td>
                          <td className="py-2 px-3 text-[#FFFFFF]">{r.signature}</td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </div>

            <div className="rounded-md bg-[#09180F] border border-[#04BF55]/25 overflow-hidden">
              <div className="px-4 py-3 border-b border-[#04BF55]/20 flex items-center justify-between">
                <h3 className="text-sm font-semibold text-[#FFFFFF]">Zeek Connections &amp; DNS/HTTP/SSL</h3>
                <div className="flex items-center gap-2 text-xs font-mono">
                  {zeekRows.some((z) => z.isSuspicious) && (
                    <span className="px-2 py-0.5 rounded bg-[#FF5252]/15 text-[#FF8A8A] border border-[#FF5252]/40 font-semibold">
                      {zeekRows.filter((z) => z.isSuspicious).length} alert(s)
                    </span>
                  )}
                  <span className="text-[#12DB69]">{zeekRows.length} stored</span>
                </div>
              </div>
              <div className="overflow-x-auto max-h-72">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="border-b border-[#04BF55]/30 bg-[#0D2215] text-[#12DB69]">
                      <th className="py-2 px-3">Log / Status</th>
                      <th className="py-2 px-3">Flow</th>
                      <th className="py-2 px-3">Domain / Alert Reason</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#04BF55]/15">
                    {zeekRows.length === 0 ? (
                      <tr><td colSpan={3} className="py-6 text-center text-[#8EB89C]">No Zeek logs ingested yet.</td></tr>
                    ) : (
                      zeekRows.slice(0, 25).map((z) => (
                        <tr key={z.id} className={z.isSuspicious ? 'bg-[#FF5252]/5' : ''}>
                          <td className="py-2 px-3 font-mono whitespace-nowrap">
                            <span className="text-[#12DB69]">{z.logType}</span>
                            {z.isSuspicious ? (
                              <span className="ml-1.5 px-1.5 py-0.5 rounded bg-[#FF5252]/20 text-[#FF8A8A] border border-[#FF5252]/40 text-[10px] font-bold">
                                ALERT
                              </span>
                            ) : (
                              <span className="ml-1.5 text-[10px] text-[#8EB89C]">OK</span>
                            )}
                          </td>
                          <td className="py-2 px-3 font-mono text-[#EBF5EE] whitespace-nowrap">{z.sourceIp}:{z.sourcePort ?? 0} → {z.destIp}:{z.destPort ?? 0}</td>
                          <td className={`py-2 px-3 ${z.isSuspicious ? 'text-[#FF8A8A] font-medium' : 'text-[#8EB89C]'}`}>
                            {z.queryOrHost ? <span className="font-mono text-[#FFFFFF] mr-1.5">[{z.queryOrHost}]</span> : null}
                            {z.suspicionReason || z.service || z.protocol}
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          </div>

          <div className="rounded-md bg-[#09180F] border border-[#04BF55]/25 overflow-hidden">
            <div className="px-4 py-3 border-b border-[#04BF55]/20 flex items-center justify-between">
              <h3 className="text-sm font-semibold text-[#FFFFFF]">Observed Network Flows &amp; Intrusion Alerts</h3>
              <span className="text-xs text-[#8EB89C] font-mono tabular-nums">{netEvents.length} records</span>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-[#04BF55]/30 bg-[#0D2215] text-[#12DB69] font-semibold">
                    <th className="py-2.5 px-3">Source IP : Port</th>
                    <th className="py-2.5 px-3">Destination IP : Port</th>
                    <th className="py-2.5 px-3">Protocol</th>
                    <th className="py-2.5 px-3">Status / Severity</th>
                    <th className="py-2.5 px-3 text-right">Traffic Volume</th>
                    <th className="py-2.5 px-3">Indicator Summary</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#04BF55]/15">
                  {netEvents.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="py-10 text-center text-[#8EB89C]">
                        No network flows captured yet.
                      </td>
                    </tr>
                  ) : (
                    netEvents.slice(0, 60).map((ev) => (
                      <tr key={ev.id} className="hover:bg-[#0D2215]/80 transition-colors">
                        <td className="py-2.5 px-3 font-mono tabular-nums text-[#EBF5EE] whitespace-nowrap">
                          {ev.sourceIp || '0.0.0.0'}:{ev.sourcePort ?? 0}
                        </td>
                        <td className="py-2.5 px-3 font-mono tabular-nums text-[#12DB69] font-semibold whitespace-nowrap">
                          {ev.destIp || '0.0.0.0'}:{ev.destPort ?? 0}
                        </td>
                        <td className="py-2.5 px-3 font-mono text-[#8EB89C] whitespace-nowrap">{ev.protocol || 'TCP'}</td>
                        <td className="py-2.5 px-3 whitespace-nowrap">
                          <span
                            className={
                              ev.severity === 'critical'
                                ? 'text-[#FF8A8A] font-bold uppercase'
                                : ev.severity === 'high'
                                  ? 'text-[#FDBA74] font-semibold uppercase'
                                  : 'text-[#12DB69] uppercase'
                            }
                          >
                            {ev.severity}
                          </span>
                        </td>
                        <td className="py-2.5 px-3 text-right font-mono tabular-nums text-[#8EB89C] whitespace-nowrap">
                          {ev.bytesTransferred ? `${(ev.bytesTransferred / 1024).toFixed(1)} KB` : '0.4 KB'}
                        </td>
                        <td className="py-2.5 px-3 text-[#FFFFFF]">
                          <span className="inline-flex items-center gap-1.5">
                            {(ev.severity === 'critical' || ev.severity === 'high') && (
                              <AlertTriangle className="w-3.5 h-3.5 text-[#FF8A8A] shrink-0" />
                            )}
                            <span>{ev.summary}</span>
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
      )}
    </div>
  );
}
