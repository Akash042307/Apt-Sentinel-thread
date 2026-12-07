import { useCallback, useEffect, useRef, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowDownUp,
  Globe,
  Info,
  Network,
  RefreshCw,
  Router,
  ShieldAlert,
  Wifi,
  WifiOff,
} from 'lucide-react';
import { safeFetchJson } from '../../../lib/apiClient.ts';
import { ChartJsWidget } from './ChartJsWidgets.tsx';

interface NetworkSessionRow {
  sessionUid: string;
  networkName: string;
  connectionType: string;
  interfaceName: string;
  localIp: string;
  gatewayIp?: string | null;
  publicIp?: string | null;
  status: string;
  connectedAt?: string | null;
  disconnectedAt?: string | null;
}

interface UniversalFlowRow {
  flowUid: string;
  networkName: string;
  connectionType: string;
  interfaceName?: string | null;
  gatewayIp?: string | null;
  monitoringDeviceIp: string;
  sourceIp: string;
  sourcePort: number;
  sourceDeviceInfo?: string | null;
  sourceLocation: string;
  destinationIp: string;
  destinationPort: number;
  destinationLocation: string;
  isp?: string | null;
  domainName?: string | null;
  protocol: string;
  direction: string;
  status: 'ACTIVE' | 'CLOSED' | string;
  uploadBytes: number;
  downloadBytes: number;
  sourceSensor: string;
  securityStatus: 'NORMAL' | 'SUSPICIOUS' | 'ALERT' | string;
  severity: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL' | string;
  alertReason?: string | null;
  startedAt?: string | null;
  endedAt?: string | null;
}

interface MapArc {
  flowUid: string;
  sourceIp: string;
  destinationIp: string;
  sourceLabel: string;
  destinationLabel: string;
  sourceLat?: number | null;
  sourceLon?: number | null;
  destinationLat?: number | null;
  destinationLon?: number | null;
  protocol: string;
  severity: string;
}

interface UniversalOverviewResponse {
  networkInfo: {
    connected: boolean;
    networkName: string;
    connectionType: string;
    interfaceName: string;
    localIp: string;
    gatewayIp?: string | null;
    publicIp?: string | null;
    publicIpNote?: string | null;
    packetSensorStatus: string;
    packetCaptureAvailable: boolean;
    packetCaptureRunning: boolean;
    zeekStatus?: { status?: string; connected?: boolean; message?: string };
    suricataStatus?: { status?: string; connected?: boolean; message?: string };
    compatibilityNotice: string;
    geoDisclaimer: string;
    sessionHistory: NetworkSessionRow[];
  };
  liveTraffic: UniversalFlowRow[];
  networkMap: {
    arcs: MapArc[];
    geoNotice: string;
  };
  trafficAnalytics: {
    totalIncomingBytes: number;
    totalOutgoingBytes: number;
    uploadBps: number;
    downloadBps: number;
    activeConnections: number;
    totalRecordedFlows: number;
    topDestinationIps: Array<{ ip: string; count: number }>;
    topProtocols: Array<{ protocol: string; count: number }>;
  };
}

function formatBytes(bytes: number): string {
  if (!bytes || bytes <= 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function projectLonLat(lon: number, lat: number, w: number, h: number) {
  return {
    x: ((lon + 180) / 360) * w,
    y: ((90 - lat) / 180) * h,
  };
}

function RealGeoTrafficMap({ arcs, geoNotice }: { arcs: MapArc[]; geoNotice: string }) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const w = canvas.width;
    const h = canvas.height;
    ctx.clearRect(0, 0, w, h);

    // Background grid
    ctx.fillStyle = '#06110A';
    ctx.fillRect(0, 0, w, h);
    ctx.strokeStyle = 'rgba(4, 191, 85, 0.12)';
    ctx.lineWidth = 1;
    for (let x = 0; x <= w; x += 60) {
      ctx.beginPath();
      ctx.moveTo(x, 0);
      ctx.lineTo(x, h);
      ctx.stroke();
    }
    for (let y = 0; y <= h; y += 40) {
      ctx.beginPath();
      ctx.moveTo(0, y);
      ctx.lineTo(w, y);
      ctx.stroke();
    }

    // Equator / Prime Meridian
    ctx.strokeStyle = 'rgba(56, 189, 248, 0.18)';
    ctx.beginPath();
    ctx.moveTo(0, h / 2);
    ctx.lineTo(w, h / 2);
    ctx.moveTo(w / 2, 0);
    ctx.lineTo(w / 2, h);
    ctx.stroke();

    // Local monitoring hub reference point if source coords are private/local (20.59° N, 78.96° E fallback anchor only for arc origin when sourceLat is null)
    const drawOriginFallback = projectLonLat(78.96, 20.59, w, h);

    arcs.forEach((arc) => {
      if (arc.destinationLat == null || arc.destinationLon == null) return;
      const dst = projectLonLat(arc.destinationLon, arc.destinationLat, w, h);
      const src =
        arc.sourceLat != null && arc.sourceLon != null
          ? projectLonLat(arc.sourceLon, arc.sourceLat, w, h)
          : drawOriginFallback;

      const isThreat = arc.severity === 'HIGH' || arc.severity === 'CRITICAL';
      ctx.strokeStyle = isThreat ? 'rgba(255, 82, 82, 0.78)' : 'rgba(18, 219, 105, 0.62)';
      ctx.lineWidth = isThreat ? 2 : 1.4;

      const midX = (src.x + dst.x) / 2;
      const midY = Math.min(src.y, dst.y) - 28;
      ctx.beginPath();
      ctx.moveTo(src.x, src.y);
      ctx.quadraticCurveTo(midX, midY, dst.x, dst.y);
      ctx.stroke();

      // Destination node
      ctx.fillStyle = isThreat ? '#FF5252' : '#38BDF8';
      ctx.beginPath();
      ctx.arc(dst.x, dst.y, 4, 0, Math.PI * 2);
      ctx.fill();

      ctx.fillStyle = '#EBF5EE';
      ctx.font = '10px monospace';
      ctx.fillText(`${arc.destinationIp} (${arc.destinationLabel})`, Math.min(w - 170, dst.x + 6), Math.max(12, dst.y - 4));
    });
  }, [arcs]);

  return (
    <div className="p-4 rounded-lg bg-[#09180F] border border-[#04BF55]/30 space-y-2">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="text-sm font-bold text-[#FFFFFF] flex items-center gap-2">
          <Globe className="w-4 h-4 text-[#38BDF8]" />
          C. Network Geographic Map (Observed GeoIP Connections)
        </div>
        <span className="text-xs font-mono text-[#12DB69]">{arcs.length} mapped endpoint arc(s)</span>
      </div>
      <canvas ref={canvasRef} width={960} height={280} className="w-full h-64 rounded border border-[#04BF55]/25 bg-[#06110A]" />
      <p className="text-[11px] font-mono text-[#8EB89C]">{geoNotice}</p>
    </div>
  );
}

export function UniversalNetworkMonitorTab() {
  const [data, setData] = useState<UniversalOverviewResponse | null>(null);
  const [filterProto, setFilterProto] = useState<'all' | 'TCP' | 'UDP' | 'ICMP'>('all');
  const [filterStatus, setFilterStatus] = useState<'all' | 'ACTIVE' | 'CLOSED'>('all');
  const [loading, setLoading] = useState(true);
  const [syncing, setSyncing] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadOverview = useCallback(async () => {
    try {
      const res = await safeFetchJson<UniversalOverviewResponse>('/api/network/universal/overview?limit=120');
      setData(res);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to fetch Universal Network Monitor data.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadOverview();
    const id = window.setInterval(() => void loadOverview(), 4000);
    return () => window.clearInterval(id);
  }, [loadOverview]);

  const handleManualSync = async () => {
    setSyncing(true);
    try {
      const res = await safeFetchJson<UniversalOverviewResponse>('/api/network/universal/sync', { method: 'POST' });
      setData(res);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Network sync failed.');
    } finally {
      setSyncing(false);
    }
  };

  const info = data?.networkInfo;
  const analytics = data?.trafficAnalytics;
  const flows = (data?.liveTraffic || []).filter((f) => {
    if (filterProto !== 'all' && f.protocol !== filterProto) return false;
    if (filterStatus !== 'all' && f.status !== filterStatus) return false;
    return true;
  });

  return (
    <div className="space-y-5">
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
        <div>
          <h2 className="text-base font-bold text-[#FFFFFF] flex items-center gap-2">
            <Router className="w-4 h-4 text-[#12DB69]" />
            Real-Time Universal Network Traffic Monitor (Wi-Fi · Hotspot · Ethernet)
          </h2>
          <p className="text-xs text-[#8EB89C] mt-0.5">
            Automatically detects network changes across Jio Fiber, Airtel, TP-Link, D-Link, mobile hotspots, and Ethernet. All timestamps stored in UTC and rendered in your local timezone.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void handleManualSync()}
          disabled={syncing || loading}
          className="cyber-btn-tactile inline-flex items-center gap-1.5 px-3.5 py-2 rounded bg-[#04A84B] hover:bg-[#05C257] disabled:opacity-50 text-xs font-semibold text-[#FFFFFF] cursor-pointer w-fit"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${syncing ? 'animate-spin' : ''}`} />
          {syncing ? 'Syncing Network...' : 'Sync Traffic Now'}
        </button>
      </div>

      {error && (
        <div className="p-3 rounded bg-[#FF5252]/15 border border-[#FF5252]/40 text-xs font-mono text-[#FF8A8A]">
          {error}
        </div>
      )}

      {/* A. NETWORK INFORMATION */}
      {info && (
        <div className="p-4 rounded-lg bg-[#09180F] border border-[#04BF55]/35 space-y-3 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#04BF55]/20 pb-2">
            <div className="text-sm font-bold text-[#FFFFFF] flex items-center gap-2">
              {info.connected ? <Wifi className="w-4 h-4 text-[#12DB69]" /> : <WifiOff className="w-4 h-4 text-[#FF8A8A]" />}
              A. Network Information
            </div>
            <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
              <span
                className={`px-2.5 py-1 rounded font-bold border ${
                  info.packetSensorStatus === 'SENSOR OFFLINE'
                    ? 'bg-[#FF5252]/20 border-[#FF5252]/50 text-[#FF8A8A]'
                    : 'bg-[#04BF55]/20 border-[#04BF55]/50 text-[#12DB69]'
                }`}
              >
                Packet Sensor: {info.packetSensorStatus}
              </span>
              <span className="px-2.5 py-1 rounded bg-[#0D2215] border border-[#04BF55]/30 text-[#EBF5EE]">
                Zeek: {(info.zeekStatus?.status || 'offline').toUpperCase()} · Suricata: {(info.suricataStatus?.status || 'offline').toUpperCase()}
              </span>
            </div>
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-2.5 font-mono">
            <div className="p-2.5 rounded bg-[#06110A] border border-[#04BF55]/20">
              <div className="text-[#8EB89C]">Connected Network</div>
              <div className="text-[#FFFFFF] font-semibold mt-1 truncate" title={info.networkName}>{info.networkName}</div>
            </div>
            <div className="p-2.5 rounded bg-[#06110A] border border-[#04BF55]/20">
              <div className="text-[#8EB89C]">Wi-Fi / Ethernet Status</div>
              <div className={`font-semibold mt-1 ${info.connected ? 'text-[#12DB69]' : 'text-[#FF8A8A]'}`}>
                {info.connected ? `CONNECTED (${info.connectionType})` : 'DISCONNECTED'}
              </div>
            </div>
            <div className="p-2.5 rounded bg-[#06110A] border border-[#04BF55]/20">
              <div className="text-[#8EB89C]">Local IP</div>
              <div className="text-[#FFFFFF] font-semibold mt-1">{info.localIp}</div>
            </div>
            <div className="p-2.5 rounded bg-[#06110A] border border-[#04BF55]/20">
              <div className="text-[#8EB89C]">Public IP</div>
              <div className="text-[#38BDF8] font-semibold mt-1">{info.publicIp || 'Not queried'}</div>
            </div>
            <div className="p-2.5 rounded bg-[#06110A] border border-[#04BF55]/20">
              <div className="text-[#8EB89C]">Default Gateway</div>
              <div className="text-[#FFFFFF] font-semibold mt-1">{info.gatewayIp || 'None'}</div>
            </div>
            <div className="p-2.5 rounded bg-[#06110A] border border-[#04BF55]/20">
              <div className="text-[#8EB89C]">Network Interface</div>
              <div className="text-[#12DB69] font-semibold mt-1 truncate" title={info.interfaceName}>{info.interfaceName}</div>
            </div>
          </div>

          <div className="p-2.5 rounded bg-[#06110A] border border-[#38BDF8]/30 text-[11px] font-mono text-[#8EB89C] flex items-start gap-2">
            <Info className="w-4 h-4 text-[#38BDF8] shrink-0 mt-0.5" />
            <span>{info.compatibilityNotice}</span>
          </div>

          {info.sessionHistory.length > 0 && (
            <div className="text-[11px] font-mono text-[#8EB89C]">
              Recent Router / Network Switches:{' '}
              {info.sessionHistory.slice(0, 3).map((s) => (
                <span key={s.sessionUid} className="inline-block mr-3 text-[#EBF5EE]">
                  [{s.status}] {s.networkName} ({s.localIp} → GW {s.gatewayIp || 'N/A'}) @{' '}
                  {s.connectedAt ? new Date(s.connectedAt).toLocaleTimeString() : '—'}
                </span>
              ))}
            </div>
          )}
        </div>
      )}

      {/* D. TRAFFIC ANALYTICS SUMMARY + CHARTS */}
      {analytics && (
        <div className="space-y-4">
          <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3 text-xs font-mono">
            <div className="p-3 rounded bg-[#09180F] border border-[#04BF55]/25">
              <div className="text-[#8EB89C]">Total Incoming</div>
              <div className="text-lg font-bold text-[#38BDF8] mt-1">{formatBytes(analytics.totalIncomingBytes)}</div>
            </div>
            <div className="p-3 rounded bg-[#09180F] border border-[#04BF55]/25">
              <div className="text-[#8EB89C]">Total Outgoing</div>
              <div className="text-lg font-bold text-[#12DB69] mt-1">{formatBytes(analytics.totalOutgoingBytes)}</div>
            </div>
            <div className="p-3 rounded bg-[#09180F] border border-[#04BF55]/25">
              <div className="text-[#8EB89C]">Download Rate</div>
              <div className="text-lg font-bold text-[#FFFFFF] mt-1">{formatBytes(analytics.downloadBps)}/s</div>
            </div>
            <div className="p-3 rounded bg-[#09180F] border border-[#04BF55]/25">
              <div className="text-[#8EB89C]">Upload Rate</div>
              <div className="text-lg font-bold text-[#FFFFFF] mt-1">{formatBytes(analytics.uploadBps)}/s</div>
            </div>
            <div className="p-3 rounded bg-[#09180F] border border-[#04BF55]/25">
              <div className="text-[#8EB89C]">Active Connections</div>
              <div className="text-lg font-bold text-[#12DB69] mt-1">{analytics.activeConnections}</div>
            </div>
            <div className="p-3 rounded bg-[#09180F] border border-[#04BF55]/25">
              <div className="text-[#8EB89C]">Recorded History</div>
              <div className="text-lg font-bold text-[#EBF5EE] mt-1">{analytics.totalRecordedFlows}</div>
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <div className="p-4 rounded-lg bg-[#09180F] border border-[#04BF55]/25 space-y-2">
              <div className="text-xs font-bold text-[#FFFFFF] flex items-center gap-1.5">
                <ArrowDownUp className="w-3.5 h-3.5 text-[#12DB69]" />
                D. Top Destination IPs
              </div>
              <div className="h-52">
                <ChartJsWidget
                  type="bar"
                  labels={analytics.topDestinationIps.map((x) => x.ip)}
                  datasets={[
                    {
                      label: 'Connections',
                      data: analytics.topDestinationIps.map((x) => x.count),
                      backgroundColor: '#04BF55',
                    },
                  ]}
                />
              </div>
            </div>
            <div className="p-4 rounded-lg bg-[#09180F] border border-[#04BF55]/25 space-y-2">
              <div className="text-xs font-bold text-[#FFFFFF] flex items-center gap-1.5">
                <Activity className="w-3.5 h-3.5 text-[#38BDF8]" />
                D. Top Protocols
              </div>
              <div className="h-52">
                <ChartJsWidget
                  type="doughnut"
                  labels={analytics.topProtocols.map((x) => x.protocol)}
                  datasets={[
                    {
                      label: 'Flows',
                      data: analytics.topProtocols.map((x) => x.count),
                      backgroundColor: ['#04BF55', '#38BDF8', '#FACC15', '#FB923C', '#A78BFA'],
                    },
                  ]}
                />
              </div>
            </div>
          </div>
        </div>
      )}

      {/* C. NETWORK GEOGRAPHIC MAP */}
      {data?.networkMap && <RealGeoTrafficMap arcs={data.networkMap.arcs} geoNotice={data.networkMap.geoNotice} />}

      {/* B. LIVE TRAFFIC TABLE */}
      <div className="rounded-lg bg-[#09180F] border border-[#04BF55]/30 overflow-hidden">
        <div className="px-4 py-3 bg-[#0D2215] border-b border-[#04BF55]/20 flex flex-wrap items-center justify-between gap-2 text-xs">
          <div className="text-sm font-bold text-[#FFFFFF] flex items-center gap-2">
            <Network className="w-4 h-4 text-[#12DB69]" />
            B. Live Traffic &amp; Connection History
          </div>
          <div className="flex flex-wrap items-center gap-2 font-mono">
            {(['all', 'TCP', 'UDP', 'ICMP'] as const).map((p) => (
              <button
                key={p}
                type="button"
                onClick={() => setFilterProto(p)}
                className={`px-2 py-1 rounded border cursor-pointer ${
                  filterProto === p ? 'bg-[#04A84B] text-[#FFFFFF] border-[#12DB69]' : 'bg-[#06110A] text-[#8EB89C] border-[#04BF55]/25'
                }`}
              >
                {p}
              </button>
            ))}
            {(['all', 'ACTIVE', 'CLOSED'] as const).map((st) => (
              <button
                key={st}
                type="button"
                onClick={() => setFilterStatus(st)}
                className={`px-2 py-1 rounded border cursor-pointer ${
                  filterStatus === st ? 'bg-[#04A84B] text-[#FFFFFF] border-[#12DB69]' : 'bg-[#06110A] text-[#8EB89C] border-[#04BF55]/25'
                }`}
              >
                {st}
              </button>
            ))}
          </div>
        </div>

        <div className="overflow-x-auto max-h-[460px]">
          <table className="w-full text-left border-collapse font-mono text-[11px]">
            <thead>
              <tr className="border-b border-[#04BF55]/25 bg-[#06110A] text-[#12DB69]">
                <th className="py-2 px-3">Source IP : Port</th>
                <th className="py-2 px-3">Source Location</th>
                <th className="py-2 px-3">Destination IP : Port</th>
                <th className="py-2 px-3">Dest Location / ISP / Domain</th>
                <th className="py-2 px-3">Proto / Status</th>
                <th className="py-2 px-3">Upload / Download</th>
                <th className="py-2 px-3">Start Time (Local)</th>
                <th className="py-2 px-3">End Time (Local)</th>
                <th className="py-2 px-3">Security</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#04BF55]/15">
              {flows.length === 0 ? (
                <tr>
                  <td colSpan={9} className="py-6 text-center text-[#8EB89C]">
                    No observed traffic records matching filter.
                  </td>
                </tr>
              ) : (
                flows.map((f) => (
                  <tr key={f.flowUid} className="hover:bg-[#0D2215]/50">
                    <td className="py-2 px-3">
                      <div className="text-[#FFFFFF] font-semibold">
                        {f.sourceIp}:{f.sourcePort}
                      </div>
                      {f.sourceDeviceInfo && <div className="text-[10px] text-[#8EB89C]">{f.sourceDeviceInfo}</div>}
                    </td>
                    <td className="py-2 px-3 text-[#8EB89C]">{f.sourceLocation}</td>
                    <td className="py-2 px-3 text-[#38BDF8] font-semibold">
                      {f.destinationIp}:{f.destinationPort}
                    </td>
                    <td className="py-2 px-3">
                      <div className="text-[#EBF5EE]">{f.destinationLocation}</div>
                      <div className="text-[10px] text-[#8EB89C]">
                        {[f.domainName, f.isp].filter(Boolean).join(' · ') || '—'}
                      </div>
                    </td>
                    <td className="py-2 px-3">
                      <span className="text-[#FFFFFF]">{f.protocol}</span> ·{' '}
                      <span className={f.status === 'ACTIVE' ? 'text-[#12DB69]' : 'text-[#FDE047]'}>{f.status}</span>
                    </td>
                    <td className="py-2 px-3 text-[#EBF5EE]">
                      ↑ {formatBytes(f.uploadBytes)} / ↓ {formatBytes(f.downloadBytes)}
                    </td>
                    <td className="py-2 px-3 text-[#8EB89C]">
                      {f.startedAt ? new Date(f.startedAt).toLocaleString() : '—'}
                    </td>
                    <td className="py-2 px-3 text-[#8EB89C]">
                      {f.endedAt ? new Date(f.endedAt).toLocaleString() : 'Active'}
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
                        title={f.alertReason || 'Normal observed connection'}
                      >
                        {f.securityStatus !== 'NORMAL' ? <ShieldAlert className="w-3 h-3" /> : <AlertTriangle className="w-3 h-3 hidden" />}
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
