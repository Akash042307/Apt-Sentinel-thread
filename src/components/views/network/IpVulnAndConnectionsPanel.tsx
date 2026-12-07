import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Copy,
  Globe,
  Lock,
  Network,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  XCircle,
} from 'lucide-react';
import { safeFetchJson } from '../../../lib/apiClient.ts';

interface OpenPortEntry {
  port: number;
  protocol: string;
  service: string;
  process: string;
  risk: string;
}

interface VulnFinding {
  id: string;
  title: string;
  severity: string;
  port?: number | null;
  remediation: string;
}

interface IpVulnerabilityRequestItem {
  scanUid: string;
  targetIp: string;
  requestedBy: string;
  permissionStatus: 'PENDING' | 'ALLOWED' | 'DENIED' | 'EXPIRED' | string;
  respondedBy?: string | null;
  respondedAt?: string | null;
  expiresAt: string;
  hostname?: string | null;
  osInfo?: string | null;
  openPorts: OpenPortEntry[];
  vulnerabilities: VulnFinding[];
  firewallSummary?: { status?: string; profiles?: Array<{ name: string; enabled: boolean }> };
  defenderSummary?: { available?: boolean; realTimeProtection?: boolean; antivirusEnabled?: boolean };
  systemSummary?: { localIps?: string[]; cpuPercent?: number; ramPercent?: number; diskPercent?: number; activeSockets?: number };
  riskScore: number;
  scanCompletedAt?: string | null;
  createdAt?: string | null;
}

interface NetworkConnectionRow {
  sessionUid: string;
  deviceName: string;
  processName: string;
  pid: number;
  sourceIp: string;
  sourcePort: number;
  sourceAddress: string;
  destinationIp: string;
  destinationPort: number;
  destinationAddress: string;
  protocol: string;
  socketState: string;
  scope: string;
  status: 'connected' | 'disconnected' | string;
  connectedAt?: string | null;
  lastSeenAt?: string | null;
  disconnectedAt?: string | null;
}

export function IpVulnAndConnectionsPanel({
  suggestedIps = [],
}: {
  suggestedIps?: string[];
}) {
  const [ipInput, setIpInput] = useState(suggestedIps[0] || '');
  const [requests, setRequests] = useState<IpVulnerabilityRequestItem[]>([]);
  const [selectedScanUid, setSelectedScanUid] = useState<string | null>(null);
  const [submittingScan, setSubmittingScan] = useState(false);
  const [scanNotice, setScanNotice] = useState<string | null>(null);
  const [scanError, setScanError] = useState<string | null>(null);

  const [connections, setConnections] = useState<NetworkConnectionRow[]>([]);
  const [connStats, setConnStats] = useState({ connectedCount: 0, disconnectedCount: 0, lanCount: 0, wanCount: 0 });
  const [agentStatus, setAgentStatus] = useState<{ connected: boolean; lastSeenAt?: string | null; actor?: string | null }>({ connected: false });
  const [connFilter, setConnFilter] = useState<'all' | 'connected' | 'disconnected' | 'LAN' | 'WAN'>('all');
  const [loadingConns, setLoadingConns] = useState(false);

  const loadAll = useCallback(async (manual = false) => {
    if (manual) setLoadingConns(true);
    try {
      const [reqRes, connRes] = await Promise.all([
        safeFetchJson<{ requests: IpVulnerabilityRequestItem[]; agentStatus?: { connected: boolean; lastSeenAt?: string | null; actor?: string | null } }>(
          '/api/network/ip-vulnerability/requests?limit=15',
        ),
        safeFetchJson<{
          connectedCount: number;
          disconnectedCount: number;
          lanCount: number;
          wanCount: number;
          connections: NetworkConnectionRow[];
          agentStatus?: { connected: boolean; lastSeenAt?: string | null; actor?: string | null };
        }>('/api/network/connections'),
      ]);
      const reqList = reqRes.requests || [];
      setRequests(reqList);
      if (!selectedScanUid && reqList.length > 0) {
        setSelectedScanUid(reqList[0].scanUid);
      }
      if (connRes.agentStatus || reqRes.agentStatus) {
        setAgentStatus(connRes.agentStatus || reqRes.agentStatus || { connected: false });
      }
      setConnections(connRes.connections || []);
      setConnStats({
        connectedCount: connRes.connectedCount ?? 0,
        disconnectedCount: connRes.disconnectedCount ?? 0,
        lanCount: connRes.lanCount ?? 0,
        wanCount: connRes.wanCount ?? 0,
      });
    } catch {
      // ignore background poll failures
    } finally {
      if (manual) setLoadingConns(false);
    }
  }, [selectedScanUid]);

  useEffect(() => {
    if (!ipInput && suggestedIps.length > 0) {
      setIpInput(suggestedIps[0]);
    }
  }, [ipInput, suggestedIps]);

  useEffect(() => {
    void loadAll(false);
    const id = window.setInterval(() => void loadAll(false), 3000);
    return () => window.clearInterval(id);
  }, [loadAll]);

  const handleRequestIpVulnScan = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!ipInput.trim()) return;
    setScanError(null);
    setScanNotice(null);
    setSubmittingScan(true);
    try {
      const res = await safeFetchJson<{ scanRequest: IpVulnerabilityRequestItem }>(
        '/api/network/ip-vulnerability/request-permission',
        {
          method: 'POST',
          body: JSON.stringify({ target_ip: ipInput.trim(), ttl_seconds: 300 }),
        },
      );
      setSelectedScanUid(res.scanRequest.scanUid);
      setScanNotice(
        `Permission request (${res.scanRequest.scanUid}) sent for IP ${res.scanRequest.targetIp}. Click "Yes / Allow" on the Windows popup on that PC to run the real vulnerability scan.`,
      );
      await loadAll(false);
    } catch (err) {
      setScanError(err instanceof Error ? err.message : 'Unable to create permission request.');
    } finally {
      setSubmittingScan(false);
    }
  };

  const activeScan = requests.find((r) => r.scanUid === selectedScanUid) || requests[0] || null;
  const filteredConns = connections.filter((c) => {
    if (connFilter === 'connected') return c.status === 'connected';
    if (connFilter === 'disconnected') return c.status === 'disconnected';
    if (connFilter === 'LAN') return c.scope === 'LAN';
    if (connFilter === 'WAN') return c.scope === 'WAN';
    return true;
  });

  const uniqueChips = Array.from(new Set([...suggestedIps.filter(Boolean), '127.0.0.1']));

  return (
    <div className="space-y-5">
      {/* SECTION 1: REAL-WORLD PERMISSION-GATED IP VULNERABILITY SCANNER */}
      <div className="p-4 rounded-md bg-[#09180F] border border-[#04BF55]/35 space-y-4 text-xs">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-2 border-b border-[#04BF55]/20 pb-3">
          <div>
            <h2 className="text-sm font-bold text-[#FFFFFF] flex items-center gap-2">
              <Lock className="w-4 h-4 text-[#12DB69]" />
              Real-World Permission-Gated IP Address Vulnerability Scanner
            </h2>
            <p className="text-[#8EB89C] mt-0.5">
              Enter your IP address below → Windows popup asks explicit <strong>Allow / Deny</strong> permission on the target PC first → ONLY after approval runs a real open-port, process, Firewall, Defender &amp; vulnerability scan.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <span
              className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded border font-mono text-[11px] ${
                agentStatus.connected
                  ? 'bg-[#04BF55]/15 border-[#12DB69]/60 text-[#12DB69]'
                  : 'bg-[#FACC15]/10 border-[#FACC15]/40 text-[#FDE047]'
              }`}
              title={agentStatus.lastSeenAt ? `Last heartbeat: ${new Date(agentStatus.lastSeenAt).toLocaleTimeString()}` : 'Start real_permission_network_agent.py to receive Windows permission popups'}
            >
              <Activity className="w-3.5 h-3.5" />
              {agentStatus.connected ? 'Windows Agent: LIVE' : 'Windows Agent: OFFLINE'}
            </span>
            <button
              type="button"
              onClick={() => void navigator.clipboard.writeText('python backend/agent/real_permission_network_agent.py')}
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded bg-[#0D2215] border border-[#04BF55]/35 text-[#12DB69] font-mono text-[11px] hover:border-[#12DB69] w-fit cursor-pointer"
              title="Copy local Windows real-time agent command"
            >
              <Terminal className="w-3.5 h-3.5" />
              <span>python backend/agent/real_permission_network_agent.py</span>
              <Copy className="w-3 h-3" />
            </button>
          </div>
        </div>

        <form onSubmit={handleRequestIpVulnScan} className="space-y-2.5">
          <div className="flex flex-wrap gap-2">
            <input
              type="text"
              value={ipInput}
              onChange={(e) => setIpInput(e.target.value)}
              placeholder="Enter Your IP Address (e.g. 10.20.14.54 or 127.0.0.1)"
              required
              className="flex-1 min-w-[240px] px-3 py-2 rounded bg-[#0D2215] border border-[#04BF55]/35 text-[#FFFFFF] font-mono"
            />
            <button
              type="submit"
              disabled={submittingScan || !ipInput.trim()}
              className="cyber-btn-tactile px-4 py-2 rounded bg-[#04A84B] hover:bg-[#05C257] disabled:opacity-50 text-[#FFFFFF] font-semibold cursor-pointer"
            >
              {submittingScan ? 'Requesting Permission...' : 'Request Permission & Scan IP'}
            </button>
          </div>
          {uniqueChips.length > 0 && (
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="text-[#8EB89C]">Quick Select My IP:</span>
              {uniqueChips.map((ip) => (
                <button
                  key={ip}
                  type="button"
                  onClick={() => setIpInput(ip)}
                  className="px-2 py-0.5 rounded bg-[#0D2215] border border-[#04BF55]/30 text-[#12DB69] font-mono hover:border-[#12DB69] cursor-pointer"
                >
                  {ip}
                </button>
              ))}
            </div>
          )}
        </form>

        {scanNotice && <div className="p-2.5 rounded bg-[#04BF55]/15 border border-[#04BF55]/40 font-mono text-[#12DB69]">{scanNotice}</div>}
        {scanError && <div className="p-2.5 rounded bg-[#FF5252]/15 border border-[#FF5252]/40 font-mono text-[#FF8A8A]">{scanError}</div>}

        {/* Recent Requests Selector + Active Report */}
        {requests.length > 0 && (
          <div className="space-y-3">
            <div className="flex flex-wrap gap-1.5">
              {requests.slice(0, 6).map((r) => (
                <button
                  key={r.scanUid}
                  type="button"
                  onClick={() => setSelectedScanUid(r.scanUid)}
                  className={`px-2.5 py-1 rounded font-mono text-[11px] border cursor-pointer ${
                    activeScan?.scanUid === r.scanUid
                      ? 'bg-[#04A84B]/25 border-[#12DB69] text-[#FFFFFF]'
                      : 'bg-[#06110A] border-[#04BF55]/25 text-[#8EB89C]'
                  }`}
                >
                  {r.targetIp} · {r.permissionStatus}
                </button>
              ))}
            </div>

            {activeScan && (
              <div className="p-3.5 rounded bg-[#06110A] border border-[#04BF55]/30 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#04BF55]/20 pb-2">
                  <div>
                    <span className="font-mono font-bold text-sm text-[#FFFFFF]">{activeScan.targetIp}</span>
                    {activeScan.hostname && (
                      <span className="ml-2 font-mono text-[#12DB69]">({activeScan.hostname})</span>
                    )}
                    <div className="text-[11px] text-[#8EB89C] font-mono">
                      Request {activeScan.scanUid} · Requested by {activeScan.requestedBy}
                    </div>
                  </div>
                  <div className="flex items-center gap-2 font-mono">
                    {activeScan.permissionStatus === 'PENDING' && (
                      <span className="px-2.5 py-1 rounded bg-[#FACC15]/20 text-[#FDE047] border border-[#FACC15]/40">
                        WAITING FOR DEVICE PERMISSION POPUP...
                      </span>
                    )}
                    {activeScan.permissionStatus === 'DENIED' && (
                      <span className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-[#FF5252]/20 text-[#FF8A8A] border border-[#FF5252]/40">
                        <XCircle className="w-3.5 h-3.5" /> PERMISSION DENIED — SCAN BLOCKED
                      </span>
                    )}
                    {activeScan.permissionStatus === 'ALLOWED' && (
                      <>
                        <span className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-[#04BF55]/20 text-[#12DB69] border border-[#04BF55]/40">
                          <CheckCircle2 className="w-3.5 h-3.5" /> ALLOWED BY {activeScan.respondedBy || 'USER'}
                        </span>
                        <span
                          className={`px-2.5 py-1 rounded font-bold ${
                            activeScan.riskScore >= 60
                              ? 'bg-[#FF5252]/20 text-[#FF8A8A]'
                              : activeScan.riskScore >= 25
                                ? 'bg-[#FACC15]/20 text-[#FDE047]'
                                : 'bg-[#04BF55]/20 text-[#12DB69]'
                          }`}
                        >
                          Risk Score: {activeScan.riskScore}/100
                        </span>
                      </>
                    )}
                  </div>
                </div>

                {activeScan.permissionStatus === 'ALLOWED' && (
                  <div className="space-y-3">
                    <div className="grid grid-cols-1 md:grid-cols-3 gap-2.5 font-mono text-[11px]">
                      <div className="p-2.5 rounded bg-[#09180F] border border-[#04BF55]/20">
                        <div className="text-[#8EB89C]">Host &amp; OS</div>
                        <div className="text-[#FFFFFF] font-semibold mt-0.5">{activeScan.hostname || 'Host'}</div>
                        <div className="text-[#12DB69]">{activeScan.osInfo || 'Windows'}</div>
                      </div>
                      <div className="p-2.5 rounded bg-[#09180F] border border-[#04BF55]/20">
                        <div className="text-[#8EB89C]">Firewall &amp; Defender</div>
                        <div className="text-[#FFFFFF] mt-0.5">
                          Defender Real-Time:{' '}
                          <span className={activeScan.defenderSummary?.realTimeProtection ? 'text-[#12DB69]' : 'text-[#FF8A8A]'}>
                            {activeScan.defenderSummary?.realTimeProtection ? 'ON' : 'OFF/UNAVAILABLE'}
                          </span>
                        </div>
                        <div className="text-[#8EB89C]">
                          FW Profiles:{' '}
                          {(activeScan.firewallSummary?.profiles || [])
                            .map((p) => `${p.name}:${p.enabled ? 'ON' : 'OFF'}`)
                            .join(', ') || 'checked'}
                        </div>
                      </div>
                      <div className="p-2.5 rounded bg-[#09180F] border border-[#04BF55]/20">
                        <div className="text-[#8EB89C]">Live Resources &amp; Local IPs</div>
                        <div className="text-[#FFFFFF] mt-0.5">
                          CPU {activeScan.systemSummary?.cpuPercent ?? 0}% · RAM {activeScan.systemSummary?.ramPercent ?? 0}% · Disk {activeScan.systemSummary?.diskPercent ?? 0}%
                        </div>
                        <div className="text-[#38BDF8]">Active Sockets: {activeScan.systemSummary?.activeSockets ?? 0}</div>
                        {(activeScan.systemSummary?.localIps || []).length > 0 && (
                          <div className="text-[#8EB89C] text-[10px] mt-1 break-all">
                            Host IPs: {(activeScan.systemSummary?.localIps || []).filter((ip) => !ip.startsWith('fe80:')).slice(0, 5).join(', ')}
                          </div>
                        )}
                      </div>
                    </div>

                    {/* Vulnerabilities Found */}
                    <div className="space-y-1.5">
                      <div className="font-semibold text-[#FFFFFF] flex items-center gap-1.5">
                        {activeScan.vulnerabilities.length > 0 ? (
                          <ShieldAlert className="w-3.5 h-3.5 text-[#FDE047]" />
                        ) : (
                          <ShieldCheck className="w-3.5 h-3.5 text-[#12DB69]" />
                        )}
                        Vulnerability &amp; Exposure Findings ({activeScan.vulnerabilities.length})
                      </div>
                      {activeScan.vulnerabilities.length === 0 ? (
                        <div className="p-2 rounded bg-[#04BF55]/10 border border-[#04BF55]/30 text-[#12DB69] font-mono">
                          No critical exposures or misconfigurations detected on scanned ports and host controls.
                        </div>
                      ) : (
                        <div className="space-y-1">
                          {activeScan.vulnerabilities.map((v, idx) => (
                            <div key={`${v.id}-${idx}`} className="p-2 rounded bg-[#0D2215] border border-[#FACC15]/30 font-mono text-[11px]">
                              <div className="flex items-center justify-between">
                                <span className="text-[#FFFFFF] font-semibold">[{v.severity}] {v.title}</span>
                                <span className="text-[#8EB89C]">{v.id}</span>
                              </div>
                              <div className="text-[#8EB89C] mt-0.5">Fix: {v.remediation}</div>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>

                    {/* Open Ports Table */}
                    <div className="rounded bg-[#09180F] border border-[#04BF55]/25 overflow-hidden">
                      <div className="px-3 py-1.5 bg-[#0D2215] border-b border-[#04BF55]/20 font-semibold text-[#12DB69] font-mono">
                        Open Ports &amp; Listening Processes ({activeScan.openPorts.length})
                      </div>
                      <div className="overflow-x-auto max-h-48">
                        <table className="w-full text-left border-collapse font-mono text-[11px]">
                          <thead>
                            <tr className="border-b border-[#04BF55]/25 text-[#8EB89C]">
                              <th className="py-1.5 px-3">Port / Proto</th>
                              <th className="py-1.5 px-3">Service</th>
                              <th className="py-1.5 px-3">Process</th>
                              <th className="py-1.5 px-3">Risk</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-[#04BF55]/15">
                            {activeScan.openPorts.map((p, idx) => (
                              <tr key={`${p.port}-${idx}`}>
                                <td className="py-1.5 px-3 text-[#FFFFFF]">{p.port}/{p.protocol}</td>
                                <td className="py-1.5 px-3 text-[#12DB69]">{p.service}</td>
                                <td className="py-1.5 px-3 text-[#EBF5EE]">{p.process}</td>
                                <td className={`py-1.5 px-3 font-bold ${p.risk === 'CRITICAL' || p.risk === 'HIGH' ? 'text-[#FF8A8A]' : p.risk === 'MEDIUM' ? 'text-[#FDE047]' : 'text-[#12DB69]'}`}>
                                  {p.risk}
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </div>
                  </div>
                )}
              </div>
            )}
          </div>
        )}
      </div>

      {/* SECTION 2: NETWORK CONNECTED POINT (SOURCE <-> DESTINATION + CONNECT/DISCONNECT TIMES TABLE) */}
      <div className="p-4 rounded-md bg-[#09180F] border border-[#04BF55]/35 space-y-3 text-xs">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-bold text-[#FFFFFF] flex items-center gap-2">
              <Network className="w-4 h-4 text-[#38BDF8]" />
              Network Connected Point — Live Source &amp; Destination Connections Table
            </h2>
            <p className="text-[#8EB89C] mt-0.5">
              Real-time tracker showing every connected &amp; disconnected remote endpoint/socket, process owner, Source Address, Destination Address, Connect Time, and Disconnect Time.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-1.5 font-mono">
            {(['all', 'connected', 'disconnected', 'LAN', 'WAN'] as const).map((f) => (
              <button
                key={f}
                type="button"
                onClick={() => setConnFilter(f)}
                className={`px-2.5 py-1 rounded border text-[11px] uppercase cursor-pointer ${
                  connFilter === f
                    ? 'bg-[#04A84B] text-[#FFFFFF] border-[#12DB69]'
                    : 'bg-[#0D2215] text-[#8EB89C] border-[#04BF55]/25'
                }`}
              >
                {f}
              </button>
            ))}
            <button
              type="button"
              disabled={loadingConns}
              onClick={() => void loadAll(true)}
              className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-[#0D2215] border border-[#04BF55]/40 text-[#12DB69] cursor-pointer"
            >
              <RefreshCw className={`w-3 h-3 ${loadingConns ? 'animate-spin' : ''}`} />
              Sync Now
            </button>
          </div>
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5 font-mono">
          <div className="p-2.5 rounded bg-[#06110A] border border-[#04BF55]/25">
            <div className="text-[11px] text-[#8EB89C]">Connected Now</div>
            <div className="text-lg font-bold text-[#12DB69]">{connStats.connectedCount}</div>
          </div>
          <div className="p-2.5 rounded bg-[#06110A] border border-[#04BF55]/25">
            <div className="text-[11px] text-[#8EB89C]">Disconnected Logged</div>
            <div className="text-lg font-bold text-[#FDE047]">{connStats.disconnectedCount}</div>
          </div>
          <div className="p-2.5 rounded bg-[#06110A] border border-[#04BF55]/25">
            <div className="text-[11px] text-[#8EB89C]">LAN Connections</div>
            <div className="text-lg font-bold text-[#FFFFFF]">{connStats.lanCount}</div>
          </div>
          <div className="p-2.5 rounded bg-[#06110A] border border-[#38BDF8]/30">
            <div className="text-[11px] text-[#8EB89C]">WAN / Internet</div>
            <div className="text-lg font-bold text-[#38BDF8]">{connStats.wanCount}</div>
          </div>
        </div>

        <div className="rounded bg-[#06110A] border border-[#04BF55]/25 overflow-hidden">
          <div className="overflow-x-auto max-h-96">
            <table className="w-full text-left border-collapse font-mono text-[11px]">
              <thead>
                <tr className="border-b border-[#04BF55]/30 bg-[#0D2215] text-[#12DB69]">
                  <th className="py-2 px-3">Device / Process</th>
                  <th className="py-2 px-3">Source Address</th>
                  <th className="py-2 px-3">Destination Address</th>
                  <th className="py-2 px-3">Proto / Scope</th>
                  <th className="py-2 px-3">Status</th>
                  <th className="py-2 px-3">Connected Time</th>
                  <th className="py-2 px-3">Disconnected Time</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#04BF55]/15">
                {filteredConns.length === 0 ? (
                  <tr>
                    <td colSpan={7} className="py-5 text-center text-[#8EB89C]">
                      No network connections matching filter. Click Sync Now to refresh active sockets.
                    </td>
                  </tr>
                ) : (
                  filteredConns.map((c) => (
                    <tr key={c.sessionUid}>
                      <td className="py-2 px-3">
                        <div className="text-[#FFFFFF] font-semibold">{c.deviceName}</div>
                        <div className="text-[10px] text-[#8EB89C]">{c.processName} (PID {c.pid})</div>
                      </td>
                      <td className="py-2 px-3 text-[#EBF5EE]">{c.sourceAddress}</td>
                      <td className="py-2 px-3 text-[#38BDF8]">{c.destinationAddress}</td>
                      <td className="py-2 px-3 text-[#8EB89C]">{c.protocol} · {c.scope}</td>
                      <td className="py-2 px-3">
                        <span
                          className={`px-2 py-0.5 rounded font-bold ${
                            c.status === 'connected'
                              ? 'bg-[#04BF55]/20 text-[#12DB69]'
                              : 'bg-[#FACC15]/15 text-[#FDE047]'
                          }`}
                        >
                          {c.status.toUpperCase()}
                        </span>
                      </td>
                      <td className="py-2 px-3 text-[#EBF5EE]">
                        {c.connectedAt ? new Date(c.connectedAt).toLocaleString() : '—'}
                      </td>
                      <td className="py-2 px-3 text-[#8EB89C]">
                        {c.disconnectedAt ? new Date(c.disconnectedAt).toLocaleString() : 'Active'}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  );
}
