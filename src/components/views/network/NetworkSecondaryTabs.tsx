import { useEffect, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Download,
  FileUp,
  Globe,
  Laptop,
  Radar,
  RefreshCw,
  Search,
  Settings2,
  ShieldAlert,
  Terminal,
  Trash2,
} from 'lucide-react';
import { apiFetch, safeFetchJson } from '../../../lib/apiClient.ts';
import { ChartJsWidget } from './ChartJsWidgets.tsx';
import { IpVulnAndConnectionsPanel } from './IpVulnAndConnectionsPanel.tsx';
import { WiresharkThreePanel } from './WiresharkThreePanel.tsx';
import type {
  CapturedPacketItem,
  DiscoveredDeviceItem,
  IpIntelligenceData,
  NetworkAlertItem,
  NetworkStatisticsData,
  NmapScanRecord,
  NpcapCheckStatus,
  PacketDetailsTree,
  PcapAnalysisResult,
  ToolCheckStatus,
} from './types.ts';

/* 3. IP INTELLIGENCE TAB */
export function IpIntelligenceTab({ initialIp }: { initialIp?: string }) {
  const [ipInput, setIpInput] = useState(initialIp || '');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [intel, setIntel] = useState<IpIntelligenceData | null>(null);

  const handleLookup = async (e?: React.FormEvent, overrideIp?: string) => {
    if (e) e.preventDefault();
    const target = (overrideIp ?? ipInput).trim();
    if (!target) return;
    setLoading(true);
    setError(null);
    try {
      const res = await safeFetchJson<{ intelligence: IpIntelligenceData }>(
        `/api/network/ip-intelligence/${encodeURIComponent(target)}`,
      );
      setIntel(res.intelligence);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to analyze IP address.');
      setIntel(null);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (initialIp && initialIp.trim()) {
      setIpInput(initialIp);
      void handleLookup(undefined, initialIp);
    }
  }, [initialIp]);

  return (
    <div className="space-y-4">
      <form onSubmit={handleLookup} className="p-4 rounded-md bg-[#09180F] border border-[#04BF55]/30 space-y-3">
        <div className="text-sm font-semibold text-[#FFFFFF] flex items-center gap-2">
          <Globe className="w-4 h-4 text-[#04BF55]" />
          IP Address Intelligence &amp; Approximate Geolocation
        </div>
        <p className="text-xs text-[#8EB89C]">
          Uses Python <code className="text-[#12DB69]">ipaddress</code> classification. Private, loopback, and link-local IPs
          are strictly isolated and never transmitted to external GeoIP services.
        </p>
        <div className="flex flex-wrap gap-2">
          <input
            type="text"
            value={ipInput}
            onChange={(e) => setIpInput(e.target.value)}
            placeholder="Enter IPv4 or IPv6 (e.g. 192.168.1.1, 127.0.0.1, 8.8.8.8, 2606:4700:4700::1111)"
            className="flex-1 min-w-64 px-3 py-2 text-xs font-mono bg-[#0D2215] border border-[#04BF55]/30 rounded text-[#FFFFFF] focus:outline-none focus:border-[#04BF55]"
          />
          <button
            type="submit"
            disabled={loading}
            className="cyber-btn-tactile inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold rounded bg-[#04A84B] hover:bg-[#05C257] disabled:opacity-50 text-[#FFFFFF]"
          >
            <Search className="w-3.5 h-3.5" />
            {loading ? 'Analyzing...' : 'Analyze IP'}
          </button>
        </div>
      </form>

      {error && (
        <div className="p-3 rounded bg-[#FF5252]/10 border border-[#FF5252]/40 text-xs font-mono text-[#FF8A8A]">
          {error}
        </div>
      )}

      {intel && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <div className="p-4 rounded-md bg-[#09180F] border border-[#04BF55]/30 space-y-3 text-xs">
            <div className="flex items-center justify-between border-b border-[#04BF55]/20 pb-2">
              <span className="font-mono text-base font-bold text-[#FFFFFF]">{intel.ipAddress}</span>
              <span className="px-2 py-0.5 rounded bg-[#04BF55]/15 text-[#12DB69] border border-[#04BF55]/40 font-mono">
                {intel.classification} · {intel.scopeLabel}
              </span>
            </div>
            <div className="grid grid-cols-2 gap-2 font-mono">
              <div className="p-2 rounded bg-[#0D2215]">IP Version: <span className="text-[#FFFFFF]">IPv{intel.ipVersion}</span></div>
              <div className="p-2 rounded bg-[#0D2215]">Reputation: <span className="text-[#FFFFFF] uppercase">{intel.reputation}</span></div>
              <div className="p-2 rounded bg-[#0D2215]">Private: <span className="text-[#12DB69]">{String(intel.isPrivate)}</span></div>
              <div className="p-2 rounded bg-[#0D2215]">Public Global: <span className="text-[#12DB69]">{String(intel.isPublic)}</span></div>
              <div className="p-2 rounded bg-[#0D2215]">Loopback: <span className="text-[#FFFFFF]">{String(intel.isLoopback)}</span></div>
              <div className="p-2 rounded bg-[#0D2215]">Link-Local: <span className="text-[#FFFFFF]">{String(intel.isLinkLocal)}</span></div>
              <div className="p-2 rounded bg-[#0D2215]">Multicast: <span className="text-[#FFFFFF]">{String(intel.isMulticast)}</span></div>
              <div className="p-2 rounded bg-[#0D2215]">Reserved: <span className="text-[#FFFFFF]">{String(intel.isReserved)}</span></div>
            </div>
            {intel.iocContext && (
              <div className="p-2.5 rounded bg-[#0D2215] border border-[#04BF55]/25 text-[#EBF5EE]">
                Threat Context: {intel.iocContext}
              </div>
            )}
          </div>

          <div className="p-4 rounded-md bg-[#09180F] border border-[#04BF55]/30 space-y-3 text-xs">
            <div className="font-semibold text-[#FFFFFF] border-b border-[#04BF55]/20 pb-2">
              Approximate Public Geolocation &amp; Network Registry
            </div>
            <div className="p-2.5 rounded bg-[#0D2215] border border-[#04BF55]/25 font-mono text-[#12DB69]">
              {intel.geoStatus}
            </div>
            {intel.approximateGeolocation ? (
              <div className="grid grid-cols-2 gap-2 font-mono">
                <div className="p-2 rounded bg-[#0D2215]">Country: <span className="text-[#FFFFFF]">{intel.approximateGeolocation.country || 'N/A'}</span></div>
                <div className="p-2 rounded bg-[#0D2215]">Region: <span className="text-[#FFFFFF]">{intel.approximateGeolocation.region || 'N/A'}</span></div>
                <div className="p-2 rounded bg-[#0D2215]">City (Approx): <span className="text-[#FFFFFF]">{intel.approximateGeolocation.city || 'N/A'}</span></div>
                <div className="p-2 rounded bg-[#0D2215]">ASN: <span className="text-[#FFFFFF]">{intel.approximateGeolocation.asn || 'N/A'}</span></div>
                <div className="p-2 rounded bg-[#0D2215] col-span-2">ISP / Org: <span className="text-[#FFFFFF]">{intel.approximateGeolocation.isp || intel.approximateGeolocation.organization || 'N/A'}</span></div>
                <div className="p-2 rounded bg-[#0D2215] col-span-2">
                  Approx. Coordinates:{' '}
                  <span className="text-[#FFFFFF]">
                    {intel.approximateGeolocation.latitude ?? 'N/A'}, {intel.approximateGeolocation.longitude ?? 'N/A'}
                  </span>
                </div>
              </div>
            ) : null}
            <p className="text-[11px] text-[#8EB89C]/85">{intel.disclaimer}</p>
          </div>
        </div>
      )}

      <IpVulnAndConnectionsPanel suggestedIps={initialIp ? [initialIp] : []} />
    </div>
  );
}

/* 4. LOCAL NETWORK DEVICES TAB */
export function LocalDevicesTab({
  devices,
  disclaimer,
  onRefresh,
  busy,
}: {
  devices: DiscoveredDeviceItem[];
  disclaimer: string;
  onRefresh: () => void;
  busy: boolean;
}) {
  const stateBadge = (state: string) => {
    if (state === 'currently_observed') return 'bg-[#04BF55]/20 text-[#12DB69] border-[#04BF55]/40';
    if (state === 'discovered') return 'bg-[#38BDF8]/15 text-[#7DD3FC] border-[#38BDF8]/40';
    if (state === 'previously_observed') return 'bg-[#FACC15]/15 text-[#FDE047] border-[#FACC15]/40';
    return 'bg-[#0D2215] text-[#8EB89C] border-[#04BF55]/25';
  };

  return (
    <div className="space-y-4">
      <div className="p-4 rounded-md bg-[#09180F] border border-[#04BF55]/30 flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-sm font-semibold text-[#FFFFFF] flex items-center gap-2">
            <Laptop className="w-4 h-4 text-[#04BF55]" />
            Local Network Devices (ARP, Packet Metadata &amp; Authorized Nmap)
          </h2>
          <p className="text-xs text-[#8EB89C] mt-1">{disclaimer}</p>
        </div>
        <button
          type="button"
          disabled={busy}
          onClick={onRefresh}
          className="cyber-btn-tactile inline-flex items-center gap-1.5 px-3 py-2 text-xs font-semibold rounded bg-[#04A84B] hover:bg-[#05C257] disabled:opacity-50 text-[#FFFFFF]"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${busy ? 'animate-spin' : ''}`} />
          Refresh Local ARP Table
        </button>
      </div>

      <div className="rounded-md bg-[#09180F] border border-[#04BF55]/25 overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-[#04BF55]/30 bg-[#0D2215] text-[#12DB69] font-semibold">
                <th className="py-2.5 px-3">Device IP</th>
                <th className="py-2.5 px-3">MAC Address</th>
                <th className="py-2.5 px-3">Hostname</th>
                <th className="py-2.5 px-3">Vendor</th>
                <th className="py-2.5 px-3">Classification</th>
                <th className="py-2.5 px-3">Observation State</th>
                <th className="py-2.5 px-3">Activity</th>
                <th className="py-2.5 px-3">Last Observed</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#04BF55]/15">
              {devices.length === 0 ? (
                <tr>
                  <td colSpan={8} className="py-8 text-center text-[#8EB89C] font-mono">
                    No local devices observed yet. Click Refresh Local ARP Table or run authorized Nmap discovery.
                  </td>
                </tr>
              ) : (
                devices.map((d) => (
                  <tr key={d.ipAddress} className="hover:bg-[#0D2215]/70">
                    <td className="py-2 px-3 font-mono text-[#FFFFFF]">{d.ipAddress}</td>
                    <td className="py-2 px-3 font-mono text-[#12DB69]">{d.macAddress || 'Unavailable (L3 only)'}</td>
                    <td className="py-2 px-3 text-[#EBF5EE]">{d.hostname || 'Unresolved'}</td>
                    <td className="py-2 px-3 text-[#8EB89C]">{d.vendor || 'Unknown'}</td>
                    <td className="py-2 px-3 font-mono text-[#EBF5EE]">{d.networkClassification}</td>
                    <td className="py-2 px-3">
                      <span className={`px-2 py-0.5 rounded border text-[10px] font-mono uppercase ${stateBadge(d.deviceState)}`}>
                        {d.deviceState.replace(/_/g, ' ')}
                      </span>
                    </td>
                    <td className="py-2 px-3 font-mono text-[#8EB89C]">
                      {d.packetCount} pkts · {(d.bytesTransferred / 1024).toFixed(1)} KB ({d.discoverySource})
                    </td>
                    <td className="py-2 px-3 font-mono text-[#8EB89C]">{d.lastSeen ? new Date(d.lastSeen).toLocaleTimeString() : 'N/A'}</td>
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

/* 5. NMAP DISCOVERY TAB */
export function NmapDiscoveryTab({
  nmapStatus,
  authorizedSubnets,
  scans,
  onReload,
}: {
  nmapStatus: ToolCheckStatus;
  authorizedSubnets: string[];
  scans: NmapScanRecord[];
  onReload: () => void;
}) {
  const [cidr, setCidr] = useState(authorizedSubnets[0] || '192.168.1.0/24');
  const [authorized, setAuthorized] = useState(false);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const handleScan = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setNotice(null);
    setError(null);
    try {
      const res = await safeFetchJson<{ scan: NmapScanRecord }>('/api/network/discovery/start', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ target_cidr: cidr, authorized_confirmed: authorized }),
        timeoutMs: 65000,
      });
      setNotice(`Completed ${res.scan.command}: discovered ${res.scan.hostsDiscovered} active host(s).`);
      onReload();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Nmap discovery failed.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-4">
      <div className="p-4 rounded-md bg-[#09180F] border border-[#04BF55]/30 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="text-sm font-semibold text-[#FFFFFF] flex items-center gap-2">
            <Radar className="w-4 h-4 text-[#04BF55]" />
            Nmap Authorized Host Discovery (<code className="text-[#12DB69]">nmap -sn</code>)
          </div>
          <span
            className={`px-2 py-0.5 rounded text-xs font-mono border ${
              nmapStatus.installed
                ? 'bg-[#04BF55]/15 text-[#12DB69] border-[#04BF55]/40'
                : 'bg-[#FACC15]/15 text-[#FDE047] border-[#FACC15]/40'
            }`}
          >
            {nmapStatus.installed ? nmapStatus.version || 'Nmap Installed' : 'Nmap Not Installed'}
          </span>
        </div>

        {!nmapStatus.installed && (
          <div className="p-3 rounded bg-[#FACC15]/10 border border-[#FACC15]/40 text-xs text-[#FDE047]">
            {nmapStatus.error || 'Install Nmap for Windows 11 to enable authorized local subnet ping-sweep host discovery.'}
          </div>
        )}

        <form onSubmit={handleScan} className="space-y-3 text-xs">
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-[#8EB89C]">Detected Authorized Subnets:</span>
            {authorizedSubnets.length === 0 ? (
              <span className="font-mono text-[#8EB89C]">None detected automatically</span>
            ) : (
              authorizedSubnets.map((sub) => (
                <button
                  key={sub}
                  type="button"
                  onClick={() => setCidr(sub)}
                  className="px-2 py-0.5 rounded bg-[#0D2215] border border-[#04BF55]/30 text-[#12DB69] font-mono hover:border-[#12DB69]"
                >
                  {sub}
                </button>
              ))
            )}
          </div>
          <div className="flex flex-wrap gap-2">
            <input
              type="text"
              value={cidr}
              onChange={(e) => setCidr(e.target.value)}
              placeholder="Authorized private CIDR (e.g. 192.168.1.0/24)"
              className="flex-1 min-w-56 px-3 py-2 font-mono bg-[#0D2215] border border-[#04BF55]/30 rounded text-[#FFFFFF]"
            />
            <button
              type="submit"
              disabled={busy || !nmapStatus.installed || !authorized}
              className="cyber-btn-tactile px-4 py-2 font-semibold rounded bg-[#04A84B] hover:bg-[#05C257] disabled:opacity-50 text-[#FFFFFF]"
            >
              {busy ? 'Scanning Subnet...' : 'Run Safe Host Discovery (-sn)'}
            </button>
          </div>
          <label className="flex items-center gap-2 text-[#EBF5EE] cursor-pointer">
            <input
              type="checkbox"
              checked={authorized}
              onChange={(e) => setAuthorized(e.target.checked)}
              className="accent-[#04BF55]"
            />
            I confirm I own or have explicit authorization to run safe ICMP/ARP host discovery (`nmap -sn`) on this subnet.
          </label>
        </form>
      </div>

      {notice && <div className="p-3 rounded bg-[#04BF55]/15 border border-[#04BF55]/40 text-xs font-mono text-[#12DB69]">{notice}</div>}
      {error && <div className="p-3 rounded bg-[#FF5252]/10 border border-[#FF5252]/40 text-xs font-mono text-[#FF8A8A]">{error}</div>}

      <div className="space-y-3">
        {scans.map((scan) => (
          <div key={scan.scanUid} className="rounded-md bg-[#09180F] border border-[#04BF55]/25 overflow-hidden text-xs">
            <div className="px-4 py-2.5 bg-[#0D2215] border-b border-[#04BF55]/20 flex flex-wrap justify-between gap-2 font-mono">
              <span className="text-[#FFFFFF] font-semibold">
                {scan.command} · <span className="text-[#12DB69]">{scan.hostsDiscovered} host(s) up</span>
              </span>
              <span className="text-[#8EB89C]">
                {scan.status.toUpperCase()} · {scan.startedAt ? new Date(scan.startedAt).toLocaleString() : ''}
              </span>
            </div>
            {scan.errorMessage ? (
              <div className="p-3 text-[#FF8A8A] font-mono">{scan.errorMessage}</div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse">
                  <thead>
                    <tr className="border-b border-[#04BF55]/20 text-[#8EB89C]">
                      <th className="py-2 px-3">IP Address</th>
                      <th className="py-2 px-3">MAC Address</th>
                      <th className="py-2 px-3">Vendor</th>
                      <th className="py-2 px-3">Hostname</th>
                      <th className="py-2 px-3">Status</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#04BF55]/10">
                    {scan.hosts.map((h) => (
                      <tr key={h.ipAddress}>
                        <td className="py-1.5 px-3 font-mono text-[#FFFFFF]">{h.ipAddress}</td>
                        <td className="py-1.5 px-3 font-mono text-[#12DB69]">{h.macAddress || 'N/A'}</td>
                        <td className="py-1.5 px-3 text-[#8EB89C]">{h.vendor || 'Unknown'}</td>
                        <td className="py-1.5 px-3 text-[#EBF5EE]">{h.hostname || 'N/A'}</td>
                        <td className="py-1.5 px-3 font-mono text-[#12DB69] uppercase">{h.status}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        ))}
      </div>
    </div>
  );
}

/* 6. PROTOCOL ANALYSIS TAB */
export function ProtocolAnalysisTab({ stats }: { stats: NetworkStatisticsData | null }) {
  const protocols = stats?.protocols || [];
  return (
    <div className="space-y-4">
      <div className="p-4 rounded-md bg-[#09180F] border border-[#04BF55]/30 flex flex-wrap items-center justify-between gap-2 text-xs">
        <div>
          <h2 className="text-sm font-semibold text-[#FFFFFF]">Protocol Breakdown (Wireshark Dissector Statistics)</h2>
          <p className="text-[#8EB89C] mt-1">
            Encrypted HTTPS/TLS/QUIC application payloads remain encrypted unless legitimate TLS key-logging is configured.
          </p>
        </div>
        <span className="font-mono text-[#12DB69]">{stats?.totalPackets ?? 0} total packet(s) analyzed</span>
      </div>

      <div className="rounded-md bg-[#09180F] border border-[#04BF55]/25 overflow-hidden">
        <table className="w-full text-left border-collapse text-xs">
          <thead>
            <tr className="border-b border-[#04BF55]/30 bg-[#0D2215] text-[#12DB69]">
              <th className="py-2.5 px-3">Protocol Name</th>
              <th className="py-2.5 px-3 text-right">Packet Count</th>
              <th className="py-2.5 px-3 text-right">Traffic %</th>
              <th className="py-2.5 px-3 text-right">Bytes Transferred</th>
              <th className="py-2.5 px-3">Latest Activity</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[#04BF55]/15">
            {protocols.length === 0 ? (
              <tr>
                <td colSpan={5} className="py-8 text-center text-[#8EB89C] font-mono">
                  No protocol counters recorded yet. Start live capture or analyze a PCAP file.
                </td>
              </tr>
            ) : (
              protocols.map((p) => (
                <tr key={p.protocol} className="hover:bg-[#0D2215]/70">
                  <td className="py-2 px-3 font-mono font-semibold text-[#FFFFFF]">{p.protocol}</td>
                  <td className="py-2 px-3 font-mono text-right text-[#12DB69]">{p.packetCount}</td>
                  <td className="py-2 px-3 font-mono text-right text-[#EBF5EE]">{p.percentage}%</td>
                  <td className="py-2 px-3 font-mono text-right text-[#8EB89C]">{p.bytesTransferred.toLocaleString()} B</td>
                  <td className="py-2 px-3 font-mono text-[#8EB89C]">{p.latestActivity || 'N/A'}</td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}

/* 7. TRAFFIC ANALYTICS TAB (Chart.js) */
export function TrafficAnalyticsTab({ stats }: { stats: NetworkStatisticsData | null }) {
  const timeline = stats?.timeline || [];
  const protocols = (stats?.protocols || []).slice(0, 8);
  const topSrc = (stats?.topSourceIps || []).slice(0, 8);
  const topDst = (stats?.topDestIps || []).slice(0, 8);
  const topPorts = (stats?.topDestPorts || []).slice(0, 8);

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 md:grid-cols-4 lg:grid-cols-7 gap-3 text-xs">
        {[
          ['Total Packets', stats?.totalPackets ?? 0],
          ['Incoming', stats?.incomingPackets ?? 0],
          ['Outgoing', stats?.outgoingPackets ?? 0],
          ['Total Bytes', `${((stats?.totalBytes ?? 0) / 1024).toFixed(1)} KB`],
          ['Avg Packet', `${stats?.averagePacketSize ?? 0} B`],
          ['Packets / sec', stats?.packetsPerSecond ?? 0],
          ['Bytes / sec', `${((stats?.bytesPerSecond ?? 0) / 1024).toFixed(1)} KB/s`],
        ].map(([label, val]) => (
          <div key={String(label)} className="p-3 rounded-md bg-[#09180F] border border-[#04BF55]/25">
            <div className="text-[#8EB89C]">{label}</div>
            <div className="text-lg font-bold font-mono text-[#FFFFFF] mt-1">{val}</div>
          </div>
        ))}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="p-4 rounded-md bg-[#09180F] border border-[#04BF55]/25 space-y-2">
          <div className="text-xs font-semibold text-[#FFFFFF]">Traffic Over Time (Packets / sec buckets)</div>
          <div className="h-60">
            <ChartJsWidget
              type="line"
              labels={timeline.map((t) => t.timestamp)}
              datasets={[
                {
                  label: 'Packets',
                  data: timeline.map((t) => t.packets),
                  borderColor: '#04BF55',
                  backgroundColor: 'rgba(4, 191, 85, 0.2)',
                  borderWidth: 2,
                  tension: 0.25,
                  fill: true,
                },
              ]}
            />
          </div>
        </div>

        <div className="p-4 rounded-md bg-[#09180F] border border-[#04BF55]/25 space-y-2">
          <div className="text-xs font-semibold text-[#FFFFFF]">Top Protocols Distribution (Chart.js)</div>
          <div className="h-60">
            <ChartJsWidget
              type="doughnut"
              labels={protocols.map((p) => p.protocol)}
              datasets={[
                {
                  label: 'Packets',
                  data: protocols.map((p) => p.packetCount),
                  backgroundColor: ['#04BF55', '#12DB69', '#38BDF8', '#FACC15', '#FB923C', '#A78BFA', '#F472B6', '#94A3B8'],
                },
              ]}
            />
          </div>
        </div>

        <div className="p-4 rounded-md bg-[#09180F] border border-[#04BF55]/25 space-y-2">
          <div className="text-xs font-semibold text-[#FFFFFF]">Top Source &amp; Destination IPs</div>
          <div className="h-60">
            <ChartJsWidget
              type="bar"
              labels={Array.from(new Set([...topSrc.map((s) => s.ip), ...topDst.map((d) => d.ip)])).slice(0, 8)}
              datasets={[
                {
                  label: 'Source IP Packets',
                  data: Array.from(new Set([...topSrc.map((s) => s.ip), ...topDst.map((d) => d.ip)]))
                    .slice(0, 8)
                    .map((ip) => topSrc.find((s) => s.ip === ip)?.count ?? 0),
                  backgroundColor: '#04BF55',
                },
                {
                  label: 'Dest IP Packets',
                  data: Array.from(new Set([...topSrc.map((s) => s.ip), ...topDst.map((d) => d.ip)]))
                    .slice(0, 8)
                    .map((ip) => topDst.find((d) => d.ip === ip)?.count ?? 0),
                  backgroundColor: '#38BDF8',
                },
              ]}
            />
          </div>
        </div>

        <div className="p-4 rounded-md bg-[#09180F] border border-[#04BF55]/25 space-y-2">
          <div className="text-xs font-semibold text-[#FFFFFF]">Top Destination Ports</div>
          <div className="h-60">
            <ChartJsWidget
              type="bar"
              labels={topPorts.map((p) => `Port ${p.port}`)}
              datasets={[
                {
                  label: 'Packets',
                  data: topPorts.map((p) => p.count),
                  backgroundColor: '#12DB69',
                },
              ]}
            />
          </div>
        </div>
      </div>
    </div>
  );
}

/* 8. PCAP ANALYZER TAB */
export function PcapAnalyzerTab({
  tsharkStatus,
  onInspectIp,
}: {
  tsharkStatus: ToolCheckStatus;
  onInspectIp: (ip: string) => void;
}) {
  const [file, setFile] = useState<File | null>(null);
  const [displayFilter, setDisplayFilter] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [analysis, setAnalysis] = useState<PcapAnalysisResult | null>(null);
  const [selectedFrame, setSelectedFrame] = useState<number | null>(null);
  const [details, setDetails] = useState<PacketDetailsTree | null>(null);
  const [detailsLoading, setDetailsLoading] = useState(false);
  const [showBytes, setShowBytes] = useState(false);

  const handleAnalyze = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!file) return;
    setBusy(true);
    setError(null);
    setDetails(null);
    setSelectedFrame(null);
    try {
      const form = new FormData();
      form.append('file', file);
      form.append('display_filter', displayFilter);
      const resp = await apiFetch('/api/network/pcap/upload', { method: 'POST', body: form });
      const data = (await resp.json()) as { analysis?: PcapAnalysisResult; detail?: string };
      if (!resp.ok || !data.analysis) {
        throw new Error(data.detail || `PCAP analysis failed (HTTP ${resp.status}).`);
      }
      setAnalysis(data.analysis);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'PCAP upload failed.');
    } finally {
      setBusy(false);
    }
  };

  const loadPacketDetail = async (pkt: CapturedPacketItem, bytesFlag = showBytes) => {
    if (!analysis) return;
    setSelectedFrame(pkt.frameNumber);
    setDetailsLoading(true);
    try {
      const res = await safeFetchJson<{ details: PacketDetailsTree }>(
        `/api/network/capture/packets/${pkt.frameNumber}?session_uid=${encodeURIComponent(analysis.sessionUid)}&include_bytes=${bytesFlag}`,
      );
      setDetails(res.details);
    } catch {
      setDetails(null);
    } finally {
      setDetailsLoading(false);
    }
  };

  return (
    <div className="space-y-4">
      <form onSubmit={handleAnalyze} className="p-4 rounded-md bg-[#09180F] border border-[#04BF55]/30 space-y-3 text-xs">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="text-sm font-semibold text-[#FFFFFF] flex items-center gap-2">
            <FileUp className="w-4 h-4 text-[#04BF55]" />
            PCAP / PCAPNG File Analyzer (Powered by Wireshark TShark)
          </div>
          {!tsharkStatus.installed && <span className="text-[#FDE047] font-mono">TShark Required</span>}
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <input
            type="file"
            accept=".pcap,.pcapng,.cap"
            onChange={(e) => setFile(e.target.files?.[0] || null)}
            className="text-[#EBF5EE] file:mr-3 file:py-1.5 file:px-3 file:rounded file:border file:border-[#04BF55]/40 file:bg-[#0D2215] file:text-[#12DB69]"
          />
          <input
            type="text"
            value={displayFilter}
            onChange={(e) => setDisplayFilter(e.target.value)}
            placeholder="Optional TShark display filter (e.g. dns or tcp.port == 443)"
            className="flex-1 min-w-56 px-3 py-2 font-mono bg-[#0D2215] border border-[#04BF55]/30 rounded text-[#FFFFFF]"
          />
          <button
            type="submit"
            disabled={busy || !file}
            className="cyber-btn-tactile px-4 py-2 font-semibold rounded bg-[#04A84B] hover:bg-[#05C257] disabled:opacity-50 text-[#FFFFFF]"
          >
            {busy ? 'Dissecting PCAP...' : 'Analyze PCAP'}
          </button>
        </div>
      </form>

      {error && <div className="p-3 rounded bg-[#FF5252]/10 border border-[#FF5252]/40 text-xs font-mono text-[#FF8A8A]">{error}</div>}

      {analysis && (
        <div className="space-y-4">
          <div className="p-3 rounded-md bg-[#09180F] border border-[#04BF55]/30 flex flex-wrap items-center justify-between gap-2 text-xs font-mono">
            <div className="text-[#FFFFFF]">
              File: <span className="text-[#12DB69]">{analysis.filename}</span> · {analysis.totalPackets} packet(s) ·{' '}
              {(analysis.totalBytes / 1024).toFixed(1)} KB · {analysis.alertsTriggered.length} alert(s)
            </div>
            <button
              type="button"
              onClick={async () => {
                const resp = await apiFetch(
                  `/api/network/capture/export?session_uid=${encodeURIComponent(analysis.sessionUid)}&fmt=csv`,
                );
                if (!resp.ok) return;
                const blob = await resp.blob();
                const url = URL.createObjectURL(blob);
                const a = document.createElement('a');
                a.href = url;
                a.download = `${analysis.sessionUid}.csv`;
                a.click();
                URL.revokeObjectURL(url);
              }}
              className="inline-flex items-center gap-1.5 px-3 py-1 rounded bg-[#0D2215] border border-[#04BF55]/40 text-[#12DB69] hover:border-[#12DB69]"
            >
              <Download className="w-3.5 h-3.5" />
              Export Filtered CSV
            </button>
          </div>

          <WiresharkThreePanel
            packets={analysis.packets}
            selectedFrame={selectedFrame}
            onSelectPacket={(pkt) => loadPacketDetail(pkt)}
            details={details}
            detailsLoading={detailsLoading}
            allowBytesToggle
            showBytes={showBytes}
            onToggleBytes={(next) => {
              setShowBytes(next);
              const pkt = analysis.packets.find((p) => p.frameNumber === selectedFrame);
              if (pkt) void loadPacketDetail(pkt, next);
            }}
            onInspectIp={onInspectIp}
          />
        </div>
      )}
    </div>
  );
}

/* 9. APT NETWORK ALERTS TAB */
export function NetworkAlertsTab({
  alerts,
  onUpdateStatus,
}: {
  alerts: NetworkAlertItem[];
  onUpdateStatus: (alertId: string, nextStatus: string) => void;
}) {
  const sevCls = (sev: string) => {
    if (sev === 'CRITICAL') return 'bg-[#FF5252]/20 text-[#FF8A8A] border-[#FF5252]/50';
    if (sev === 'HIGH') return 'bg-[#FB923C]/20 text-[#FDBA74] border-[#FB923C]/50';
    if (sev === 'MEDIUM') return 'bg-[#FACC15]/15 text-[#FDE047] border-[#FACC15]/40';
    return 'bg-[#04BF55]/15 text-[#12DB69] border-[#04BF55]/40';
  };

  return (
    <div className="space-y-4">
      <div className="p-4 rounded-md bg-[#09180F] border border-[#04BF55]/30 text-xs">
        <div className="text-sm font-semibold text-[#FFFFFF] flex items-center gap-2">
          <ShieldAlert className="w-4 h-4 text-[#04BF55]" />
          Evidence-Based APT Network Alerts
        </div>
        <p className="text-[#8EB89C] mt-1">
          Alerts are triggered strictly by observed packet/flow evidence (Threat IOC hits, multi-port fan-out bursts,
          high-entropy DNS queries, or elevated transfer anomalies). Public IPs are never flagged merely for being public.
        </p>
      </div>

      <div className="rounded-md bg-[#09180F] border border-[#04BF55]/25 overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-[#04BF55]/30 bg-[#0D2215] text-[#12DB69]">
                <th className="py-2.5 px-3">Alert ID</th>
                <th className="py-2.5 px-3">Timestamp</th>
                <th className="py-2.5 px-3">Source → Dest</th>
                <th className="py-2.5 px-3">Protocol</th>
                <th className="py-2.5 px-3">Rule &amp; Evidence</th>
                <th className="py-2.5 px-3">Severity / Risk</th>
                <th className="py-2.5 px-3">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#04BF55]/15">
              {alerts.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-8 text-center text-[#8EB89C] font-mono">
                    No evidence-based network alerts recorded yet.
                  </td>
                </tr>
              ) : (
                alerts.map((al) => (
                  <tr key={al.alertId} className="hover:bg-[#0D2215]/70">
                    <td className="py-2 px-3 font-mono text-[#12DB69] whitespace-nowrap">{al.alertId}</td>
                    <td className="py-2 px-3 font-mono text-[#8EB89C] whitespace-nowrap">
                      {al.timestamp ? new Date(al.timestamp).toLocaleString() : 'N/A'}
                    </td>
                    <td className="py-2 px-3 font-mono text-[#FFFFFF] whitespace-nowrap">
                      {al.sourceIp || 'N/A'} → {al.destIp || 'N/A'}
                    </td>
                    <td className="py-2 px-3 font-mono text-[#8EB89C]">{al.protocol}</td>
                    <td className="py-2 px-3">
                      <div className="font-mono font-semibold text-[#FFFFFF]">{al.detectionRule}</div>
                      <div className="text-[#8EB89C] mt-0.5">{al.evidence}</div>
                    </td>
                    <td className="py-2 px-3 whitespace-nowrap">
                      <span className={`px-2 py-0.5 rounded border text-[10px] font-mono font-bold ${sevCls(al.severity)}`}>
                        {al.severity} · {al.riskScore}
                      </span>
                    </td>
                    <td className="py-2 px-3">
                      <select
                        value={al.investigationStatus}
                        onChange={(e) => onUpdateStatus(al.alertId, e.target.value)}
                        className="px-2 py-1 rounded bg-[#0D2215] border border-[#04BF55]/30 text-[#FFFFFF] text-[11px]"
                      >
                        <option value="New">New</option>
                        <option value="Investigating">Investigating</option>
                        <option value="Contained">Contained</option>
                        <option value="Resolved">Resolved</option>
                        <option value="False Positive">False Positive</option>
                      </select>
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

/* 10. CAPTURE SETTINGS & WINDOWS 11 SETUP TAB */
export function CaptureSettingsTab({
  tshark,
  npcap,
  nmap,
  authorizedSubnets,
  onCleanup,
  cleanupMsg,
}: {
  tshark: ToolCheckStatus;
  npcap: NpcapCheckStatus;
  nmap: ToolCheckStatus;
  authorizedSubnets: string[];
  onCleanup: () => void;
  cleanupMsg: string | null;
}) {
  return (
    <div className="space-y-4 text-xs">
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <div className="p-4 rounded-md bg-[#09180F] border border-[#04BF55]/25 space-y-2">
          <div className="font-semibold text-[#FFFFFF] flex items-center gap-2">
            {tshark.installed ? <CheckCircle2 className="w-4 h-4 text-[#12DB69]" /> : <AlertTriangle className="w-4 h-4 text-[#FACC15]" />}
            Wireshark / TShark
          </div>
          <div className="font-mono text-[#8EB89C]">{tshark.installed ? tshark.version : tshark.error}</div>
        </div>
        <div className="p-4 rounded-md bg-[#09180F] border border-[#04BF55]/25 space-y-2">
          <div className="font-semibold text-[#FFFFFF] flex items-center gap-2">
            {npcap.installed ? <CheckCircle2 className="w-4 h-4 text-[#12DB69]" /> : <AlertTriangle className="w-4 h-4 text-[#FACC15]" />}
            Npcap Windows Driver
          </div>
          <div className="font-mono text-[#8EB89C]">{npcap.message}</div>
        </div>
        <div className="p-4 rounded-md bg-[#09180F] border border-[#04BF55]/25 space-y-2">
          <div className="font-semibold text-[#FFFFFF] flex items-center gap-2">
            {nmap.installed ? <CheckCircle2 className="w-4 h-4 text-[#12DB69]" /> : <AlertTriangle className="w-4 h-4 text-[#FACC15]" />}
            Nmap Host Discovery
          </div>
          <div className="font-mono text-[#8EB89C]">{nmap.installed ? nmap.version : nmap.error}</div>
        </div>
      </div>

      <div className="p-4 rounded-md bg-[#09180F] border border-[#04BF55]/30 space-y-3">
        <div className="text-sm font-semibold text-[#FFFFFF] flex items-center gap-2">
          <Terminal className="w-4 h-4 text-[#04BF55]" />
          Windows 11 Setup &amp; Least-Privilege Permission Guide
        </div>
        <ol className="list-decimal list-inside space-y-1.5 text-[#EBF5EE]">
          <li>Install Wireshark (includes <code className="text-[#12DB69]">tshark.exe</code> &amp; <code className="text-[#12DB69]">dumpcap.exe</code>): <code className="text-[#12DB69]">winget install WiresharkFoundation.Wireshark</code></li>
          <li>During Npcap setup (or standalone from <code className="text-[#12DB69]">npcap.com</code>), keep <strong>WinPcap API-compatible Mode</strong> checked. Leave &quot;Restrict Npcap driver access to Administrators only&quot; unchecked if running APT Sentinel as a standard Windows user, or add your operator account cleanly.</li>
          <li>Install Nmap: <code className="text-[#12DB69]">winget install Insecure.Nmap</code></li>
          <li>Verify in PowerShell: <code className="text-[#12DB69]">tshark --version</code>, <code className="text-[#12DB69]">tshark -D</code>, and <code className="text-[#12DB69]">nmap --version</code>.</li>
        </ol>
      </div>

      <div className="p-4 rounded-md bg-[#09180F] border border-[#04BF55]/30 flex flex-wrap items-center justify-between gap-3">
        <div className="space-y-1">
          <div className="font-semibold text-[#FFFFFF] flex items-center gap-2">
            <Settings2 className="w-4 h-4 text-[#04BF55]" />
            Retention &amp; Allowlist Policy
          </div>
          <div className="text-[#8EB89C] font-mono">
            Authorized Subnets: {authorizedSubnets.join(', ') || 'None detected'} · Payload Capture: Disabled by Default
          </div>
        </div>
        <button
          type="button"
          onClick={onCleanup}
          className="cyber-btn-tactile inline-flex items-center gap-1.5 px-3 py-2 rounded bg-[#0D2215] hover:bg-[#04A84B] text-[#12DB69] hover:text-[#FFFFFF] border border-[#04BF55]/40 font-semibold"
        >
          <Trash2 className="w-3.5 h-3.5" />
          Run Retention Cleanup
        </button>
      </div>
      {cleanupMsg && <div className="p-2.5 rounded bg-[#04BF55]/15 border border-[#04BF55]/40 font-mono text-[#12DB69]">{cleanupMsg}</div>}
    </div>
  );
}
