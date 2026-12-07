import { ChevronLeft, ChevronRight, Layers, Lock, ShieldCheck } from 'lucide-react';
import type { CapturedPacketItem, PacketDetailsTree } from './types.ts';

interface WiresharkThreePanelProps {
  packets: CapturedPacketItem[];
  selectedFrame: number | null;
  onSelectPacket: (pkt: CapturedPacketItem) => void;
  details: PacketDetailsTree | null;
  detailsLoading?: boolean;
  allowBytesToggle?: boolean;
  showBytes?: boolean;
  onToggleBytes?: (next: boolean) => void;
  page?: number;
  pageSize?: number;
  totalPackets?: number;
  onPageChange?: (nextPage: number) => void;
  onInspectIp?: (ip: string) => void;
}

const SCOPE_BADGES: Record<string, string> = {
  LAN: 'bg-[#04BF55]/15 text-[#12DB69] border-[#04BF55]/40',
  WAN: 'bg-[#38BDF8]/15 text-[#7DD3FC] border-[#38BDF8]/40',
  LOCALHOST: 'bg-[#FACC15]/15 text-[#FDE047] border-[#FACC15]/40',
};

export function WiresharkThreePanel({
  packets,
  selectedFrame,
  onSelectPacket,
  details,
  detailsLoading = false,
  allowBytesToggle = false,
  showBytes = false,
  onToggleBytes,
  page = 1,
  pageSize = 50,
  totalPackets,
  onPageChange,
  onInspectIp,
}: WiresharkThreePanelProps) {
  const total = totalPackets ?? packets.length;
  const totalPages = Math.max(1, Math.ceil(total / pageSize));

  return (
    <div className="space-y-4">
      {/* PANEL A: PACKET LIST */}
      <div className="rounded-md bg-[#09180F] border border-[#04BF55]/30 overflow-hidden">
        <div className="px-4 py-2.5 border-b border-[#04BF55]/20 flex flex-wrap items-center justify-between gap-2 bg-[#0D2215]/70">
          <div className="text-xs font-semibold text-[#FFFFFF] flex items-center gap-2">
            <span className="px-1.5 py-0.5 rounded bg-[#04BF55]/20 text-[#12DB69] font-mono">PANEL A</span>
            Packet List (Wireshark Frame Stream)
          </div>
          <div className="flex items-center gap-3 text-xs text-[#8EB89C] font-mono">
            <span>{total} packet(s)</span>
            {onPageChange && totalPages > 1 && (
              <div className="flex items-center gap-1">
                <button
                  type="button"
                  disabled={page <= 1}
                  onClick={() => onPageChange(page - 1)}
                  className="p-1 rounded bg-[#09180F] border border-[#04BF55]/30 disabled:opacity-40 hover:border-[#12DB69]"
                >
                  <ChevronLeft className="w-3.5 h-3.5" />
                </button>
                <span>
                  {page}/{totalPages}
                </span>
                <button
                  type="button"
                  disabled={page >= totalPages}
                  onClick={() => onPageChange(page + 1)}
                  className="p-1 rounded bg-[#09180F] border border-[#04BF55]/30 disabled:opacity-40 hover:border-[#12DB69]"
                >
                  <ChevronRight className="w-3.5 h-3.5" />
                </button>
              </div>
            )}
          </div>
        </div>

        <div className="overflow-x-auto max-h-80">
          <table className="w-full text-left border-collapse text-xs">
            <thead className="sticky top-0 bg-[#0D2215] z-10">
              <tr className="border-b border-[#04BF55]/30 text-[#12DB69] font-semibold">
                <th className="py-2 px-3">No.</th>
                <th className="py-2 px-3">Time</th>
                <th className="py-2 px-3">Source</th>
                <th className="py-2 px-3">Destination</th>
                <th className="py-2 px-3">Protocol</th>
                <th className="py-2 px-3 text-right">Length</th>
                <th className="py-2 px-3">Scope</th>
                <th className="py-2 px-3">Information</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#04BF55]/15">
              {packets.length === 0 ? (
                <tr>
                  <td colSpan={8} className="py-10 text-center text-[#8EB89C] font-mono">
                    No packets captured yet. Select an authorized interface and start live capture or upload a PCAP file.
                  </td>
                </tr>
              ) : (
                packets.map((pkt) => {
                  const isSelected = selectedFrame === pkt.frameNumber;
                  const srcDisplay = pkt.srcIp ? `${pkt.srcIp}${pkt.srcPort ? `:${pkt.srcPort}` : ''}` : pkt.srcMac || 'N/A';
                  const dstDisplay = pkt.dstIp ? `${pkt.dstIp}${pkt.dstPort ? `:${pkt.dstPort}` : ''}` : pkt.dstMac || 'N/A';
                  const badgeCls = SCOPE_BADGES[pkt.trafficScope] || 'bg-[#0D2215] text-[#8EB89C] border-[#04BF55]/25';

                  return (
                    <tr
                      key={`${pkt.frameNumber}-${pkt.timeEpoch}`}
                      onClick={() => onSelectPacket(pkt)}
                      className={`cursor-pointer transition-colors ${
                        isSelected ? 'bg-[#04BF55]/20 text-[#FFFFFF]' : 'hover:bg-[#0D2215]/80 text-[#EBF5EE]'
                      }`}
                    >
                      <td className="py-1.5 px-3 font-mono tabular-nums text-[#8EB89C]">{pkt.frameNumber}</td>
                      <td className="py-1.5 px-3 font-mono tabular-nums text-[#8EB89C] whitespace-nowrap">
                        {pkt.frameTime.slice(0, 24)}
                      </td>
                      <td className="py-1.5 px-3 font-mono whitespace-nowrap">
                        {pkt.srcIp && onInspectIp ? (
                          <button
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation();
                              onInspectIp(pkt.srcIp!);
                            }}
                            className="hover:text-[#12DB69] underline decoration-dotted"
                          >
                            {srcDisplay}
                          </button>
                        ) : (
                          srcDisplay
                        )}
                      </td>
                      <td className="py-1.5 px-3 font-mono whitespace-nowrap text-[#12DB69]">
                        {pkt.dstIp && onInspectIp ? (
                          <button
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation();
                              onInspectIp(pkt.dstIp!);
                            }}
                            className="hover:underline decoration-dotted"
                          >
                            {dstDisplay}
                          </button>
                        ) : (
                          dstDisplay
                        )}
                      </td>
                      <td className="py-1.5 px-3 font-mono font-semibold text-[#FFFFFF] whitespace-nowrap">{pkt.protocol}</td>
                      <td className="py-1.5 px-3 font-mono tabular-nums text-right text-[#8EB89C]">{pkt.length}</td>
                      <td className="py-1.5 px-3 whitespace-nowrap">
                        <span className={`px-1.5 py-0.5 text-[10px] rounded border font-mono ${badgeCls}`}>
                          {pkt.trafficScope}
                        </span>
                      </td>
                      <td className="py-1.5 px-3 font-mono text-[#EBF5EE]/90 max-w-md truncate">{pkt.info || pkt.protocols}</td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* PANEL B & PANEL C */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {/* PANEL B: PACKET DETAILS */}
        <div className="rounded-md bg-[#09180F] border border-[#04BF55]/30 overflow-hidden">
          <div className="px-4 py-2.5 border-b border-[#04BF55]/20 flex items-center justify-between bg-[#0D2215]/70">
            <div className="text-xs font-semibold text-[#FFFFFF] flex items-center gap-2">
              <Layers className="w-3.5 h-3.5 text-[#04BF55]" />
              <span className="px-1.5 py-0.5 rounded bg-[#04BF55]/20 text-[#12DB69] font-mono">PANEL B</span>
              Packet Details (Decoded Protocol Tree)
            </div>
            {selectedFrame !== null && <span className="text-xs font-mono text-[#12DB69]">Frame #{selectedFrame}</span>}
          </div>
          <div className="p-4 max-h-72 overflow-y-auto space-y-3 text-xs">
            {detailsLoading ? (
              <div className="text-[#8EB89C] font-mono">Decoding Wireshark protocol tree...</div>
            ) : !details || details.layers.length === 0 ? (
              <div className="text-[#8EB89C]/75 font-mono">Select a packet row above to inspect its decoded protocol layers.</div>
            ) : (
              details.layers.map((layer) => (
                <div key={layer.name} className="rounded border border-[#04BF55]/20 bg-[#0D2215]/60 p-2.5">
                  <div className="font-semibold text-[#12DB69] mb-1.5">{layer.name}</div>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-x-4 gap-y-1 font-mono text-[11px]">
                    {Object.entries(layer.fields).map(([k, v]) => (
                      <div key={k} className="flex items-start justify-between gap-2 border-b border-[#04BF55]/10 pb-0.5">
                        <span className="text-[#8EB89C]">{k}:</span>
                        <span className="text-[#FFFFFF] text-right break-all">{String(v ?? 'N/A')}</span>
                      </div>
                    ))}
                  </div>
                </div>
              ))
            )}
          </div>
        </div>

        {/* PANEL C: PACKET BYTES (Disabled by default during live capture) */}
        <div className="rounded-md bg-[#09180F] border border-[#04BF55]/30 overflow-hidden">
          <div className="px-4 py-2.5 border-b border-[#04BF55]/20 flex items-center justify-between gap-2 bg-[#0D2215]/70">
            <div className="text-xs font-semibold text-[#FFFFFF] flex items-center gap-2">
              <Lock className="w-3.5 h-3.5 text-[#FACC15]" />
              <span className="px-1.5 py-0.5 rounded bg-[#04BF55]/20 text-[#12DB69] font-mono">PANEL C</span>
              Packet Bytes (Hex / ASCII)
            </div>
            {allowBytesToggle && onToggleBytes && (
              <label className="inline-flex items-center gap-1.5 text-[11px] font-mono text-[#EBF5EE] cursor-pointer">
                <input
                  type="checkbox"
                  checked={showBytes}
                  onChange={(e) => onToggleBytes(e.target.checked)}
                  className="accent-[#04BF55]"
                />
                Authorized PCAP Byte View
              </label>
            )}
          </div>
          <div className="p-4 max-h-72 overflow-y-auto text-xs font-mono">
            {details?.hexDump && showBytes ? (
              <pre className="whitespace-pre-wrap text-[11px] text-[#12DB69] leading-relaxed">{details.hexDump}</pre>
            ) : (
              <div className="space-y-2 text-[#8EB89C]">
                <div className="flex items-center gap-2 text-[#FACC15]">
                  <ShieldCheck className="w-4 h-4 shrink-0" />
                  <span>Payload Byte Inspection Disabled by Default</span>
                </div>
                <p className="text-[11px] leading-relaxed">
                  {details?.bytesNote ||
                    'Live capture collects packet headers and protocol metadata only—credentials, cookies, and private application payloads are never collected.'}
                </p>
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
