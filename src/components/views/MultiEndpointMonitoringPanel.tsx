import { useCallback, useEffect, useRef, useState } from 'react';
import {
  Activity,
  CheckCircle2,
  Copy,
  Download,
  Flame,
  Globe,
  KeyRound,
  Laptop,
  Network,
  RefreshCw,
  ScanSearch,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  Wifi,
  XCircle,
} from 'lucide-react';
import { safeFetchJson } from '../../lib/apiClient.ts';
import type { EndpointRecord, UserRole } from '../../types/soc.ts';

interface MultiEndpointSummary {
  totalEndpoints: number;
  onlineEndpoints: number;
  offlineEndpoints: number;
  pendingRequests: number;
  lanConnected: number;
  vpnConnected: number;
}

interface ServerNetworkInfo {
  lanIp: string;
  port: number;
  lanServerUrl: string;
  vpnRecommendation: string;
}

interface PendingEnrollmentItem {
  enrollmentUid: string;
  inviteCode?: string | null;
  deviceName?: string | null;
  hostname: string;
  ipAddress: string;
  lanIp?: string | null;
  vpnIp?: string | null;
  connectionMode?: string;
  osVersion?: string | null;
  registrationTime?: string | null;
  expiresAt: string;
  status: string;
}

interface EndpointActivityLog {
  id: number;
  actorName: string;
  actorRole: string;
  action: string;
  targetType: string;
  targetId: string;
  details: string;
  ipAddress?: string | null;
  timestamp?: string | null;
}

interface EndpointLiveDetail {
  endpoint: EndpointRecord;
  recent_activity: {
    network: Array<{ id: string; action: string; summary: string; severity: string; timestamp?: string }>;
    processes: Array<{ id: string; action: string; summary: string; severity: string; timestamp?: string }>;
    alerts: Array<{ id: string; action: string; summary: string; severity: string; timestamp?: string }>;
  };
}

function formatAgo(iso?: string | null, secsAgo?: number | null): string {
  if (typeof secsAgo === 'number') {
    if (secsAgo < 60) return `${secsAgo}s ago`;
    if (secsAgo < 3600) return `${Math.floor(secsAgo / 60)}m ago`;
    return `${Math.floor(secsAgo / 3600)}h ago`;
  }
  if (!iso) return 'Never';
  const diff = Math.max(0, Math.floor((Date.now() - new Date(iso).getTime()) / 1000));
  if (Number.isNaN(diff)) return iso;
  if (diff < 60) return `${diff}s ago`;
  if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
  return `${Math.floor(diff / 3600)}h ago`;
}

export function MultiEndpointMonitoringPanel({
  userRole,
  refreshTrigger = 0,
  onLog,
  onEndpointConnected,
}: {
  userRole?: UserRole;
  refreshTrigger?: number;
  onLog?: (msg: string) => void;
  onEndpointConnected?: (ep: EndpointRecord) => void;
}) {
  const isAdmin =
    !userRole ||
    userRole === 'Super Administrator' ||
    userRole === 'Security Administrator' ||
    userRole === 'Security Analyst' ||
    userRole === 'CEO' ||
    userRole === 'IT Manager';

  const [summary, setSummary] = useState<MultiEndpointSummary>({
    totalEndpoints: 0,
    onlineEndpoints: 0,
    offlineEndpoints: 0,
    pendingRequests: 0,
    lanConnected: 0,
    vpnConnected: 0,
  });
  const [serverInfo, setServerInfo] = useState<ServerNetworkInfo | null>(null);
  const [endpoints, setEndpoints] = useState<EndpointRecord[]>([]);
  const [pending, setPending] = useState<PendingEnrollmentItem[]>([]);
  const [logs, setLogs] = useState<EndpointActivityLog[]>([]);

  const [manualServerUrl, setManualServerUrl] = useState('');
  const [newHostLabel, setNewHostLabel] = useState('SECONDARY-LAPTOP');
  const [newConnMode, setNewConnMode] = useState<'LAN' | 'VPN'>('LAN');
  const [newDept, setNewDept] = useState('Workstations');
  const [issuedCode, setIssuedCode] = useState<string | null>(null);
  const [issuedCmdLan, setIssuedCmdLan] = useState<string | null>(null);
  const [issuedCmdVpn, setIssuedCmdVpn] = useState<string | null>(null);

  const [loading, setLoading] = useState(false);
  const [busyUid, setBusyUid] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [inspectedEndpointId, setInspectedEndpointId] = useState<string | null>(null);
  const [inspectedDetail, setInspectedDetail] = useState<EndpointLiveDetail | null>(null);
  const [firewallTargetIp, setFirewallTargetIp] = useState<string>('');
  const [pendingFwConfirmEp, setPendingFwConfirmEp] = useState<EndpointRecord | null>(null);
  const seenOnlineIdsRef = useRef<Set<string>>(new Set());

  const loadData = useCallback(async (manual = false) => {
    setLoading(true);
    if (manual) setError(null);
    try {
      const [epRes, pendRes, logRes] = await Promise.all([
        safeFetchJson<{
          summary?: MultiEndpointSummary;
          serverNetworkInfo?: ServerNetworkInfo;
          endpoints: EndpointRecord[];
        }>('/api/endpoints'),
        safeFetchJson<{ pending: PendingEnrollmentItem[] }>('/api/endpoints/pending'),
        safeFetchJson<{ logs: EndpointActivityLog[] }>('/api/endpoints/logs?limit=20'),
      ]);
      if (epRes.summary) setSummary(epRes.summary);
      if (epRes.serverNetworkInfo) {
        setServerInfo(epRes.serverNetworkInfo);
        setManualServerUrl((prev) => prev || epRes.serverNetworkInfo!.lanServerUrl);
      }
      const nextEps = epRes.endpoints || [];
      setEndpoints(nextEps);
      setPending(pendRes.pending || []);
      setLogs(logRes.logs || []);

      for (const ep of nextEps) {
        const online = ep.heartbeatState === 'ONLINE';
        if (online && !seenOnlineIdsRef.current.has(ep.id)) {
          seenOnlineIdsRef.current.add(ep.id);
          if (seenOnlineIdsRef.current.size > 1) {
            onEndpointConnected?.(ep);
          }
        } else if (!online && seenOnlineIdsRef.current.has(ep.id)) {
          seenOnlineIdsRef.current.delete(ep.id);
        }
      }

      if (manual) {
        setNotice(`Refreshed ${nextEps.length} endpoint(s) and ${(pendRes.pending || []).length} pending request(s).`);
      }
    } catch (err) {
      if (manual) {
        setError(err instanceof Error ? err.message : 'Failed to load endpoint fleet.');
      }
    } finally {
      setLoading(false);
    }
  }, [onEndpointConnected]);

  useEffect(() => {
    void loadData(false);
    const timer = window.setInterval(() => void loadData(false), 10000);
    return () => window.clearInterval(timer);
  }, [loadData, refreshTrigger]);

  const handleIssueCode = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    setBusyUid('ISSUE_CODE');
    try {
      const res = await safeFetchJson<{
        invite: { inviteCode: string };
        serverLanUrl: string;
        agentCommand: string;
        vpnAgentCommand: string;
      }>('/api/endpoints/enroll-code', {
        method: 'POST',
        body: JSON.stringify({
          hostname: newHostLabel.trim() || 'SECONDARY-LAPTOP',
          device_name: newHostLabel.trim() || 'SECONDARY-LAPTOP',
          connection_mode: newConnMode,
          department: newDept.trim() || 'Workstations',
          ttl_minutes: 60,
        }),
      });
      const baseLan = (manualServerUrl.trim() || res.serverLanUrl).replace(/\/+$/, '');
      const code = res.invite.inviteCode;
      setIssuedCode(code);
      setIssuedCmdLan(`python backend/agent/windows_endpoint_agent.py --server ${baseLan} --enroll-code ${code}`);
      setIssuedCmdVpn(
        `python backend/agent/windows_endpoint_agent.py --server https://<SOC-WG-VPN-IP> --ca-cert root.crt --mode VPN --enroll-code ${code}`,
      );
      setNotice(`Generated one-time ${newConnMode} enrollment code: ${code}`);
      onLog?.(`[ENDPOINT] Issued one-time ${newConnMode} enrollment code ${code}`);
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to generate enrollment code.');
    } finally {
      setBusyUid(null);
    }
  };

  const handleDecision = async (enrollmentUid: string, approve: boolean) => {
    setError(null);
    setNotice(null);
    setBusyUid(enrollmentUid);
    try {
      const path = approve ? '/api/endpoints/approve' : '/api/endpoints/reject';
      await safeFetchJson(path, {
        method: 'POST',
        body: JSON.stringify({
          enrollment_uid: enrollmentUid,
          reason: approve ? 'Approved via Multi-Endpoint SOC Panel' : 'Rejected via Multi-Endpoint SOC Panel',
        }),
      });
      setNotice(approve ? `Approved endpoint enrollment ${enrollmentUid}.` : `Rejected endpoint enrollment ${enrollmentUid}.`);
      onLog?.(`[ENDPOINT] ${approve ? 'Approved' : 'Rejected'} enrollment ${enrollmentUid}`);
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Enrollment decision failed.');
    } finally {
      setBusyUid(null);
    }
  };

  const handleRevoke = async (endpointId: string, hostname: string) => {
    setError(null);
    setNotice(null);
    setBusyUid(endpointId);
    try {
      await safeFetchJson('/api/endpoints/revoke', {
        method: 'POST',
        body: JSON.stringify({
          endpoint_id: endpointId,
          reason: 'Revoked by SOC Administrator',
        }),
      });
      setNotice(`Revoked endpoint token & authorization for ${hostname}.`);
      onLog?.(`[ENDPOINT] Revoked ${hostname} (${endpointId})`);
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to revoke endpoint.');
    } finally {
      setBusyUid(null);
    }
  };

  const handleInspectEndpoint = async (endpointId: string) => {
    if (inspectedEndpointId === endpointId) {
      setInspectedEndpointId(null);
      setInspectedDetail(null);
      return;
    }
    setError(null);
    setBusyUid(`INSPECT_${endpointId}`);
    try {
      const detail = await safeFetchJson<EndpointLiveDetail>(`/api/endpoints/${encodeURIComponent(endpointId)}`);
      setInspectedEndpointId(endpointId);
      setInspectedDetail(detail);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to fetch live device activity.');
    } finally {
      setBusyUid(null);
    }
  };

  const handleRequestDeviceScan = async (ep: EndpointRecord, scanMode: 'quick' | 'full') => {
    setError(null);
    setNotice(null);
    setBusyUid(`SCAN_${ep.id}`);
    try {
      const res = await safeFetchJson<{ permissionRequest: { requestUid: string; targetHostname: string; targetIp: string } }>(
        `/api/endpoints/${encodeURIComponent(ep.id)}/request-scan-permission`,
        {
          method: 'POST',
          body: JSON.stringify({
            scan_mode: scanMode,
            requested_scope: [scanMode === 'full' ? 'FULL_SYSTEM_SCAN' : 'QUICK_SYSTEM_SCAN'],
            ttl_seconds: 600,
          }),
        },
      );
      setNotice(
        `${scanMode === 'full' ? 'Full PC' : 'Quick'} Virus Scan permission (${res.permissionRequest.requestUid}) sent to ${ep.hostname}. Device user must click Allow on popup, then start scan from Endpoint Permission Requests above.`,
      );
      onLog?.(`[SCAN] Requested ${scanMode} virus scan permission on ${ep.hostname}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to send scan permission request.');
    } finally {
      setBusyUid(null);
    }
  };

  const handleConfirmFirewallDefense = async () => {
    if (!pendingFwConfirmEp) return;
    const ep = pendingFwConfirmEp;
    setPendingFwConfirmEp(null);
    setError(null);
    setNotice(null);
    setBusyUid(`FW_${ep.id}`);
    try {
      const cleanIp = firewallTargetIp.trim();
      const res = await safeFetchJson<{ firewallDefense: { actionUid: string; ruleName: string; status: string } }>(
        `/api/endpoints/${encodeURIComponent(ep.id)}/firewall-defense`,
        {
          method: 'POST',
          body: JSON.stringify({
            action_type: cleanIp ? 'block_ip' : 'enable_pc_firewall',
            target_ip: cleanIp || null,
            direction: 'out',
            reason: `User requested PC firewall defense for ${ep.hostname} after virus/threat monitoring check.`,
            confirm: true,
          }),
        },
      );
      setFirewallTargetIp('');
      setNotice(
        `Firewall defense (${res.firewallDefense.ruleName}) queued for ${ep.hostname} (${res.firewallDefense.actionUid}). Device user will see a Windows Allow/Deny prompt before rules apply.`,
      );
      onLog?.(`[FIREWALL] Queued defense ${res.firewallDefense.ruleName} on ${ep.hostname}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to request PC firewall defense.');
    } finally {
      setBusyUid(null);
    }
  };

  return (
    <div className="p-4 rounded-md bg-[#09180F] border border-[#04BF55]/35 space-y-4 text-xs">
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
        <div>
          <h2 className="text-sm font-bold tracking-wide text-[#FFFFFF] flex items-center gap-2 uppercase">
            <Laptop className="w-4 h-4 text-[#12DB69]" />
            MULTI-ENDPOINT MONITORING (LAN &amp; WireGuard VPN)
          </h2>
          <p className="text-[#8EB89C] mt-0.5">
            Connect secondary Windows laptops over same Wi-Fi/LAN or remote WireGuard VPN + HTTPS using one-time enrollment codes and Admin approval.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <a
            href="/api/agent/download?agent=endpoint"
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-[#0D2215] border border-[#04BF55]/40 text-[#12DB69] hover:bg-[#04A84B]/25 font-mono"
          >
            <Download className="w-3.5 h-3.5" />
            Download Agent (.py)
          </a>
          <button
            type="button"
            onClick={() => void loadData(true)}
            disabled={loading}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-[#0D2215] border border-[#04BF55]/40 text-[#EBF5EE] hover:border-[#12DB69] cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            {loading ? 'Refreshing...' : 'Refresh'}
          </button>
        </div>
      </div>

      {/* Summary KPI Cards */}
      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-2.5">
        <div className="p-3 rounded bg-[#0D2215] border border-[#04BF55]/25">
          <div className="text-[11px] text-[#8EB89C]">Total Endpoints</div>
          <div className="text-lg font-bold font-mono text-[#FFFFFF] mt-0.5">{summary.totalEndpoints}</div>
        </div>
        <div className="p-3 rounded bg-[#0D2215] border border-[#04BF55]/35">
          <div className="text-[11px] text-[#8EB89C]">Online Endpoints</div>
          <div className="text-lg font-bold font-mono text-[#12DB69] mt-0.5">{summary.onlineEndpoints}</div>
        </div>
        <div className="p-3 rounded bg-[#0D2215] border border-[#04BF55]/25">
          <div className="text-[11px] text-[#8EB89C]">Offline Endpoints</div>
          <div className="text-lg font-bold font-mono text-[#FF8A8A] mt-0.5">{summary.offlineEndpoints}</div>
        </div>
        <div className="p-3 rounded bg-[#0D2215] border border-[#FACC15]/35">
          <div className="text-[11px] text-[#8EB89C]">Pending Requests</div>
          <div className="text-lg font-bold font-mono text-[#FDE047] mt-0.5">{pending.length}</div>
        </div>
        <div className="p-3 rounded bg-[#0D2215] border border-[#04BF55]/25">
          <div className="text-[11px] text-[#8EB89C] flex items-center gap-1">
            <Wifi className="w-3 h-3 text-[#12DB69]" /> LAN Connected
          </div>
          <div className="text-lg font-bold font-mono text-[#FFFFFF] mt-0.5">{summary.lanConnected}</div>
        </div>
        <div className="p-3 rounded bg-[#0D2215] border border-[#38BDF8]/30">
          <div className="text-[11px] text-[#8EB89C] flex items-center gap-1">
            <Globe className="w-3 h-3 text-[#38BDF8]" /> VPN Connected
          </div>
          <div className="text-lg font-bold font-mono text-[#38BDF8] mt-0.5">{summary.vpnConnected}</div>
        </div>
      </div>

      {/* Pending Registration Notification Banner */}
      {pending.length > 0 && (
        <div className="p-3 rounded bg-[#FACC15]/10 border border-[#FACC15]/40 space-y-2.5">
          <div className="flex items-center gap-2 font-semibold text-[#FDE047]">
            <ShieldAlert className="w-4 h-4" />
            {pending.length} Pending Laptop Enrollment Request{pending.length > 1 ? 's' : ''} Waiting for Admin Approval
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
            {pending.map((item) => (
              <div key={item.enrollmentUid} className="p-3 rounded bg-[#06110A] border border-[#FACC15]/30 flex flex-col justify-between gap-2">
                <div className="space-y-1">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-bold text-[#FFFFFF] font-mono">{item.hostname}</span>
                    <span className={`px-2 py-0.5 rounded font-mono text-[10px] ${item.connectionMode === 'VPN' ? 'bg-[#38BDF8]/20 text-[#38BDF8]' : 'bg-[#04BF55]/20 text-[#12DB69]'}`}>
                      {item.connectionMode || 'LAN'}
                    </span>
                  </div>
                  <div className="text-[11px] font-mono text-[#8EB89C]">
                    LAN IP: {item.lanIp || item.ipAddress} {item.vpnIp ? `| VPN IP: ${item.vpnIp}` : ''}
                  </div>
                  <div className="text-[11px] text-[#8EB89C]">
                    OS: {item.osVersion || 'Windows'} · Registered: {formatAgo(item.registrationTime)}
                  </div>
                </div>
                {isAdmin && (
                  <div className="flex items-center gap-2 pt-1">
                    <button
                      type="button"
                      disabled={busyUid === item.enrollmentUid}
                      onClick={() => void handleDecision(item.enrollmentUid, true)}
                      className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-[#04A84B] hover:bg-[#05C257] text-[#FFFFFF] font-semibold"
                    >
                      <CheckCircle2 className="w-3.5 h-3.5" />
                      Approve &amp; Issue Token
                    </button>
                    <button
                      type="button"
                      disabled={busyUid === item.enrollmentUid}
                      onClick={() => void handleDecision(item.enrollmentUid, false)}
                      className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-[#FF5252]/20 border border-[#FF5252]/40 text-[#FF8A8A]"
                    >
                      <XCircle className="w-3.5 h-3.5" />
                      Reject
                    </button>
                  </div>
                )}
              </div>
            ))}
          </div>
        </div>
      )}

      {/* One-Time Enrollment Code & LAN / VPN Connection Config */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <form onSubmit={handleIssueCode} className="p-3 rounded bg-[#06110A] border border-[#04BF55]/25 space-y-2.5">
          <div className="font-semibold text-[#FFFFFF] flex items-center gap-1.5">
            <KeyRound className="w-3.5 h-3.5 text-[#12DB69]" />
            Generate One-Time Endpoint Enrollment Code
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
            <input
              type="text"
              value={newHostLabel}
              onChange={(e) => setNewHostLabel(e.target.value)}
              placeholder="Hostname Label"
              className="px-2.5 py-1.5 rounded bg-[#0D2215] border border-[#04BF55]/30 text-[#FFFFFF] font-mono"
            />
            <select
              value={newConnMode}
              onChange={(e) => setNewConnMode(e.target.value as 'LAN' | 'VPN')}
              className="px-2.5 py-1.5 rounded bg-[#0D2215] border border-[#04BF55]/30 text-[#FFFFFF] font-mono"
            >
              <option value="LAN">Same Wi-Fi / LAN</option>
              <option value="VPN">Remote WireGuard VPN</option>
            </select>
            <input
              type="text"
              value={newDept}
              onChange={(e) => setNewDept(e.target.value)}
              placeholder="Department"
              className="px-2.5 py-1.5 rounded bg-[#0D2215] border border-[#04BF55]/30 text-[#FFFFFF]"
            />
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <input
              type="text"
              value={manualServerUrl}
              onChange={(e) => setManualServerUrl(e.target.value)}
              placeholder={serverInfo?.lanServerUrl || 'http://192.168.1.50:8000'}
              className="flex-1 min-w-[200px] px-2.5 py-1.5 rounded bg-[#0D2215] border border-[#04BF55]/30 text-[#12DB69] font-mono"
              title="Manual Main SOC Server URL (LAN or HTTPS VPN)"
            />
            <button
              type="submit"
              disabled={!isAdmin || busyUid === 'ISSUE_CODE'}
              className="px-3 py-1.5 rounded bg-[#04A84B] hover:bg-[#05C257] disabled:opacity-40 text-[#FFFFFF] font-semibold"
            >
              Generate Code
            </button>
          </div>
          {issuedCode && (
            <div className="p-2.5 rounded bg-[#0D2215] border border-[#04BF55]/40 space-y-1.5 font-mono text-[11px]">
              <div className="flex items-center justify-between text-[#12DB69] font-bold">
                <span>One-Time Code: {issuedCode}</span>
                <button
                  type="button"
                  onClick={() => void navigator.clipboard.writeText(issuedCode)}
                  className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-[#09180F] border border-[#04BF55]/30"
                >
                  <Copy className="w-3 h-3" /> Copy
                </button>
              </div>
              {issuedCmdLan && <div className="text-[#EBF5EE] break-all">LAN: {issuedCmdLan}</div>}
              {issuedCmdVpn && <div className="text-[#38BDF8] break-all">VPN: {issuedCmdVpn}</div>}
            </div>
          )}
        </form>

        <div className="p-3 rounded bg-[#06110A] border border-[#04BF55]/25 space-y-2 text-[11px]">
          <div className="font-semibold text-[#FFFFFF] flex items-center gap-1.5 text-xs">
            <ShieldCheck className="w-3.5 h-3.5 text-[#38BDF8]" />
            Main SOC Server &amp; WireGuard VPN Security Architecture
          </div>
          <div className="font-mono text-[#12DB69]">
            Configured LAN Address: {serverInfo?.lanServerUrl || 'Detecting...'}
          </div>
          <p className="text-[#8EB89C]">
            Remote endpoints connect through authorized WireGuard tunnels (`10.8.0.x`) terminated by HTTPS (`443`) on the SOC server. Private VPN keys are generated locally on each laptop and never stored in frontend code or transmitted.
          </p>
          <div className="text-[#8EB89C] font-mono">
            Uninstall Command: <span className="text-[#EBF5EE]">python backend/agent/windows_endpoint_agent.py --uninstall</span>
          </div>
        </div>
      </div>

      {notice && <div className="p-2.5 rounded bg-[#04BF55]/15 border border-[#04BF55]/40 font-mono text-[#12DB69]">{notice}</div>}
      {error && <div className="p-2.5 rounded bg-[#FF5252]/15 border border-[#FF5252]/40 font-mono text-[#FF8A8A]">{error}</div>}

      {/* Connected Endpoints Card Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3">
        {endpoints.map((ep) => {
          const isOnline = ep.heartbeatState === 'ONLINE';
          const isRevoked = ep.status === 'revoked' || ep.approvalStatus === 'REVOKED';
          const mode = (ep.connectionMode || 'LAN').toUpperCase();
          return (
            <div key={ep.id} className="p-3 rounded bg-[#06110A] border border-[#04BF55]/30 space-y-2">
              <div className="flex items-start justify-between gap-2">
                <div>
                  <div className="font-bold text-[#FFFFFF]">{ep.deviceName || ep.hostname}</div>
                  <div className="font-mono text-[11px] text-[#8EB89C]">{ep.hostname} · {ep.endpointId || ep.id}</div>
                </div>
                <div className="flex items-center gap-1.5">
                  <span className={`px-2 py-0.5 rounded font-mono text-[10px] ${mode === 'VPN' ? 'bg-[#38BDF8]/20 text-[#38BDF8]' : 'bg-[#04BF55]/20 text-[#12DB69]'}`}>
                    {mode}
                  </span>
                  <span
                    className={`px-2 py-0.5 rounded font-mono text-[10px] ${
                      isRevoked
                        ? 'bg-[#FF5252]/20 text-[#FF8A8A]'
                        : isOnline
                          ? 'bg-[#04BF55]/20 text-[#12DB69]'
                          : 'bg-[#FACC15]/20 text-[#FDE047]'
                    }`}
                  >
                    {isRevoked ? 'REVOKED' : ep.heartbeatState || ep.status.toUpperCase()}
                  </span>
                </div>
              </div>

              <div className="grid grid-cols-2 gap-1.5 font-mono text-[11px] text-[#EBF5EE]">
                <div>LAN IP: <span className="text-[#12DB69]">{ep.lanIp || ep.ipAddress}</span></div>
                <div>VPN IP: <span className="text-[#38BDF8]">{ep.vpnIp || 'N/A'}</span></div>
                <div className="col-span-2 text-[#8EB89C]">OS: {ep.osVersion || ep.os}</div>
                <div>
                  Virus / Threat:{' '}
                  <span
                    className={
                      ep.threatStatus === 'CRITICAL_COMPROMISE' || ep.lastScanStatus === 'threat_detected'
                        ? 'text-[#FF8A8A] font-bold'
                        : ep.threatStatus === 'SUSPICIOUS_ACTIVITY' || ep.threatStatus === 'WARNING'
                          ? 'text-[#FDE047] font-semibold'
                          : 'text-[#12DB69]'
                    }
                  >
                    {ep.lastScanStatus === 'threat_detected' ? 'VIRUS/THREAT DETECTED' : ep.threatStatus || 'CLEAN'}
                  </span>
                </div>
                <div>
                  Risk: <span className="text-[#FFFFFF]">{ep.riskScore ?? 0}/100</span> · Alerts: <span className="text-[#FDE047]">{ep.alertCount ?? 0}</span>
                </div>
                <div>
                  <span className="inline-flex items-center gap-1"><Network className="w-3 h-3 text-[#38BDF8]" /> Conns:</span>{' '}
                  <span className="text-[#38BDF8]">{ep.activeConnections ?? ep.windowsEventLogStatus?.activeConnections ?? 0}</span>
                </div>
                <div>Last Seen: {formatAgo(ep.lastSeenAt || ep.lastHeartbeat, ep.lastHeartbeatSecondsAgo)}</div>
                <div className="col-span-2">
                  Approval:{' '}
                  <span className={ep.approvalStatus === 'REVOKED' ? 'text-[#FF8A8A]' : 'text-[#12DB69]'}>
                    {ep.approvalStatus || 'APPROVED'}
                  </span>{' '}
                  · Scan: <span className="text-[#8EB89C]">{ep.lastScanStatus || 'not_scanned'}</span>
                </div>
              </div>

              {isAdmin && !isRevoked && (
                <div className="pt-1 flex flex-wrap items-center justify-end gap-1.5">
                  <button
                    type="button"
                    disabled={busyUid === `INSPECT_${ep.id}`}
                    onClick={() => void handleInspectEndpoint(ep.id)}
                    className="inline-flex items-center gap-1 px-2 py-1 rounded bg-[#0D2215] border border-[#04BF55]/35 text-[#EBF5EE] hover:border-[#12DB69] text-[11px] cursor-pointer"
                  >
                    <Activity className="w-3 h-3 text-[#12DB69]" />
                    {inspectedEndpointId === ep.id ? 'Hide Info' : 'Live Info & Activity'}
                  </button>
                  <button
                    type="button"
                    disabled={busyUid === `SCAN_${ep.id}`}
                    onClick={() => void handleRequestDeviceScan(ep, 'full')}
                    className="inline-flex items-center gap-1 px-2 py-1 rounded bg-[#04A84B]/20 border border-[#04BF55]/45 text-[#12DB69] hover:bg-[#04A84B]/35 text-[11px] cursor-pointer"
                  >
                    <ScanSearch className="w-3 h-3" />
                    Full Scan
                  </button>
                  <button
                    type="button"
                    disabled={busyUid === `FW_${ep.id}`}
                    onClick={() => setPendingFwConfirmEp(ep)}
                    className="inline-flex items-center gap-1 px-2 py-1 rounded bg-[#38BDF8]/15 border border-[#38BDF8]/40 text-[#38BDF8] hover:bg-[#38BDF8]/25 text-[11px] cursor-pointer"
                    title="Enable Windows Firewall defense on this PC (requires explicit confirmation)"
                  >
                    <Flame className="w-3 h-3" />
                    Firewall Defense
                  </button>
                  <button
                    type="button"
                    disabled={busyUid === ep.id}
                    onClick={() => void handleRevoke(ep.id, ep.hostname)}
                    className="inline-flex items-center gap-1 px-2 py-1 rounded bg-[#FF5252]/15 border border-[#FF5252]/35 text-[#FF8A8A] hover:bg-[#FF5252]/25 text-[11px] cursor-pointer"
                  >
                    <ShieldOff className="w-3 h-3" />
                    Revoke
                  </button>
                </div>
              )}

              {inspectedEndpointId === ep.id && inspectedDetail && (
                <div className="mt-2 p-2.5 rounded bg-[#09180F] border border-[#04BF55]/35 space-y-2 text-[11px] font-mono">
                  <div className="flex items-center justify-between text-[#12DB69] font-bold">
                    <span>Live Device Telemetry: {inspectedDetail.endpoint.hostname}</span>
                    <span>CPU {inspectedDetail.endpoint.cpuUsage ?? 0}% · RAM {inspectedDetail.endpoint.memUsage ?? 0}% · Disk {inspectedDetail.endpoint.diskUsage ?? 0}%</span>
                  </div>
                  <div>
                    <div className="text-[#FDE047] font-semibold">Alerts &amp; Suspicious Activity ({inspectedDetail.recent_activity.alerts.length})</div>
                    {inspectedDetail.recent_activity.alerts.slice(0, 4).map((a) => (
                      <div key={a.id} className="text-[#EBF5EE] truncate">[{a.severity.toUpperCase()}] {a.action}: {a.summary}</div>
                    ))}
                    {inspectedDetail.recent_activity.alerts.length === 0 && <div className="text-[#8EB89C]">No suspicious alerts reported for this device.</div>}
                  </div>
                  <div>
                    <div className="text-[#38BDF8] font-semibold">Network Monitoring ({inspectedDetail.recent_activity.network.length} recent events)</div>
                    {inspectedDetail.recent_activity.network.slice(0, 4).map((n) => (
                      <div key={n.id} className="text-[#EBF5EE] truncate">{n.action}: {n.summary}</div>
                    ))}
                    {inspectedDetail.recent_activity.network.length === 0 && <div className="text-[#8EB89C]">Waiting for network connection telemetry from device...</div>}
                  </div>
                </div>
              )}
            </div>
          );
        })}
      </div>

      {/* Explicit User Confirmation Modal for PC Firewall Defense */}
      {pendingFwConfirmEp && (
        <div className="p-3 rounded bg-[#0D2215] border-2 border-[#38BDF8]/60 space-y-2.5 text-xs">
          <div className="font-bold text-[#FFFFFF] flex items-center gap-2">
            <Flame className="w-4 h-4 text-[#38BDF8]" />
            Confirm PC Firewall Defense for {pendingFwConfirmEp.hostname} ({pendingFwConfirmEp.lanIp || pendingFwConfirmEp.ipAddress})
          </div>
          <p className="text-[#8EB89C]">
            If a virus or suspicious activity was detected, enable Windows Defender Firewall protection on this PC (and optionally block a malicious remote IP). The PC user will also be asked Allow/Deny before applying.
          </p>
          <div className="flex flex-wrap items-center gap-2">
            <input
              type="text"
              value={firewallTargetIp}
              onChange={(e) => setFirewallTargetIp(e.target.value)}
              placeholder="Optional malicious IP to block (leave blank to enforce Windows Firewall ON)"
              className="flex-1 min-w-[260px] px-2.5 py-1.5 rounded bg-[#06110A] border border-[#04BF55]/30 text-[#FFFFFF] font-mono"
            />
            <button
              type="button"
              onClick={() => void handleConfirmFirewallDefense()}
              className="px-3 py-1.5 rounded bg-[#04A84B] hover:bg-[#05C257] text-[#FFFFFF] font-semibold cursor-pointer"
            >
              Confirm Firewall Defense
            </button>
            <button
              type="button"
              onClick={() => {
                setPendingFwConfirmEp(null);
                setFirewallTargetIp('');
              }}
              className="px-3 py-1.5 rounded bg-[#06110A] border border-[#04BF55]/30 text-[#8EB89C] cursor-pointer"
            >
              Cancel
            </button>
          </div>
        </div>
      )}

      {/* Recent Endpoint Activity Logs */}
      {logs.length > 0 && (
        <div className="rounded bg-[#06110A] border border-[#04BF55]/25 overflow-hidden">
          <div className="px-3 py-2 bg-[#0D2215] border-b border-[#04BF55]/20 font-mono text-[11px] text-[#12DB69]">
            Endpoint Enrollment, Connection &amp; Revocation Logs
          </div>
          <div className="max-h-36 overflow-y-auto divide-y divide-[#04BF55]/10 font-mono text-[11px]">
            {logs.slice(0, 12).map((l) => (
              <div key={l.id} className="px-3 py-1.5 flex items-center justify-between gap-2 text-[#EBF5EE]">
                <span className="truncate">
                  <span className="text-[#12DB69]">[{l.action}]</span> {l.details}
                </span>
                <span className="text-[#8EB89C] whitespace-nowrap">{formatAgo(l.timestamp)}</span>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
