import { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  Building2,
  Check,
  CheckCircle2,
  Copy,
  ExternalLink,
  KeyRound,
  Lock,
  Plus,
  RefreshCw,
  ShieldCheck,
  ShieldOff,
  Sliders,
  XCircle,
} from 'lucide-react';
import { ApiRequestError, safeFetchJson } from '../../lib/apiClient.ts';
import { getBackendOrigin } from '../../lib/http.ts';
import { deleteEndpoint } from '../../lib/socStore.ts';
import type { EndpointRecord, UserRole } from '../../types/soc.ts';

interface EnrollmentRequestItem {
  enrollmentUid: string;
  inviteCode?: string | null;
  hostname: string;
  ipAddress: string;
  osName: string;
  osVersion?: string | null;
  username?: string | null;
  department: string;
  userConsented: boolean;
  approvedEndpointUid?: string | null;
  status: string;
  expiresAt: string;
  createdAt?: string | null;
}

interface OrgFleetSummary {
  totalDevices: number;
  onlineDevices: number;
  suspiciousDevices: number;
  cleanDevices: number;
  pendingApprovals: number;
}

interface OrgDeviceRow {
  endpointId: string;
  deviceName?: string;
  hostname: string;
  department: string;
  ipAddress: string;
  lanIp?: string | null;
  vpnIp?: string | null;
  ipAddresses?: string[];
  connectionMode?: string;
  macAddress?: string | null;
  hostUsername?: string | null;
  architecture?: string | null;
  osName?: string;
  osVersion: string;
  agentVersion?: string;
  enrolledAt?: string | null;
  lastSeenAt?: string | null;
  consentStatus?: string;
  monitoringPermissions?: Record<string, boolean>;
  isAuthorized?: boolean;
  status?: string;
  heartbeatState: string;
  lastHeartbeatSecondsAgo?: number | null;
  cpuUsage: number;
  memUsage: number;
  diskUsage?: number;
  uptimeSeconds?: number;
  riskScore: number;
  openAlertsCount: number;
  criticalHighCount: number;
  detectionCount: number;
  threatStatus: 'CRITICAL_COMPROMISE' | 'SUSPICIOUS_ACTIVITY' | 'WARNING' | 'CLEAN' | string;
  suspiciousReasons: string[];
  lastScanStatus: string;
  lastScanFiles?: number;
  lastScanThreats?: number;
}

interface ScanPermissionItem {
  requestUid: string;
  endpointId?: string | null;
  targetHostname?: string | null;
  targetIp: string;
  requestedScope: string[];
  status: string;
  requestingAdmin: string;
  respondedBy?: string | null;
  createdAt?: string | null;
}

interface EndpointScanJobItem {
  scanUid: string;
  endpointId?: string | null;
  targetIdentifier: string;
  targetPath?: string | null;
  avEngine: string;
  status: string;
  progressPct: number;
  filesScanned: number;
  threatsFound: number;
  findings: Array<{ threatName?: string; filePath?: string; severity?: string; engine?: string; description?: string }>;
  startedAt?: string | null;
  completedAt?: string | null;
}

const PERMISSION_LABELS: Array<{ key: string; label: string }> = [
  { key: 'system_health', label: 'System Health' },
  { key: 'process_metadata', label: 'Process Metadata' },
  { key: 'auth_events', label: 'Auth Events' },
  { key: 'network_metadata', label: 'Network Metadata' },
  { key: 'file_integrity', label: 'File Integrity' },
  { key: 'usb_events', label: 'USB Events' },
];

export function OrganizationEnrollmentPanel({
  userRole,
  onSelectEndpoint,
  onRefreshFleet,
  onChangeEndpointStatus,
  onRemoveEndpoint,
  refreshNonce = 0,
}: {
  userRole: UserRole;
  onSelectEndpoint: (endpointId: string) => void;
  onRefreshFleet?: () => Promise<void> | void;
  onChangeEndpointStatus?: (endpointId: string, status: EndpointRecord['status']) => Promise<void>;
  onRemoveEndpoint?: (endpointId: string) => Promise<void>;
  refreshNonce?: number;
}) {
  const isSuperAdmin = ['Super Administrator', 'Company Owner', 'Security Administrator', 'CEO', 'IT Manager'].includes(userRole);
  const canSendRequest = true;
  const canScan = !['Read-Only Viewer', 'Device User', 'Viewer'].includes(userRole);

  const [summary, setSummary] = useState<OrgFleetSummary | null>(null);
  const [devices, setDevices] = useState<OrgDeviceRow[]>([]);
  const [enrollments, setEnrollments] = useState<EnrollmentRequestItem[]>([]);
  const [permissionRequests, setPermissionRequests] = useState<ScanPermissionItem[]>([]);
  const [scanJobs, setScanJobs] = useState<EndpointScanJobItem[]>([]);
  const [selectedDeviceInfo, setSelectedDeviceInfo] = useState<OrgDeviceRow | null>(null);
  const [inviteHost, setInviteHost] = useState('');
  const [inviteIp, setInviteIp] = useState('');
  const [inviteDept, setInviteDept] = useState('Engineering');
  const [invitePlatform, setInvitePlatform] = useState<'Auto' | 'Windows' | 'Linux'>('Auto');
  const [inviteTtl, setInviteTtl] = useState<number>(30);
  const [invitePerms, setInvitePerms] = useState<Record<string, boolean>>({
    system_health: true,
    process_metadata: true,
    auth_events: true,
    network_metadata: true,
    file_integrity: true,
    usb_events: true,
  });
  const [showAddDeviceForm, setShowAddDeviceForm] = useState(true);
  const [issuedCmd, setIssuedCmd] = useState<string | null>(null);
  const [issuedLinuxCmd, setIssuedLinuxCmd] = useState<string | null>(null);
  const [issuedCompany, setIssuedCompany] = useState<string | null>(null);
  const [issuedExpiresAt, setIssuedExpiresAt] = useState<string | null>(null);
  const [issuedCode, setIssuedCode] = useState<string | null>(null);
  const [issuedPairUrl, setIssuedPairUrl] = useState<string | null>(null);
  const [autoConnectOnAccept, setAutoConnectOnAccept] = useState(true);
  const [editingPermsDevice, setEditingPermsDevice] = useState<OrgDeviceRow | null>(null);
  const [draftPerms, setDraftPerms] = useState<Record<string, boolean>>({});
  const [scanMode, setScanMode] = useState<'quick' | 'full' | 'custom'>('quick');
  const [customScanPath, setCustomScanPath] = useState('');
  const [copied, setCopied] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const loadOrgData = useCallback(async () => {
    try {
      const [sumRes, enrRes] = await Promise.all([
        safeFetchJson<{
          summary: OrgFleetSummary;
          devices: OrgDeviceRow[];
          permissionRequests?: ScanPermissionItem[];
          scanJobs?: EndpointScanJobItem[];
        }>('/api/endpoints/organization/summary'),
        safeFetchJson<{ enrollments: EnrollmentRequestItem[] }>('/api/endpoints/enrollment-requests'),
      ]);
      setSummary(sumRes.summary);
      setDevices(sumRes.devices || []);
      setPermissionRequests(sumRes.permissionRequests || []);
      setScanJobs(sumRes.scanJobs || []);
      setEnrollments(enrRes.enrollments || []);
    } catch {
      // handled cleanly
    }
  }, []);

  useEffect(() => {
    void loadOrgData();
    const timer = window.setInterval(() => {
      void loadOrgData();
    }, 6000);
    return () => window.clearInterval(timer);
  }, [loadOrgData, refreshNonce]);

  const handleIssueInvite = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await safeFetchJson<{
        invite: EnrollmentRequestItem;
        company?: { companyName: string; tenantUid: string };
        agentCommand: string;
        linuxAgentCommand?: string;
      }>('/api/endpoints/pairing-code', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          hostname: inviteHost.trim() || 'WORKSTATION-PC',
          target_ip: inviteIp.trim() || null,
          department: inviteDept.trim() || 'General',
          os_platform: invitePlatform,
          ttl_minutes: inviteTtl,
          auto_connect_on_accept: isSuperAdmin ? autoConnectOnAccept : false,
          monitoring_permissions: invitePerms,
        }),
      });
      const originHost = getBackendOrigin();
      const uiOrigin = typeof window !== 'undefined' ? window.location.origin : '';
      const pairUrl = res.invite.inviteCode && uiOrigin ? `${uiOrigin}/?pair=${encodeURIComponent(res.invite.inviteCode)}` : null;
      const cmd = `curl -sSL "${originHost}/api/agent/download?agent=endpoint" -o "%TEMP%\\apt_agent.py" && python "%TEMP%\\apt_agent.py" --server "${originHost}" --enroll-code "${res.invite.inviteCode}" --department "${res.invite.department}"`;
      const linuxCmd = `curl -sSL "${originHost}/api/agent/download?agent=endpoint" -o /tmp/apt_agent.py && python3 /tmp/apt_agent.py --server "${originHost}" --enroll-code "${res.invite.inviteCode}" --department "${res.invite.department}"`;
      setIssuedCode(res.invite.inviteCode || null);
      setIssuedPairUrl(pairUrl);
      setIssuedCmd(cmd);
      setIssuedLinuxCmd(linuxCmd);
      setIssuedCompany(res.company ? `${res.company.companyName} (${res.company.tenantUid})` : null);
      setIssuedExpiresAt(res.invite.expiresAt || null);
      setNotice(
        isSuperAdmin && autoConnectOnAccept
          ? `Connection request ${res.invite.inviteCode} ready! Send the Target Accept Link or CMD command — as soon as the target device clicks Accept, it connects automatically.`
          : `Connection request ${res.invite.inviteCode} sent! After target device accepts, Super Admin approval is required to connect.`,
      );
      setInviteHost('');
      setInviteIp('');
      await loadOrgData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create organization invite.');
    } finally {
      setBusy(false);
    }
  };

  const handleApproveEnrollment = async (enr: EnrollmentRequestItem) => {
    setBusy(true);
    setError(null);
    try {
      const res = await safeFetchJson<{ endpointId: string }>(
        `/api/endpoints/enrollment-requests/${encodeURIComponent(enr.enrollmentUid)}/approve`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ department: enr.department }),
        },
      );
      setNotice(`Approved & registered ${enr.hostname} (${enr.ipAddress}) as ${res.endpointId}.`);
      await loadOrgData();
      onRefreshFleet?.();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Approval failed.');
    } finally {
      setBusy(false);
    }
  };

  const handleRejectEnrollment = async (enr: EnrollmentRequestItem) => {
    setBusy(true);
    setError(null);
    try {
      await safeFetchJson(
        `/api/endpoints/enrollment-requests/${encodeURIComponent(enr.enrollmentUid)}/reject`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ reason: 'Denied by Organization Security Administrator' }),
        },
      );
      setNotice(`Rejected enrollment request for ${enr.hostname}.`);
      await loadOrgData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Rejection failed.');
    } finally {
      setBusy(false);
    }
  };

  const handleUniversalDeviceScan = async (dev: OrgDeviceRow) => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await safeFetchJson<{
        scan: { scanUid: string; status: string; filesScanned: number; threatsFound: number };
      }>(`/api/endpoints/${encodeURIComponent(dev.endpointId)}/universal-scan`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          scan_mode: scanMode,
          custom_path: scanMode === 'custom' && customScanPath.trim() ? customScanPath.trim() : undefined,
        }),
      });
      setNotice(
        `${scanMode.toUpperCase()} Scan completed for ${dev.hostname} (${res.scan.scanUid}): status=${res.scan.status}, checks=${res.scan.filesScanned}, threats=${res.scan.threatsFound}.`,
      );
      await loadOrgData();
      await onRefreshFleet?.();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to scan device.');
    } finally {
      setBusy(false);
    }
  };

  const handleRequestDeviceScan = async (dev: OrgDeviceRow) => {
    setError(null);
    setNotice(null);
    try {
      const scope =
        scanMode === 'custom' && customScanPath.trim()
          ? [customScanPath.trim()]
          : scanMode === 'full'
            ? ['FULL_SYSTEM_SCAN']
            : ['QUICK_SYSTEM_SCAN'];
      const res = await safeFetchJson<{ permissionRequest: { requestUid: string; targetHostname: string; targetIp: string } }>(
        `/api/endpoints/${encodeURIComponent(dev.endpointId)}/request-scan-permission`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ scan_mode: scanMode, requested_scope: scope, ttl_seconds: 300 }),
        },
      );
      setNotice(
        `${scanMode.toUpperCase()} scan permission request (${res.permissionRequest.requestUid}) sent to ${dev.hostname} (${dev.ipAddress}). Once device owner clicks Allow, click "Run Authorized Scan" below.`,
      );
      await loadOrgData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to send scan permission request.');
    }
  };

  const handleStartAuthorizedScan = async (perm: ScanPermissionItem) => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await safeFetchJson<{ scan: { scanUid: string; status: string } }>('/api/scans/endpoint', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          permission_request_uid: perm.requestUid,
          target_paths: perm.requestedScope.length ? perm.requestedScope : ['C:\\Users\\Public'],
          av_engine: 'windows-defender',
        }),
      });
      setNotice(`Authorized security scan ${res.scan.scanUid} queued (${res.scan.status}) for ${perm.targetHostname || perm.targetIp}.`);
      await loadOrgData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to start authorized security scan.');
    } finally {
      setBusy(false);
    }
  };

  const handleRevokeDevice = async (dev: OrgDeviceRow) => {
    if (!isSuperAdmin) return;
    setBusy(true);
    setError(null);
    try {
      await safeFetchJson('/api/endpoints/revoke', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          endpoint_id: dev.endpointId,
          reason: 'Revoked and disconnected by Security Administrator',
        }),
      });
      setNotice(`Revoked access and disconnected device ${dev.hostname} (${dev.endpointId}).`);
      await loadOrgData();
      await onRefreshFleet?.();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to revoke device.');
    } finally {
      setBusy(false);
    }
  };

  const handleIsolateToggleRow = async (dev: OrgDeviceRow) => {
    if (!isSuperAdmin) return;
    setBusy(true);
    setError(null);
    const isIso = dev.status === 'isolated' || dev.heartbeatState === 'ISOLATED';
    const nextStatus: EndpointRecord['status'] = isIso ? 'active' : 'isolated';
    try {
      if (onChangeEndpointStatus) {
        await onChangeEndpointStatus(dev.endpointId, nextStatus);
      } else {
        await safeFetchJson(`/api/devices/${encodeURIComponent(dev.endpointId)}/status`, {
          method: 'PATCH',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ status: nextStatus }),
        });
      }
      setNotice(
        `${dev.hostname} is now ${nextStatus === 'isolated' ? 'ISOLATED (network contained)' : 'ACTIVE (restored)'}.`,
      );
      await loadOrgData();
      await onRefreshFleet?.();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to update isolation status.');
    } finally {
      setBusy(false);
    }
  };

  const handleRemoveDeviceRow = async (dev: OrgDeviceRow) => {
    if (!isSuperAdmin) return;
    setBusy(true);
    setError(null);
    try {
      if (onRemoveEndpoint) {
        await onRemoveEndpoint(dev.endpointId);
      } else {
        try {
          await safeFetchJson(`/api/devices/${encodeURIComponent(dev.endpointId)}`, { method: 'DELETE' });
        } catch (err) {
          if (!(err instanceof ApiRequestError && err.status === 404)) {
            throw err;
          }
        }
        await deleteEndpoint(dev.endpointId).catch(() => undefined);
      }
      if (selectedDeviceInfo?.endpointId === dev.endpointId) setSelectedDeviceInfo(null);
      setNotice(`Removed device ${dev.hostname} (${dev.endpointId}) from fleet.`);
      await loadOrgData();
      await onRefreshFleet?.();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to remove device.');
    } finally {
      setBusy(false);
    }
  };

  const handleSavePermissions = async () => {
    if (!editingPermsDevice || !isSuperAdmin) return;
    setBusy(true);
    setError(null);
    try {
      await safeFetchJson(`/api/endpoints/${encodeURIComponent(editingPermsDevice.endpointId)}/permissions`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          monitoring_permissions: draftPerms,
          reason: 'Updated monitoring permissions via central dashboard',
        }),
      });
      setNotice(`Updated monitoring permissions for ${editingPermsDevice.hostname}.`);
      setEditingPermsDevice(null);
      await loadOrgData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to update permissions.');
    } finally {
      setBusy(false);
    }
  };

  const pendingApprovals = enrollments.filter((e) => e.status === 'PENDING_ADMIN_APPROVAL');
  const awaitingDeviceAccept = enrollments.filter((e) => e.status === 'INVITE_ISSUED');

  const threatBadge = (st: string) => {
    if (st === 'CRITICAL_COMPROMISE') return 'bg-[#FF5252]/20 text-[#FF8A8A] border-[#FF5252]/50 font-bold';
    if (st === 'SUSPICIOUS_ACTIVITY') return 'bg-[#FB923C]/20 text-[#FDBA74] border-[#FB923C]/50 font-semibold';
    if (st === 'WARNING') return 'bg-[#FACC15]/15 text-[#FDE047] border-[#FACC15]/40';
    return 'bg-[#04BF55]/15 text-[#12DB69] border-[#04BF55]/40';
  };

  return (
    <div className="p-5 rounded-md bg-[#09180F] border border-[#04BF55]/35 space-y-5">
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
        <div>
          <h2 className="text-base font-bold text-[#FFFFFF] flex items-center gap-2">
            <Building2 className="w-4 h-4 text-[#04BF55]" />
            Secure Pairing Enrollment, Device Info &amp; Authorized Security Scanning
          </h2>
          <p className="text-xs text-[#8EB89C] mt-0.5">
            Step 1: Send connection request / pairing code → Step 2: {isSuperAdmin ? 'Super Admin accepts & approves' : 'Waiting for Super Admin acceptance'} → Step 3: Live device info &amp; security scanning.
          </p>
          <div className="mt-1 inline-flex items-center gap-1.5 px-2 py-0.5 rounded bg-[#0D2215] border border-[#04BF55]/30 text-[10px] font-mono">
            <span className={isSuperAdmin ? 'text-[#12DB69] font-bold' : 'text-[#FDE047] font-bold'}>
              {isSuperAdmin ? `Admin Role (${userRole}): Can Accept Requests, Isolate & Remove` : `User Role (${userRole}): Can Send Requests · Super Admin Approval Required`}
            </span>
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => setShowAddDeviceForm((v) => !v)}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded text-xs font-semibold bg-[#04A84B] hover:bg-[#05C257] text-[#FFFFFF] cursor-pointer"
          >
            <Plus className="w-3.5 h-3.5" />
            Add New Device
          </button>
          <button
            type="button"
            onClick={() => {
              void loadOrgData();
              void onRefreshFleet?.();
            }}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded text-xs font-mono bg-[#0D2215] border border-[#04BF55]/35 text-[#12DB69] hover:border-[#12DB69] w-fit cursor-pointer"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            Refresh Organization Fleet
          </button>
        </div>
      </div>

      {/* Organization Summary Strip */}
      {summary && (
        <div className="grid grid-cols-2 md:grid-cols-5 gap-3 text-xs">
          <div className="p-3 rounded bg-[#0D2215] border border-[#04BF55]/20">
            <div className="text-[#8EB89C]">Registered Devices</div>
            <div className="text-xl font-bold font-mono text-[#FFFFFF] mt-0.5">{summary.totalDevices}</div>
          </div>
          <div className="p-3 rounded bg-[#0D2215] border border-[#04BF55]/20">
            <div className="text-[#8EB89C]">Online Now</div>
            <div className="text-xl font-bold font-mono text-[#12DB69] mt-0.5">{summary.onlineDevices}</div>
          </div>
          <div className="p-3 rounded bg-[#0D2215] border border-[#FF5252]/30">
            <div className="text-[#8EB89C]">Devices With Suspicious Activity</div>
            <div className="text-xl font-bold font-mono text-[#FF8A8A] mt-0.5">{summary.suspiciousDevices}</div>
          </div>
          <div className="p-3 rounded bg-[#0D2215] border border-[#04BF55]/20">
            <div className="text-[#8EB89C]">Clean / Healthy</div>
            <div className="text-xl font-bold font-mono text-[#12DB69] mt-0.5">{summary.cleanDevices}</div>
          </div>
          <div className="p-3 rounded bg-[#0D2215] border border-[#FACC15]/30">
            <div className="text-[#8EB89C]">Pending Admin Approvals</div>
            <div className="text-xl font-bold font-mono text-[#FDE047] mt-0.5">{summary.pendingApprovals}</div>
          </div>
        </div>
      )}

      {notice && <div className="p-3 rounded bg-[#04BF55]/15 border border-[#04BF55]/40 text-xs font-mono text-[#12DB69]">{notice}</div>}
      {error && <div className="p-3 rounded bg-[#FF5252]/15 border border-[#FF5252]/40 text-xs font-mono text-[#FF8A8A]">{error}</div>}

      {/* Pre-Registration Invite + Pending Approval Queue */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 text-xs">
        {showAddDeviceForm && (
          <form onSubmit={handleIssueInvite} className="p-4 rounded bg-[#0D2215]/70 border border-[#04BF55]/25 space-y-3">
            <div className="font-semibold text-[#FFFFFF] flex items-center gap-2">
              <KeyRound className="w-4 h-4 text-[#04BF55]" />
              Step 1: Generate One-Time Pairing Code (Windows CMD / Linux Auto-IP)
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
              <input
                type="text"
                value={inviteHost}
                onChange={(e) => setInviteHost(e.target.value)}
                placeholder="Device Name (e.g. FIN-PC-02)"
                className="px-2.5 py-1.5 font-mono bg-[#09180F] border border-[#04BF55]/30 rounded text-[#FFFFFF]"
              />
              <input
                type="text"
                value={inviteIp}
                onChange={(e) => setInviteIp(e.target.value)}
                placeholder="Optional IP (192.168.1.x)"
                className="px-2.5 py-1.5 font-mono bg-[#09180F] border border-[#04BF55]/30 rounded text-[#FFFFFF]"
              />
              <input
                type="text"
                value={inviteDept}
                onChange={(e) => setInviteDept(e.target.value)}
                placeholder="Department"
                className="px-2.5 py-1.5 font-mono bg-[#09180F] border border-[#04BF55]/30 rounded text-[#FFFFFF]"
              />
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
              <select
                value={invitePlatform}
                onChange={(e) => setInvitePlatform(e.target.value as 'Auto' | 'Windows' | 'Linux')}
                className="px-2.5 py-1.5 font-mono bg-[#09180F] border border-[#04BF55]/30 rounded text-[#FFFFFF]"
              >
                <option value="Auto">Platform: Auto (Windows 10/11 or Linux)</option>
                <option value="Windows">Windows 10 / Windows 11</option>
                <option value="Linux">Linux (Ubuntu / Debian / RHEL)</option>
              </select>
              <select
                value={inviteTtl}
                onChange={(e) => setInviteTtl(Number(e.target.value))}
                className="px-2.5 py-1.5 font-mono bg-[#09180F] border border-[#04BF55]/30 rounded text-[#FFFFFF]"
              >
                <option value={15}>Invite Expiry: 15 minutes</option>
                <option value={30}>Invite Expiry: 30 minutes</option>
                <option value={60}>Invite Expiry: 60 minutes</option>
                <option value={180}>Invite Expiry: 3 hours</option>
              </select>
            </div>
            <div className="space-y-1">
              <div className="text-[11px] font-mono text-[#8EB89C]">Monitoring Permissions Requested on Consent Screen:</div>
              <div className="flex flex-wrap gap-2">
                {PERMISSION_LABELS.map((p) => (
                  <label key={p.key} className="inline-flex items-center gap-1.5 px-2 py-1 rounded bg-[#09180F] border border-[#04BF55]/20 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={Boolean(invitePerms[p.key])}
                      onChange={(e) => setInvitePerms((prev) => ({ ...prev, [p.key]: e.target.checked }))}
                      className="accent-[#04BF55]"
                    />
                    <span className="text-[#EBF5EE]">{p.label}</span>
                  </label>
                ))}
              </div>
            </div>
            <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
              {isSuperAdmin ? (
                <label className="inline-flex items-center gap-2 text-[11px] font-mono text-[#EBF5EE] cursor-pointer">
                  <input
                    type="checkbox"
                    checked={autoConnectOnAccept}
                    onChange={(e) => setAutoConnectOnAccept(e.target.checked)}
                    className="accent-[#04BF55]"
                  />
                  Connect automatically as soon as target device Accepts request
                </label>
              ) : (
                <span className="text-[11px] font-mono text-[#FDE047]">
                  Super Admin acceptance is required before connecting.
                </span>
              )}
              <button
                type="submit"
                disabled={!canSendRequest || busy}
                className="px-3.5 py-1.5 rounded bg-[#04A84B] hover:bg-[#05C257] disabled:opacity-50 text-[#FFFFFF] font-semibold cursor-pointer"
              >
                Send Connection Request &amp; Pairing Code
              </button>
            </div>

            {issuedCmd && issuedCode && (
              <div className="p-2.5 rounded bg-[#06110A] border border-[#04BF55]/30 space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2 text-[#12DB69] font-mono">
                  <span>Pairing Code: {issuedCode}</span>
                  <div className="flex items-center gap-2">
                    {issuedPairUrl && (
                      <>
                        <button
                          type="button"
                          onClick={() => {
                            void navigator.clipboard.writeText(issuedPairUrl);
                            setCopied(true);
                            setTimeout(() => setCopied(false), 1800);
                          }}
                          className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-[#04A84B] text-[#FFFFFF] text-[11px] cursor-pointer"
                        >
                          <Copy className="w-3 h-3" />
                          Copy Target Accept Link
                        </button>
                        <a
                          href={issuedPairUrl}
                          target="_blank"
                          rel="noreferrer"
                          className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-[#0D2215] border border-[#04BF55]/40 text-[#12DB69] text-[11px]"
                        >
                          <ExternalLink className="w-3 h-3" />
                          Open Accept Page
                        </a>
                      </>
                    )}
                    <button
                      type="button"
                      onClick={() => {
                        void navigator.clipboard.writeText(issuedPlatformCommand(invitePlatform, issuedCmd, issuedLinuxCmd));
                        setCopied(true);
                        setTimeout(() => setCopied(false), 1800);
                      }}
                      className="inline-flex items-center gap-1 hover:text-[#FFFFFF] cursor-pointer"
                    >
                      {copied ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                      {copied ? 'Copied' : 'Copy CMD'}
                    </button>
                  </div>
                </div>
                {issuedPairUrl && (
                  <div className="p-2 rounded bg-[#09180F] border border-[#04BF55]/25 font-mono text-[11px] text-[#EBF5EE] break-all">
                    Target Device Accept URL: <span className="text-[#12DB69]">{issuedPairUrl}</span>
                  </div>
                )}
                {issuedCompany && (
                  <div className="text-[11px] font-mono text-[#38BDF8]">
                    Company Identity: {issuedCompany} {issuedExpiresAt ? `· Expires: ${new Date(issuedExpiresAt).toLocaleString()}` : ''}
                  </div>
                )}
                <div className="text-[10px] font-mono text-[#8EB89C]">Windows 10/11 CMD (Full IP + Defender + Live Telemetry):</div>
                <pre className="text-[11px] font-mono text-[#EBF5EE] overflow-x-auto whitespace-pre-wrap">{issuedCmd}</pre>
                {issuedLinuxCmd && (
                  <>
                    <div className="text-[10px] font-mono text-[#8EB89C]">Linux Command:</div>
                    <pre className="text-[11px] font-mono text-[#EBF5EE] overflow-x-auto whitespace-pre-wrap">{issuedLinuxCmd}</pre>
                  </>
                )}
              </div>
            )}
          </form>
        )}

        {/* Step 2: Target Device Acceptance & Admin Approval Queue */}
        <div className="p-4 rounded bg-[#0D2215]/70 border border-[#04BF55]/25 space-y-2.5">
          <div className="font-semibold text-[#FFFFFF] flex items-center justify-between">
            <span className="flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-[#FACC15]" />
              Step 2: Sent Requests ({awaitingDeviceAccept.length} waiting on device · {pendingApprovals.length} admin queue)
            </span>
          </div>
          {awaitingDeviceAccept.length > 0 && (
            <div className="space-y-1.5">
              {awaitingDeviceAccept.slice(0, 4).map((enr) => {
                const pairLink =
                  enr.inviteCode && typeof window !== 'undefined'
                    ? `${window.location.origin}/?pair=${encodeURIComponent(enr.inviteCode)}`
                    : '';
                return (
                  <div key={enr.enrollmentUid} className="p-2 rounded bg-[#06110A] border border-[#38BDF8]/30 flex flex-wrap items-center justify-between gap-2">
                    <div className="font-mono">
                      <span className="text-[#38BDF8] font-bold">{enr.inviteCode}</span> · {enr.hostname} ({enr.department})
                      <div className="text-[10px] text-[#8EB89C]">Waiting for target device user to click Accept</div>
                    </div>
                    {pairLink && (
                      <button
                        type="button"
                        onClick={() => {
                          void navigator.clipboard.writeText(pairLink);
                          setNotice(`Copied Target Device Accept link for ${enr.inviteCode}.`);
                        }}
                        className="px-2 py-1 rounded bg-[#0D2215] border border-[#38BDF8]/40 text-[#38BDF8] font-mono text-[10px] cursor-pointer"
                      >
                        Copy Accept Link
                      </button>
                    )}
                  </div>
                );
              })}
            </div>
          )}
          {pendingApprovals.length === 0 ? (
            <div className="text-[#8EB89C] font-mono py-3">
              {awaitingDeviceAccept.length === 0
                ? 'No pending connection requests. Send a Connection Request above — when the target device clicks Accept, it will connect here.'
                : 'Requests above are waiting on the target device. Once the user clicks Accept, connected devices appear below.'}
            </div>
          ) : (
            <div className="space-y-2 max-h-52 overflow-y-auto">
              {pendingApprovals.map((enr) => (
                <div key={enr.enrollmentUid} className="p-2.5 rounded bg-[#09180F] border border-[#FACC15]/35 flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <div className="font-mono font-bold text-[#FFFFFF]">
                      {enr.hostname} ({enr.ipAddress}) · <span className="text-[#12DB69]">{enr.department}</span>
                    </div>
                    <div className="text-[#8EB89C] font-mono">
                      OS: {enr.osVersion || enr.osName} · User: {enr.username || 'N/A'} · Local Consent:{' '}
                      <span className="text-[#12DB69] font-bold">{enr.userConsented ? 'GRANTED' : 'NO'}</span>
                    </div>
                  </div>
                  {isSuperAdmin ? (
                    <div className="flex items-center gap-1.5">
                      <button
                        type="button"
                        disabled={busy}
                        onClick={() => void handleApproveEnrollment(enr)}
                        className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-[#04A84B] text-[#FFFFFF] font-semibold cursor-pointer"
                      >
                        <CheckCircle2 className="w-3.5 h-3.5" />
                        Accept &amp; Approve
                      </button>
                      <button
                        type="button"
                        disabled={busy}
                        onClick={() => void handleRejectEnrollment(enr)}
                        className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-[#FF5252]/20 border border-[#FF5252]/40 text-[#FF8A8A] cursor-pointer"
                      >
                        <XCircle className="w-3.5 h-3.5" />
                        Reject
                      </button>
                    </div>
                  ) : (
                    <span className="px-2 py-0.5 rounded bg-[#FACC15]/15 border border-[#FACC15]/40 text-[#FDE047] font-mono text-[10px]">
                      Super Admin Accept Required
                    </span>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Step 3 & 4: 3-Way Device Security Scan Controls + Fleet Matrix */}
      <div className="p-3.5 rounded bg-[#0D2215]/70 border border-[#04BF55]/25 flex flex-wrap items-center justify-between gap-3 text-xs">
        <div className="flex flex-wrap items-center gap-2">
          <span className="font-semibold text-[#FFFFFF]">Device Scan Mode (3 Ways):</span>
          {(
            [
              ['quick', '1. Quick Scan'],
              ['full', '2. Full Deep Scan'],
              ['custom', '3. Custom Path / IP Scan'],
            ] as const
          ).map(([mKey, mLabel]) => (
            <button
              key={mKey}
              type="button"
              onClick={() => setScanMode(mKey)}
              className={`px-2.5 py-1 rounded font-mono border cursor-pointer transition-colors ${
                scanMode === mKey
                  ? 'bg-[#04A84B] border-[#12DB69] text-[#FFFFFF] font-semibold'
                  : 'bg-[#09180F] border-[#04BF55]/30 text-[#8EB89C] hover:text-[#FFFFFF]'
              }`}
            >
              {mLabel}
            </button>
          ))}
        </div>
        {scanMode === 'custom' && (
          <input
            type="text"
            value={customScanPath}
            onChange={(e) => setCustomScanPath(e.target.value)}
            placeholder="Custom path or target (e.g. C:\Users\Public or IP/domain)"
            className="flex-1 min-w-[240px] px-2.5 py-1 rounded bg-[#09180F] border border-[#04BF55]/35 font-mono text-[#FFFFFF]"
          />
        )}
      </div>

      {/* Company Fleet Matrix */}
      <div className="rounded bg-[#06110A] border border-[#04BF55]/25 overflow-hidden text-xs">
        <div className="px-4 py-2.5 bg-[#0D2215] border-b border-[#04BF55]/20 font-semibold text-[#FFFFFF] flex items-center justify-between">
          <span>Company Fleet — Device-Wise Suspicious Activity &amp; Permission Scan Status</span>
          <span className="font-mono text-[#12DB69]">{devices.length} device(s)</span>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-[#04BF55]/25 text-[#12DB69]">
                <th className="py-2 px-3">Device / ID / Dept</th>
                <th className="py-2 px-3">IP &amp; OS / Agent</th>
                <th className="py-2 px-3">Status &amp; Timestamps</th>
                <th className="py-2 px-3">Consent &amp; Permissions</th>
                <th className="py-2 px-3">Threat Status / Risk</th>
                <th className="py-2 px-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#04BF55]/15">
              {devices.length === 0 ? (
                <tr>
                  <td colSpan={6} className="py-8 text-center text-[#8EB89C] font-mono">
                    No organization devices registered yet.
                  </td>
                </tr>
              ) : (
                devices.map((dev) => {
                  const enabledPerms = Object.entries(dev.monitoringPermissions || {})
                    .filter(([, v]) => Boolean(v))
                    .map(([k]) => k);
                  return (
                  <tr key={dev.endpointId} className="hover:bg-[#0D2215]/60">
                    <td className="py-2 px-3">
                      <div className="font-mono font-bold text-[#FFFFFF]">{dev.deviceName || dev.hostname}</div>
                      <div className="text-[10px] font-mono text-[#8EB89C]">{dev.endpointId}</div>
                      <div className="text-[11px] font-mono text-[#12DB69]">{dev.department}</div>
                    </td>
                    <td className="py-2 px-3 font-mono">
                      <div className="text-[#EBF5EE]">{dev.ipAddress} ({dev.connectionMode || 'LAN'})</div>
                      {dev.macAddress && <div className="text-[10px] text-[#8EB89C]">MAC: {dev.macAddress}</div>}
                      <div className="text-[11px] text-[#8EB89C]">{dev.osVersion}{dev.architecture ? ` · ${dev.architecture}` : ''}</div>
                      <div className="text-[10px] text-[#38BDF8]">
                        {dev.hostUsername ? `${dev.hostUsername} · ` : ''}{dev.agentVersion || 'APT-Sentinel-Agent'}
                      </div>
                    </td>
                    <td className="py-2 px-3 font-mono">
                      <div className={dev.heartbeatState === 'ONLINE' ? 'text-[#12DB69] font-bold' : 'text-[#FF8A8A]'}>
                        {dev.heartbeatState} · CPU {dev.cpuUsage}% / RAM {dev.memUsage}% / Disk {dev.diskUsage ?? 0}%
                      </div>
                      <div className="text-[10px] text-[#8EB89C]">
                        Enrolled: {dev.enrolledAt ? new Date(dev.enrolledAt).toLocaleDateString() : '—'}
                      </div>
                      <div className="text-[10px] text-[#8EB89C]">
                        Last Seen: {dev.lastSeenAt ? new Date(dev.lastSeenAt).toLocaleString() : 'Never'}
                      </div>
                    </td>
                    <td className="py-2 px-3 font-mono">
                      <span
                        className={`px-2 py-0.5 rounded font-bold text-[10px] ${
                          dev.consentStatus === 'REVOKED' || dev.isAuthorized === false
                            ? 'bg-[#FF5252]/20 text-[#FF8A8A]'
                            : 'bg-[#04BF55]/20 text-[#12DB69]'
                        }`}
                      >
                        {dev.consentStatus || 'GRANTED'}
                      </span>
                      <div className="text-[10px] text-[#8EB89C] mt-1 max-w-[200px] truncate" title={enabledPerms.join(', ')}>
                        {enabledPerms.length > 0 ? enabledPerms.join(', ') : 'Default telemetry'}
                      </div>
                    </td>
                    <td className="py-2 px-3 whitespace-nowrap">
                      <span className={`px-2 py-0.5 rounded border font-mono text-[10px] ${threatBadge(dev.threatStatus)}`}>
                        {dev.threatStatus.replace(/_/g, ' ')} · {dev.riskScore}/100
                      </span>
                      <div className="text-[11px] font-mono text-[#8EB89C] mt-1">
                        {dev.openAlertsCount} alert(s) · {dev.detectionCount} hit(s)
                      </div>
                      {dev.suspiciousReasons.slice(0, 1).map((r, i) => (
                        <div key={i} className="text-[10px] text-[#FF8A8A] max-w-[220px] truncate flex items-center gap-1" title={r}>
                          <AlertTriangle className="w-3 h-3 shrink-0" />
                          <span>{r}</span>
                        </div>
                      ))}
                    </td>
                    <td className="py-2 px-3 text-right space-x-1.5 whitespace-nowrap">
                      {canScan && dev.isAuthorized !== false && (
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => void handleUniversalDeviceScan(dev)}
                          className="inline-flex items-center gap-1 px-2 py-1 rounded bg-[#04A84B]/20 border border-[#04BF55]/50 text-[#12DB69] hover:bg-[#04A84B] hover:text-[#FFFFFF] cursor-pointer"
                          title="Run immediate Universal Security Scan on this device"
                        >
                          <ShieldCheck className="w-3 h-3" />
                          Scan Now
                        </button>
                      )}
                      {canScan && dev.heartbeatState === 'ONLINE' && (
                        <button
                          type="button"
                          onClick={() => void handleRequestDeviceScan(dev)}
                          className="inline-flex items-center gap-1 px-2 py-1 rounded bg-[#0D2215] border border-[#04BF55]/40 text-[#12DB69] hover:border-[#12DB69] cursor-pointer"
                          title="Send interactive scan permission request to target device"
                        >
                          <Lock className="w-3 h-3" />
                          Ask Scan
                        </button>
                      )}
                      {isSuperAdmin && (
                        <button
                          type="button"
                          onClick={() => {
                            setEditingPermsDevice(dev);
                            setDraftPerms(dev.monitoringPermissions || {});
                          }}
                          className="inline-flex items-center gap-1 px-2 py-1 rounded bg-[#0D2215] border border-[#38BDF8]/40 text-[#38BDF8] cursor-pointer"
                          title="Manage monitoring permissions"
                        >
                          <Sliders className="w-3 h-3" />
                          Perms
                        </button>
                      )}
                      {isSuperAdmin && (
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => void handleIsolateToggleRow(dev)}
                          className={`inline-flex items-center gap-1 px-2 py-1 rounded border cursor-pointer ${
                            dev.status === 'isolated' || dev.heartbeatState === 'ISOLATED'
                              ? 'bg-[#04A84B]/20 border-[#04BF55]/50 text-[#12DB69] hover:bg-[#04A84B] hover:text-[#FFFFFF]'
                              : 'bg-[#DC2626]/20 border-[#DC2626]/50 text-[#FF8A8A] hover:bg-[#DC2626] hover:text-[#FFFFFF]'
                          }`}
                          title={
                            dev.status === 'isolated' || dev.heartbeatState === 'ISOLATED'
                              ? 'Restore host network access'
                              : 'Isolate compromised host'
                          }
                        >
                          <ShieldOff className="w-3 h-3" />
                          {dev.status === 'isolated' || dev.heartbeatState === 'ISOLATED' ? 'Restore' : 'Isolate'}
                        </button>
                      )}
                      {isSuperAdmin && dev.isAuthorized !== false && (
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => void handleRevokeDevice(dev)}
                          className="inline-flex items-center gap-1 px-2 py-1 rounded bg-[#FF5252]/15 border border-[#FF5252]/40 text-[#FF8A8A] cursor-pointer"
                          title="Revoke access & disconnect device"
                        >
                          <ShieldOff className="w-3 h-3" />
                          Revoke
                        </button>
                      )}
                      {isSuperAdmin && (
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => void handleRemoveDeviceRow(dev)}
                          className="inline-flex items-center gap-1 px-2 py-1 rounded bg-[#FF5252]/25 border border-[#FF5252]/50 text-[#FF8A8A] hover:bg-[#FF5252]/40 cursor-pointer"
                          title="Permanently remove device from fleet"
                        >
                          <XCircle className="w-3 h-3" />
                          Remove
                        </button>
                      )}
                      <button
                        type="button"
                        onClick={() => {
                          setSelectedDeviceInfo(dev);
                          onSelectEndpoint(dev.endpointId);
                        }}
                        className="px-2.5 py-1 rounded bg-[#04A84B] text-[#FFFFFF] font-semibold cursor-pointer"
                      >
                        Device Info
                      </button>
                    </td>
                  </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      {selectedDeviceInfo && (
        <div className="p-4 rounded bg-[#0D2215] border border-[#04BF55]/45 space-y-3 text-xs">
          <div className="flex items-center justify-between">
            <div className="font-bold text-[#FFFFFF]">
              Full Device Info — {selectedDeviceInfo.deviceName || selectedDeviceInfo.hostname} ({selectedDeviceInfo.endpointId})
            </div>
            <button
              type="button"
              onClick={() => setSelectedDeviceInfo(null)}
              className="px-2 py-0.5 rounded bg-[#06110A] border border-[#04BF55]/30 text-[#8EB89C]"
            >
              Close
            </button>
          </div>
          <div className="grid grid-cols-2 md:grid-cols-4 gap-3 font-mono">
            <div className="p-2.5 rounded bg-[#09180F] border border-[#04BF55]/20">
              <div className="text-[10px] text-[#8EB89C]">Primary / LAN / VPN IP</div>
              <div className="text-[#EBF5EE] font-semibold mt-0.5">{selectedDeviceInfo.ipAddress}</div>
              <div className="text-[10px] text-[#12DB69]">
                LAN: {selectedDeviceInfo.lanIp || '—'}{selectedDeviceInfo.vpnIp ? ` · VPN: ${selectedDeviceInfo.vpnIp}` : ''}
              </div>
            </div>
            <div className="p-2.5 rounded bg-[#09180F] border border-[#04BF55]/20">
              <div className="text-[10px] text-[#8EB89C]">MAC &amp; Host User</div>
              <div className="text-[#EBF5EE] font-semibold mt-0.5">{selectedDeviceInfo.macAddress || 'Auto-detecting'}</div>
              <div className="text-[10px] text-[#8EB89C]">User: {selectedDeviceInfo.hostUsername || 'N/A'}</div>
            </div>
            <div className="p-2.5 rounded bg-[#09180F] border border-[#04BF55]/20">
              <div className="text-[10px] text-[#8EB89C]">OS &amp; Architecture</div>
              <div className="text-[#EBF5EE] font-semibold mt-0.5">{selectedDeviceInfo.osVersion}</div>
              <div className="text-[10px] text-[#8EB89C]">Arch: {selectedDeviceInfo.architecture || 'AMD64'}</div>
            </div>
            <div className="p-2.5 rounded bg-[#09180F] border border-[#04BF55]/20">
              <div className="text-[10px] text-[#8EB89C]">Live Telemetry</div>
              <div className="text-[#12DB69] font-semibold mt-0.5">
                CPU {selectedDeviceInfo.cpuUsage}% · RAM {selectedDeviceInfo.memUsage}% · Disk {selectedDeviceInfo.diskUsage ?? 0}%
              </div>
              <div className="text-[10px] text-[#8EB89C]">
                Last Scan: {selectedDeviceInfo.lastScanStatus} ({selectedDeviceInfo.lastScanFiles ?? 0} files / {selectedDeviceInfo.lastScanThreats ?? 0} threats)
              </div>
            </div>
          </div>
        </div>
      )}

      {(permissionRequests.length > 0 || scanJobs.length > 0) && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 text-xs">
          <div className="p-4 rounded bg-[#0D2215]/70 border border-[#04BF55]/25 space-y-2">
            <div className="font-semibold text-[#FFFFFF]">Authorized Scan Permissions ({permissionRequests.length})</div>
            {permissionRequests.slice(0, 6).map((perm) => (
              <div key={perm.requestUid} className="p-2.5 rounded bg-[#09180F] border border-[#04BF55]/20 flex flex-wrap items-center justify-between gap-2 font-mono">
                <div>
                  <div className="text-[#FFFFFF] font-semibold">{perm.targetHostname || perm.targetIp} ({perm.targetIp})</div>
                  <div className="text-[10px] text-[#8EB89C]">Scope: {perm.requestedScope.join(', ')} · Status: <span className={perm.status === 'ALLOWED' ? 'text-[#12DB69] font-bold' : perm.status === 'DENIED' ? 'text-[#FF8A8A]' : 'text-[#FDE047]'}>{perm.status}</span></div>
                </div>
                {canScan && perm.status === 'ALLOWED' && (
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => void handleStartAuthorizedScan(perm)}
                    className="px-2.5 py-1 rounded bg-[#04A84B] hover:bg-[#05C257] text-[#FFFFFF] font-semibold cursor-pointer"
                  >
                    Run Authorized Scan
                  </button>
                )}
              </div>
            ))}
          </div>
          <div className="p-4 rounded bg-[#0D2215]/70 border border-[#04BF55]/25 space-y-2">
            <div className="font-semibold text-[#FFFFFF]">Authorized Security Scan Jobs ({scanJobs.length})</div>
            {scanJobs.length === 0 ? (
              <div className="text-[#8EB89C] font-mono py-2">No authorized endpoint scans queued yet. Click "Scan" on an online device above.</div>
            ) : (
              scanJobs.slice(0, 6).map((job) => (
                <div key={job.scanUid} className="p-2.5 rounded bg-[#09180F] border border-[#04BF55]/20 font-mono space-y-0.5">
                  <div className="flex items-center justify-between">
                    <span className="text-[#FFFFFF] font-semibold">{job.targetIdentifier} ({job.avEngine})</span>
                    <span className={job.status === 'threat_detected' ? 'text-[#FF8A8A] font-bold' : job.status === 'completed_clean' ? 'text-[#12DB69] font-bold' : 'text-[#FDE047]'}>
                      {job.status} ({job.progressPct}%)
                    </span>
                  </div>
                  <div className="text-[10px] text-[#8EB89C]">
                    Files/Checks: {job.filesScanned} · Threats Found: {job.threatsFound}{job.targetPath ? ` · Target: ${job.targetPath}` : ''}
                  </div>
                  {Array.isArray(job.findings) && job.findings.length > 0 && (
                    <div className="mt-1 space-y-1 border-t border-[#FF5252]/25 pt-1">
                      {job.findings.slice(0, 4).map((f, idx) => (
                        <div key={idx} className="text-[10px] text-[#FF8A8A]">
                          [{f.severity || 'HIGH'}] {f.threatName || 'Threat'} — {f.filePath || ''}
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              ))
            )}
          </div>
        </div>
      )}

      {editingPermsDevice && (
        <div className="p-4 rounded bg-[#0D2215] border border-[#38BDF8]/40 space-y-3 text-xs">
          <div className="font-bold text-[#FFFFFF]">
            Manage Monitoring Permissions — {editingPermsDevice.hostname} ({editingPermsDevice.endpointId})
          </div>
          <div className="flex flex-wrap gap-2">
            {PERMISSION_LABELS.map((p) => (
              <label key={p.key} className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded bg-[#09180F] border border-[#04BF55]/30 cursor-pointer">
                <input
                  type="checkbox"
                  checked={Boolean(draftPerms[p.key])}
                  onChange={(e) => setDraftPerms((prev) => ({ ...prev, [p.key]: e.target.checked }))}
                  className="accent-[#04BF55]"
                />
                <span className="text-[#EBF5EE]">{p.label}</span>
              </label>
            ))}
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={busy}
              onClick={() => void handleSavePermissions()}
              className="px-3 py-1.5 rounded bg-[#04A84B] text-[#FFFFFF] font-semibold cursor-pointer"
            >
              Save Permissions
            </button>
            <button
              type="button"
              onClick={() => setEditingPermsDevice(null)}
              className="px-3 py-1.5 rounded bg-[#06110A] border border-[#04BF55]/30 text-[#8EB89C] cursor-pointer"
            >
              Cancel
            </button>
          </div>
        </div>
      )}
    </div>
  );
}

function issuedPlatformCommand(platform: 'Auto' | 'Windows' | 'Linux', winCmd: string, linuxCmd: string | null): string {
  if (platform === 'Linux' && linuxCmd) return linuxCmd;
  return winCmd;
}
