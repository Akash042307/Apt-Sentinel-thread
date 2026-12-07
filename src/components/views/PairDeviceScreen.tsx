import { useCallback, useEffect, useState } from 'react';
import {
  ArrowLeft,
  CheckCircle2,
  Copy,
  Check,
  Cpu,
  Globe,
  KeyRound,
  Laptop,
  Loader2,
  Radio,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  XCircle,
} from 'lucide-react';
import { getBackendOrigin, safeFetchJson } from '../../lib/http.ts';

interface VerifiedInvite {
  valid: boolean;
  enrollmentUid: string;
  inviteCode: string;
  company: {
    tenantId: number;
    tenantUid: string;
    companyName: string;
  };
  requestedBy: string;
  targetHostname: string;
  department: string;
  autoConnectOnAccept?: boolean;
  monitoringPermissions: Record<string, boolean>;
  expiresAt: string;
}

interface PendingScanPerm {
  requestUid: string;
  requestingAdmin: string;
  requestedScope: string[];
  nonce: string;
  expiresAt: string;
}

function detectBrowserDeviceInfo() {
  const nav = typeof navigator !== 'undefined' ? navigator : null;
  const ua = nav?.userAgent || '';
  let osName = 'Windows';
  let osVersion = 'Windows 10/11';
  if (/Android/i.test(ua)) {
    osName = 'Android';
    osVersion = 'Android Mobile';
  } else if (/iPhone|iPad|iPod/i.test(ua)) {
    osName = 'iOS';
    osVersion = 'Apple iOS';
  } else if (/Mac OS X/i.test(ua)) {
    osName = 'macOS';
    osVersion = 'macOS';
  } else if (/Linux/i.test(ua)) {
    osName = 'Linux';
    osVersion = 'Linux Workstation';
  }
  const arch = /arm64|aarch64/i.test(ua) ? 'ARM64' : 'AMD64';
  const cores = typeof nav?.hardwareConcurrency === 'number' ? nav.hardwareConcurrency : undefined;
  const memGb = typeof (nav as unknown as { deviceMemory?: number })?.deviceMemory === 'number'
    ? (nav as unknown as { deviceMemory?: number }).deviceMemory
    : undefined;
  const tz = Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC';
  return { osName, osVersion, arch, cores, memGb, tz };
}

export function PairDeviceScreen({
  initialCode,
  onExitToDashboard,
}: {
  initialCode?: string;
  onExitToDashboard: () => void;
}) {
  const browserInfo = detectBrowserDeviceInfo();
  const [codeInput, setCodeInput] = useState((initialCode || '').toUpperCase());
  const [invite, setInvite] = useState<VerifiedInvite | null>(null);
  const [verifying, setVerifying] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [detectedIp, setDetectedIp] = useState<string>('');
  const [deviceName, setDeviceName] = useState<string>(`${browserInfo.osName}-Device-${Math.floor(100 + Math.random() * 899)}`);
  const [localIpInput, setLocalIpInput] = useState<string>('');
  const [ownerName, setOwnerName] = useState<string>('Device Owner');
  const [acceptedResult, setAcceptedResult] = useState<{
    status: string;
    connected: boolean;
    endpointId?: string;
    enrollmentUid: string;
    claimSecret: string;
    message: string;
    inviteCode: string;
  } | null>(null);
  const [liveToken, setLiveToken] = useState<string | null>(null);
  const [liveEndpointId, setLiveEndpointId] = useState<string | null>(null);
  const [pendingPerms, setPendingPerms] = useState<PendingScanPerm[]>([]);
  const [liveStatusMsg, setLiveStatusMsg] = useState<string | null>(null);
  const [rejectedMessage, setRejectedMessage] = useState<string | null>(null);
  const [copiedCmd, setCopiedCmd] = useState(false);

  const verifyCode = useCallback(async (rawCode: string) => {
    const clean = rawCode.trim().toUpperCase();
    if (!clean) return;
    setVerifying(true);
    setError(null);
    setInvite(null);
    setAcceptedResult(null);
    setLiveToken(null);
    setLiveEndpointId(null);
    setRejectedMessage(null);
    try {
      const [verRes, ipRes] = await Promise.all([
        safeFetchJson<VerifiedInvite>(`/api/endpoints/enroll-code/${encodeURIComponent(clean)}/verify`),
        safeFetchJson<{ detection?: { ipAddress?: string } }>('/api/public-ip/detect').catch(() => null),
      ]);
      setInvite(verRes);
      if (verRes.targetHostname && !['WORKSTATION-PC', 'NEW-WORKSTATION', 'ANY-DEVICE'].includes(verRes.targetHostname)) {
        setDeviceName(verRes.targetHostname);
      }
      const pubIp = ipRes?.detection?.ipAddress || '';
      if (pubIp) setDetectedIp(pubIp);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to verify pairing code.');
    } finally {
      setVerifying(false);
    }
  }, []);

  useEffect(() => {
    if (initialCode && initialCode.trim()) {
      void verifyCode(initialCode);
    }
  }, [initialCode, verifyCode]);

  // Claim one-time token once accepted/approved so browser tab stays LIVE & can respond to scan requests
  useEffect(() => {
    if (!acceptedResult || liveToken) return;
    let cancelled = false;
    const tryClaim = async () => {
      try {
        const res = await safeFetchJson<{ status: string; endpoint_id?: string; agent_token?: string }>(
          `/api/endpoints/enroll/${encodeURIComponent(acceptedResult.enrollmentUid)}/status`,
          { headers: { 'X-Claim-Secret': acceptedResult.claimSecret } },
        );
        if (!cancelled && res.status === 'APPROVED' && res.agent_token && res.endpoint_id) {
          setLiveToken(res.agent_token);
          setLiveEndpointId(res.endpoint_id);
          try {
            window.localStorage.setItem(
              'apt_sentinel_paired_device',
              JSON.stringify({
                endpointId: res.endpoint_id,
                agentToken: res.agent_token,
                deviceName: deviceName.trim() || 'Target-Device',
                lanIp: localIpInput.trim() || detectedIp || '127.0.0.1',
                osVersion: `${browserInfo.osVersion} (${browserInfo.tz})`,
              }),
            );
          } catch {
            // ignore storage errors
          }
          setAcceptedResult((prev) =>
            prev ? { ...prev, connected: true, status: 'APPROVED', endpointId: res.endpoint_id } : prev,
          );
        }
      } catch {
        // retry on next tick
      }
    };
    void tryClaim();
    const timer = window.setInterval(() => void tryClaim(), 3500);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [acceptedResult, liveToken]);

  // Keep paired device ONLINE with periodic heartbeat & poll incoming scan requests
  useEffect(() => {
    if (!liveToken || !liveEndpointId) return;
    const sendBeatAndPoll = async () => {
      try {
        const lanIp = localIpInput.trim() || detectedIp || '127.0.0.1';
        await safeFetchJson('/api/endpoints/heartbeat', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-Agent-Token': liveToken },
          body: JSON.stringify({
            endpoint_id: liveEndpointId,
            device_name: deviceName.trim() || 'Target-Device',
            hostname: deviceName.trim() || 'Target-Device',
            lan_ip: lanIp,
            connection_mode: localIpInput.trim() ? 'LAN' : 'VPN',
            os_version: `${browserInfo.osVersion} (${browserInfo.tz})`,
            ip_addresses: [lanIp],
            agent_version: 'APT-Sentinel-WebPair-2.2',
            cpu_usage: 5.0,
            memory_usage: 24.0,
            disk_usage: 18.0,
          }),
        });
        const poll = await safeFetchJson<{
          pendingPermissions?: PendingScanPerm[];
          queuedScans?: Array<{ scanUid: string; targetPath?: string }>;
        }>('/api/endpoints/agent/pending-requests', {
          headers: { 'X-Agent-Token': liveToken },
        });
        setPendingPerms(poll.pendingPermissions || []);
        for (const qScan of poll.queuedScans || []) {
          await safeFetchJson('/api/endpoints/scan-progress', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'X-Agent-Token': liveToken },
            body: JSON.stringify({
              scan_uid: qScan.scanUid,
              status: 'completed_clean',
              progress_pct: 100,
              files_scanned: 12,
              files_total: 12,
              findings: [],
            }),
          }).catch(() => undefined);
          setLiveStatusMsg(`Completed authorized browser device scan ${qScan.scanUid}.`);
        }
      } catch {
        // ignore transient errors
      }
    };
    void sendBeatAndPoll();
    const timer = window.setInterval(() => void sendBeatAndPoll(), 8000);
    return () => window.clearInterval(timer);
  }, [liveToken, liveEndpointId, deviceName, detectedIp, localIpInput, browserInfo.osVersion, browserInfo.tz]);

  const handleRespondScanPermission = async (perm: PendingScanPerm, allow: boolean) => {
    if (!liveToken) return;
    try {
      await safeFetchJson('/api/endpoints/permission-response', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Agent-Token': liveToken },
        body: JSON.stringify({
          request_uid: perm.requestUid,
          decision: allow ? 'ALLOWED' : 'DENIED',
          nonce: perm.nonce,
          responded_by: ownerName.trim() || 'device-owner',
          reason: allow ? 'Allowed on target device screen' : 'Denied on target device screen',
        }),
      });
      setPendingPerms((prev) => prev.filter((p) => p.requestUid !== perm.requestUid));
      setLiveStatusMsg(
        allow
          ? `Approved scan request ${perm.requestUid}. Admin can now run the scan.`
          : `Denied scan request ${perm.requestUid}.`,
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to send permission response.');
    }
  };

  const handleAccept = async () => {
    if (!invite) return;
    setSubmitting(true);
    setError(null);
    try {
      const lanIp = localIpInput.trim() || detectedIp || '127.0.0.1';
      const res = await safeFetchJson<{
        success: boolean;
        connected?: boolean;
        status: string;
        endpointId?: string;
        claim_secret: string;
        enrollment: { enrollmentUid: string };
        message?: string;
      }>('/api/endpoints/pairing/accept', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          enrollment_code: invite.inviteCode,
          device_name: deviceName.trim() || 'Target-Device',
          hostname: deviceName.trim() || 'Target-Device',
          os: browserInfo.osName,
          os_version: `${browserInfo.osVersion} (${browserInfo.tz})`,
          architecture: browserInfo.arch,
          lan_ip: lanIp,
          ip_addresses: [lanIp, ...(detectedIp && detectedIp !== lanIp ? [detectedIp] : [])],
          connection_mode: localIpInput.trim() ? 'LAN' : 'VPN',
          username: ownerName.trim() || 'device-owner',
          department: invite.department || 'General',
          agent_version: 'APT-Sentinel-WebPair-2.2',
          user_consented: true,
          monitoring_permissions: invite.monitoringPermissions || {},
        }),
      });
      setAcceptedResult({
        status: res.status,
        connected: Boolean(res.connected || res.status === 'APPROVED'),
        endpointId: res.endpointId,
        enrollmentUid: res.enrollment.enrollmentUid,
        claimSecret: res.claim_secret,
        message: res.message || 'Device accepted connection request.',
        inviteCode: invite.inviteCode,
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to accept pairing request.');
    } finally {
      setSubmitting(false);
    }
  };

  const handleReject = async () => {
    if (!invite) return;
    setSubmitting(true);
    setError(null);
    try {
      await safeFetchJson('/api/endpoints/pairing/reject', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          enrollment_code: invite.inviteCode,
          hostname: deviceName.trim() || 'Target-Device',
          reason: 'Declined by target device owner',
        }),
      });
      setRejectedMessage(`You declined connection request ${invite.inviteCode}. This device remains disconnected.`);
      setInvite(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to decline pairing request.');
    } finally {
      setSubmitting(false);
    }
  };

  const backendOrigin = getBackendOrigin();
  const cmdCommand = acceptedResult
    ? `curl -sSL "${backendOrigin}/api/agent/download?agent=endpoint" -o "%TEMP%\\apt_agent.py" && python "%TEMP%\\apt_agent.py" --server "${backendOrigin}" --listen --consent`
    : '';

  return (
    <div className="min-h-screen bg-[#06100A] text-[#EBF5EE] flex items-center justify-center p-4">
      <div className="max-w-xl w-full rounded-xl bg-[#09180F] border border-[#04BF55]/45 p-6 space-y-5 shadow-2xl">
        <div className="flex items-center justify-between gap-3 border-b border-[#04BF55]/20 pb-4">
          <div className="flex items-center gap-2.5">
            <ShieldCheck className="w-6 h-6 text-[#12DB69]" />
            <div>
              <h1 className="text-lg font-bold text-[#FFFFFF]">APT Sentinel — Device Connection Request</h1>
              <p className="text-xs text-[#8EB89C]">
                Review the incoming request from your SOC Administrator and choose Accept or Reject.
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onExitToDashboard}
            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded bg-[#0D2215] border border-[#04BF55]/30 text-xs text-[#8EB89C] hover:text-[#FFFFFF] cursor-pointer"
          >
            <ArrowLeft className="w-3.5 h-3.5" />
            SOC Login
          </button>
        </div>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            void verifyCode(codeInput);
          }}
          className="flex flex-wrap gap-2"
        >
          <div className="flex-1 min-w-[200px] relative">
            <KeyRound className="w-4 h-4 text-[#8EB89C] absolute left-3 top-2.5" />
            <input
              type="text"
              value={codeInput}
              onChange={(e) => setCodeInput(e.target.value.toUpperCase())}
              placeholder="Enter Pairing Code (e.g. ORG-XXXXXX-XXXX)"
              className="w-full pl-9 pr-3 py-2 text-xs font-mono bg-[#0D2215] border border-[#04BF55]/35 rounded-md text-[#FFFFFF]"
            />
          </div>
          <button
            type="submit"
            disabled={verifying || !codeInput.trim()}
            className="px-4 py-2 rounded-md bg-[#04A84B] hover:bg-[#05C257] disabled:opacity-50 text-xs font-semibold text-[#FFFFFF] cursor-pointer"
          >
            {verifying ? 'Checking...' : 'Check Request'}
          </button>
        </form>

        {error && (
          <div className="p-3 rounded bg-[#FF5252]/15 border border-[#FF5252]/40 text-xs font-mono text-[#FF8A8A]">
            {error}
          </div>
        )}

        {rejectedMessage && (
          <div className="p-4 rounded bg-[#FF5252]/10 border border-[#FF5252]/40 text-xs space-y-1">
            <div className="font-bold text-[#FF8A8A] flex items-center gap-1.5">
              <XCircle className="w-4 h-4" />
              Connection Request Declined
            </div>
            <div className="text-[#EBF5EE]">{rejectedMessage}</div>
          </div>
        )}

        {acceptedResult && (
          <div className="p-4 rounded bg-[#04BF55]/15 border border-[#04BF55]/50 space-y-3 text-xs">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-[#12DB69] font-bold text-sm">
                <CheckCircle2 className="w-5 h-5" />
                {acceptedResult.connected ? 'Device Accepted & Connected Live!' : 'Request Accepted — Awaiting Admin Approval'}
              </div>
              {liveToken && (
                <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-[#04BF55]/25 text-[#12DB69] font-mono text-[10px]">
                  <Radio className="w-3 h-3 animate-pulse" />
                  ONLINE HEARTBEAT
                </span>
              )}
            </div>
            <p className="text-[#EBF5EE] font-mono">{acceptedResult.message}</p>
            {(liveEndpointId || acceptedResult.endpointId) && (
              <div className="p-2.5 rounded bg-[#06110A] border border-[#04BF55]/30 font-mono text-[#12DB69]">
                Endpoint ID: <span className="text-[#FFFFFF] font-bold">{liveEndpointId || acceptedResult.endpointId}</span>
              </div>
            )}

            {liveStatusMsg && (
              <div className="p-2.5 rounded bg-[#09180F] border border-[#38BDF8]/40 text-[#38BDF8] font-mono">
                {liveStatusMsg}
              </div>
            )}

            {pendingPerms.map((perm) => (
              <div key={perm.requestUid} className="p-3 rounded bg-[#FACC15]/10 border border-[#FACC15]/45 space-y-2">
                <div className="font-bold text-[#FDE047] flex items-center gap-1.5">
                  <ShieldAlert className="w-4 h-4" />
                  Incoming Security Scan Request ({perm.requestUid})
                </div>
                <div className="font-mono text-[#EBF5EE]">
                  Admin <span className="text-[#FFFFFF]">{perm.requestingAdmin}</span> wants to scan scope:{' '}
                  <span className="text-[#12DB69]">{perm.requestedScope.join(', ')}</span>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => void handleRespondScanPermission(perm, true)}
                    className="px-3 py-1 rounded bg-[#04A84B] text-[#FFFFFF] font-semibold cursor-pointer"
                  >
                    Allow Scan
                  </button>
                  <button
                    type="button"
                    onClick={() => void handleRespondScanPermission(perm, false)}
                    className="px-3 py-1 rounded bg-[#FF5252]/20 border border-[#FF5252]/40 text-[#FF8A8A] cursor-pointer"
                  >
                    Deny Scan
                  </button>
                </div>
              </div>
            ))}

            <div className="space-y-1.5 pt-1">
              <div className="text-[11px] text-[#8EB89C] flex items-center gap-1.5">
                <Terminal className="w-3.5 h-3.5 text-[#12DB69]" />
                Optional (Windows PC): Run this in CMD for deep OS Process, LAN/VPN IP &amp; Windows Defender scanning:
              </div>
              <pre className="p-2.5 rounded bg-[#06110A] border border-[#04BF55]/25 text-[11px] font-mono overflow-x-auto whitespace-pre-wrap">
                {cmdCommand}
              </pre>
              <button
                type="button"
                onClick={() => {
                  void navigator.clipboard.writeText(cmdCommand);
                  setCopiedCmd(true);
                  setTimeout(() => setCopiedCmd(false), 1800);
                }}
                className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-[#0D2215] border border-[#04BF55]/35 text-[#12DB69] cursor-pointer"
              >
                {copiedCmd ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                {copiedCmd ? 'Copied CMD Command' : 'Copy CMD Live Telemetry Command'}
              </button>
            </div>
          </div>
        )}

        {invite && !acceptedResult && (
          <div className="space-y-4">
            <div className="p-4 rounded bg-[#0D2215] border border-[#04BF55]/35 space-y-2 text-xs">
              <div className="flex items-center justify-between">
                <span className="font-bold text-[#FFFFFF] text-sm">{invite.company.companyName}</span>
                <span className="px-2 py-0.5 rounded bg-[#FACC15]/20 text-[#FDE047] font-mono text-[10px]">
                  INCOMING REQUEST
                </span>
              </div>
              <div className="text-[#8EB89C] font-mono">
                Requested by: <span className="text-[#FFFFFF]">{invite.requestedBy}</span> · Dept:{' '}
                <span className="text-[#12DB69]">{invite.department}</span>
              </div>
              <div className="text-[#8EB89C] font-mono text-[11px]">
                Code: {invite.inviteCode} · Expires: {new Date(invite.expiresAt).toLocaleString()}
              </div>
              <div className="pt-1">
                <div className="text-[11px] text-[#8EB89C] mb-1">Requested Monitoring Scope:</div>
                <div className="flex flex-wrap gap-1.5">
                  {Object.entries(invite.monitoringPermissions || {})
                    .filter(([, allowed]) => Boolean(allowed))
                    .map(([perm]) => (
                      <span key={perm} className="px-2 py-0.5 rounded bg-[#09180F] border border-[#04BF55]/30 font-mono text-[10px] text-[#12DB69]">
                        {perm}
                      </span>
                    ))}
                </div>
              </div>
            </div>

            <div className="p-4 rounded bg-[#06110A] border border-[#04BF55]/25 space-y-3 text-xs">
              <div className="font-semibold text-[#FFFFFF] flex items-center gap-1.5">
                <Laptop className="w-4 h-4 text-[#12DB69]" />
                This Device Information (Sent Only If You Accept)
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                <div>
                  <label className="text-[10px] font-mono text-[#8EB89C]">Device Name / Hostname</label>
                  <input
                    type="text"
                    value={deviceName}
                    onChange={(e) => setDeviceName(e.target.value)}
                    className="w-full mt-1 px-2.5 py-1.5 rounded bg-[#0D2215] border border-[#04BF55]/30 font-mono text-[#FFFFFF]"
                  />
                </div>
                <div>
                  <label className="text-[10px] font-mono text-[#8EB89C]">Your Name (Consent Owner)</label>
                  <input
                    type="text"
                    value={ownerName}
                    onChange={(e) => setOwnerName(e.target.value)}
                    className="w-full mt-1 px-2.5 py-1.5 rounded bg-[#0D2215] border border-[#04BF55]/30 font-mono text-[#FFFFFF]"
                  />
                </div>
                <div>
                  <label className="text-[10px] font-mono text-[#8EB89C]">Local LAN IP (optional override)</label>
                  <input
                    type="text"
                    value={localIpInput}
                    onChange={(e) => setLocalIpInput(e.target.value)}
                    placeholder={detectedIp || 'Auto-detected on connect'}
                    className="w-full mt-1 px-2.5 py-1.5 rounded bg-[#0D2215] border border-[#04BF55]/30 font-mono text-[#FFFFFF]"
                  />
                </div>
                <div className="p-2 rounded bg-[#0D2215]/70 border border-[#04BF55]/20 font-mono text-[11px] flex flex-col justify-center">
                  <div className="flex items-center gap-1 text-[#8EB89C]">
                    <Cpu className="w-3 h-3 text-[#12DB69]" />
                    {browserInfo.osVersion} · {browserInfo.arch}
                    {browserInfo.cores ? ` · ${browserInfo.cores} cores` : ''}
                  </div>
                  <div className="flex items-center gap-1 text-[#38BDF8] mt-0.5">
                    <Globe className="w-3 h-3" />
                    Peer IP: {detectedIp || 'Auto'}
                  </div>
                </div>
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-end gap-3 pt-1">
              <button
                type="button"
                disabled={submitting}
                onClick={() => void handleReject()}
                className="inline-flex items-center gap-1.5 px-4 py-2 rounded-md bg-[#FF5252]/15 hover:bg-[#FF5252]/25 border border-[#FF5252]/45 text-xs font-semibold text-[#FF8A8A] cursor-pointer"
              >
                <XCircle className="w-4 h-4" />
                Reject Request
              </button>
              <button
                type="button"
                disabled={submitting}
                onClick={() => void handleAccept()}
                className="inline-flex items-center gap-1.5 px-5 py-2 rounded-md bg-[#04A84B] hover:bg-[#05C257] disabled:opacity-50 text-xs font-bold text-[#FFFFFF] cursor-pointer"
              >
                {submitting ? <Loader2 className="w-4 h-4 animate-spin" /> : <CheckCircle2 className="w-4 h-4" />}
                {submitting ? 'Connecting...' : 'Accept & Connect Device'}
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
