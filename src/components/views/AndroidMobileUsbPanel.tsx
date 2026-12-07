import { useCallback, useEffect, useRef, useState } from 'react';
import {
  CheckCircle2,
  FolderOpen,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
  Upload,
  XCircle,
} from 'lucide-react';
import { apiFetch, parseApiResponse, safeFetchJson } from '../../lib/apiClient.ts';

export interface MobileUsbDeviceItem {
  deviceUid: string;
  deviceId: string;
  deviceName: string;
  manufacturer?: string | null;
  modelName?: string | null;
  deviceClass?: string;
  deviceCategory?: string;
  deviceType: string;
  protocol?: string;
  isAndroid?: boolean;
  isApple?: boolean;
  transport: string;
  mtpAccessible: boolean;
  mtpStatusNote?: string | null;
  connectionStatus: 'connected' | 'disconnected' | string;
  permissionStatus: 'PENDING' | 'ALLOWED' | 'DENIED' | 'REVOKED' | string;
  scanStatus: string;
  connectedAt?: string | null;
  disconnectedAt?: string | null;
  lastSeenAt?: string | null;
  lastScanAt?: string | null;
}

interface PnpDiagnosticEntry {
  timestamp: string;
  action: 'DETECTED' | 'IGNORED' | string;
  friendlyName: string;
  deviceClass: string;
  service: string;
  status: string;
  maskedDeviceId: string;
  reason: string;
}

interface PnpDiagnosticsSnapshot {
  lastPollAt?: string | null;
  detectedCount: number;
  ignoredCount: number;
  error?: string | null;
  entries: PnpDiagnosticEntry[];
}

export interface MobilePermissionItem {
  requestUid: string;
  deviceUid: string;
  deviceName: string;
  deviceId: string;
  requestedFiles: string[];
  approvedFiles: string[];
  decision: string;
  nonce: string;
  requestedBy: string;
  decidedBy?: string | null;
  reason?: string | null;
  createdAt?: string | null;
  decidedAt?: string | null;
}

export interface MobileScanItem {
  scanUid: string;
  targetIdentifier: string;
  targetPath: string;
  avEngine: string;
  status: string;
  progressPct: number;
  filesScanned: number;
  filesTotal: number;
  threatsFound: number;
  findings: Array<{ threatName?: string; filePath?: string; severity?: string; engine?: string }>;
  errorMessage?: string | null;
  startedAt?: string | null;
}

export interface MobileAlertItem {
  alertUid: string;
  eventType: string;
  severity: string;
  title: string;
  description: string;
  status: string;
  detectedAt?: string | null;
}

interface BrowseEntry {
  name: string;
  path: string;
  isFolder: boolean;
  sizeBytes: number;
}

export function AndroidMobileUsbPanel({
  canOperate,
  refreshTrigger,
  onLog,
  onDeviceConnected,
}: {
  canOperate: boolean;
  refreshTrigger: number;
  onLog: (line: string) => void;
  onDeviceConnected?: (dev: MobileUsbDeviceItem) => void;
}) {
  const [devices, setDevices] = useState<MobileUsbDeviceItem[]>([]);
  const [permHistory, setPermHistory] = useState<MobilePermissionItem[]>([]);
  const [scans, setScans] = useState<MobileScanItem[]>([]);
  const [alerts, setAlerts] = useState<MobileAlertItem[]>([]);
  const [diagnostics, setDiagnostics] = useState<PnpDiagnosticsSnapshot | null>(null);
  const [summary, setSummary] = useState<{
    totalConnectedDevices: number;
    androidDevices: number;
    appleDevices: number;
    usbStorageDevices: number;
    otherOrUnknownDevices: number;
    pendingPermissions: number;
  } | null>(null);
  const [appleDriver, setAppleDriver] = useState<{
    installed: boolean;
    running: boolean;
    message?: string;
  } | null>(null);
  const [defenderReady, setDefenderReady] = useState<boolean>(false);
  const [selectedDeviceUid, setSelectedDeviceUid] = useState<string>('');
  const [selectedFiles, setSelectedFiles] = useState<File[]>([]);
  const [browseEntries, setBrowseEntries] = useState<BrowseEntry[]>([]);
  const [browseNotice, setBrowseNotice] = useState<string | null>(null);
  const [actionNotice, setActionNotice] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [syncing, setSyncing] = useState(false);
  const seenMobSessionsRef = useRef<Set<string>>(new Set());

  const loadMobileData = useCallback(async (manual = false) => {
    if (manual) {
      setSyncing(true);
      setActionError(null);
    }
    try {
      const res = await safeFetchJson<{
        summary?: {
          totalConnectedDevices: number;
          androidDevices: number;
          appleDevices: number;
          usbStorageDevices: number;
          otherOrUnknownDevices: number;
          pendingPermissions: number;
        };
        devices: MobileUsbDeviceItem[];
        appleDriverStatus?: { installed: boolean; running: boolean; message?: string };
        diagnostics?: PnpDiagnosticsSnapshot;
        permissionHistory: MobilePermissionItem[];
        scans: MobileScanItem[];
        alerts: MobileAlertItem[];
        avEngines?: { windowsDefenderCli?: { installed: boolean } };
      }>('/api/mobile-usb/devices');
      const nextDevices = res.devices || [];
      setDevices(nextDevices);
      setSummary(res.summary || null);
      setAppleDriver(res.appleDriverStatus || null);
      setDiagnostics(res.diagnostics || null);
      setPermHistory(res.permissionHistory || []);
      setScans(res.scans || []);
      setAlerts(res.alerts || []);
      setDefenderReady(Boolean(res.avEngines?.windowsDefenderCli?.installed));

      const activeMobile = nextDevices.find((d) => d.connectionStatus === 'connected');
      if (activeMobile) {
        if (!selectedDeviceUid || !nextDevices.some((d) => d.deviceUid === selectedDeviceUid && d.connectionStatus === 'connected')) {
          setSelectedDeviceUid(activeMobile.deviceUid);
        }
      } else if (!selectedDeviceUid && nextDevices.length > 0) {
        setSelectedDeviceUid(nextDevices[0].deviceUid);
      }

      for (const dev of nextDevices) {
        if (dev.connectionStatus === 'connected') {
          const skey = `${dev.deviceUid}:${dev.connectedAt || 'connected'}`;
          if (!seenMobSessionsRef.current.has(skey)) {
            seenMobSessionsRef.current.add(skey);
            setActionNotice(
              `Alert: ${dev.deviceName} (${dev.deviceCategory || dev.deviceType}, ${dev.protocol || 'MTP/WPD'}) connected. Approve access below before scanning files.`,
            );
            onDeviceConnected?.(dev);
          }
        }
      }

      if (manual) {
        const activeCount = nextDevices.filter((d) => d.connectionStatus === 'connected').length;
        setActionNotice(`Synced Windows WPD/MTP/Apple/USB devices (${activeCount} connected).`);
        onLog(`MOBILE_USB_SYNC: ${activeCount} connected mobile/portable device(s).`);
      }
    } catch (err) {
      if (manual) {
        setActionError(err instanceof Error ? err.message : 'Failed to sync USB/mobile devices.');
      }
    } finally {
      if (manual) setSyncing(false);
    }
  }, [selectedDeviceUid, onLog, onDeviceConnected]);

  useEffect(() => {
    void loadMobileData();
  }, [loadMobileData, refreshTrigger]);

  const handlePermissionDecision = async (perm: MobilePermissionItem, decision: 'ALLOWED' | 'DENIED' | 'REVOKED') => {
    setActionError(null);
    setActionNotice(null);
    setBusy(true);
    try {
      await safeFetchJson('/api/mobile-usb/permissions/respond', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          request_uid: perm.requestUid,
          decision,
          nonce: perm.nonce,
          approved_files: decision === 'ALLOWED' ? ['selected-mobile-files'] : [],
          reason: `Operator selected ${decision} from SOC dashboard`,
        }),
      });
      setActionNotice(`Mobile device permission ${decision} for ${perm.deviceName} (${perm.deviceId}).`);
      onLog(`MOBILE_PERMISSION_${decision}: ${perm.deviceName} (${perm.deviceId})`);
      await loadMobileData();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Unable to update mobile permission.');
    } finally {
      setBusy(false);
    }
  };

  const handleRequestPermission = async (deviceUid: string) => {
    setActionError(null);
    setActionNotice(null);
    setBusy(true);
    try {
      await safeFetchJson(`/api/mobile-usb/devices/${encodeURIComponent(deviceUid)}/request-permission`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          requested_files:
            selectedFiles.length > 0 ? selectedFiles.map((f) => f.name) : ['selected-mobile-files'],
        }),
      });
      setActionNotice('Permission request created. Approve below before scanning mobile files.');
      await loadMobileData();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Failed to request mobile permission.');
    } finally {
      setBusy(false);
    }
  };

  const handleBrowseMtp = async (deviceUid: string) => {
    setActionError(null);
    setBrowseNotice(null);
    setBusy(true);
    try {
      const res = await safeFetchJson<{
        supported: boolean;
        status: string;
        message: string;
        entries: BrowseEntry[];
      }>(`/api/mobile-usb/devices/${encodeURIComponent(deviceUid)}/browse`);
      setBrowseEntries(res.entries || []);
      setBrowseNotice(res.message);
      onLog(`MOBILE_MTP_BROWSE [${deviceUid}]: ${res.status} (${(res.entries || []).length} entries)`);
    } catch (err) {
      setBrowseEntries([]);
      setActionError(err instanceof Error ? err.message : 'Unable to browse MTP storage.');
    } finally {
      setBusy(false);
    }
  };

  const handleScanSelectedFiles = async () => {
    setActionError(null);
    setActionNotice(null);
    if (!selectedDeviceUid) {
      setActionError('Select a connected Android mobile USB device first.');
      return;
    }
    if (selectedFiles.length === 0) {
      setActionError('Select at least one mobile file to scan.');
      return;
    }

    setBusy(true);
    try {
      const form = new FormData();
      form.append('device_uid', selectedDeviceUid);
      for (const f of selectedFiles) {
        form.append('files', f, f.name);
      }
      const resp = await apiFetch('/api/mobile-usb/scans/upload-selected', {
        method: 'POST',
        body: form,
      });
      const res = await parseApiResponse<{ scan: MobileScanItem }>(resp);
      setActionNotice(
        `Queued Microsoft Defender read-only scan (${res.scan.scanUid}) for ${selectedFiles.length} selected file(s). User files are never deleted.`,
      );
      onLog(`MOBILE_SCAN_STARTED [${res.scan.scanUid}]: ${res.scan.targetPath}`);
      setSelectedFiles([]);
      await loadMobileData();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Mobile file scan failed to start.');
    } finally {
      setBusy(false);
    }
  };

  const pendingPermissions = permHistory.filter((p) => p.decision === 'PENDING');
  const selectedDevice = devices.find((d) => d.deviceUid === selectedDeviceUid) || null;
  const connectedCount = devices.filter((d) => d.connectionStatus === 'connected').length;

  return (
    <div className="space-y-4 rounded-md bg-[#09180F] border border-[#04BF55]/35 p-4">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-[#04BF55]/20 pb-3">
        <div className="flex items-start gap-2.5">
          <Smartphone className="w-5 h-5 text-[#04BF55] mt-0.5 shrink-0" />
          <div>
            <h2 className="text-sm font-bold text-[#FFFFFF]">
              Universal Mobile Device Monitoring (Android MTP/PTP · Apple iPhone/iPad/iPod · USB Guard)
            </h2>
            <p className="text-[11px] text-[#8EB89C] mt-0.5">
              Detects supported Android &amp; Apple mobile interfaces via Windows WPD/MTP/PTP/PnP with privacy-masked IDs,
              explicit user approval, and non-destructive Defender scanning on accessible selected files.
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs font-mono">
          <span
            title={appleDriver?.message || 'Apple Mobile Device Driver check'}
            className={`px-2 py-1 rounded border ${
              appleDriver?.installed
                ? 'bg-[#04BF55]/15 border-[#04BF55]/40 text-[#12DB69]'
                : 'bg-[#0D2215] border-[#04BF55]/30 text-[#8EB89C]'
            }`}
          >
            Apple Driver: {appleDriver?.installed ? (appleDriver.running ? 'RUNNING' : 'INSTALLED') : 'NOT INSTALLED'}
          </span>
          <span
            className={`px-2 py-1 rounded border ${
              defenderReady
                ? 'bg-[#04BF55]/15 border-[#04BF55]/40 text-[#12DB69]'
                : 'bg-[#FACC15]/15 border-[#FACC15]/40 text-[#FDE047]'
            }`}
          >
            Defender: {defenderReady ? 'READY' : 'NOT FOUND'}
          </span>
          <button
            type="button"
            disabled={busy || syncing}
            onClick={() => void loadMobileData(true)}
            className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-[#0D2215] border border-[#04BF55]/35 text-[#EBF5EE] hover:border-[#04BF55] cursor-pointer"
          >
            <RefreshCw className={`w-3 h-3 ${syncing ? 'animate-spin' : ''}`} />
            {syncing ? 'Syncing...' : 'Sync Devices'}
          </button>
        </div>
      </div>

      {/* Universal Mobile Monitoring KPI Strip */}
      <div className="grid grid-cols-2 sm:grid-cols-5 gap-2.5 text-xs">
        <div className="p-2.5 rounded bg-[#06110A] border border-[#04BF55]/25">
          <div className="text-[11px] text-[#8EB89C]">Total Connected Devices</div>
          <div className="text-lg font-bold font-mono text-[#FFFFFF]">
            {summary?.totalConnectedDevices ?? connectedCount}
          </div>
        </div>
        <div className="p-2.5 rounded bg-[#06110A] border border-[#04BF55]/25">
          <div className="text-[11px] text-[#8EB89C]">Android Devices</div>
          <div className="text-lg font-bold font-mono text-[#12DB69]">
            {summary?.androidDevices ?? devices.filter((d) => d.connectionStatus === 'connected' && d.isAndroid).length}
          </div>
        </div>
        <div className="p-2.5 rounded bg-[#06110A] border border-[#04BF55]/25">
          <div className="text-[11px] text-[#8EB89C]">Apple Devices</div>
          <div className="text-lg font-bold font-mono text-[#EBF5EE]">
            {summary?.appleDevices ?? devices.filter((d) => d.connectionStatus === 'connected' && d.isApple).length}
          </div>
        </div>
        <div className="p-2.5 rounded bg-[#06110A] border border-[#04BF55]/25">
          <div className="text-[11px] text-[#8EB89C]">USB Storage Devices</div>
          <div className="text-lg font-bold font-mono text-[#EBF5EE]">
            {summary?.usbStorageDevices ?? 0}
          </div>
        </div>
        <div className="p-2.5 rounded bg-[#06110A] border border-[#04BF55]/25">
          <div className="text-[11px] text-[#8EB89C]">Pending Permissions</div>
          <div className="text-lg font-bold font-mono text-[#FDE047]">
            {summary?.pendingPermissions ?? pendingPermissions.length}
          </div>
        </div>
      </div>

      {appleDriver && !appleDriver.installed && (
        <div className="px-3 py-2 rounded bg-[#06110A] border border-[#04BF55]/20 text-[11px] text-[#8EB89C]">
          <span className="font-semibold text-[#EBF5EE]">Apple Driver Notice:</span> {appleDriver.message}
        </div>
      )}

      {actionError && (
        <div className="p-2.5 rounded bg-[#FF5252]/15 border border-[#FF5252]/40 text-[#FF8A8A] text-xs">
          {actionError}
        </div>
      )}
      {actionNotice && (
        <div className="p-2.5 rounded bg-[#04BF55]/15 border border-[#04BF55]/40 text-[#12DB69] text-xs">
          {actionNotice}
        </div>
      )}

      {/* Pending Mobile Permission Prompt Cards */}
      {pendingPermissions.length > 0 && (
        <div className="space-y-2">
          {pendingPermissions.map((perm) => (
            <div
              key={perm.requestUid}
              className="p-3 rounded bg-[#FACC15]/10 border border-[#FACC15]/45 flex flex-col md:flex-row md:items-center justify-between gap-3 text-xs"
            >
              <div className="flex items-start gap-2.5">
                <ShieldAlert className="w-4 h-4 text-[#FDE047] mt-0.5 shrink-0" />
                <div>
                  <div className="font-bold text-[#FDE047]">
                    Permission Required: {perm.deviceName} ({perm.deviceId})
                  </div>
                  <div className="text-[#EBF5EE] mt-0.5">
                    Requested file access before scanning. Approve to allow read-only inspection of selected files, or deny access.
                  </div>
                  <div className="font-mono text-[11px] text-[#8EB89C] mt-0.5">
                    Request {perm.requestUid} · {perm.createdAt ? new Date(perm.createdAt).toLocaleString() : 'just now'}
                  </div>
                </div>
              </div>
              {canOperate && (
                <div className="flex items-center gap-2 shrink-0">
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => void handlePermissionDecision(perm, 'ALLOWED')}
                    className="inline-flex items-center gap-1 px-3 py-1.5 rounded bg-[#04A84B] hover:bg-[#05C257] text-[#FFFFFF] font-semibold"
                  >
                    <CheckCircle2 className="w-3.5 h-3.5" />
                    Approve File Access
                  </button>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => void handlePermissionDecision(perm, 'DENIED')}
                    className="inline-flex items-center gap-1 px-3 py-1.5 rounded bg-[#FF5252]/20 border border-[#FF5252]/40 text-[#FF8A8A] font-semibold"
                  >
                    <XCircle className="w-3.5 h-3.5" />
                    Deny
                  </button>
                </div>
              )}
            </div>
          ))}
        </div>
      )}

      {/* Connected Universal Mobile & Portable Devices Table */}
      <div className="rounded bg-[#06110A] border border-[#04BF55]/25 overflow-hidden text-xs">
        <div className="px-3 py-2 bg-[#0D2215] border-b border-[#04BF55]/20 font-semibold text-[#FFFFFF]">
          Detected Universal Mobile &amp; WPD/MTP/PTP Devices
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-[#04BF55]/25 text-[#12DB69]">
                <th className="py-2 px-3">Device Name · Classification · Manufacturer</th>
                <th className="py-2 px-3">Protocol / Masked ID</th>
                <th className="py-2 px-3">Connection &amp; Timestamp</th>
                <th className="py-2 px-3">Permission</th>
                <th className="py-2 px-3">Scan Status</th>
                <th className="py-2 px-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#04BF55]/15">
              {devices.length === 0 ? (
                <tr>
                  <td colSpan={6} className="py-5 text-center text-[#8EB89C] font-mono">
                    No Android, Apple, or WPD portable mobile devices detected yet. Connect a supported device over USB and click Sync Devices.
                  </td>
                </tr>
              ) : (
                devices.map((d) => {
                  const category = d.deviceCategory || d.deviceType || 'Unknown Mobile Device';
                  const isApple = Boolean(d.isApple || category.startsWith('Apple'));
                  const isAndroid = Boolean(d.isAndroid || category.startsWith('Android'));
                  return (
                    <tr
                      key={d.deviceUid}
                      className={selectedDeviceUid === d.deviceUid ? 'bg-[#0D2215]/70' : undefined}
                      onClick={() => setSelectedDeviceUid(d.deviceUid)}
                    >
                      <td className="py-2 px-3">
                        <div className="flex flex-wrap items-center gap-2 font-semibold text-[#FFFFFF]">
                          <span>{d.deviceName}</span>
                          <span
                            className={`px-1.5 py-0.5 rounded text-[10px] font-mono ${
                              isAndroid
                                ? 'bg-[#04BF55]/15 text-[#12DB69] border border-[#04BF55]/30'
                                : isApple
                                  ? 'bg-[#60A5FA]/15 text-[#93C5FD] border border-[#60A5FA]/35'
                                  : 'bg-[#FACC15]/15 text-[#FDE047] border border-[#FACC15]/30'
                            }`}
                          >
                            {category}
                          </span>
                        </div>
                        <div className="text-[11px] font-mono text-[#8EB89C]">
                          Manufacturer: {d.manufacturer || 'Unknown'} · Model: {d.modelName || d.deviceName} · Class:{' '}
                          <span className="text-[#12DB69]">{d.deviceClass || 'WPD'}</span>
                        </div>
                        {d.mtpStatusNote && (
                          <div className="text-[10px] text-[#8EB89C]/90 mt-0.5">{d.mtpStatusNote}</div>
                        )}
                      </td>
                      <td className="py-2 px-3 font-mono text-[#EBF5EE]">
                        <div className="text-[#12DB69]">{d.protocol || d.transport}</div>
                        <div className="text-[11px] text-[#8EB89C]">{d.deviceId}</div>
                      </td>
                    <td className="py-2 px-3 font-mono">
                      <span className={d.connectionStatus === 'connected' ? 'text-[#12DB69]' : 'text-[#8EB89C]'}>
                        {d.connectionStatus.toUpperCase()}
                      </span>
                      <div className="text-[10px] text-[#8EB89C]">
                        {d.connectedAt ? new Date(d.connectedAt).toLocaleString() : '—'}
                      </div>
                    </td>
                    <td className="py-2 px-3 font-mono">
                      <span
                        className={
                          d.permissionStatus === 'ALLOWED'
                            ? 'text-[#12DB69] font-semibold'
                            : d.permissionStatus === 'PENDING'
                              ? 'text-[#FDE047]'
                              : 'text-[#FF8A8A]'
                        }
                      >
                        {d.permissionStatus}
                      </span>
                    </td>
                    <td className="py-2 px-3 font-mono">
                      <span
                        className={
                          d.scanStatus === 'threat_detected'
                            ? 'text-[#FF8A8A] font-bold'
                            : d.scanStatus === 'scanned_clean'
                              ? 'text-[#12DB69]'
                              : 'text-[#FDE047]'
                        }
                      >
                        {d.scanStatus}
                      </span>
                    </td>
                    <td className="py-2 px-3 text-right space-x-1.5 whitespace-nowrap">
                      {d.connectionStatus === 'connected' && d.permissionStatus === 'ALLOWED' && (
                        <button
                          type="button"
                          disabled={busy}
                          onClick={(e) => {
                            e.stopPropagation();
                            setSelectedDeviceUid(d.deviceUid);
                            void handleBrowseMtp(d.deviceUid);
                          }}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-[#0D2215] border border-[#04BF55]/40 text-[#12DB69]"
                        >
                          <FolderOpen className="w-3 h-3" />
                          Browse MTP
                        </button>
                      )}
                      {d.connectionStatus === 'connected' && d.permissionStatus !== 'ALLOWED' && canOperate && (
                        <button
                          type="button"
                          disabled={busy}
                          onClick={(e) => {
                            e.stopPropagation();
                            void handleRequestPermission(d.deviceUid);
                          }}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-[#04A84B] text-[#FFFFFF] font-semibold"
                        >
                          <ShieldCheck className="w-3 h-3" />
                          Request Permission
                        </button>
                      )}
                    </td>
                  </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Browse MTP Result + Explicitly Selected File Defender Scan */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 text-xs">
        <div className="p-3.5 rounded bg-[#06110A] border border-[#04BF55]/25 space-y-2.5">
          <div className="font-semibold text-[#FFFFFF]">
            Selected Mobile File Antivirus Scan (Microsoft Defender — Non-Destructive)
          </div>
          <p className="text-[11px] text-[#8EB89C]">
            Select specific files from the connected phone (requires explicit ALLOWED permission above). Files are staged read-only for Defender CLI (`-DisableRemediation`) and original phone files are never deleted.
          </p>

          <div className="flex flex-wrap items-center gap-2">
            <select
              value={selectedDeviceUid}
              onChange={(e) => setSelectedDeviceUid(e.target.value)}
              className="px-2.5 py-1.5 rounded bg-[#0D2215] border border-[#04BF55]/30 text-[#FFFFFF]"
            >
              <option value="">-- Select Mobile USB Device --</option>
              {devices.map((d) => (
                <option key={d.deviceUid} value={d.deviceUid}>
                  {d.deviceName} ({d.connectionStatus}, {d.permissionStatus})
                </option>
              ))}
            </select>

            <label className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-[#0D2215] border border-[#04BF55]/35 text-[#EBF5EE] cursor-pointer">
              <Upload className="w-3.5 h-3.5 text-[#04BF55]" />
              <span>{selectedFiles.length > 0 ? `${selectedFiles.length} file(s) chosen` : 'Choose Mobile Files'}</span>
              <input
                type="file"
                multiple
                className="hidden"
                disabled={!canOperate || busy}
                onChange={(e) => setSelectedFiles(Array.from(e.target.files || []))}
              />
            </label>

            {canOperate && (
              <button
                type="button"
                disabled={busy || !selectedDevice || selectedDevice.permissionStatus !== 'ALLOWED' || selectedFiles.length === 0}
                onClick={() => void handleScanSelectedFiles()}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-[#04A84B] disabled:opacity-50 text-[#FFFFFF] font-semibold"
              >
                <ShieldCheck className="w-3.5 h-3.5" />
                Scan Selected Files
              </button>
            )}
          </div>

          {selectedDevice && selectedDevice.permissionStatus !== 'ALLOWED' && (
            <div className="text-[11px] font-mono text-[#FDE047]">
              Scanning blocked: permission status for {selectedDevice.deviceName} is {selectedDevice.permissionStatus}.
            </div>
          )}

          {browseNotice && (
            <div className="p-2 rounded bg-[#0D2215] border border-[#04BF55]/20 text-[11px] text-[#8EB89C]">
              {browseNotice}
              {browseEntries.length > 0 && (
                <div className="mt-1.5 max-h-24 overflow-y-auto font-mono text-[#EBF5EE] space-y-0.5">
                  {browseEntries.slice(0, 25).map((ent, idx) => (
                    <div key={idx}>
                      {ent.isFolder ? '[DIR]' : '[FILE]'} {ent.path}
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>

        {/* Permission History & Mobile Scans/Alerts */}
        <div className="p-3.5 rounded bg-[#06110A] border border-[#04BF55]/25 space-y-2.5">
          <div className="font-semibold text-[#FFFFFF]">
            Permission History &amp; Mobile Scan Activity
          </div>
          <div className="max-h-36 overflow-y-auto space-y-1 font-mono text-[11px]">
            {permHistory.slice(0, 8).map((p) => (
              <div key={p.requestUid} className="flex items-center justify-between gap-2 py-1 border-b border-[#04BF55]/10">
                <span className="text-[#EBF5EE] truncate">
                  {p.deviceName} ({p.deviceId})
                </span>
                <span
                  className={
                    p.decision === 'ALLOWED'
                      ? 'text-[#12DB69]'
                      : p.decision === 'PENDING'
                        ? 'text-[#FDE047]'
                        : 'text-[#FF8A8A]'
                  }
                >
                  {p.decision} · {p.decidedBy || p.requestedBy}
                </span>
              </div>
            ))}
            {scans.slice(0, 5).map((s) => (
              <div key={s.scanUid} className="flex items-center justify-between gap-2 py-1 border-b border-[#04BF55]/10">
                <span className="text-[#8EB89C] truncate">
                  {s.scanUid}: {s.targetPath}
                </span>
                <span className={s.status === 'threat_detected' ? 'text-[#FF8A8A] font-bold' : 'text-[#12DB69]'}>
                  {s.status.toUpperCase()} ({s.threatsFound} threat)
                </span>
              </div>
            ))}
            {alerts.slice(0, 4).map((a) => (
              <div key={a.alertUid} className="text-[#FDE047] truncate">
                [{a.severity.toUpperCase()}] {a.title} ({a.detectedAt ? new Date(a.detectedAt).toLocaleTimeString() : ''})
              </div>
            ))}
            {permHistory.length === 0 && scans.length === 0 && alerts.length === 0 && (
              <div className="text-[#8EB89C]">No mobile USB permission decisions or scans recorded yet.</div>
            )}
          </div>
        </div>
      </div>

      {/* Windows PnP / WPD Detection Diagnostics */}
      <div className="rounded bg-[#06110A] border border-[#04BF55]/25 p-3 text-xs space-y-2">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className="font-semibold text-[#FFFFFF]">
            Windows PnP (`Get-PnpDevice -PresentOnly`) Diagnostic Logs
          </span>
          <span className="font-mono text-[11px] text-[#8EB89C]">
            Detected: <span className="text-[#12DB69]">{diagnostics?.detectedCount ?? 0}</span> · Ignored:{' '}
            <span>{diagnostics?.ignoredCount ?? 0}</span>
            {diagnostics?.lastPollAt ? ` · Last Poll: ${new Date(diagnostics.lastPollAt).toLocaleTimeString()}` : ''}
          </span>
        </div>
        {diagnostics?.error && (
          <div className="text-[11px] font-mono text-[#FDE047]">{diagnostics.error}</div>
        )}
        <div className="max-h-32 overflow-y-auto font-mono text-[11px] space-y-1">
          {!diagnostics?.entries?.length ? (
            <div className="text-[#8EB89C]">No PnP diagnostic entries captured yet.</div>
          ) : (
            diagnostics.entries.map((entry, idx) => (
              <div key={idx} className="flex flex-wrap items-center justify-between gap-2 py-0.5 border-b border-[#04BF55]/10">
                <span className={entry.action === 'DETECTED' ? 'text-[#12DB69]' : 'text-[#8EB89C]'}>
                  [{entry.action}] {entry.friendlyName} (Class={entry.deviceClass}, Service={entry.service}, {entry.maskedDeviceId})
                </span>
                <span className="text-[#EBF5EE]/80">{entry.reason}</span>
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  );
}
