import { useCallback, useEffect, useRef, useState } from 'react';
import {
  AlertOctagon,
  Bell,
  CheckCircle2,
  Download,
  HardDrive,
  Lock,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Usb,
  Volume2,
  VolumeX,
  XCircle,
} from 'lucide-react';
import { apiFetch, safeFetchJson } from '../../lib/apiClient.ts';
import { API_BASE_URL, getJwtToken } from '../../lib/http.ts';
import type { EndpointRecord, SecurityEventRecord, UserRole } from '../../types/soc.ts';
import { AndroidMobileUsbPanel } from './AndroidMobileUsbPanel.tsx';
import { MultiEndpointMonitoringPanel } from './MultiEndpointMonitoringPanel.tsx';
import { ChartJsWidget } from './network/ChartJsWidgets.tsx';

interface UsbDeviceItem {
  deviceUid: string;
  driveLetter: string;
  deviceName: string;
  deviceClass?: string;
  deviceCategory?: string;
  protocol?: string;
  volumeLabel: string;
  filesystem: string;
  capacityBytes: number;
  capacityGb: number;
  freeBytes: number;
  serialNumber?: string | null;
  pnpDeviceId?: string | null;
  endpointUid?: string | null;
  hostname?: string | null;
  vendorId?: string | null;
  productId?: string | null;
  policyStatus?: string;
  policyReason?: string | null;
  status: string;
  scanStatus: string;
  connectedAt?: string | null;
  lastScanAt?: string | null;
}

interface SecurityScanItem {
  scanUid: string;
  scanType: 'usb' | 'endpoint' | string;
  targetIdentifier: string;
  targetPath: string;
  endpointUid?: string | null;
  permissionRequestUid?: string | null;
  avEngine: string;
  status: string;
  progressPct: number;
  filesScanned: number;
  filesTotal: number;
  threatsFound: number;
  findings: Array<{ threatName?: string; filePath?: string; severity?: string; engine?: string }>;
  errorMessage?: string | null;
  requestedBy: string;
  startedAt?: string | null;
  completedAt?: string | null;
}

interface PermissionReqItem {
  requestUid: string;
  endpointUid: string;
  targetIp: string;
  targetHostname: string;
  requestingDevice: string;
  requestingAdmin: string;
  requestedScope: string[];
  nonce: string;
  status: string;
  expiresAt: string;
  respondedAt?: string | null;
  respondedBy?: string | null;
  reason?: string | null;
}

interface BannerAlert {
  level: 'critical' | 'warning' | 'safe';
  title: string;
  detail: string;
  timestamp: string;
}

export function UsbEndpointSecurityView({
  endpoints,
  events,
  userRole,
}: {
  endpoints: EndpointRecord[];
  events: SecurityEventRecord[];
  userRole: UserRole;
}) {
  const canOperate = userRole !== 'Read-Only Viewer';
  const [usbDevices, setUsbDevices] = useState<UsbDeviceItem[]>([]);
  const [avEngines, setAvEngines] = useState<{
    windowsDefenderCli: { installed: boolean; path?: string | null };
    clamav: { installed: boolean; path?: string | null };
    ready: boolean;
  } | null>(null);
  const [scans, setScans] = useState<SecurityScanItem[]>([]);
  const [permissions, setPermissions] = useState<PermissionReqItem[]>([]);
  const [avChoice, setAvChoice] = useState<'auto' | 'windows-defender' | 'clamav'>('auto');

  // IP Permission Request Form
  const [targetIp, setTargetIp] = useState('');
  const [scanScopeInput, setScanScopeInput] = useState('C:\\Users\\Public');
  const [ttlSeconds, setTtlSeconds] = useState(300);
  const [permNotice, setPermNotice] = useState<string | null>(null);
  const [permError, setPermError] = useState<string | null>(null);

  // Audio Siren & Browser Notification state (explicit user opt-in)
  const [audioEnabled, setAudioEnabled] = useState(false);
  const [muted, setMuted] = useState(false);
  const [notifPerm, setNotifPerm] = useState<string>(
    typeof Notification !== 'undefined' ? Notification.permission : 'unsupported',
  );
  const [wsLive, setWsLive] = useState(false);
  const [banner, setBanner] = useState<BannerAlert | null>(null);
  const [terminalLogs, setTerminalLogs] = useState<string[]>([]);
  const [busyAction, setBusyAction] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [mobileRefreshKey, setMobileRefreshKey] = useState(0);
  const [usbPolicyMode, setUsbPolicyMode] = useState<'MONITOR_ONLY' | 'ALLOWLIST_ONLY' | 'BLOCK_NEW'>('MONITOR_ONLY');
  const [savingPolicy, setSavingPolicy] = useState(false);

  const audioCtxRef = useRef<AudioContext | null>(null);
  const alertedSessionKeysRef = useRef<Set<string>>(new Set());

  const appendLog = useCallback((line: string) => {
    const stamp = new Date().toLocaleTimeString();
    setTerminalLogs((prev) => [`[${stamp}] ${line}`, ...prev].slice(0, 80));
  }, []);

  const playWarningSiren = useCallback(
    (critical: boolean) => {
      if (!audioEnabled || muted || typeof window === 'undefined') return;
      try {
        const Ctx = window.AudioContext || (window as unknown as { webkitAudioContext: typeof AudioContext }).webkitAudioContext;
        if (!Ctx) return;
        const ctx = audioCtxRef.current || new Ctx();
        audioCtxRef.current = ctx;
        if (ctx.state === 'suspended') void ctx.resume();

        const now = ctx.currentTime;
        const pulses = critical ? 3 : 1;
        for (let i = 0; i < pulses; i++) {
          const osc = ctx.createOscillator();
          const gain = ctx.createGain();
          osc.type = critical ? 'sawtooth' : 'triangle';
          const start = now + i * 0.36;
          osc.frequency.setValueAtTime(critical ? 880 : 620, start);
          osc.frequency.linearRampToValueAtTime(critical ? 1240 : 760, start + 0.16);
          osc.frequency.linearRampToValueAtTime(critical ? 720 : 540, start + 0.32);
          gain.gain.setValueAtTime(0.08, start);
          gain.gain.exponentialRampToValueAtTime(0.001, start + 0.34);
          osc.connect(gain);
          gain.connect(ctx.destination);
          osc.start(start);
          osc.stop(start + 0.35);
        }
      } catch {
        // Ignore audio context restriction
      }
    },
    [audioEnabled, muted],
  );

  const pushBrowserNotification = useCallback(
    (title: string, body: string) => {
      if (typeof Notification !== 'undefined' && notifPerm === 'granted') {
        try {
          new Notification(title, { body });
        } catch {
          // Ignore browser restriction
        }
      }
    },
    [notifPerm],
  );

  const loadAll = useCallback(async (manual = false) => {
    if (manual) setRefreshing(true);
    try {
      const [usbRes, scanRes, permRes] = await Promise.all([
        safeFetchJson<{
          devices: UsbDeviceItem[];
          policy?: { mode?: 'MONITOR_ONLY' | 'ALLOWLIST_ONLY' | 'BLOCK_NEW' };
          avEngines: { windowsDefenderCli: { installed: boolean; path?: string | null }; clamav: { installed: boolean; path?: string | null }; ready: boolean };
        }>('/api/devices/usb'),
        safeFetchJson<{ scans: SecurityScanItem[] }>('/api/scans'),
        safeFetchJson<{ permissionRequests: PermissionReqItem[] }>('/api/endpoints/permission-requests'),
      ]);
      const devs = usbRes.devices || [];
      setUsbDevices(devs);
      if (usbRes.policy?.mode) setUsbPolicyMode(usbRes.policy.mode);
      setAvEngines(usbRes.avEngines || null);
      setScans(scanRes.scans || []);
      setPermissions(permRes.permissionRequests || []);

      // Always raise a visible Alert Banner when any device connects or reconnects
      for (const dev of devs) {
        if (dev.status === 'connected' || dev.status === 'isolated') {
          const sessionKey = `usb:${dev.deviceUid}:${dev.connectedAt || 'active'}`;
          if (!alertedSessionKeysRef.current.has(sessionKey)) {
            alertedSessionKeysRef.current.add(sessionKey);
            setBanner({
              level: 'warning',
              title: `DEVICE CONNECTED ALERT: ${dev.deviceName} (${dev.driveLetter})`,
              detail:
                dev.driveLetter === 'MTP/WPD'
                  ? `${dev.deviceCategory || 'Portable Device'} (${dev.protocol || 'MTP'}) connected. Explicit user approval required before scanning selected files.`
                  : `USB Drive ${dev.driveLetter} (${dev.capacityGb} GB, ${dev.filesystem}) connected. Antivirus scan recommended.`,
              timestamp: dev.connectedAt || new Date().toISOString(),
            });
            appendLog(`DEVICE_CONNECTED: ${dev.deviceName} (${dev.driveLetter} · ${dev.protocol || dev.deviceClass || 'USB'})`);
            playWarningSiren(false);
            pushBrowserNotification('Device Connected Alert', `${dev.deviceName} (${dev.driveLetter}) connected.`);
          }
        }
      }
      if (manual) {
        setMobileRefreshKey((k) => k + 1);
        const activeUsb = devs.filter((d) => d.status === 'connected' || d.status === 'isolated').length;
        appendLog(`Manual refresh completed (${activeUsb} active USB/WPD device(s)).`);
        setBanner({
          level: 'safe',
          title: 'Live Hardware & Endpoint Telemetry Refreshed',
          detail: `Detected ${activeUsb} active USB/WPD device(s), ${(scanRes.scans || []).length} scan job(s), and ${(permRes.permissionRequests || []).length} permission record(s).`,
          timestamp: new Date().toISOString(),
        });
      }
    } catch (err) {
      if (manual) {
        setBanner({
          level: 'warning',
          title: 'Refresh Failed',
          detail: err instanceof Error ? err.message : 'Unable to reach backend API. Please verify login session or server status.',
          timestamp: new Date().toISOString(),
        });
      }
    } finally {
      if (manual) setRefreshing(false);
    }
  }, [appendLog]);

  useEffect(() => {
    void loadAll(false);
    const pollId = window.setInterval(() => {
      void loadAll(false);
      setMobileRefreshKey((k) => k + 1);
    }, 5000);
    return () => window.clearInterval(pollId);
  }, [loadAll]);

  // WebSocket /ws/security-events real-time stream
  useEffect(() => {
    const token = getJwtToken();
    if (!token) return;
    let active = true;
    let retryTimer: number | null = null;
    let ws: WebSocket | null = null;

    const connect = () => {
      if (!active) return;
      const base = API_BASE_URL
        ? API_BASE_URL.replace(/^http/i, 'ws')
        : `${window.location.protocol === 'https:' ? 'wss:' : 'ws:'}//${window.location.host}`;
      ws = new WebSocket(`${base}/ws/security-events?token=${encodeURIComponent(token)}`);
      ws.onopen = () => {
        if (!active) return;
        setWsLive(true);
        appendLog('Connected to authenticated /ws/security-events channel.');
      };
      ws.onclose = () => {
        if (!active) return;
        setWsLive(false);
        retryTimer = window.setTimeout(connect, 4000);
      };
      ws.onmessage = (evt) => {
        try {
          const msg = JSON.parse(evt.data) as { type: string; payload: Record<string, unknown>; timestamp?: string };
          if (msg.type === 'USB_DEVICE_DETECTED') {
            const dev = msg.payload as unknown as UsbDeviceItem;
            setBanner({
              level: 'warning',
              title: `USB DEVICE DETECTED: ${dev.deviceName} (${dev.driveLetter})`,
              detail: `Capacity ${dev.capacityGb} GB (${dev.filesystem}). Antivirus scan recommended before opening files.`,
              timestamp: msg.timestamp || new Date().toISOString(),
            });
            appendLog(`USB_DEVICE_DETECTED: ${dev.driveLetter} ${dev.deviceName} (${dev.capacityGb} GB)`);
            playWarningSiren(false);
            pushBrowserNotification('USB Device Detected', `${dev.deviceName} (${dev.driveLetter}) connected.`);
            void loadAll();
          } else if (msg.type === 'USB_DEVICE_REMOVED') {
            const dev = msg.payload as unknown as UsbDeviceItem;
            appendLog(`USB_DEVICE_REMOVED: ${dev.driveLetter} (${dev.deviceName})`);
            void loadAll();
          } else if (msg.type === 'THREAT_DETECTED') {
            const scan = msg.payload as unknown as SecurityScanItem;
            setBanner({
              level: 'critical',
              title: `CRITICAL MALWARE DETECTED ON ${scan.targetIdentifier}`,
              detail: `${scan.threatsFound} threat(s) found via ${scan.avEngine}. Recommended action: Quarantine via AV Engine or isolate USB.`,
              timestamp: msg.timestamp || new Date().toISOString(),
            });
            appendLog(`CRITICAL THREAT_DETECTED [${scan.scanUid}] on ${scan.targetPath}: ${scan.threatsFound} threat(s).`);
            playWarningSiren(true);
            pushBrowserNotification('CRITICAL MALWARE DETECTED', `Threat found on ${scan.targetIdentifier}`);
            void loadAll();
          } else if (msg.type === 'SCAN_COMPLETED') {
            const scan = msg.payload as unknown as SecurityScanItem;
            if (scan.status === 'completed_clean') {
              setBanner({
                level: 'safe',
                title: `SCAN COMPLETED CLEAN: ${scan.targetIdentifier}`,
                detail: `${scan.filesScanned} file(s) scanned cleanly with ${scan.avEngine}.`,
                timestamp: msg.timestamp || new Date().toISOString(),
              });
            }
            appendLog(`SCAN_COMPLETED [${scan.scanUid}]: status=${scan.status}, files=${scan.filesScanned}`);
            void loadAll();
          } else if (msg.type === 'SCAN_PROGRESS') {
            const scan = msg.payload as unknown as SecurityScanItem;
            appendLog(`SCAN_PROGRESS [${scan.scanUid}]: ${scan.progressPct}% (${scan.status})`);
            void loadAll();
          } else if (msg.type === 'PERMISSION_REQUESTED' || msg.type === 'PERMISSION_UPDATED') {
            const p = msg.payload as unknown as PermissionReqItem;
            appendLog(`${msg.type}: ${p.targetHostname} (${p.targetIp}) -> ${p.status}`);
            void loadAll();
          } else if (msg.type === 'MOBILE_USB_CONNECTED') {
            const mdev = msg.payload as { deviceName?: string; deviceType?: string; deviceId?: string };
            setBanner({
              level: 'warning',
              title: `ANDROID MOBILE USB CONNECTED: ${mdev.deviceName || 'MTP Device'}`,
              detail: `${mdev.deviceType || 'Android MTP/WPD'} (${mdev.deviceId || 'WPD'}) connected. Explicit user approval required before scanning files.`,
              timestamp: msg.timestamp || new Date().toISOString(),
            });
            appendLog(`MOBILE_USB_CONNECTED: ${mdev.deviceName || 'Mobile'} (${mdev.deviceId || 'WPD'})`);
            playWarningSiren(false);
            pushBrowserNotification('Android Mobile USB Connected', `${mdev.deviceName || 'Mobile'} connected. Approval required.`);
            setMobileRefreshKey((k) => k + 1);
          } else if (msg.type === 'MOBILE_USB_DISCONNECTED') {
            const mdev = msg.payload as { deviceName?: string; deviceId?: string };
            appendLog(`MOBILE_USB_DISCONNECTED: ${mdev.deviceName || 'Mobile'} (${mdev.deviceId || 'WPD'})`);
            setMobileRefreshKey((k) => k + 1);
          } else if (msg.type === 'MOBILE_PERMISSION_REQUESTED' || msg.type === 'MOBILE_PERMISSION_UPDATED') {
            const mperm = msg.payload as { deviceName?: string; decision?: string };
            appendLog(`${msg.type}: ${mperm.deviceName || 'Mobile'} -> ${mperm.decision || 'PENDING'}`);
            setMobileRefreshKey((k) => k + 1);
          } else if (msg.type === 'MOBILE_THREAT_DETECTED') {
            const mscan = msg.payload as unknown as SecurityScanItem;
            setBanner({
              level: 'critical',
              title: `MOBILE MALWARE DETECTED: ${mscan.targetIdentifier}`,
              detail: `${mscan.threatsFound} threat(s) found by Microsoft Defender in selected files. Original files were NOT auto-deleted.`,
              timestamp: msg.timestamp || new Date().toISOString(),
            });
            appendLog(`MOBILE_THREAT_DETECTED [${mscan.scanUid}]: ${mscan.threatsFound} threat(s) on ${mscan.targetIdentifier}`);
            playWarningSiren(true);
            pushBrowserNotification('Mobile Malware Detected', `${mscan.threatsFound} threat(s) on ${mscan.targetIdentifier}`);
            setMobileRefreshKey((k) => k + 1);
          } else if (msg.type === 'MOBILE_SCAN_PROGRESS' || msg.type === 'MOBILE_SCAN_COMPLETED') {
            const mscan = msg.payload as unknown as SecurityScanItem;
            appendLog(`${msg.type} [${mscan.scanUid}]: ${mscan.progressPct ?? 100}% (${mscan.status})`);
            setMobileRefreshKey((k) => k + 1);
          }
        } catch {
          // ignore malformed msg
        }
      };
    };

    connect();
    return () => {
      active = false;
      if (retryTimer !== null) window.clearTimeout(retryTimer);
      if (ws) ws.close();
    };
  }, [appendLog, loadAll, playWarningSiren, pushBrowserNotification]);

  const handleEnableAudio = () => {
    setAudioEnabled(true);
    setMuted(false);
    try {
      const Ctx = window.AudioContext || (window as unknown as { webkitAudioContext: typeof AudioContext }).webkitAudioContext;
      if (Ctx) {
        const ctx = audioCtxRef.current || new Ctx();
        audioCtxRef.current = ctx;
        if (ctx.state === 'suspended') void ctx.resume();
        const osc = ctx.createOscillator();
        const gain = ctx.createGain();
        osc.type = 'sine';
        osc.frequency.setValueAtTime(720, ctx.currentTime);
        gain.gain.setValueAtTime(0.05, ctx.currentTime);
        gain.gain.exponentialRampToValueAtTime(0.001, ctx.currentTime + 0.16);
        osc.connect(gain);
        gain.connect(ctx.destination);
        osc.start();
        osc.stop(ctx.currentTime + 0.17);
      }
    } catch {
      // ignore
    }
    appendLog('Warning siren audio armed by operator.');
    setBanner({
      level: 'safe',
      title: 'Warning Siren Audio Armed',
      detail: 'Audio siren will trigger on critical malware or USB threat alerts.',
      timestamp: new Date().toISOString(),
    });
  };

  const handleSaveUsbPolicy = async (mode: 'MONITOR_ONLY' | 'ALLOWLIST_ONLY' | 'BLOCK_NEW') => {
    setSavingPolicy(true);
    try {
      const res = await safeFetchJson<{ policy?: { mode: 'MONITOR_ONLY' | 'ALLOWLIST_ONLY' | 'BLOCK_NEW' } }>('/api/usb/policy', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ mode }),
      });
      if (res.policy?.mode) setUsbPolicyMode(res.policy.mode);
      appendLog(`USB protection policy updated to ${mode}.`);
      setBanner({
        level: 'safe',
        title: `USB Policy Updated: ${mode}`,
        detail:
          mode === 'MONITOR_ONLY'
            ? 'All removable media connections are monitored and logged.'
            : mode === 'ALLOWLIST_ONLY'
              ? 'Only administrator-approved USB hardware IDs are permitted.'
              : 'All newly attached removable USB devices are automatically blocked/isolated.',
        timestamp: new Date().toISOString(),
      });
    } catch (err) {
      setBanner({
        level: 'warning',
        title: 'Failed to Update USB Policy',
        detail: err instanceof Error ? err.message : 'Unable to save USB policy.',
        timestamp: new Date().toISOString(),
      });
    } finally {
      setSavingPolicy(false);
    }
  };

  const handleUsbDecision = async (deviceUid: string, decision: 'APPROVED' | 'BLOCKED') => {
    setBusyAction(true);
    try {
      await safeFetchJson(`/api/devices/usb/${encodeURIComponent(deviceUid)}/decision`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ decision, reason: `${decision} from SOC USB Guard panel` }),
      });
      appendLog(`USB device ${deviceUid} marked ${decision}.`);
      await loadAll(false);
    } catch (err) {
      setBanner({
        level: 'warning',
        title: 'USB Policy Action Failed',
        detail: err instanceof Error ? err.message : 'Unable to update USB device decision.',
        timestamp: new Date().toISOString(),
      });
    } finally {
      setBusyAction(false);
    }
  };

  const handleEnableBrowserNotif = async () => {
    if (typeof Notification === 'undefined') {
      setBanner({
        level: 'warning',
        title: 'Browser Notifications Unavailable',
        detail: 'This browser context does not expose desktop Notifications API (requires HTTPS or localhost).',
        timestamp: new Date().toISOString(),
      });
      return;
    }
    try {
      const res = await Notification.requestPermission();
      setNotifPerm(res);
      appendLog(`Browser notification permission: ${res}`);
      setBanner({
        level: res === 'granted' ? 'safe' : 'warning',
        title: res === 'granted' ? 'Browser Desktop Alerts Enabled' : `Browser Alerts ${res.toUpperCase()}`,
        detail:
          res === 'granted'
            ? 'Desktop alerts enabled for USB/mobile/endpoint events.'
            : 'Browser blocked notifications (over plain HTTP LAN IPs Chrome restricts Notification API; use http://localhost:8000 or HTTPS).',
        timestamp: new Date().toISOString(),
      });
    } catch (err) {
      setBanner({
        level: 'warning',
        title: 'Browser Notification Request Failed',
        detail: err instanceof Error ? err.message : 'Unable to request desktop notification permission.',
        timestamp: new Date().toISOString(),
      });
    }
  };

  const handleScanUsb = async (driveLetter: string) => {
    setBusyAction(true);
    try {
      const res = await safeFetchJson<{ scan: SecurityScanItem }>('/api/scans/usb', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ drive_letter: driveLetter, av_engine: avChoice }),
      });
      appendLog(`Queued recursive ${res.scan.avEngine} scan [${res.scan.scanUid}] for ${driveLetter}`);
      await loadAll();
    } catch (err) {
      setBanner({
        level: 'warning',
        title: 'USB Scan Failed to Start',
        detail: err instanceof Error ? err.message : 'Unable to start USB scan.',
        timestamp: new Date().toISOString(),
      });
    } finally {
      setBusyAction(false);
    }
  };

  const handleCancelScan = async (scanUid: string) => {
    try {
      await safeFetchJson(`/api/scans/${encodeURIComponent(scanUid)}/cancel`, { method: 'POST' });
      appendLog(`Requested cancellation for scan ${scanUid}`);
      await loadAll();
    } catch (err) {
      setBanner({
        level: 'warning',
        title: 'Unable to Cancel Scan',
        detail: err instanceof Error ? err.message : 'Scan cancel request failed.',
        timestamp: new Date().toISOString(),
      });
    }
  };

  const handleQuarantineScan = async (scanUid: string) => {
    setBusyAction(true);
    try {
      await safeFetchJson(`/api/scans/usb/${encodeURIComponent(scanUid)}/quarantine`, { method: 'POST' });
      appendLog(`Triggered AV quarantine / device isolation for ${scanUid}`);
      await loadAll();
    } catch (err) {
      setBanner({
        level: 'warning',
        title: 'Quarantine Action Failed',
        detail: err instanceof Error ? err.message : 'Unable to run AV quarantine action.',
        timestamp: new Date().toISOString(),
      });
    } finally {
      setBusyAction(false);
    }
  };

  const handleDownloadReport = async (scanUid: string, fmt: 'json' | 'csv') => {
    try {
      const resp = await apiFetch(`/api/scans/${encodeURIComponent(scanUid)}/report?fmt=${fmt}`);
      if (!resp.ok) {
        throw new Error(`HTTP ${resp.status} exporting report`);
      }
      const blob = await resp.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `${scanUid}_report.${fmt}`;
      a.click();
      URL.revokeObjectURL(url);
      appendLog(`Downloaded ${fmt.toUpperCase()} scan report for ${scanUid}.`);
    } catch (err) {
      setBanner({
        level: 'warning',
        title: 'Report Export Failed',
        detail: err instanceof Error ? err.message : 'Unable to download scan report.',
        timestamp: new Date().toISOString(),
      });
    }
  };

  const handleRequestPermission = async (e: React.FormEvent) => {
    e.preventDefault();
    setPermError(null);
    setPermNotice(null);
    const scopes = scanScopeInput
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    try {
      const res = await safeFetchJson<{ permissionRequest: PermissionReqItem }>('/api/endpoints/request-permission', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          target_ip: targetIp,
          requested_scope: scopes,
          ttl_seconds: ttlSeconds,
        }),
      });
      setPermNotice(
        `Permission request ${res.permissionRequest.requestUid} sent to ${res.permissionRequest.targetHostname} (${res.permissionRequest.targetIp}). Waiting for explicit Allow on target endpoint.`,
      );
      await loadAll();
    } catch (err) {
      setPermError(err instanceof Error ? err.message : 'Failed to request endpoint permission.');
    }
  };

  const handleStartApprovedScan = async (reqUid: string) => {
    setPermError(null);
    try {
      const res = await safeFetchJson<{ scan: SecurityScanItem }>('/api/scans/endpoint', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ permission_request_uid: reqUid, av_engine: avChoice }),
      });
      setPermNotice(`Approved endpoint scan queued (${res.scan.scanUid}). Target endpoint agent will report live progress.`);
      await loadAll();
    } catch (err) {
      setPermError(err instanceof Error ? err.message : 'Unable to start endpoint scan.');
    }
  };

  const handleRevokePermission = async (reqUid: string) => {
    try {
      await safeFetchJson(`/api/endpoints/permission-requests/${encodeURIComponent(reqUid)}/revoke`, { method: 'POST' });
      appendLog(`Revoked permission request ${reqUid}.`);
      await loadAll();
    } catch (err) {
      setPermError(err instanceof Error ? err.message : 'Failed to revoke permission.');
    }
  };

  const connectedUsbCount = usbDevices.filter((u) => u.status === 'connected' || u.status === 'isolated').length;
  const activeScansCount = scans.filter((s) => s.status === 'queued' || s.status === 'running').length;
  const totalThreatsDetected = scans.reduce((acc, s) => acc + (s.threatsFound || 0), 0);
  const authorizedEndpointsCount = endpoints.filter((e) => e.status === 'active').length;
  const pendingPermCount = permissions.filter((p) => p.status === 'PENDING').length;

  const sevCounts = {
    CRITICAL: events.filter((e) => e.severity === 'critical').length + totalThreatsDetected,
    HIGH: events.filter((e) => e.severity === 'high').length,
    MEDIUM: events.filter((e) => e.severity === 'medium').length + connectedUsbCount,
    LOW: events.filter((e) => e.severity === 'low' || e.severity === 'info').length,
  };

  return (
    <div className="space-y-6">
      {/* Header & Audio / Notification Controls */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-[#FFFFFF]">USB Malware Guard &amp; Permission-Based Endpoint Security</h1>
          <p className="text-xs text-[#8EB89C] mt-1">
            Real Windows USB storage detection, recursive Defender/ClamAV scanning, and zero-trust IP-based explicit user approval.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs font-mono">
          <span
            className={`px-2.5 py-1.5 rounded border ${
              wsLive ? 'bg-[#04BF55]/15 text-[#12DB69] border-[#04BF55]/40' : 'bg-[#09180F] text-[#8EB89C] border-[#04BF55]/25'
            }`}
          >
            WS /ws/security-events: {wsLive ? 'LIVE' : 'CONNECTING'}
          </span>

          {!audioEnabled ? (
            <button
              type="button"
              onClick={handleEnableAudio}
              className="cyber-btn-tactile inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-[#0D2215] border border-[#04BF55]/40 text-[#12DB69]"
            >
              <Volume2 className="w-3.5 h-3.5" />
              Enable Siren Audio
            </button>
          ) : (
            <button
              type="button"
              onClick={() => setMuted((m) => !m)}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded border ${
                muted
                  ? 'bg-[#09180F] border-[#FACC15]/40 text-[#FDE047]'
                  : 'bg-[#04BF55]/20 border-[#04BF55]/40 text-[#12DB69]'
              }`}
            >
              {muted ? <VolumeX className="w-3.5 h-3.5" /> : <Volume2 className="w-3.5 h-3.5" />}
              {muted ? 'Siren Muted' : 'Siren Armed'}
            </button>
          )}

          {notifPerm !== 'granted' && notifPerm !== 'unsupported' && (
            <button
              type="button"
              onClick={() => void handleEnableBrowserNotif()}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-[#0D2215] border border-[#04BF55]/30 text-[#EBF5EE]"
            >
              <Bell className="w-3.5 h-3.5 text-[#04BF55]" />
              Browser Alerts
            </button>
          )}

          <button
            type="button"
            disabled={refreshing}
            onClick={() => void loadAll(true)}
            className="cyber-btn-tactile inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-[#04A84B] hover:bg-[#05C257] disabled:opacity-60 text-[#FFFFFF] font-semibold cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${refreshing ? 'animate-spin' : ''}`} />
            {refreshing ? 'Refreshing...' : 'Refresh'}
          </button>
        </div>
      </div>

      {/* Large Threat / USB Warning Popup Banner */}
      {banner && (
        <div
          className={`p-4 rounded-md border-2 flex items-start justify-between gap-3 ${
            banner.level === 'critical'
              ? 'bg-[#FF5252]/15 border-[#FF5252] text-[#FF8A8A]'
              : banner.level === 'warning'
                ? 'bg-[#FACC15]/15 border-[#FACC15] text-[#FDE047]'
                : 'bg-[#04BF55]/15 border-[#04BF55] text-[#12DB69]'
          }`}
        >
          <div className="flex items-start gap-3">
            {banner.level === 'critical' ? (
              <AlertOctagon className="w-7 h-7 shrink-0 mt-0.5" />
            ) : banner.level === 'warning' ? (
              <ShieldAlert className="w-7 h-7 shrink-0 mt-0.5" />
            ) : (
              <CheckCircle2 className="w-7 h-7 shrink-0 mt-0.5" />
            )}
            <div>
              <div className="text-sm font-bold">{banner.title}</div>
              <div className="text-xs mt-1 text-[#FFFFFF]">{banner.detail}</div>
              <div className="text-[11px] font-mono mt-1 opacity-80">{new Date(banner.timestamp).toLocaleString()}</div>
            </div>
          </div>
          <button type="button" onClick={() => setBanner(null)} className="text-xs font-mono underline">
            Dismiss
          </button>
        </div>
      )}

      {/* Command Center KPI Strip */}
      <div className="grid grid-cols-2 md:grid-cols-5 gap-3 text-xs">
        <div className="p-3.5 rounded-md bg-[#09180F] border border-[#04BF55]/25">
          <div className="text-[#8EB89C]">Connected USB Devices</div>
          <div className="text-2xl font-bold font-mono text-[#FFFFFF] mt-1">{connectedUsbCount}</div>
        </div>
        <div className="p-3.5 rounded-md bg-[#09180F] border border-[#04BF55]/25">
          <div className="text-[#8EB89C]">Active Scans</div>
          <div className="text-2xl font-bold font-mono text-[#12DB69] mt-1">{activeScansCount}</div>
        </div>
        <div className="p-3.5 rounded-md bg-[#09180F] border border-[#04BF55]/25">
          <div className="text-[#8EB89C]">Malware Threats Found</div>
          <div className="text-2xl font-bold font-mono text-[#FF8A8A] mt-1">{totalThreatsDetected}</div>
        </div>
        <div className="p-3.5 rounded-md bg-[#09180F] border border-[#04BF55]/25">
          <div className="text-[#8EB89C]">Authorized Endpoints</div>
          <div className="text-2xl font-bold font-mono text-[#FFFFFF] mt-1">{authorizedEndpointsCount}</div>
        </div>
        <div className="p-3.5 rounded-md bg-[#09180F] border border-[#04BF55]/25">
          <div className="text-[#8EB89C]">Pending Permissions</div>
          <div className="text-2xl font-bold font-mono text-[#FDE047] mt-1">{pendingPermCount}</div>
        </div>
      </div>

      {/* MODULE 1: REAL USB DETECTION & AV SCANNER */}
      <div className="p-4 rounded-md bg-[#09180F] border border-[#04BF55]/30 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold text-[#FFFFFF] flex items-center gap-2">
              <Usb className="w-4 h-4 text-[#04BF55]" />
              USB Storage Devices &amp; Recursive Antivirus Scanner
            </h2>
            <p className="text-xs text-[#8EB89C] mt-0.5">
              Defender CLI: <span className="font-mono text-[#12DB69]">{avEngines?.windowsDefenderCli.installed ? 'AVAILABLE' : 'NOT FOUND'}</span> · ClamAV:{' '}
              <span className="font-mono text-[#12DB69]">{avEngines?.clamav.installed ? 'AVAILABLE' : 'NOT INSTALLED'}</span>
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <select
              value={usbPolicyMode}
              disabled={!canOperate || savingPolicy}
              onChange={(e) => void handleSaveUsbPolicy(e.target.value as 'MONITOR_ONLY' | 'ALLOWLIST_ONLY' | 'BLOCK_NEW')}
              className="px-2.5 py-1.5 text-xs font-mono bg-[#0D2215] border border-[#04BF55]/30 rounded text-[#12DB69]"
              title="Global USB removable media protection policy"
            >
              <option value="MONITOR_ONLY">Policy: Monitor Only</option>
              <option value="ALLOWLIST_ONLY">Policy: Allowlist Only</option>
              <option value="BLOCK_NEW">Policy: Block All New USB</option>
            </select>
            <select
              value={avChoice}
              onChange={(e) => setAvChoice(e.target.value as 'auto' | 'windows-defender' | 'clamav')}
              className="px-2.5 py-1.5 text-xs font-mono bg-[#0D2215] border border-[#04BF55]/30 rounded text-[#FFFFFF]"
            >
              <option value="auto">AV Engine: Auto (Defender / ClamAV)</option>
              <option value="windows-defender">Microsoft Defender CLI</option>
              <option value="clamav">ClamAV (clamscan)</option>
            </select>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-[#04BF55]/30 bg-[#0D2215] text-[#12DB69]">
                <th className="py-2 px-3">Drive / Host</th>
                <th className="py-2 px-3">Device Name / Hardware ID</th>
                <th className="py-2 px-3">Capacity / FS</th>
                <th className="py-2 px-3">Connected Time</th>
                <th className="py-2 px-3">Policy / Scan</th>
                <th className="py-2 px-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#04BF55]/15">
              {usbDevices.length === 0 ? (
                <tr>
                  <td colSpan={6} className="py-8 text-center text-[#8EB89C] font-mono">
                    No USB removable storage devices currently detected on this Windows 11 host or enrolled endpoints.
                  </td>
                </tr>
              ) : (
                usbDevices.map((usb) => (
                  <tr key={usb.deviceUid}>
                    <td className="py-2 px-3 font-mono font-bold text-[#FFFFFF]">
                      {usb.driveLetter}
                      {usb.hostname ? <div className="text-[10px] font-normal text-[#8EB89C]">{usb.hostname}</div> : null}
                      {usb.deviceClass ? (
                        <div className="text-[10px] font-normal text-[#12DB69]">{usb.deviceClass}</div>
                      ) : null}
                    </td>
                    <td className="py-2 px-3 text-[#EBF5EE]">
                      {usb.deviceName}
                      {usb.volumeLabel ? <span className="text-[#8EB89C] ml-1.5">[{usb.volumeLabel}]</span> : null}
                      {(usb.vendorId || usb.productId || usb.serialNumber) && (
                        <div className="text-[10px] font-mono text-[#8EB89C]">
                          {usb.vendorId && usb.productId ? `VID_${usb.vendorId}&PID_${usb.productId}` : ''}
                          {usb.serialNumber ? ` · SN:${usb.serialNumber}` : ''}
                        </div>
                      )}
                      {usb.pnpDeviceId && usb.driveLetter === 'MTP/WPD' ? (
                        <div className="text-[10px] font-mono text-[#8EB89C]">{usb.pnpDeviceId}</div>
                      ) : null}
                    </td>
                    <td className="py-2 px-3 font-mono text-[#8EB89C]">
                      {usb.capacityGb > 0 ? `${usb.capacityGb} GB · ${usb.filesystem}` : `Portable · ${usb.filesystem}`}
                    </td>
                    <td className="py-2 px-3 font-mono text-[#8EB89C]">
                      {usb.connectedAt ? new Date(usb.connectedAt).toLocaleString() : 'N/A'}
                    </td>
                    <td className="py-2 px-3 font-mono uppercase">
                      <div
                        className={`text-[10px] font-bold mb-0.5 ${
                          usb.policyStatus === 'BLOCKED'
                            ? 'text-[#FF8A8A]'
                            : usb.policyStatus === 'APPROVED'
                              ? 'text-[#12DB69]'
                              : 'text-[#FDE047]'
                        }`}
                      >
                        POLICY: {usb.policyStatus || 'UNREVIEWED'}
                      </div>
                      <span
                        className={
                          usb.scanStatus === 'threat_detected'
                            ? 'text-[#FF8A8A] font-bold'
                            : usb.scanStatus === 'scanned_clean'
                              ? 'text-[#12DB69]'
                              : 'text-[#FDE047]'
                        }
                      >
                        {usb.scanStatus.replace(/_/g, ' ')} ({usb.status})
                      </span>
                    </td>
                    <td className="py-2 px-3 text-right">
                      <div className="inline-flex flex-wrap items-center justify-end gap-1.5">
                        {canOperate && (
                          <>
                            <button
                              type="button"
                              disabled={busyAction || usb.policyStatus === 'APPROVED'}
                              onClick={() => void handleUsbDecision(usb.deviceUid, 'APPROVED')}
                              className="px-2 py-1 rounded bg-[#0D2215] hover:bg-[#04A84B] disabled:opacity-40 text-[#12DB69] hover:text-[#FFFFFF] border border-[#04BF55]/35 font-semibold"
                            >
                              Approve
                            </button>
                            <button
                              type="button"
                              disabled={busyAction || usb.policyStatus === 'BLOCKED'}
                              onClick={() => void handleUsbDecision(usb.deviceUid, 'BLOCKED')}
                              className="px-2 py-1 rounded bg-[#0D2215] hover:bg-[#DC2626] disabled:opacity-40 text-[#FF8A8A] hover:text-[#FFFFFF] border border-[#FF5252]/35 font-semibold"
                            >
                              Block
                            </button>
                          </>
                        )}
                        {usb.driveLetter === 'MTP/WPD' ? (
                          <span className="text-[11px] font-mono text-[#12DB69]">Android MTP ↓</span>
                        ) : usb.endpointUid ? (
                          <span className="text-[11px] font-mono text-[#8EB89C]">Remote Endpoint</span>
                        ) : (
                          <button
                            type="button"
                            disabled={!canOperate || busyAction || usb.status === 'disconnected'}
                            onClick={() => void handleScanUsb(usb.driveLetter)}
                            className="px-2.5 py-1 rounded bg-[#04A84B] hover:bg-[#05C257] disabled:opacity-40 text-[#FFFFFF] font-semibold"
                          >
                            Scan USB
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* MODULE 2: IP-BASED PERMISSION & AUTHORIZED ENDPOINT SCANNING */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="p-4 rounded-md bg-[#09180F] border border-[#04BF55]/30 space-y-3 text-xs">
          <div className="text-sm font-semibold text-[#FFFFFF] flex items-center gap-2">
            <Lock className="w-4 h-4 text-[#04BF55]" />
            IP-Based Endpoint Permission Request
          </div>
          <p className="text-[#8EB89C]">
            An IP address alone never grants access. The target IP must belong to a registered, authenticated endpoint agent, and the target user must explicitly click <strong>Allow</strong> on the native permission popup before any scan runs.
          </p>
          <form onSubmit={handleRequestPermission} className="space-y-2.5">
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
              <input
                type="text"
                value={targetIp}
                onChange={(e) => setTargetIp(e.target.value)}
                placeholder="Authorized Endpoint IP"
                required
                className="sm:col-span-2 px-3 py-2 font-mono bg-[#0D2215] border border-[#04BF55]/30 rounded text-[#FFFFFF]"
              />
              <input
                type="number"
                min={30}
                max={900}
                value={ttlSeconds}
                onChange={(e) => setTtlSeconds(Number(e.target.value))}
                title="Permission Expiration (seconds)"
                className="px-3 py-2 font-mono bg-[#0D2215] border border-[#04BF55]/30 rounded text-[#FFFFFF]"
              />
            </div>
            <input
              type="text"
              value={scanScopeInput}
              onChange={(e) => setScanScopeInput(e.target.value)}
              placeholder="Permitted Directory Scope (comma-separated, e.g. C:\Users\Public)"
              required
              className="w-full px-3 py-2 font-mono bg-[#0D2215] border border-[#04BF55]/30 rounded text-[#FFFFFF]"
            />
            {endpoints.filter((e) => e.status === 'active').length > 0 && (
              <div className="flex flex-wrap gap-1.5">
                {endpoints
                  .filter((e) => e.status === 'active')
                  .map((ep) => (
                    <button
                      key={ep.id}
                      type="button"
                      onClick={() => setTargetIp(ep.ipAddress)}
                      className="px-2 py-0.5 rounded bg-[#0D2215] border border-[#04BF55]/30 text-[#12DB69] font-mono"
                    >
                      {ep.hostname} ({ep.ipAddress})
                    </button>
                  ))}
              </div>
            )}
            <button
              type="submit"
              disabled={!canOperate || !targetIp.trim()}
              className="cyber-btn-tactile px-4 py-2 font-semibold rounded bg-[#04A84B] hover:bg-[#05C257] disabled:opacity-50 text-[#FFFFFF]"
            >
              Send Permission Request
            </button>
          </form>
          {permNotice && <div className="p-2.5 rounded bg-[#04BF55]/15 border border-[#04BF55]/40 font-mono text-[#12DB69]">{permNotice}</div>}
          {permError && <div className="p-2.5 rounded bg-[#FF5252]/15 border border-[#FF5252]/40 font-mono text-[#FF8A8A]">{permError}</div>}
        </div>

        {/* Severity Chart */}
        <div className="p-4 rounded-md bg-[#09180F] border border-[#04BF55]/30 space-y-2">
          <div className="text-sm font-semibold text-[#FFFFFF] flex items-center gap-2">
            <HardDrive className="w-4 h-4 text-[#04BF55]" />
            Threat &amp; Alert Severity Distribution
          </div>
          <div className="h-56">
            <ChartJsWidget
              type="bar"
              labels={['CRITICAL', 'HIGH', 'MEDIUM', 'LOW / INFO']}
              datasets={[
                {
                  label: 'Events & Threats',
                  data: [sevCounts.CRITICAL, sevCounts.HIGH, sevCounts.MEDIUM, sevCounts.LOW],
                  backgroundColor: ['#FF5252', '#FB923C', '#FACC15', '#04BF55'],
                },
              ]}
            />
          </div>
        </div>
      </div>

      {/* Permission Requests Table */}
      <div className="rounded-md bg-[#09180F] border border-[#04BF55]/25 overflow-hidden text-xs">
        <div className="px-4 py-2.5 bg-[#0D2215] border-b border-[#04BF55]/20 font-semibold text-[#FFFFFF]">
          Endpoint Permission Requests (Real-Time Authorization Ledger)
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-[#04BF55]/25 text-[#12DB69]">
                <th className="py-2 px-3">Request ID</th>
                <th className="py-2 px-3">Target Host / IP</th>
                <th className="py-2 px-3">Requested Scope</th>
                <th className="py-2 px-3">Status</th>
                <th className="py-2 px-3">Expires</th>
                <th className="py-2 px-3 text-right">Authorized Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#04BF55]/15">
              {permissions.length === 0 ? (
                <tr>
                  <td colSpan={6} className="py-6 text-center text-[#8EB89C] font-mono">
                    No permission requests issued yet.
                  </td>
                </tr>
              ) : (
                permissions.map((p) => (
                  <tr key={p.requestUid}>
                    <td className="py-2 px-3 font-mono text-[#12DB69]">{p.requestUid}</td>
                    <td className="py-2 px-3 font-mono text-[#FFFFFF]">{p.targetHostname} ({p.targetIp})</td>
                    <td className="py-2 px-3 font-mono text-[#8EB89C]">{p.requestedScope.join(', ')}</td>
                    <td className="py-2 px-3 font-mono font-bold">
                      <span
                        className={
                          p.status === 'ALLOWED'
                            ? 'text-[#12DB69]'
                            : p.status === 'PENDING'
                              ? 'text-[#FDE047]'
                              : 'text-[#FF8A8A]'
                        }
                      >
                        {p.status}
                      </span>
                    </td>
                    <td className="py-2 px-3 font-mono text-[#8EB89C]">{new Date(p.expiresAt).toLocaleTimeString()}</td>
                    <td className="py-2 px-3 text-right space-x-2">
                      {p.status === 'ALLOWED' && canOperate && (
                        <button
                          type="button"
                          onClick={() => void handleStartApprovedScan(p.requestUid)}
                          className="px-2.5 py-1 rounded bg-[#04A84B] text-[#FFFFFF] font-semibold"
                        >
                          Start Approved Scan
                        </button>
                      )}
                      {(p.status === 'PENDING' || p.status === 'ALLOWED') && canOperate && (
                        <button
                          type="button"
                          onClick={() => void handleRevokePermission(p.requestUid)}
                          className="px-2.5 py-1 rounded bg-[#FF5252]/20 border border-[#FF5252]/40 text-[#FF8A8A]"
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

      {/* Scan History & Reports */}
      <div className="rounded-md bg-[#09180F] border border-[#04BF55]/25 overflow-hidden text-xs">
        <div className="px-4 py-2.5 bg-[#0D2215] border-b border-[#04BF55]/20 font-semibold text-[#FFFFFF]">
          USB &amp; Endpoint Antivirus Scan History
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-[#04BF55]/25 text-[#12DB69]">
                <th className="py-2 px-3">Scan ID / Type</th>
                <th className="py-2 px-3">Target Path</th>
                <th className="py-2 px-3">Engine</th>
                <th className="py-2 px-3">Progress &amp; Status</th>
                <th className="py-2 px-3">Findings</th>
                <th className="py-2 px-3 text-right">Actions &amp; Reports</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#04BF55]/15">
              {scans.length === 0 ? (
                <tr>
                  <td colSpan={6} className="py-6 text-center text-[#8EB89C] font-mono">
                    No antivirus scans executed yet.
                  </td>
                </tr>
              ) : (
                scans.map((s) => (
                  <tr key={s.scanUid}>
                    <td className="py-2 px-3 font-mono text-[#FFFFFF]">
                      {s.scanUid} <span className="text-[#8EB89C] uppercase">({s.scanType})</span>
                    </td>
                    <td className="py-2 px-3 font-mono text-[#EBF5EE]">{s.targetPath}</td>
                    <td className="py-2 px-3 font-mono text-[#8EB89C]">{s.avEngine}</td>
                    <td className="py-2 px-3 font-mono">
                      <div className="flex items-center gap-2">
                        <div className="w-20 h-1.5 bg-[#0D2215] rounded overflow-hidden">
                          <div className="h-full bg-[#04BF55] transition-all" style={{ width: `${s.progressPct}%` }} />
                        </div>
                        <span
                          className={
                            s.status === 'threat_detected'
                              ? 'text-[#FF8A8A] font-bold'
                              : s.status === 'completed_clean'
                                ? 'text-[#12DB69]'
                                : 'text-[#FDE047]'
                          }
                        >
                          {s.status.toUpperCase()} ({s.filesScanned}/{s.filesTotal || s.filesScanned})
                        </span>
                      </div>
                      {s.errorMessage && <div className="text-[#FF8A8A] mt-0.5">{s.errorMessage}</div>}
                    </td>
                    <td className="py-2 px-3">
                      {s.findings.length === 0 ? (
                        <span className="text-[#8EB89C] font-mono">0 threats</span>
                      ) : (
                        s.findings.map((f, idx) => (
                          <div key={idx} className="text-[#FF8A8A] font-mono">
                            {f.threatName} ({f.filePath})
                          </div>
                        ))
                      )}
                    </td>
                    <td className="py-2 px-3 text-right space-x-1.5 whitespace-nowrap">
                      {(s.status === 'queued' || s.status === 'running') && canOperate && (
                        <button
                          type="button"
                          onClick={() => void handleCancelScan(s.scanUid)}
                          className="inline-flex items-center gap-1 px-2 py-1 rounded bg-[#FACC15]/15 text-[#FDE047]"
                        >
                          <XCircle className="w-3 h-3" />
                          Cancel
                        </button>
                      )}
                      {s.status === 'threat_detected' && s.scanType === 'usb' && canOperate && (
                        <button
                          type="button"
                          onClick={() => void handleQuarantineScan(s.scanUid)}
                          className="inline-flex items-center gap-1 px-2 py-1 rounded bg-[#FF5252]/20 border border-[#FF5252]/40 text-[#FF8A8A]"
                        >
                          <ShieldCheck className="w-3 h-3" />
                          Quarantine
                        </button>
                      )}
                      <button
                        type="button"
                        onClick={() => void handleDownloadReport(s.scanUid, 'csv')}
                        className="inline-flex items-center gap-1 px-2 py-1 rounded bg-[#0D2215] border border-[#04BF55]/35 text-[#12DB69]"
                      >
                        <Download className="w-3 h-3" />
                        CSV
                      </button>
                      <button
                        type="button"
                        onClick={() => void handleDownloadReport(s.scanUid, 'json')}
                        className="inline-flex items-center gap-1 px-2 py-1 rounded bg-[#0D2215] border border-[#04BF55]/35 text-[#12DB69]"
                      >
                        <Download className="w-3 h-3" />
                        JSON
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Android Mobile USB Security (MTP/WPD Detection, Permission & Defender File Scanning) */}
      <AndroidMobileUsbPanel
        canOperate={canOperate}
        refreshTrigger={mobileRefreshKey}
        onLog={appendLog}
        onDeviceConnected={(dev) => {
          const key = `mob:${dev.deviceUid}:${dev.connectedAt || 'active'}`;
          if (alertedSessionKeysRef.current.has(key)) return;
          alertedSessionKeysRef.current.add(key);
          setBanner({
            level: 'warning',
            title: `MOBILE DEVICE CONNECTED: ${dev.deviceName} (${dev.deviceCategory || dev.deviceType})`,
            detail: `${dev.manufacturer || 'Mobile'} (${dev.protocol || 'MTP/WPD'}, ${dev.deviceId}) connected. Explicit user permission required before file access.`,
            timestamp: dev.connectedAt || new Date().toISOString(),
          });
          playWarningSiren(false);
          pushBrowserNotification('Mobile Device Connected', `${dev.deviceName} connected.`);
        }}
      />

      {/* Multi-Laptop Endpoint Connection System (Same Wi-Fi/LAN & Remote WireGuard VPN) */}
      <MultiEndpointMonitoringPanel
        userRole={userRole}
        refreshTrigger={mobileRefreshKey}
        onLog={appendLog}
        onEndpointConnected={(ep) => {
          const key = `ep:${ep.id}:${ep.lastSeenAt || ep.lastHeartbeat || 'online'}`;
          if (alertedSessionKeysRef.current.has(key)) return;
          alertedSessionKeysRef.current.add(key);
          setBanner({
            level: 'safe',
            title: `LAPTOP ENDPOINT CONNECTED: ${ep.deviceName || ep.hostname} (${ep.connectionMode || 'LAN'})`,
            detail: `Hostname ${ep.hostname} · LAN ${ep.lanIp || ep.ipAddress}${ep.vpnIp ? ` · VPN ${ep.vpnIp}` : ''} is ONLINE.`,
            timestamp: ep.lastSeenAt || ep.lastHeartbeat || new Date().toISOString(),
          });
        }}
      />

      {/* Live Terminal Event Log */}
      <div className="rounded-md bg-[#06110A] border border-[#04BF55]/30 overflow-hidden text-xs">
        <div className="px-4 py-2 bg-[#0D2215] border-b border-[#04BF55]/20 flex items-center gap-2 font-mono text-[#12DB69]">
          <Terminal className="w-3.5 h-3.5" />
          Live USB &amp; Permission Security Stream
        </div>
        <div className="p-3 max-h-44 overflow-y-auto font-mono text-[11px] space-y-1 text-[#EBF5EE]">
          {terminalLogs.length === 0 ? (
            <div className="text-[#8EB89C]/70">Waiting for real-time USB, AV scan, or endpoint permission events...</div>
          ) : (
            terminalLogs.map((ln, idx) => <div key={idx}>{ln}</div>)
          )}
        </div>
      </div>
    </div>
  );
}
