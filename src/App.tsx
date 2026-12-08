import { useCallback, useEffect, useRef, useState } from 'react';
import { Menu } from 'lucide-react';
import {
  onAuthStateChanged,
  type User as FirebaseUser,
} from 'firebase/auth';
import { ApiRequestError, clearApiTokens, registerUnauthorizedRefresher, safeFetchJson } from './lib/apiClient.ts';
import {
  API_BASE_URL,
  buildApiUrl,
  getBackendOrigin,
  getWsBaseUrl,
  refreshAuthSessionOnce,
} from './lib/http.ts';
import { firebaseAuth } from './lib/firebase.ts';
import {
  consumeFirebaseRedirectResult,
  firebaseUserToSocUser,
  formatFirebaseAuthError,
  registerWithFirebaseEmail,
  signInWithFirebaseEmail,
  signInWithFirebaseGoogle,
  signOutFirebase,
} from './lib/firebaseAuth.ts';
import {
  api,
  exchangeFirebaseToken,
  fetchCurrentUser,
  fetchSystemMetrics,
  getStoredToken,
  loginWithPassword,
  logoutSession,
  registerAccount,
  type SystemMetricsHistoryPoint,
  type SystemMetricsSnapshot,
} from './services/api.ts';
import {
  addIncidentNote,
  createIncident,
  deleteEndpoint,
  ensureUserProfile,
  makeSafeId,
  persistAptInvestigation,
  persistDetection,
  persistSecurityEvent,
  recordAuditLog,
  seedBaselineDemoEnvironment,
  subscribeOrgCollection,
  updateEndpointStatus,
  updateIncidentFields,
  upsertEndpoint,
  upsertThreatIoc,
} from './lib/socStore.ts';
import type {
  AnalystDirectoryEntry,
  AptInvestigationRecord,
  AptTimelineStep,
  AuditLogRecord,
  DetectionRecord,
  DetectionRuleConfig,
  EndpointRecord,
  IncidentNoteRecord,
  IncidentRecord,
  IntegrationStatus,
  MlModelMetrics,
  NavSection,
  SecurityEventRecord,
  Severity,
  SocUser,
  ThreatIocRecord,
  UserRole,
} from './types/soc.ts';
import { ErrorBoundary } from './components/ErrorBoundary.tsx';
import { LoginScreen } from './components/LoginScreen.tsx';
import { Sidebar } from './components/Sidebar.tsx';
import { CyberCircuitCanvas } from './components/CyberCircuitCanvas.tsx';
import { TerminalRain } from './components/TerminalRain.tsx';
import { OverviewView } from './components/views/OverviewView.tsx';
import { PairDeviceScreen } from './components/views/PairDeviceScreen.tsx';
import { LiveMonitoringView } from './components/views/LiveMonitoringView.tsx';
import { PublicIpMonitorView } from './components/views/PublicIpMonitorView.tsx';
import { AuthorizedDeviceMonitorView } from './components/views/AuthorizedDeviceMonitorView.tsx';
import { NetworkGatewayView } from './components/views/NetworkGatewayView.tsx';
import { ThreatDetectionView } from './components/views/ThreatDetectionView.tsx';
import { AptInvestigationView } from './components/views/AptInvestigationView.tsx';
import { MitreAttackView } from './components/views/MitreAttackView.tsx';
import { NetworkSecurityView } from './components/views/NetworkSecurityView.tsx';
import { EndpointsView } from './components/views/EndpointsView.tsx';
import { ThreatIntelView } from './components/views/ThreatIntelView.tsx';
import { MalwareYaraView } from './components/views/MalwareYaraView.tsx';
import { HostDefenseView } from './components/views/HostDefenseView.tsx';
import { UsbEndpointSecurityView } from './components/views/UsbEndpointSecurityView.tsx';
import { AndroidScannerView } from './components/views/AndroidScannerView.tsx';
import { IncidentResponseView } from './components/views/IncidentResponseView.tsx';
import { ReportsView } from './components/views/ReportsView.tsx';
import { SettingsView } from './components/views/SettingsView.tsx';

const OPERATOR_STORAGE_KEY = 'apt_sentinel_operator';

const SECTION_TITLES: Record<NavSection, string> = {
  overview: 'Overview',
  'live-monitoring': 'Live Monitoring',
  'public-ip-monitor': 'Public IP Monitor',
  'authorized-device-monitor': 'Authorized Device Monitor',
  'network-gateway': 'Network Gateway',
  'threat-detection': 'Threat Detection',
  'apt-investigation': 'APT Investigation',
  'mitre-attack': 'MITRE ATT&CK',
  'network-security': 'Network Security',
  endpoints: 'Endpoints',
  'malware-scanner': 'Malware & YARA',
  'host-defense': 'Host Defense & FIM',
  'usb-guard': 'USB & Permission SOC',
  'android-scanner': 'Android Scanner',
  'threat-intelligence': 'Threat Intelligence',
  'incident-response': 'Incident Response',
  reports: 'Reports',
  settings: 'Settings',
};

function mergeById<T extends { id: string }>(primary: T[], secondary: T[], limit = 200): T[] {
  const map = new Map<string, T>();
  for (const item of primary) map.set(item.id, item);
  for (const item of secondary) {
    if (!map.has(item.id)) map.set(item.id, item);
  }
  return Array.from(map.values()).slice(0, limit);
}

export interface HostScanResult {
  endpoint: EndpointRecord;
  snapshot: {
    processCount: number;
    socketCount: number;
    uptimeHours: number;
    loadAvg1m: number;
    memUsedPct: number;
  };
  events: SecurityEventRecord[];
  detections: DetectionRecord[];
  correlatedApt?: { investigation: AptInvestigationRecord; steps: AptTimelineStep[] } | null;
}

export interface WazuhSyncResult {
  connected: boolean;
  agents: Array<{ id: string; name: string; ip: string; os: string; status: string; version: string }>;
  error?: string;
}

export interface WazuhConnectorState {
  connected: boolean;
  configured: boolean;
  integrationReady: boolean;
  status: string;
  endpointUrl: string;
  webhookEndpoint: string;
  lastSyncedAt: string | null;
  message: string;
}

function SocWorkspace() {
  const [pairCodeRoute, setPairCodeRoute] = useState<string | null>(() => {
    if (typeof window === 'undefined') return null;
    const params = new URLSearchParams(window.location.search);
    const pairParam = params.get('pair');
    if (pairParam !== null) return pairParam;
    if (window.location.pathname === '/pair') return '';
    return null;
  });
  const [authReady, setAuthReady] = useState(false);
  const [currentUser, setCurrentUser] = useState<SocUser | null>(null);
  const [authError, setAuthError] = useState<string | null>(null);
  const [authLoading, setAuthLoading] = useState(false);

  const [activeSection, setActiveSection] = useState<NavSection>('overview');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [selectedEndpointId, setSelectedEndpointId] = useState<string>('all');

  // Real-time Firestore state
  const [fsEndpoints, setFsEndpoints] = useState<EndpointRecord[]>([]);
  const [fsEvents, setFsEvents] = useState<SecurityEventRecord[]>([]);
  const [fsDetections, setFsDetections] = useState<DetectionRecord[]>([]);
  const [fsInvestigations, setFsInvestigations] = useState<AptInvestigationRecord[]>([]);
  const [incidents, setIncidents] = useState<IncidentRecord[]>([]);
  const [iocs, setIocs] = useState<ThreatIocRecord[]>([]);
  const [analysts, setAnalysts] = useState<AnalystDirectoryEntry[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLogRecord[]>([]);

  // Live server-persisted telemetry state (real computer agents, Wazuh webhook/API, host scan)
  const [srvEndpoints, setSrvEndpoints] = useState<EndpointRecord[]>([]);
  const [srvEvents, setSrvEvents] = useState<SecurityEventRecord[]>([]);
  const [srvDetections, setSrvDetections] = useState<DetectionRecord[]>([]);
  const [srvInvestigations, setSrvInvestigations] = useState<AptInvestigationRecord[]>([]);
  const [fleetRefreshNonce, setFleetRefreshNonce] = useState(0);
  const [wsAuthNonce, setWsAuthNonce] = useState(0);
  const removedEndpointIdsRef = useRef<Set<string>>(new Set());

  const endpoints = mergeById(srvEndpoints, fsEndpoints, 150).filter(
    (ep) => !removedEndpointIdsRef.current.has(ep.id),
  );
  const events = mergeById(srvEvents, fsEvents, 200);
  const detections = mergeById(srvDetections, fsDetections, 200);
  const investigations = mergeById(srvInvestigations, fsInvestigations, 80);

  // Per-session counters for the Overview scan KPI cards (reset to 0 on browser refresh)
  const [sessionEventIds, setSessionEventIds] = useState<Set<string>>(() => new Set());
  const [sessionDetectionIds, setSessionDetectionIds] = useState<Set<string>>(() => new Set());

  const markSessionTelemetry = useCallback(
    (newEvents?: SecurityEventRecord[], newDetections?: DetectionRecord[]) => {
      if (newEvents && newEvents.length > 0) {
        setSessionEventIds((prev) => {
          const next = new Set(prev);
          for (const ev of newEvents) {
            if (ev?.id) next.add(ev.id);
          }
          return next;
        });
      }
      if (newDetections && newDetections.length > 0) {
        setSessionDetectionIds((prev) => {
          const next = new Set(prev);
          for (const det of newDetections) {
            if (det?.id) next.add(det.id);
          }
          return next;
        });
      }
    },
    [],
  );

  // Backend / WebSocket / Python ML state
  const [wsStatus, setWsStatus] = useState<'connecting' | 'connected' | 'reconnecting' | 'disconnected'>('disconnected');
  const wsConnected = wsStatus === 'connected';
  const [streamPaused, setStreamPaused] = useState(false);
  const streamPausedRef = useRef(false);
  streamPausedRef.current = streamPaused;
  const [alertSoundEnabled, setAlertSoundEnabled] = useState(true);
  const [sirenEnabled, setSirenEnabled] = useState(false);
  const alertSoundRef = useRef(true);
  const sirenRef = useRef(false);
  alertSoundRef.current = alertSoundEnabled;
  sirenRef.current = sirenEnabled;

  const playLiveAlertAudio = useCallback((severity: string) => {
    if (!alertSoundRef.current || typeof window === 'undefined') return;
    const sev = (severity || '').toLowerCase();
    if (sev !== 'high' && sev !== 'critical') return;
    try {
      const AudioCtx = window.AudioContext || (window as unknown as { webkitAudioContext?: typeof AudioContext }).webkitAudioContext;
      if (!AudioCtx) return;
      const ctx = new AudioCtx();
      const now = ctx.currentTime;
      const pulseCount = sev === 'critical' && sirenRef.current ? 4 : sev === 'critical' ? 2 : 1;
      for (let i = 0; i < pulseCount; i++) {
        const osc = ctx.createOscillator();
        const gain = ctx.createGain();
        osc.type = sev === 'critical' && sirenRef.current ? 'sawtooth' : 'sine';
        osc.frequency.setValueAtTime(sev === 'critical' ? (i % 2 === 0 ? 880 : 620) : 720, now + i * 0.18);
        gain.gain.setValueAtTime(0.06, now + i * 0.18);
        gain.gain.exponentialRampToValueAtTime(0.001, now + i * 0.18 + 0.15);
        osc.connect(gain);
        gain.connect(ctx.destination);
        osc.start(now + i * 0.18);
        osc.stop(now + i * 0.18 + 0.16);
      }
      window.setTimeout(() => {
        void ctx.close().catch(() => undefined);
      }, pulseCount * 220 + 250);
    } catch {
      // Ignore browser autoplay restrictions when user has not interacted yet
    }
  }, []);

  const [mlMetrics, setMlMetrics] = useState<MlModelMetrics | null>(null);
  const [integrations, setIntegrations] = useState<IntegrationStatus[]>([]);
  const [detectionRules, setDetectionRules] = useState<DetectionRuleConfig[]>([]);
  const [wazuhStatus, setWazuhStatus] = useState<WazuhConnectorState | null>(null);
  const [demoScenarios, setDemoScenarios] = useState<
    Array<{ id: string; label: string; description: string; stepCount: number }>
  >([]);
  const [bannerError, setBannerError] = useState<string | null>(null);
  const [busyAction, setBusyAction] = useState(false);
  const [systemMetrics, setSystemMetrics] = useState<SystemMetricsSnapshot | null>(null);
  const [systemHistory, setSystemHistory] = useState<SystemMetricsHistoryPoint[]>([]);

  const firebaseFinalizeInFlightRef = useRef<{ uid: string; promise: Promise<SocUser> } | null>(null);

  const finalizeFirebaseUser = useCallback(
    async (fbUser: FirebaseUser, overrideName?: string): Promise<SocUser> => {
      if (firebaseFinalizeInFlightRef.current?.uid === fbUser.uid && !overrideName) {
        return firebaseFinalizeInFlightRef.current.promise;
      }

      const work = (async () => {
        let backendUser: SocUser | null = null;
        try {
          const idToken = await fbUser.getIdToken();
          const res = await exchangeFirebaseToken(idToken, {
            display_name: overrideName || fbUser.displayName || undefined,
            phone_number: fbUser.phoneNumber || undefined,
          });
          backendUser = res.user;
        } catch {
          // Backend exchange is optional when operating purely with Firebase Auth & Cloud Firestore
        }

        const baseProfile = firebaseUserToSocUser(fbUser, {
          displayName: overrideName || backendUser?.displayName || fbUser.displayName || undefined,
          role: backendUser?.role,
          department: backendUser?.department,
        });

        const syncedProfile = await ensureUserProfile({
          uid: fbUser.uid,
          email: baseProfile.email,
          phoneNumber: baseProfile.phoneNumber,
          displayName: baseProfile.displayName,
          photoURL: baseProfile.photoURL,
          authProvider: baseProfile.authProvider,
          role: baseProfile.role,
          department: baseProfile.department,
        });

        window.localStorage.setItem(
          OPERATOR_STORAGE_KEY,
          JSON.stringify({
            uid: syncedProfile.uid,
            displayName: syncedProfile.displayName,
            email: syncedProfile.email,
            phoneNumber: syncedProfile.phoneNumber,
            role: syncedProfile.role,
          }),
        );
        setCurrentUser(syncedProfile);
        return syncedProfile;
      })();

      firebaseFinalizeInFlightRef.current = { uid: fbUser.uid, promise: work };
      try {
        return await work;
      } finally {
        if (firebaseFinalizeInFlightRef.current?.promise === work) {
          firebaseFinalizeInFlightRef.current = null;
        }
      }
    },
    [],
  );

  // Restore authenticated session via Firebase Auth (primary) or FastAPI JWT fallback
  useEffect(() => {
    let active = true;
    // Pre-warm remote backend (e.g. Render free tier) while operator interacts with Login screen
    void fetch(buildApiUrl('/api/health')).catch(() => undefined);
    void consumeFirebaseRedirectResult();
    const unsubscribe = onAuthStateChanged(firebaseAuth, async (fbUser) => {
      if (!active) return;
      if (fbUser) {
        try {
          await finalizeFirebaseUser(fbUser);
        } catch {
          if (active) setCurrentUser(firebaseUserToSocUser(fbUser));
        } finally {
          if (active) setAuthReady(true);
        }
        return;
      }

      const token = getStoredToken();
      if (!token) {
        window.localStorage.removeItem(OPERATOR_STORAGE_KEY);
        if (active) {
          setCurrentUser(null);
          setAuthReady(true);
        }
        return;
      }

      fetchCurrentUser()
        .then((profile) => {
          if (active) setCurrentUser(profile);
        })
        .catch(() => {
          clearApiTokens();
          window.localStorage.removeItem(OPERATOR_STORAGE_KEY);
        })
        .finally(() => {
          if (active) setAuthReady(true);
        });
    });

    return () => {
      active = false;
      unsubscribe();
    };
  }, [finalizeFirebaseUser]);

  // Register automatic 401/missing-JWT Firebase token refresher & keep backend warm
  useEffect(() => {
    registerUnauthorizedRefresher(async () => {
      const fbUser = firebaseAuth.currentUser;
      if (!fbUser) return false;
      try {
        const idToken = await fbUser.getIdToken(true);
        await exchangeFirebaseToken(idToken, {
          display_name: fbUser.displayName || undefined,
          phone_number: fbUser.phoneNumber || undefined,
        });
        setWsAuthNonce((n) => n + 1);
        return Boolean(getStoredToken());
      } catch {
        return false;
      }
    });

    const keepWarmTimer = window.setInterval(() => {
      void fetch(buildApiUrl('/api/health')).catch(() => undefined);
    }, 240000);

    return () => {
      registerUnauthorizedRefresher(null);
      window.clearInterval(keepWarmTimer);
    };
  }, []);

  // Ensure Firebase-authenticated operator also obtains a FastAPI JWT if cold-start delayed login exchange
  useEffect(() => {
    if (!currentUser || getStoredToken()) return;
    const fbUser = firebaseAuth.currentUser;
    if (!fbUser) return;
    let cancelled = false;
    void fbUser
      .getIdToken(true)
      .then((idToken) =>
        exchangeFirebaseToken(idToken, {
          display_name: fbUser.displayName || undefined,
          phone_number: fbUser.phoneNumber || undefined,
        }),
      )
      .then((res) => {
        if (cancelled) return;
        if (res?.user) {
          setCurrentUser((prev) => (prev ? { ...prev, role: res.user.role || prev.role } : prev));
        }
        setWsAuthNonce((n) => n + 1);
        setBannerError((prev) => (prev && prev.includes('Backend') ? null : prev));
      })
      .catch(() => undefined);
    return () => {
      cancelled = true;
    };
  }, [currentUser?.uid]);

  const persistedIdsRef = useRef<Set<string>>(new Set());

  // Firestore real-time subscriptions once authenticated
  useEffect(() => {
    if (!currentUser) return;
    const handleErr = (err: Error) => {
      if (getStoredToken() && err.message.includes('Firestore')) {
        return;
      }
      setBannerError(err.message);
    };
    const unsubs = [
      subscribeOrgCollection<EndpointRecord>('endpoints', setFsEndpoints, handleErr, 150),
      subscribeOrgCollection<SecurityEventRecord>(
        'security_events',
        (rows) => {
          for (const r of rows) persistedIdsRef.current.add(`ev:${r.id}`);
          setFsEvents(rows);
        },
        handleErr,
        250,
      ),
      subscribeOrgCollection<DetectionRecord>(
        'detections',
        (rows) => {
          for (const r of rows) persistedIdsRef.current.add(`det:${r.id}`);
          setFsDetections(rows);
        },
        handleErr,
        250,
      ),
      subscribeOrgCollection<AptInvestigationRecord>(
        'apt_investigations',
        (rows) => {
          for (const r of rows) persistedIdsRef.current.add(`apt:${r.id}`);
          setFsInvestigations(rows);
        },
        handleErr,
        80,
      ),
      subscribeOrgCollection<IncidentRecord>('incidents', setIncidents, handleErr, 100),
      subscribeOrgCollection<ThreatIocRecord>('threat_iocs', setIocs, handleErr, 100),
      subscribeOrgCollection<AnalystDirectoryEntry>('analyst_directory', setAnalysts, handleErr, 50),
      subscribeOrgCollection<AuditLogRecord>('audit_logs', setAuditLogs, handleErr, 100),
    ];
    return () => unsubs.forEach((u) => u());
  }, [currentUser?.uid]);

  const refreshFleetData = useCallback(async () => {
    const epQuery = selectedEndpointId !== 'all' ? `?endpoint_id=${encodeURIComponent(selectedEndpointId)}` : '';
    try {
      const [epRes, stateRes] = await Promise.all([
        safeFetchJson<{ endpoints?: EndpointRecord[] }>('/api/endpoints').catch(() => null),
        safeFetchJson<{
          endpoints?: EndpointRecord[];
          events?: SecurityEventRecord[];
          detections?: DetectionRecord[];
          investigations?: Array<{ investigation?: AptInvestigationRecord; steps?: AptTimelineStep[] }>;
        }>(`/api/telemetry/state${epQuery}`).catch(() => null),
      ]);
      if (epRes && Array.isArray(epRes.endpoints)) {
        setSrvEndpoints(epRes.endpoints);
      } else if (stateRes && selectedEndpointId === 'all' && Array.isArray(stateRes.endpoints)) {
        setSrvEndpoints(stateRes.endpoints);
      }
      if (stateRes) {
        if (Array.isArray(stateRes.events)) setSrvEvents(stateRes.events);
        if (Array.isArray(stateRes.detections)) setSrvDetections(stateRes.detections);
        if (Array.isArray(stateRes.investigations)) {
          setSrvInvestigations(
            stateRes.investigations.map((entry) => entry.investigation).filter(Boolean) as AptInvestigationRecord[],
          );
        }
      }
      setFleetRefreshNonce((n) => n + 1);
    } catch {
      // handled cleanly
    }
  }, [selectedEndpointId]);

  // Initial backend status + Python ML metrics + Configurable Rules + Wazuh status + Demo scenarios + Live Telemetry State
  useEffect(() => {
    if (!currentUser) return;
    safeFetchJson<{
      endpoints?: EndpointRecord[];
      events?: SecurityEventRecord[];
      detections?: DetectionRecord[];
      investigations?: Array<{ investigation?: AptInvestigationRecord; steps?: AptTimelineStep[] }>;
    }>('/api/telemetry/state')
      .then((data) => {
        const eps = Array.isArray(data.endpoints) ? data.endpoints : [];
        const evs = Array.isArray(data.events) ? data.events : [];
        const dets = Array.isArray(data.detections) ? data.detections : [];
        const invEntries = Array.isArray(data.investigations) ? data.investigations : [];
        if (eps.length) setSrvEndpoints(eps);
        if (evs.length) setSrvEvents(evs);
        if (dets.length) setSrvDetections(dets);
        if (invEntries.length) {
          setSrvInvestigations(
            invEntries.map((entry) => entry.investigation).filter(Boolean) as AptInvestigationRecord[],
          );
        }
        if (currentUser.role !== 'Read-Only Viewer') {
          void (async () => {
            for (const ep of eps) {
              if (!removedEndpointIdsRef.current.has(ep.id)) {
                await upsertEndpoint({ ...ep, createdBy: currentUser.uid }).catch(() => undefined);
              }
            }
            await persistBackendResultsRef.current({ events: evs, detections: dets });
            for (const entry of invEntries) {
              if (entry.investigation && Array.isArray(entry.steps)) {
                await persistBackendResultsRef.current({
                  correlatedApt: { investigation: entry.investigation, steps: entry.steps },
                });
              }
            }
          })();
        }
      })
      .catch((err) => {
        if (err instanceof Error) setBannerError(err.message);
      });

    safeFetchJson<MlModelMetrics>('/api/ml/metrics')
      .then((data) => {
        if (data && data.randomForest) setMlMetrics(data);
      })
      .catch(() => undefined);

    safeFetchJson<{ integrations?: IntegrationStatus[] }>('/api/integrations/status')
      .then((data) => {
        if (Array.isArray(data.integrations)) setIntegrations(data.integrations);
      })
      .catch(() => undefined);

    safeFetchJson<{ rules?: DetectionRuleConfig[] }>('/api/rules')
      .then((data) => {
        if (Array.isArray(data.rules)) setDetectionRules(data.rules);
      })
      .catch(() => undefined);

    safeFetchJson<WazuhConnectorState>('/api/wazuh/status')
      .then((data) => {
        if (data && typeof data.status === 'string') setWazuhStatus(data);
      })
      .catch(() => undefined);

    safeFetchJson<{ scenarios?: Array<{ id: string; label: string; description: string; stepCount: number }> }>('/api/demo/scenarios')
      .then((data) => {
        if (Array.isArray(data.scenarios)) setDemoScenarios(data.scenarios);
      })
      .catch(() => undefined);

    const loadSystem = () => {
      void fetchSystemMetrics(true)
        .then((res) => {
          setSystemMetrics(res.current);
          setSystemHistory(res.history);
          setBannerError((prev) => (prev && prev.includes('Backend unavailable') ? null : prev));
        })
        .catch((err) => {
          if (err instanceof Error && err.message.includes('Backend unavailable')) {
            setBannerError(err.message);
          }
        });
      void refreshFleetData();
    };
    loadSystem();
    const sysTimer = window.setInterval(loadSystem, 10000);
    return () => window.clearInterval(sysTimer);
  }, [currentUser?.uid, refreshFleetData]);

  // Keep any device paired in this browser ONLINE via background heartbeat
  useEffect(() => {
    if (typeof window === 'undefined') return;
    const sendLocalDeviceHeartbeat = () => {
      try {
        const raw = window.localStorage.getItem('apt_sentinel_paired_device');
        if (!raw) return;
        const paired = JSON.parse(raw) as {
          endpointId?: string;
          agentToken?: string;
          deviceName?: string;
          lanIp?: string;
          osVersion?: string;
        };
        if (!paired?.endpointId || !paired?.agentToken) return;
        void fetch(buildApiUrl('/api/endpoints/heartbeat'), {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-Agent-Token': paired.agentToken,
          },
          body: JSON.stringify({
            endpoint_id: paired.endpointId,
            device_name: paired.deviceName || 'Paired-Device',
            hostname: paired.deviceName || 'Paired-Device',
            lan_ip: paired.lanIp || '127.0.0.1',
            os_version: paired.osVersion || 'Browser Session',
            ip_addresses: [paired.lanIp || '127.0.0.1'],
            agent_version: 'APT-Sentinel-WebPair-2.2',
            cpu_usage: 5.0,
            memory_usage: 24.0,
            disk_usage: 18.0,
          }),
        })
          .then((r) => {
            if (r.status === 401 || r.status === 403 || r.status === 404) {
              window.localStorage.removeItem('apt_sentinel_paired_device');
            }
          })
          .catch(() => undefined);
      } catch {
        // ignore storage errors
      }
    };
    sendLocalDeviceHeartbeat();
    const hbTimer = window.setInterval(sendLocalDeviceHeartbeat, 25000);
    return () => window.clearInterval(hbTimer);
  }, []);

  // Backend-backed endpoint filtering when user switches the Global Endpoint Selector
  useEffect(() => {
    if (!currentUser) return;
    const epQuery = selectedEndpointId !== 'all' ? `?endpoint_id=${encodeURIComponent(selectedEndpointId)}` : '';
    safeFetchJson<{
      endpoints?: EndpointRecord[];
      events?: SecurityEventRecord[];
      detections?: DetectionRecord[];
      investigations?: Array<{ investigation?: AptInvestigationRecord; steps?: AptTimelineStep[] }>;
    }>(`/api/telemetry/state${epQuery}`)
      .then((data) => {
        if (selectedEndpointId === 'all' && Array.isArray(data.endpoints)) {
          setSrvEndpoints(data.endpoints);
        }
        if (Array.isArray(data.events)) setSrvEvents(data.events);
        if (Array.isArray(data.detections)) setSrvDetections(data.detections);
        if (Array.isArray(data.investigations)) {
          setSrvInvestigations(
            data.investigations.map((entry) => entry.investigation).filter(Boolean) as AptInvestigationRecord[],
          );
        }
      })
      .catch(() => undefined);
  }, [currentUser?.uid, selectedEndpointId]);

  // Real WebSocket connection to /ws/monitoring with heartbeat ping/pong and explicit status
  useEffect(() => {
    if (!currentUser) {
      setWsStatus('disconnected');
      return;
    }
    const token = getStoredToken();
    if (!token) {
      setWsStatus('connecting');
      return;
    }
    const wsBase = getWsBaseUrl();
    const wsUrl = `${wsBase}/ws/monitoring?token=${encodeURIComponent(token)}`;
    let socket: WebSocket | null = null;
    let reconnectTimer: number | undefined;
    let heartbeatTimer: number | undefined;
    let closed = false;
    let hasConnectedOnce = false;

    const connect = () => {
      if (closed) return;
      setWsStatus(hasConnectedOnce ? 'reconnecting' : 'connecting');
      socket = new WebSocket(wsUrl);
      socket.onopen = () => {
        hasConnectedOnce = true;
        setWsStatus('connected');
        setBannerError((prev) => (prev && prev.includes('Backend unavailable') ? null : prev));
        if (heartbeatTimer) window.clearInterval(heartbeatTimer);
        heartbeatTimer = window.setInterval(() => {
          if (socket && socket.readyState === WebSocket.OPEN) {
            socket.send(JSON.stringify({ type: 'ping' }));
          }
        }, 20000);
      };
      socket.onclose = (ev) => {
        if (heartbeatTimer) window.clearInterval(heartbeatTimer);
        if (ev.code === 1008) {
          clearApiTokens();
          if (firebaseAuth.currentUser) {
            setWsStatus('reconnecting');
            void refreshAuthSessionOnce().then((ok) => {
              if (ok && !closed) {
                setWsAuthNonce((n) => n + 1);
              } else if (!closed) {
                setWsStatus('disconnected');
              }
            });
            return;
          }
          setWsStatus('disconnected');
          window.localStorage.removeItem(OPERATOR_STORAGE_KEY);
          setAuthError('Session expired or invalid. Please sign in again.');
          setCurrentUser(null);
          return;
        }
        if (!closed) {
          setWsStatus('reconnecting');
          reconnectTimer = window.setTimeout(connect, 3000);
        } else {
          setWsStatus('disconnected');
        }
      };
      socket.onerror = () => {
        setWsStatus(hasConnectedOnce ? 'reconnecting' : 'disconnected');
      };
      socket.onmessage = (msg) => {
        if (streamPausedRef.current) return;
        try {
          const parsed = JSON.parse(msg.data) as { type: string; payload: unknown };
          if (parsed.type === 'pong') {
            return;
          }
          if (parsed.type === 'ws:connected') {
            const p = parsed.payload as { recentEvents?: SecurityEventRecord[] };
            if (Array.isArray(p?.recentEvents)) {
              const reversed = [...p.recentEvents].reverse();
              setSrvEvents((prev) => mergeById(prev, reversed, 200));
            }
          } else if (
            parsed.type === 'telemetry:event' ||
            parsed.type === 'telemetry:alert' ||
            parsed.type === 'telemetry_received' ||
            parsed.type === 'alert_created'
          ) {
            const ev = parsed.payload as SecurityEventRecord;
            if (parsed.type === 'alert_created' || ev.severity === 'critical' || ev.severity === 'high') {
              playLiveAlertAudio(ev.severity);
            }
            setSrvEvents((prev) => (prev.some((x) => x.id === ev.id) ? prev : [ev, ...prev].slice(0, 200)));
            markSessionTelemetry([ev], []);
            void persistBackendResultsRef.current({ events: [ev] });
          } else if (parsed.type === 'telemetry:alert_acknowledged') {
            const ack = parsed.payload as SecurityEventRecord;
            if (ack?.id) {
              setSrvEvents((prev) =>
                prev.map((x) =>
                  x.id === ack.id
                    ? {
                        ...x,
                        status: ack.status || 'investigating',
                        acknowledgedBy: ack.acknowledgedBy ?? x.acknowledgedBy,
                        acknowledgedAt: ack.acknowledgedAt ?? x.acknowledgedAt,
                        acknowledgementNote: ack.acknowledgementNote ?? x.acknowledgementNote,
                      }
                    : x,
                ),
              );
            }
          } else if (parsed.type === 'telemetry:detection' || parsed.type === 'detection_created') {
            const det = parsed.payload as DetectionRecord;
            setSrvDetections((prev) => (prev.some((x) => x.id === det.id) ? prev : [det, ...prev].slice(0, 200)));
            markSessionTelemetry([], [det]);
            void persistBackendResultsRef.current({ detections: [det] });
          } else if (
            parsed.type === 'telemetry:endpoint' ||
            parsed.type === 'endpoint_registered' ||
            parsed.type === 'endpoint_heartbeat'
          ) {
            const ep = parsed.payload as EndpointRecord;
            if (!removedEndpointIdsRef.current.has(ep.id)) {
              setSrvEndpoints((prev) => [ep, ...prev.filter((x) => x.id !== ep.id && x.hostname !== ep.hostname)]);
              if (currentUser.role !== 'Read-Only Viewer') {
                void upsertEndpoint({ ...ep, createdBy: currentUser.uid }).catch(() => undefined);
              }
            }
          } else if (parsed.type === 'endpoint_status_changed') {
            const tr = parsed.payload as { endpoint_id?: string; new_status?: EndpointRecord['status']; heartbeat_state?: EndpointRecord['heartbeatState'] };
            if (tr?.endpoint_id && tr?.new_status) {
              setSrvEndpoints((prev) =>
                prev.map((x) =>
                  x.id === tr.endpoint_id ? { ...x, status: tr.new_status!, heartbeatState: tr.heartbeat_state } : x,
                ),
              );
            }
          } else if (
            parsed.type === 'telemetry:apt' ||
            parsed.type === 'incident_created'
          ) {
            const apt = parsed.payload as { investigation?: AptInvestigationRecord; steps?: AptTimelineStep[] };
            if (apt?.investigation) {
              const inv = apt.investigation;
              setSrvInvestigations((prev) => (prev.some((x) => x.id === inv.id) ? prev : [inv, ...prev].slice(0, 80)));
              if (Array.isArray(apt.steps)) {
                void persistBackendResultsRef.current({
                  correlatedApt: { investigation: inv, steps: apt.steps },
                });
              }
            }
          } else if (parsed.type === 'ml:trained') {
            setMlMetrics(parsed.payload as MlModelMetrics);
          } else if (
            parsed.type === 'ENROLLMENT_APPROVED' ||
            parsed.type === 'ENROLLMENT_REQUESTED' ||
            parsed.type === 'ENROLLMENT_REJECTED' ||
            parsed.type === 'ENDPOINT_REVOKED' ||
            parsed.type === 'ENDPOINT_REMOVED' ||
            parsed.type === 'DEVICE_REGISTERED' ||
            parsed.type === 'SCAN_PROGRESS'
          ) {
            void refreshFleetData();
          }
        } catch {
          // Ignore malformed frame
        }
      };
    };

    connect();
    return () => {
      closed = true;
      if (reconnectTimer) window.clearTimeout(reconnectTimer);
      if (heartbeatTimer) window.clearInterval(heartbeatTimer);
      socket?.close();
      setWsStatus('disconnected');
    };
  }, [currentUser?.uid, currentUser?.role, wsAuthNonce]);

  const applyLocalAuthSession = (user: SocUser) => {
    window.localStorage.setItem(
      OPERATOR_STORAGE_KEY,
      JSON.stringify({
        uid: user.uid,
        displayName: user.displayName,
        email: user.email,
        phoneNumber: user.phoneNumber,
        role: user.role,
      }),
    );
    setCurrentUser(user);
  };

  const hasReachableBackend = () => {
    if (API_BASE_URL) return true;
    if (typeof window === 'undefined') return false;
    const h = window.location.hostname;
    return h === 'localhost' || h === '127.0.0.1';
  };

  const handleLogin = async (credentials: { email: string; password: string }) => {
    setAuthLoading(true);
    setAuthError(null);
    try {
      const fbUser = await signInWithFirebaseEmail(credentials.email, credentials.password);
      await finalizeFirebaseUser(fbUser);
    } catch (fbErr) {
      if (!hasReachableBackend()) {
        setAuthError(formatFirebaseAuthError(fbErr));
        return;
      }
      try {
        const res = await loginWithPassword(credentials.email, credentials.password);
        applyLocalAuthSession(res.user);
      } catch (apiErr) {
        const apiMsg = apiErr instanceof Error ? apiErr.message : '';
        setAuthError(
          apiMsg && apiMsg !== 'Invalid credentials.'
            ? apiMsg
            : formatFirebaseAuthError(fbErr),
        );
      }
    } finally {
      setAuthLoading(false);
    }
  };

  const handleRegister = async (payload: {
    username: string;
    email: string;
    full_name: string;
    password: string;
  }) => {
    setAuthLoading(true);
    setAuthError(null);
    try {
      const fbUser = await registerWithFirebaseEmail({
        email: payload.email,
        password: payload.password,
        fullName: payload.full_name,
      });
      await finalizeFirebaseUser(fbUser, payload.full_name);
    } catch (fbErr) {
      if (!hasReachableBackend()) {
        setAuthError(formatFirebaseAuthError(fbErr));
        return;
      }
      try {
        const res = await registerAccount(payload);
        applyLocalAuthSession(res.user);
      } catch (apiErr) {
        setAuthError(
          apiErr instanceof Error && apiErr.message
            ? apiErr.message
            : formatFirebaseAuthError(fbErr),
        );
      }
    } finally {
      setAuthLoading(false);
    }
  };

  const handleGoogleSignIn = async () => {
    setAuthLoading(true);
    setAuthError(null);
    try {
      const fbUser = await signInWithFirebaseGoogle();
      await finalizeFirebaseUser(fbUser);
    } catch (err) {
      setAuthError(formatFirebaseAuthError(err));
    } finally {
      setAuthLoading(false);
    }
  };

  const handleSignOut = () => {
    void signOutFirebase();
    void logoutSession();
    clearApiTokens();
    setAuthError(null);
    window.localStorage.removeItem(OPERATOR_STORAGE_KEY);
    setCurrentUser(null);
  };

  const persistBackendResults = useCallback(
    async (data: {
      events?: SecurityEventRecord[];
      event?: SecurityEventRecord;
      detections?: DetectionRecord[];
      correlatedApt?: { investigation: AptInvestigationRecord; steps: AptTimelineStep[] } | null;
    }) => {
      if (!currentUser || currentUser.role === 'Read-Only Viewer') return;
      const evList = data.events ?? (data.event ? [data.event] : []);
      for (const ev of evList) {
        const key = `ev:${ev.id}`;
        if (persistedIdsRef.current.has(key)) continue;
        persistedIdsRef.current.add(key);
        await persistSecurityEvent({ ...ev, createdBy: currentUser.uid }).catch(() => {
          persistedIdsRef.current.delete(key);
        });
      }
      for (const det of data.detections ?? []) {
        const key = `det:${det.id}`;
        if (persistedIdsRef.current.has(key)) continue;
        persistedIdsRef.current.add(key);
        await persistDetection({ ...det, createdBy: currentUser.uid }).catch(() => {
          persistedIdsRef.current.delete(key);
        });
      }
      if (data.correlatedApt) {
        const key = `apt:${data.correlatedApt.investigation.id}`;
        if (!persistedIdsRef.current.has(key)) {
          persistedIdsRef.current.add(key);
          await persistAptInvestigation(
            { ...data.correlatedApt.investigation, createdBy: currentUser.uid },
            data.correlatedApt.steps.map((s) => ({ ...s, createdBy: currentUser.uid })),
          ).catch(() => {
            persistedIdsRef.current.delete(key);
          });
        }
      }
    },
    [currentUser],
  );

  const persistBackendResultsRef = useRef(persistBackendResults);
  persistBackendResultsRef.current = persistBackendResults;

  const handleSeedBaseline = async () => {
    if (!currentUser) return;
    setBusyAction(true);
    setBannerError(null);
    try {
      await seedBaselineDemoEnvironment(currentUser);
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : 'Failed to seed baseline.');
    } finally {
      setBusyAction(false);
    }
  };

  const handleRunDemoScenario = async (scenarioId: string) => {
    if (!currentUser) return;
    setBusyAction(true);
    setBannerError(null);
    try {
      const data = await safeFetchJson<{
        scenario: string;
        events?: SecurityEventRecord[];
        detections?: DetectionRecord[];
        correlatedApt?: { investigation: AptInvestigationRecord; steps: AptTimelineStep[] } | null;
      }>('/api/demo/simulate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ scenarioId, actorUid: currentUser.uid }),
      });
      markSessionTelemetry(data.events, data.detections);
      await persistBackendResults(data);
      await recordAuditLog({
        actorUid: currentUser.uid,
        actorName: currentUser.displayName,
        actorRole: currentUser.role,
        action: 'DEMO_SCENARIO_RUN',
        targetType: 'demo',
        targetId: scenarioId,
        details: `Executed controlled demo scenario "${data.scenario}" (DEMO DATA).`,
      });
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : 'Simulation failed.');
    } finally {
      setBusyAction(false);
    }
  };

  const handleSendTestEvent = async () => {
    if (!currentUser) return;
    setBannerError(null);
    const data = await safeFetchJson<{
      event?: SecurityEventRecord;
      detections?: DetectionRecord[];
      correlatedApt?: { investigation: AptInvestigationRecord; steps: AptTimelineStep[] } | null;
    }>('/api/events/test', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ scenario: 'encoded_powershell' }),
    });
    if (data.event) {
      setSrvEvents((prev) => (prev.some((x) => x.id === data.event!.id) ? prev : [data.event!, ...prev].slice(0, 200)));
    }
    if (data.detections?.length) {
      setSrvDetections((prev) => mergeById(data.detections!, prev, 200));
    }
    markSessionTelemetry(data.event ? [data.event] : [], data.detections);
  };

  const handleIngestManualEvent = async (payload: {
    hostname: string;
    source: SecurityEventRecord['source'];
    category: SecurityEventRecord['category'];
    severity: SecurityEventRecord['severity'];
    action: string;
    summary: string;
    sourceIp?: string;
    destIp?: string;
    destPort?: number;
    protocol?: string;
    username?: string;
    processName?: string;
    commandLine?: string;
    bytesTransferred?: number;
  }) => {
    if (!currentUser) return;
    setBannerError(null);
    const data = await safeFetchJson<{
      event: SecurityEventRecord;
      detections?: DetectionRecord[];
      correlatedApt?: { investigation: AptInvestigationRecord; steps: AptTimelineStep[] } | null;
    }>('/api/ingest/events', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ...payload, createdBy: currentUser.uid, isDemo: false }),
    });
    markSessionTelemetry(data.event ? [data.event] : [], data.detections);
    await persistBackendResults(data);
    await recordAuditLog({
      actorUid: currentUser.uid,
      actorName: currentUser.displayName,
      actorRole: currentUser.role,
      action: 'TELEMETRY_INGESTED',
      targetType: 'event',
      targetId: data.event.id,
      details: `Ingested ${payload.source} event on ${payload.hostname}.`,
    });
  };

  const handleRetrainModel = async (dataset: string) => {
    if (!currentUser) return;
    setBannerError(null);
    const data = await safeFetchJson<MlModelMetrics>('/api/ml/train', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ dataset }),
    });
    setMlMetrics(data);
    await recordAuditLog({
      actorUid: currentUser.uid,
      actorName: currentUser.displayName,
      actorRole: currentUser.role,
      action: 'ML_MODEL_TRAINED',
      targetType: 'ml-engine',
      targetId: dataset,
      details: `Trained Isolation Forest & Random Forest on ${dataset} (RF Accuracy ${(data.randomForest.accuracy * 100).toFixed(2)}%).`,
    });
  };

  const handleCreateIncidentFromDetection = async (det: DetectionRecord) => {
    if (!currentUser) return;
    const incId = await createIncident({
      title: `${det.threatCategory} on ${det.hostname}`,
      description: `${det.explanation} Recommended action: ${det.recommendedAction}`,
      severity: det.severity,
      endpointId: det.endpointId,
      mitreTechniqueId: det.mitreTechniqueId,
      isDemo: det.isDemo,
      createdBy: currentUser.uid,
    });
    await recordAuditLog({
      actorUid: currentUser.uid,
      actorName: currentUser.displayName,
      actorRole: currentUser.role,
      action: 'INCIDENT_ESCALATED',
      targetType: 'incident',
      targetId: incId,
      details: `Escalated detection ${det.id} (${det.threatCategory}) to Incident Response.`,
    });
    setActiveSection('incident-response');
  };

  const handleEscalateAptIncident = async (inv: AptInvestigationRecord) => {
    if (!currentUser) return;
    const incId = await createIncident({
      title: inv.title,
      description: inv.evidenceSummary,
      severity: inv.classification === 'Confirmed Incident' ? 'critical' : 'high',
      sourceIp: inv.relatedIps?.[0],
      mitreTechniqueId: inv.mitreTechniques?.[0],
      isDemo: inv.isDemo,
      createdBy: currentUser.uid,
    });
    await recordAuditLog({
      actorUid: currentUser.uid,
      actorName: currentUser.displayName,
      actorRole: currentUser.role,
      action: 'APT_ESCALATED',
      targetType: 'incident',
      targetId: incId,
      details: `Escalated APT dossier ${inv.id} to Incident Response.`,
    });
    setActiveSection('incident-response');
  };

  const handleSaveDetectionRules = async (rules: DetectionRuleConfig[]) => {
    if (!currentUser) return;
    setBannerError(null);
    const data = await safeFetchJson<{ rules?: DetectionRuleConfig[] }>('/api/rules', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ rules }),
    });
    if (Array.isArray(data.rules)) setDetectionRules(data.rules);
    if (currentUser.role !== 'Read-Only Viewer') {
      await recordAuditLog({
        actorUid: currentUser.uid,
        actorName: currentUser.displayName,
        actorRole: currentUser.role,
        action: 'DETECTION_RULES_UPDATED',
        targetType: 'python-engine',
        targetId: 'detection_rules',
        details: `Updated ${rules.length} configurable Python security detection rule(s).`,
      });
    }
  };

  const handleAcknowledgeAlert = async (alertId: string, note?: string) => {
    if (!currentUser) return;
    setBannerError(null);
    const data = await safeFetchJson<{ alert?: SecurityEventRecord }>(`/api/alerts/${encodeURIComponent(alertId)}/acknowledge`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ note: note || 'Acknowledged by SOC operator' }),
    });
    if (data?.alert) {
      const updated = data.alert;
      setSrvEvents((prev) =>
        prev.map((x) =>
          x.id === updated.id || x.id === alertId
            ? {
                ...x,
                status: updated.status || 'investigating',
                acknowledgedBy: updated.acknowledgedBy || currentUser.displayName,
                acknowledgedAt: updated.acknowledgedAt || new Date().toISOString(),
                acknowledgementNote: updated.acknowledgementNote || note,
              }
            : x,
        ),
      );
    }
  };

  const handleScanRuntimeHost = async (): Promise<HostScanResult> => {
    if (!currentUser) throw new Error('Authentication required.');
    setBusyAction(true);
    setBannerError(null);
    try {
      const scan = await safeFetchJson<HostScanResult>('/api/host/scan-now', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ actorUid: currentUser.uid }),
      });
      setSrvEndpoints((prev) => [
        scan.endpoint,
        ...prev.filter((x) => x.id !== scan.endpoint.id && x.hostname !== scan.endpoint.hostname),
      ]);
      if (scan.events?.length) {
        setSrvEvents((prev) => mergeById(scan.events, prev, 200));
      }
      if (scan.detections?.length) {
        setSrvDetections((prev) => mergeById(scan.detections, prev, 200));
      }
      markSessionTelemetry(scan.events, scan.detections);
      if (currentUser.role !== 'Read-Only Viewer') {
        await upsertEndpoint({ ...scan.endpoint, createdBy: currentUser.uid });
        await persistBackendResults({
          events: scan.events,
          detections: scan.detections,
          correlatedApt: scan.correlatedApt,
        });
        await recordAuditLog({
          actorUid: currentUser.uid,
          actorName: currentUser.displayName,
          actorRole: currentUser.role,
          action: 'LIVE_HOST_SCANNED',
          targetType: 'endpoint',
          targetId: scan.endpoint.id,
          details: `Inspected ${scan.endpoint.hostname}: ${scan.snapshot.processCount} processes, ${scan.snapshot.socketCount} sockets, ${scan.detections.length} AI alert(s).`,
        });
      }
      return scan;
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : 'Host scan failed.');
      throw err;
    } finally {
      setBusyAction(false);
    }
  };

  const handleSyncWazuhAgents = async (params: {
    baseUrl?: string;
    username?: string;
    password?: string;
  }): Promise<WazuhSyncResult> => {
    if (!currentUser) throw new Error('Authentication required.');
    setBannerError(null);
    const data = await safeFetchJson<WazuhSyncResult>('/api/wazuh/sync', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(params),
    });
    if (data.connected) {
      // Refresh server telemetry state so synced Wazuh endpoints appear immediately
      const stateResp = await safeFetchJson<{ endpoints?: EndpointRecord[] }>('/api/telemetry/state').catch(() => null);
      if (stateResp && Array.isArray(stateResp.endpoints)) {
        setSrvEndpoints(stateResp.endpoints);
      }
      const wStatus = await safeFetchJson<WazuhConnectorState>('/api/wazuh/status').catch(() => null);
      if (wStatus && typeof wStatus.status === 'string') setWazuhStatus(wStatus);
      if (currentUser.role !== 'Read-Only Viewer') {
        await recordAuditLog({
          actorUid: currentUser.uid,
          actorName: currentUser.displayName,
          actorRole: currentUser.role,
          action: 'WAZUH_AGENTS_SYNCED',
          targetType: 'integration',
          targetId: 'wazuh',
          details: `Synced ${data.agents.length} agent(s) from Wazuh Manager API.`,
        });
      }
    }
    return data;
  };

  if (pairCodeRoute !== null) {
    return (
      <PairDeviceScreen
        initialCode={pairCodeRoute}
        onExitToDashboard={() => {
          if (typeof window !== 'undefined') {
            window.history.replaceState({}, '', '/');
          }
          setPairCodeRoute(null);
        }}
      />
    );
  }

  if (!authReady) {
    return (
      <div className="min-h-screen bg-[#040B06] text-[#8EB89C] flex items-center justify-center text-sm">
        Initializing <span className="font-bold text-[#FFFFFF] mx-1">APT</span>
        <span className="font-bold text-[#04BF55] mr-1">SENTINEL</span> Session...
      </div>
    );
  }

  if (!currentUser) {
    return (
      <LoginScreen
        onLogin={handleLogin}
        onRegister={handleRegister}
        onGoogleSignIn={handleGoogleSignIn}
        authLoading={authLoading}
        error={authError}
        onClearFeedback={() => setAuthError(null)}
      />
    );
  }

  const selectedEndpointObj = selectedEndpointId === 'all' ? null : endpoints.find((e) => e.id === selectedEndpointId) || null;
  const viewEndpoints = selectedEndpointObj ? [selectedEndpointObj] : endpoints;
  const matchesSelectedEp = (epId?: string, host?: string) => {
    if (selectedEndpointId === 'all') return true;
    if (epId && epId === selectedEndpointId) return true;
    if (selectedEndpointObj && host && host === selectedEndpointObj.hostname) return true;
    return false;
  };
  const viewEvents = selectedEndpointId === 'all' ? events : events.filter((e) => matchesSelectedEp(e.endpointId, e.hostname));
  const viewDetections = selectedEndpointId === 'all' ? detections : detections.filter((d) => matchesSelectedEp(d.endpointId, d.hostname));
  const viewIncidents = selectedEndpointId === 'all' ? incidents : incidents.filter((i) => matchesSelectedEp(i.endpointId));
  const viewInvestigations =
    selectedEndpointId === 'all'
      ? investigations
      : investigations.filter((inv) =>
          selectedEndpointObj ? inv.affectedEndpoints.includes(selectedEndpointObj.hostname) : false,
        );

  const openIncidentsCount = viewIncidents.filter((i) => !['Resolved', 'False Positive'].includes(i.status)).length;
  const criticalAlertsCount = viewDetections.filter((d) => d.severity === 'critical').length;

  return (
    <div
      className="relative h-screen overflow-hidden bg-[#040B06] text-[#EBF5EE] flex"
      style={{
        backgroundImage:
          'radial-gradient(circle at 18% 15%, rgba(4, 191, 85, 0.08), transparent 55%), radial-gradient(circle at 85% 85%, rgba(5, 150, 68, 0.05), transparent 50%)',
      }}
    >
      <CyberCircuitCanvas className="opacity-20" accentColor="#04BF55" secondaryColor="#059644" />

      <div className="relative z-20 flex h-full shrink-0">
        <Sidebar
          active={activeSection}
          onSelect={setActiveSection}
          user={currentUser}
          onSignOut={handleSignOut}
          openIncidentsCount={openIncidentsCount}
          criticalAlertsCount={criticalAlertsCount}
          mobileOpen={mobileMenuOpen}
          onCloseMobile={() => setMobileMenuOpen(false)}
        />
      </div>

      <div className="relative z-10 flex-1 min-w-0 h-full flex flex-col overflow-hidden">
        {/* Top Workspace Bar */}
        <header className="h-14 px-6 border-b border-[#04BF55]/20 bg-[#06110A]/95 backdrop-blur flex items-center justify-between gap-8 shrink-0">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              className="lg:hidden p-1.5 text-[#EBF5EE]/80 hover:text-[#04BF55]"
              aria-label="Open navigation"
            >
              <Menu className="w-5 h-5" />
            </button>
            <span className="text-sm font-semibold text-[#FFFFFF] truncate">
              <span className="bg-[#04A84B] border border-[#12DB69]/60 text-[#FFFFFF] px-1.5 py-0.5 rounded-l text-xs font-bold tracking-tight">APT</span>
              <span className="bg-[#0D2215] border border-l-0 border-[#04BF55]/40 text-[#12DB69] px-1.5 py-0.5 rounded-r text-xs font-bold tracking-tight mr-2">SENTINEL</span>
              <span className="text-[#8EB89C] font-normal mr-2">/</span>
              {SECTION_TITLES[activeSection]}
            </span>
          </div>

          <div className="flex items-center gap-4 text-xs text-[#8EB89C] shrink-0">
            <select
              aria-label="Global Endpoint Selector"
              value={selectedEndpointId}
              onChange={(e) => setSelectedEndpointId(e.target.value)}
              className="px-2.5 py-1.5 text-xs bg-[#0D2215] border border-[#04BF55]/35 rounded-md text-[#FFFFFF] font-mono focus:outline-none focus:border-[#04BF55] max-w-[260px]"
            >
              <option value="all">ALL ENDPOINTS ({endpoints.length})</option>
              {endpoints.map((ep) => {
                const stateLabel =
                  ep.heartbeatState ||
                  (ep.status === 'isolated'
                    ? 'ISOLATED'
                    : ep.status === 'offline'
                      ? 'OFFLINE'
                      : ep.status === 'stale'
                        ? 'STALE'
                        : 'ONLINE');
                return (
                  <option key={ep.id} value={ep.id}>
                    {ep.hostname} · {ep.ipAddress} · {stateLabel}
                  </option>
                );
              })}
            </select>
            <span className="hidden sm:inline font-mono">
              Stream:{' '}
              <span
                className={
                  wsStatus === 'connected'
                    ? 'text-[#12DB69] font-semibold'
                    : wsStatus === 'disconnected'
                      ? 'text-[#FF8A8A] font-semibold'
                      : 'text-[#FACC15] font-semibold'
                }
              >
                {wsStatus === 'connected'
                  ? 'Connected'
                  : wsStatus === 'reconnecting'
                    ? 'Reconnecting'
                    : wsStatus === 'connecting'
                      ? 'Connecting'
                      : 'Disconnected'}
              </span>
            </span>
            <div className="flex items-center gap-2">
              {currentUser.photoURL && (
                <img
                  src={currentUser.photoURL}
                  alt={currentUser.displayName}
                  referrerPolicy="no-referrer"
                  className="w-6 h-6 rounded-full object-cover border border-[#04BF55]/50"
                />
              )}
              <span className="hidden md:inline text-[#FFFFFF] font-semibold max-w-[140px] truncate">
                {currentUser.displayName}
              </span>
              <span className="px-2 py-0.5 rounded bg-[#04BF55]/15 border border-[#04BF55]/35 text-[#12DB69] font-semibold whitespace-nowrap">
                {currentUser.role}
              </span>
            </div>
          </div>
        </header>

        {/* Main Viewport */}
        <div className="relative flex-1 min-h-0 flex flex-col overflow-hidden">
          <div aria-hidden="true" className="pointer-events-none absolute inset-0 overflow-hidden z-0">
            <TerminalRain
              color="#04BF55"
              headColor="#FFFFFF"
              secondaryColor="#059644"
              speed={0.95}
              density={0.85}
              layers={3}
              opacity={0.08}
            />
          </div>

          <main className="relative z-10 flex-1 min-h-0 overflow-y-auto p-6 lg:p-8">
            <div className="max-w-[1440px] w-full mx-auto space-y-6">
          {bannerError && (
            <div className="cyber-tab-enter p-3.5 rounded-md bg-[#FF5252]/15 border border-[#FF5252]/45 flex items-center justify-between gap-4 text-xs text-[#FF8A8A] shadow-sm">
              <span>{bannerError}</span>
              <button type="button" onClick={() => setBannerError(null)} className="text-[#FFFFFF] font-semibold underline shrink-0">
                Dismiss
              </button>
            </div>
          )}

          <div key={activeSection} className="cyber-tab-enter space-y-6">

          {activeSection === 'overview' && (
            <OverviewView
              endpoints={viewEndpoints}
              events={viewEvents}
              detections={viewDetections}
              sessionEvents={viewEvents.filter((e) => sessionEventIds.has(e.id))}
              sessionDetections={viewDetections.filter((d) => sessionDetectionIds.has(d.id))}
              investigations={viewInvestigations}
              incidents={viewIncidents}
              integrations={integrations}
              wazuhStatus={wazuhStatus}
              systemMetrics={systemMetrics}
              systemHistory={systemHistory}
              userRole={currentUser.role}
              onSeedBaseline={handleSeedBaseline}
              onRunQuickDrill={() => handleRunDemoScenario('full-apt-chain')}
              onScanHostNow={() => handleScanRuntimeHost().then(() => undefined)}
              onNavigate={setActiveSection}
              busyAction={busyAction}
            />
          )}

          {activeSection === 'live-monitoring' && (
            <LiveMonitoringView
              events={viewEvents}
              endpoints={endpoints}
              integrations={integrations}
              wsConnected={wsConnected}
              wsStatus={wsStatus}
              streamPaused={streamPaused}
              onTogglePause={() => setStreamPaused((p) => !p)}
              alertSoundEnabled={alertSoundEnabled}
              sirenEnabled={sirenEnabled}
              onToggleAlertSound={() => setAlertSoundEnabled((v) => !v)}
              onToggleSiren={() => setSirenEnabled((v) => !v)}
              userRole={currentUser.role}
              onIngestManualEvent={handleIngestManualEvent}
              onSendTestEvent={handleSendTestEvent}
              onAcknowledgeAlert={handleAcknowledgeAlert}
            />
          )}

          {activeSection === 'public-ip-monitor' && <PublicIpMonitorView userRole={currentUser.role} />}

          {activeSection === 'authorized-device-monitor' && (
            <AuthorizedDeviceMonitorView userRole={currentUser.role} />
          )}

          {activeSection === 'network-gateway' && <NetworkGatewayView userRole={currentUser.role} />}

          {activeSection === 'threat-detection' && (
            <ThreatDetectionView
              detections={viewDetections}
              events={viewEvents}
              mlMetrics={mlMetrics}
              rules={detectionRules}
              userRole={currentUser.role}
              onRetrainModel={handleRetrainModel}
              onSaveRules={handleSaveDetectionRules}
              onCreateIncidentFromDetection={handleCreateIncidentFromDetection}
            />
          )}

          {activeSection === 'apt-investigation' && (
            <AptInvestigationView
              investigations={viewInvestigations}
              detections={viewDetections}
              events={viewEvents}
              userRole={currentUser.role}
              onEscalateAptIncident={handleEscalateAptIncident}
              onCreateIncidentFromDetection={handleCreateIncidentFromDetection}
            />
          )}

          {activeSection === 'mitre-attack' && <MitreAttackView detections={viewDetections} events={viewEvents} />}

          {activeSection === 'network-security' && (
            <NetworkSecurityView
              events={viewEvents}
              integrations={integrations}
              onGoToSettings={() => setActiveSection('settings')}
            />
          )}

          {activeSection === 'endpoints' && (
            <EndpointsView
              endpoints={endpoints}
              events={events}
              detections={detections}
              incidents={incidents}
              userRole={currentUser.role}
              refreshNonce={fleetRefreshNonce}
              onRefreshFleet={refreshFleetData}
              onScanRuntimeHost={handleScanRuntimeHost}
              onSyncWazuhAgents={handleSyncWazuhAgents}
              onChangeEndpointStatus={async (epId, status) => {
                try {
                  await safeFetchJson(`/api/devices/${encodeURIComponent(epId)}/status`, {
                    method: 'PATCH',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ status }),
                  });
                } catch (err) {
                  const isFirestoreOnly =
                    err instanceof ApiRequestError &&
                    err.status === 404 &&
                    fsEndpoints.some((ep) => ep.id === epId);
                  if (!isFirestoreOnly) {
                    throw err;
                  }
                }
                await updateEndpointStatus(epId, status).catch(() => undefined);
                const nextHbState: EndpointRecord['heartbeatState'] =
                  status === 'isolated' ? 'ISOLATED' : status === 'disabled' || status === 'offline' ? 'OFFLINE' : status === 'stale' ? 'STALE' : 'ONLINE';
                setSrvEndpoints((prev) =>
                  prev.map((ep) => (ep.id === epId ? { ...ep, status, heartbeatState: nextHbState } : ep)),
                );
                setFsEndpoints((prev) =>
                  prev.map((ep) => (ep.id === epId ? { ...ep, status, heartbeatState: nextHbState } : ep)),
                );
                await refreshFleetData();
              }}
              onRemoveEndpoint={async (epId) => {
                removedEndpointIdsRef.current.add(epId);
                try {
                  await safeFetchJson(`/api/devices/${encodeURIComponent(epId)}`, { method: 'DELETE' });
                } catch (err) {
                  if (!(err instanceof ApiRequestError && err.status === 404)) {
                    removedEndpointIdsRef.current.delete(epId);
                    throw err;
                  }
                }
                await deleteEndpoint(epId).catch(() => undefined);
                setSrvEndpoints((prev) => prev.filter((ep) => ep.id !== epId));
                setFsEndpoints((prev) => prev.filter((ep) => ep.id !== epId));
                if (selectedEndpointId === epId) {
                  setSelectedEndpointId('all');
                }
                await refreshFleetData();
              }}
            />
          )}

          {activeSection === 'malware-scanner' && <MalwareYaraView userRole={currentUser.role} />}

          {activeSection === 'host-defense' && <HostDefenseView userRole={currentUser.role} />}

          {activeSection === 'usb-guard' && (
            <UsbEndpointSecurityView endpoints={endpoints} events={events} userRole={currentUser.role} />
          )}

          {activeSection === 'android-scanner' && <AndroidScannerView userRole={currentUser.role} />}

          {activeSection === 'threat-intelligence' && (
            <ThreatIntelView
              iocs={iocs}
              integrations={integrations}
              userRole={currentUser.role}
              onLookupIoc={async (indicatorType, indicatorValue) => {
                return await safeFetchJson<ThreatIocRecord>('/api/threat-intelligence/lookup', {
                  method: 'POST',
                  headers: { 'Content-Type': 'application/json' },
                  body: JSON.stringify({ indicator_type: indicatorType, indicator: indicatorValue }),
                });
              }}
              onSaveIoc={async (ioc) => {
                const id = makeSafeId('ioc');
                await upsertThreatIoc({
                  ...ioc,
                  id,
                  createdBy: currentUser.uid,
                });
                await recordAuditLog({
                  actorUid: currentUser.uid,
                  actorName: currentUser.displayName,
                  actorRole: currentUser.role,
                  action: 'IOC_SAVED',
                  targetType: 'threat_ioc',
                  targetId: id,
                  details: `Saved ${ioc.indicatorType} indicator ${ioc.indicatorValue} (${ioc.reputation}).`,
                });
              }}
            />
          )}

          {activeSection === 'incident-response' && (
            <IncidentResponseView
              incidents={viewIncidents}
              events={viewEvents}
              analysts={analysts}
              currentUser={currentUser}
              onCreateIncident={async (params) => {
                const incId = await createIncident({
                  ...params,
                  isDemo: false,
                  createdBy: currentUser.uid,
                });
                await recordAuditLog({
                  actorUid: currentUser.uid,
                  actorName: currentUser.displayName,
                  actorRole: currentUser.role,
                  action: 'INCIDENT_CREATED',
                  targetType: 'incident',
                  targetId: incId,
                  details: `Created incident "${params.title}" (${params.severity}).`,
                });
              }}
              onUpdateIncident={async (incidentId, updates) => {
                await updateIncidentFields(incidentId, updates);
                await recordAuditLog({
                  actorUid: currentUser.uid,
                  actorName: currentUser.displayName,
                  actorRole: currentUser.role,
                  action: 'INCIDENT_UPDATED',
                  targetType: 'incident',
                  targetId: incidentId,
                  details: `Updated incident ${incidentId}: ${JSON.stringify(updates)}.`,
                });
              }}
              onAddNote={async (incidentId, noteType, content) => {
                await addIncidentNote(incidentId, {
                  authorUid: currentUser.uid,
                  authorName: currentUser.displayName,
                  noteType,
                  content,
                });
              }}
            />
          )}

          {activeSection === 'reports' && (
            <ReportsView
              currentUser={currentUser}
              endpoints={endpoints}
              events={events}
              detections={detections}
              investigations={investigations}
              incidents={incidents}
              onRecordAudit={async (action, details) => {
                await recordAuditLog({
                  actorUid: currentUser.uid,
                  actorName: currentUser.displayName,
                  actorRole: currentUser.role,
                  action,
                  targetType: 'report',
                  targetId: 'pdf-export',
                  details,
                });
              }}
            />
          )}

          {activeSection === 'settings' && (
            <SettingsView
              currentUser={currentUser}
              integrations={integrations}
              analysts={analysts}
              auditLogs={auditLogs}
              demoScenarios={demoScenarios}
              onTestIntegration={async (provider, endpointUrl, credentials) => {
                const result = await safeFetchJson<IntegrationStatus>('/api/integrations/test', {
                  method: 'POST',
                  headers: { 'Content-Type': 'application/json' },
                  body: JSON.stringify({ provider, endpointUrl, ...credentials }),
                });
                setIntegrations((prev) => prev.map((item) => (item.provider === provider ? result : item)));
                if (provider === 'wazuh') {
                  const wStatus = await safeFetchJson<WazuhConnectorState>('/api/wazuh/status').catch(() => null);
                  if (wStatus && typeof wStatus.status === 'string') setWazuhStatus(wStatus);
                }
                await recordAuditLog({
                  actorUid: currentUser.uid,
                  actorName: currentUser.displayName,
                  actorRole: currentUser.role,
                  action: 'INTEGRATION_TESTED',
                  targetType: 'integration',
                  targetId: provider,
                  details: `Tested ${provider} connectivity -> ${result.status}: ${result.message}`,
                });
                return result;
              }}
              onPullLocalCollectors={async () => {
                const data = await safeFetchJson<{ sourcesRead: string[]; ingested: number; detectionCount: number; errors: string[] }>('/api/collectors/ingest-local', { method: 'POST' });
                const stateResp = await safeFetchJson<{ events?: SecurityEventRecord[]; detections?: DetectionRecord[] }>('/api/telemetry/state').catch(() => null);
                if (stateResp) {
                  if (Array.isArray(stateResp.events)) setSrvEvents(stateResp.events);
                  if (Array.isArray(stateResp.detections)) setSrvDetections(stateResp.detections);
                  if (currentUser.role !== 'Read-Only Viewer') {
                    await persistBackendResultsRef.current({
                      events: Array.isArray(stateResp.events) ? stateResp.events : [],
                      detections: Array.isArray(stateResp.detections) ? stateResp.detections : [],
                    });
                  }
                }
                const intResp = await safeFetchJson<{ integrations?: IntegrationStatus[] }>('/api/integrations/status').catch(() => null);
                if (intResp && Array.isArray(intResp.integrations)) setIntegrations(intResp.integrations);
                return data;
              }}
              onRunDemoScenario={handleRunDemoScenario}
              onUpdateRole={async (targetUid, newRole: UserRole) => {
                const numericId = targetUid.replace(/^usr_/, '');
                await api.patch(`/api/auth/users/${encodeURIComponent(numericId)}/role`, { role: newRole });
                setAnalysts((prev) =>
                  prev.map((a) => (a.uid === targetUid ? { ...a, role: newRole } : a)),
                );
              }}
              onSeedBaseline={handleSeedBaseline}
            />
          )}
          </div>
          </div>
          </main>
        </div>
      </div>
    </div>
  );
}

export default function App() {
  return (
    <ErrorBoundary>
      <SocWorkspace />
    </ErrorBoundary>
  );
}
