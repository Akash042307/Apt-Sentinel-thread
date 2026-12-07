import fs from 'node:fs';
import path from 'node:path';
import type {
  AnalystDirectoryEntry,
  AptInvestigationRecord,
  AptTimelineStep,
  AuditLogRecord,
  DetectionRecord,
  EndpointRecord,
  IncidentNoteRecord,
  IncidentRecord,
  SecurityEventRecord,
  Severity,
  SocUser,
  ThreatIocRecord,
  UserRole,
} from '../src/types/soc.ts';

const DATA_DIR = path.resolve(process.cwd(), 'data');
const SOC_STORE_FILE = path.join(DATA_DIR, 'soc-collections.json');
const ORG_ID = 'apt-sentinel' as const;

interface SocCollectionsState {
  users: Record<string, SocUser>;
  analyst_directory: AnalystDirectoryEntry[];
  endpoints: EndpointRecord[];
  security_events: SecurityEventRecord[];
  detections: DetectionRecord[];
  apt_investigations: AptInvestigationRecord[];
  apt_timelines: Record<string, AptTimelineStep[]>;
  incidents: IncidentRecord[];
  incident_notes: Record<string, IncidentNoteRecord[]>;
  threat_iocs: ThreatIocRecord[];
  audit_logs: AuditLogRecord[];
}

function emptyState(): SocCollectionsState {
  return {
    users: {},
    analyst_directory: [],
    endpoints: [],
    security_events: [],
    detections: [],
    apt_investigations: [],
    apt_timelines: {},
    incidents: [],
    incident_notes: {},
    threat_iocs: [],
    audit_logs: [],
  };
}

function ensureDataDir(): void {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
}

function loadState(): SocCollectionsState {
  ensureDataDir();
  if (!fs.existsSync(SOC_STORE_FILE)) {
    return emptyState();
  }
  try {
    const parsed = JSON.parse(fs.readFileSync(SOC_STORE_FILE, 'utf-8')) as Partial<SocCollectionsState>;
    return {
      ...emptyState(),
      ...parsed,
      users: parsed.users && typeof parsed.users === 'object' ? parsed.users : {},
      apt_timelines: parsed.apt_timelines && typeof parsed.apt_timelines === 'object' ? parsed.apt_timelines : {},
      incident_notes: parsed.incident_notes && typeof parsed.incident_notes === 'object' ? parsed.incident_notes : {},
    };
  } catch {
    return emptyState();
  }
}

function saveState(state: SocCollectionsState): void {
  ensureDataDir();
  fs.writeFileSync(SOC_STORE_FILE, JSON.stringify(state, null, 2), 'utf-8');
}

export function makeSafeId(prefix: string): string {
  const rand = Math.random().toString(36).slice(2, 8);
  return `${prefix}_${Date.now()}_${rand}`.replace(/[^a-zA-Z0-9_-]/g, '_');
}

export function getSocCollection(collectionName: string, maxRows = 150): unknown[] {
  const state = loadState();
  const cap = Math.min(300, Math.max(1, maxRows));
  switch (collectionName) {
    case 'endpoints':
      return state.endpoints.slice(0, cap);
    case 'security_events':
      return state.security_events.slice(0, cap);
    case 'detections':
      return state.detections.slice(0, cap);
    case 'apt_investigations':
      return state.apt_investigations.slice(0, cap);
    case 'incidents':
      return state.incidents.slice(0, cap);
    case 'threat_iocs':
      return state.threat_iocs.slice(0, cap);
    case 'analyst_directory':
      return state.analyst_directory.slice(0, cap);
    case 'audit_logs':
      return state.audit_logs.slice(0, cap);
    default:
      return [];
  }
}

export function ensureLocalOperatorProfile(input: {
  uid?: string;
  email: string;
  displayName: string;
  role?: UserRole;
  department?: string;
}): SocUser {
  const state = loadState();
  const cleanEmail = (input.email || 'analyst@aptsentinel.local').trim().slice(0, 120);
  const cleanName = (input.displayName || cleanEmail.split('@')[0] || 'SOC Operator').trim().slice(0, 100);
  const uid =
    (input.uid && input.uid.replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 80)) ||
    `op_${cleanEmail.toLowerCase().replace(/[^a-z0-9]/g, '_').slice(0, 48)}`;

  const existing = state.users[uid];
  const allowedRoles: UserRole[] = [
    'Super Administrator',
    'Security Administrator',
    'Security Analyst',
    'Read-Only Viewer',
  ];
  const requestedRole = input.role && allowedRoles.includes(input.role) ? input.role : undefined;

  const profile: SocUser = existing
    ? {
        ...existing,
        email: cleanEmail || existing.email,
        displayName: cleanName || existing.displayName,
        role: requestedRole || existing.role,
        department: input.department?.slice(0, 80) || existing.department || 'SOC Operations',
        authProvider: 'local',
        updatedAt: new Date().toISOString(),
      }
    : {
        uid,
        email: cleanEmail,
        displayName: cleanName,
        role: requestedRole || 'Super Administrator',
        department: input.department?.slice(0, 80) || 'SOC Command',
        authProvider: 'local',
        createdAt: new Date().toISOString(),
        updatedAt: new Date().toISOString(),
      };

  state.users[uid] = profile;

  const dirIdx = state.analyst_directory.findIndex((a) => a.uid === uid);
  const dirEntry: AnalystDirectoryEntry = {
    uid,
    displayName: profile.displayName,
    role: profile.role,
    department: profile.department,
    orgId: ORG_ID,
  };
  if (dirIdx >= 0) {
    state.analyst_directory[dirIdx] = dirEntry;
  } else {
    state.analyst_directory.unshift(dirEntry);
  }

  if (!existing) {
    state.audit_logs.unshift({
      id: makeSafeId('audit'),
      actorUid: uid,
      actorName: profile.displayName,
      actorRole: profile.role,
      action: 'OPERATOR_SESSION_STARTED',
      targetType: 'user',
      targetId: uid,
      details: `Provisioned local SOC operator profile with role ${profile.role}.`,
      orgId: ORG_ID,
      createdAtIso: new Date().toISOString(),
    });
    state.audit_logs = state.audit_logs.slice(0, 150);
  }

  saveState(state);
  return profile;
}

export function updateLocalOperatorRole(targetUid: string, newRole: UserRole): void {
  const allowedRoles: UserRole[] = [
    'Super Administrator',
    'Security Administrator',
    'Security Analyst',
    'Read-Only Viewer',
  ];
  if (!allowedRoles.includes(newRole)) return;
  const state = loadState();
  if (state.users[targetUid]) {
    state.users[targetUid].role = newRole;
    state.users[targetUid].updatedAt = new Date().toISOString();
  }
  const idx = state.analyst_directory.findIndex((a) => a.uid === targetUid);
  if (idx >= 0) {
    state.analyst_directory[idx].role = newRole;
  }
  saveState(state);
}

export function recordAuditLogRecord(params: {
  actorUid: string;
  actorName: string;
  actorRole: string;
  action: string;
  targetType: string;
  targetId: string;
  details: string;
}): AuditLogRecord {
  const state = loadState();
  const entry: AuditLogRecord = {
    id: makeSafeId('audit'),
    actorUid: String(params.actorUid || 'operator').slice(0, 80),
    actorName: String(params.actorName || 'SOC Operator').slice(0, 100),
    actorRole: String(params.actorRole || 'Security Analyst').slice(0, 64),
    action: String(params.action || 'SOC_ACTION').slice(0, 120),
    targetType: String(params.targetType || 'system').slice(0, 64),
    targetId: String(params.targetId || 'unknown').slice(0, 128),
    details: String(params.details || '').slice(0, 600),
    orgId: ORG_ID,
    createdAtIso: new Date().toISOString(),
  };
  state.audit_logs.unshift(entry);
  state.audit_logs = state.audit_logs.slice(0, 150);
  saveState(state);
  return entry;
}

export function upsertEndpointRecord(
  endpoint: Omit<EndpointRecord, 'orgId' | 'createdAt'>,
  preserveIfIsolated = true,
): EndpointRecord {
  const state = loadState();
  const safeId = (endpoint.id || 'ep_host').replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 128) || 'ep_host';
  const safeIp = endpoint.ipAddress && endpoint.ipAddress.length >= 7 ? endpoint.ipAddress.slice(0, 45) : '127.0.0.1';
  const idx = state.endpoints.findIndex((e) => e.id === safeId);
  const existing = idx >= 0 ? state.endpoints[idx] : null;

  if (existing && preserveIfIsolated && existing.status === 'isolated') {
    return existing;
  }

  const record: EndpointRecord = {
    id: safeId,
    hostname: (endpoint.hostname || existing?.hostname || 'unknown-host').slice(0, 128),
    ipAddress: safeIp,
    os: ['Linux', 'Windows', 'macOS'].includes(endpoint.os) ? endpoint.os : existing?.os || 'Linux',
    osVersion: endpoint.osVersion?.slice(0, 100) || existing?.osVersion,
    agentVersion: endpoint.agentVersion?.slice(0, 40) || existing?.agentVersion,
    wazuhAgentId: endpoint.wazuhAgentId?.slice(0, 32) || existing?.wazuhAgentId,
    status: ['active', 'offline', 'isolated', 'warning'].includes(endpoint.status)
      ? endpoint.status
      : existing?.status || 'active',
    healthScore: Math.min(100, Math.max(0, Number(endpoint.healthScore) || existing?.healthScore || 95)),
    cpuUsage:
      typeof endpoint.cpuUsage === 'number' && Number.isFinite(endpoint.cpuUsage)
        ? Math.min(100, Math.max(0, endpoint.cpuUsage))
        : existing?.cpuUsage,
    memUsage:
      typeof endpoint.memUsage === 'number' && Number.isFinite(endpoint.memUsage)
        ? Math.min(100, Math.max(0, endpoint.memUsage))
        : existing?.memUsage,
    lastHeartbeat: (endpoint.lastHeartbeat || new Date().toISOString()).slice(0, 64),
    tags: Array.isArray(endpoint.tags) && endpoint.tags.length > 0
      ? endpoint.tags.slice(0, 10).map((t) => String(t).slice(0, 40))
      : existing?.tags,
    orgId: ORG_ID,
    createdBy: endpoint.createdBy || existing?.createdBy || 'operator',
    createdAt: existing?.createdAt || new Date().toISOString(),
  };

  if (idx >= 0) {
    state.endpoints[idx] = record;
  } else {
    state.endpoints.unshift(record);
    state.endpoints = state.endpoints.slice(0, 150);
  }
  saveState(state);
  return record;
}

export function updateEndpointStatusRecord(endpointId: string, status: EndpointRecord['status']): void {
  const state = loadState();
  const idx = state.endpoints.findIndex((e) => e.id === endpointId);
  if (idx >= 0) {
    state.endpoints[idx] = {
      ...state.endpoints[idx],
      status,
      healthScore: status === 'isolated' ? 35 : status === 'offline' ? 0 : 94,
      lastHeartbeat: new Date().toISOString(),
    };
    saveState(state);
  }
}

export function deleteEndpointRecord(endpointId: string): void {
  const state = loadState();
  state.endpoints = state.endpoints.filter((e) => e.id !== endpointId);
  saveState(state);
}

export function persistSecurityEventRecord(event: SecurityEventRecord): void {
  const state = loadState();
  const safeId = event.id.replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 128);
  if (state.security_events.some((e) => e.id === safeId)) return;

  const allowedSources = ['Python-Engine', 'Endpoint', 'Wazuh', 'Suricata', 'Zeek', 'Auth', 'Demo'];
  const allowedCategories = ['authentication', 'process', 'network', 'dns', 'file_integrity'];
  const allowedSeverities = ['critical', 'high', 'medium', 'low', 'info'];

  const sanitized: SecurityEventRecord = {
    ...event,
    id: safeId,
    endpointId: (event.endpointId || 'ep_unknown').replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 128),
    hostname: (event.hostname || 'unknown-host').slice(0, 128),
    source: (allowedSources.includes(event.source) ? event.source : 'Python-Engine') as SecurityEventRecord['source'],
    category: (allowedCategories.includes(event.category) ? event.category : 'process') as SecurityEventRecord['category'],
    severity: (allowedSeverities.includes(event.severity) ? event.severity : 'info') as SecurityEventRecord['severity'],
    action: (event.action || 'TELEMETRY_EVENT').slice(0, 120),
    summary: (event.summary || 'Security telemetry event').slice(0, 500),
    isDemo: Boolean(event.isDemo),
    timestampIso: event.timestampIso || new Date().toISOString(),
    orgId: ORG_ID,
    createdBy: event.createdBy || 'operator',
    createdAt: new Date().toISOString(),
  };

  state.security_events.unshift(sanitized);
  state.security_events = state.security_events.slice(0, 250);
  saveState(state);
}

export function persistDetectionRecord(det: DetectionRecord): void {
  const state = loadState();
  const safeId = det.id.replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 128);
  if (state.detections.some((d) => d.id === safeId)) return;

  const allowedEngines = ['ML_ISOLATION_FOREST', 'ML_RANDOM_FOREST', 'RULE_BASED', 'CORRELATION'];
  const allowedSeverities = ['critical', 'high', 'medium', 'low'];

  const sanitized: DetectionRecord = {
    ...det,
    id: safeId,
    eventId: (det.eventId || 'unknown').replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 128),
    endpointId: (det.endpointId || 'ep_unknown').replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 128),
    hostname: (det.hostname || 'unknown-host').slice(0, 128),
    engineType: (allowedEngines.includes(det.engineType) ? det.engineType : 'RULE_BASED') as DetectionRecord['engineType'],
    threatCategory: (det.threatCategory || 'Security Anomaly').slice(0, 120),
    riskScore: Math.min(100, Math.max(0, Number(det.riskScore) || 0)),
    severity: (allowedSeverities.includes(det.severity) ? det.severity : 'medium') as Severity,
    confidence: Math.min(1, Math.max(0, Number(det.confidence) || 0)),
    explanation: (det.explanation || 'Anomaly detected').slice(0, 800),
    recommendedAction: (det.recommendedAction || 'Review host telemetry').slice(0, 500),
    isDemo: Boolean(det.isDemo),
    detectedAtIso: det.detectedAtIso || new Date().toISOString(),
    orgId: ORG_ID,
    createdBy: det.createdBy || 'operator',
    createdAt: new Date().toISOString(),
  };

  state.detections.unshift(sanitized);
  state.detections = state.detections.slice(0, 250);
  saveState(state);
}

export function persistAptInvestigationRecord(
  investigation: AptInvestigationRecord,
  steps: AptTimelineStep[],
): void {
  const state = loadState();
  const safeId = investigation.id.replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 128);
  if (state.apt_investigations.some((i) => i.id === safeId)) return;

  const sanitized: AptInvestigationRecord = {
    ...investigation,
    id: safeId,
    title: investigation.title.slice(0, 200),
    confidence: Math.min(100, Math.max(0, Number(investigation.confidence) || 0)),
    stages: investigation.stages.slice(0, 11).map((s) => String(s).slice(0, 80)),
    affectedEndpoints: investigation.affectedEndpoints.slice(0, 20).map((s) => String(s).slice(0, 128)),
    suspiciousAccounts: (investigation.suspiciousAccounts || []).slice(0, 20).map((s) => String(s).slice(0, 128)),
    relatedIps: (investigation.relatedIps || []).slice(0, 20).map((s) => String(s).slice(0, 45)),
    mitreTechniques: (investigation.mitreTechniques || []).slice(0, 20).map((s) => String(s).slice(0, 32)),
    evidenceSummary: investigation.evidenceSummary.slice(0, 1000),
    firstSuspiciousAt: (investigation.firstSuspiciousAt || new Date().toISOString()).slice(0, 64),
    isDemo: Boolean(investigation.isDemo),
    orgId: ORG_ID,
    createdBy: investigation.createdBy || 'operator',
    createdAt: new Date().toISOString(),
  };

  state.apt_investigations.unshift(sanitized);
  state.apt_investigations = state.apt_investigations.slice(0, 80);
  state.apt_timelines[safeId] = steps.map((step) => ({
    ...step,
    id: step.id.replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 128),
    stage: step.stage.slice(0, 80),
    summary: step.summary.slice(0, 500),
    eventTime: (step.eventTime || new Date().toISOString()).slice(0, 64),
  }));
  saveState(state);
}

export function getAptTimeline(investigationId: string): AptTimelineStep[] {
  const state = loadState();
  const steps = state.apt_timelines[investigationId] ?? [];
  return [...steps].sort((a, b) => a.eventTime.localeCompare(b.eventTime));
}

export function createIncidentRecord(params: {
  title: string;
  description: string;
  severity: Severity;
  endpointId?: string;
  sourceIp?: string;
  mitreTechniqueId?: string;
  isDemo: boolean;
  createdBy: string;
}): IncidentRecord {
  const state = loadState();
  const id = makeSafeId('inc');
  const now = new Date().toISOString();
  const record: IncidentRecord = {
    id,
    title: params.title.slice(0, 200),
    description: params.description.slice(0, 1500),
    severity: params.severity,
    status: 'New',
    endpointId: params.endpointId,
    sourceIp: params.sourceIp,
    mitreTechniqueId: params.mitreTechniqueId,
    approvalRequired: false,
    isDemo: Boolean(params.isDemo),
    orgId: ORG_ID,
    createdBy: params.createdBy || 'operator',
    createdAtIso: now,
    createdAt: now,
    updatedAt: now,
  };
  state.incidents.unshift(record);
  state.incidents = state.incidents.slice(0, 120);
  saveState(state);
  return record;
}

export function updateIncidentRecord(
  incidentId: string,
  updates: Partial<
    Pick<
      IncidentRecord,
      'status' | 'severity' | 'assignedToUid' | 'assignedToName' | 'containmentAction' | 'approvalRequired' | 'approvedBy'
    >
  >,
): IncidentRecord | null {
  const state = loadState();
  const idx = state.incidents.findIndex((i) => i.id === incidentId);
  if (idx < 0) return null;
  state.incidents[idx] = {
    ...state.incidents[idx],
    ...updates,
    updatedAt: new Date().toISOString(),
  };
  saveState(state);
  return state.incidents[idx];
}

export function addIncidentNoteRecord(
  incidentId: string,
  note: Omit<IncidentNoteRecord, 'id' | 'createdAtIso'>,
): IncidentNoteRecord {
  const state = loadState();
  const entry: IncidentNoteRecord = {
    id: makeSafeId('note'),
    authorUid: note.authorUid,
    authorName: note.authorName.slice(0, 100),
    noteType: note.noteType,
    content: note.content.slice(0, 2000),
    createdAtIso: new Date().toISOString(),
  };
  const existing = state.incident_notes[incidentId] ?? [];
  existing.push(entry);
  state.incident_notes[incidentId] = existing;
  saveState(state);
  return entry;
}

export function getIncidentNotes(incidentId: string): IncidentNoteRecord[] {
  const state = loadState();
  return state.incident_notes[incidentId] ?? [];
}

export function upsertThreatIocRecord(ioc: Omit<ThreatIocRecord, 'orgId'>): ThreatIocRecord {
  const state = loadState();
  const safeId = ioc.id.replace(/[^a-zA-Z0-9_-]/g, '_');
  const record: ThreatIocRecord = {
    ...ioc,
    id: safeId,
    tags: (ioc.tags || []).slice(0, 10),
    orgId: ORG_ID,
  };
  const idx = state.threat_iocs.findIndex((x) => x.id === safeId);
  if (idx >= 0) {
    state.threat_iocs[idx] = record;
  } else {
    state.threat_iocs.unshift(record);
    state.threat_iocs = state.threat_iocs.slice(0, 150);
  }
  saveState(state);
  return record;
}

export function seedBaselineDemoData(actor: SocUser): void {
  const demoEndpoints: Array<Omit<EndpointRecord, 'orgId' | 'createdAt'>> = [
    {
      id: 'ep_dc_01',
      hostname: 'dc-auth-01',
      ipAddress: '10.14.1.5',
      os: 'Windows',
      osVersion: 'Windows Server 2022 Datacenter',
      agentVersion: 'Demo Sensor Profile',
      wazuhAgentId: '001',
      status: 'active',
      healthScore: 96,
      cpuUsage: 31,
      memUsage: 58,
      lastHeartbeat: new Date().toISOString(),
      tags: ['domain-controller', 'tier-0', 'demo-seed'],
      createdBy: actor.uid,
    },
    {
      id: 'ep_bastion_01',
      hostname: 'bastion-gw-01',
      ipAddress: '10.14.2.10',
      os: 'Linux',
      osVersion: 'Ubuntu 24.04.1 LTS',
      agentVersion: 'Demo Sensor Profile',
      wazuhAgentId: '002',
      status: 'warning',
      healthScore: 78,
      cpuUsage: 64,
      memUsage: 49,
      lastHeartbeat: new Date().toISOString(),
      tags: ['edge', 'ssh-gateway', 'demo-seed'],
      createdBy: actor.uid,
    },
    {
      id: 'ep_ws_fin_04',
      hostname: 'ws-fin-04',
      ipAddress: '10.14.4.44',
      os: 'Windows',
      osVersion: 'Windows 11 Enterprise 23H2',
      agentVersion: 'Demo Sensor Profile',
      wazuhAgentId: '003',
      status: 'active',
      healthScore: 84,
      cpuUsage: 47,
      memUsage: 71,
      lastHeartbeat: new Date().toISOString(),
      tags: ['workstation', 'finance', 'demo-seed'],
      createdBy: actor.uid,
    },
    {
      id: 'ep_vault_02',
      hostname: 'app-vault-02',
      ipAddress: '10.14.2.25',
      os: 'Linux',
      osVersion: 'Ubuntu 22.04.4 LTS',
      agentVersion: 'Demo Sensor Profile',
      wazuhAgentId: '004',
      status: 'active',
      healthScore: 94,
      cpuUsage: 22,
      memUsage: 44,
      lastHeartbeat: new Date().toISOString(),
      tags: ['secrets-vault', 'production', 'demo-seed'],
      createdBy: actor.uid,
    },
    {
      id: 'ep_sensor_01',
      hostname: 'ids-sensor-lon-01',
      ipAddress: '10.14.0.15',
      os: 'Linux',
      osVersion: 'Debian 12 Bookworm',
      agentVersion: 'Demo Sensor Profile',
      wazuhAgentId: '005',
      status: 'offline',
      healthScore: 0,
      cpuUsage: 0,
      memUsage: 0,
      lastHeartbeat: new Date(Date.now() - 3600_000 * 6).toISOString(),
      tags: ['suricata', 'zeek', 'demo-seed'],
      createdBy: actor.uid,
    },
  ];

  for (const ep of demoEndpoints) {
    upsertEndpointRecord(ep, false);
  }

  upsertThreatIocRecord({
    id: 'ioc_185_220_101_47',
    indicatorType: 'ip',
    indicatorValue: '185.220.101.47',
    reputation: 'malicious',
    confidence: 92,
    threatContext: 'DEMO DATA: Known Tor exit node associated with SSH credential brute-force campaigns.',
    source: 'Local SOC Feed',
    firstSeen: '2026-08-14T02:10:00Z',
    lastSeen: new Date().toISOString(),
    tags: ['brute-force', 'demo-seed'],
    createdBy: actor.uid,
  });

  upsertThreatIocRecord({
    id: 'ioc_cdn_telemetry_sync',
    indicatorType: 'domain',
    indicatorValue: 'cdn-telemetry-sync.example',
    reputation: 'suspicious',
    confidence: 78,
    threatContext: 'DEMO DATA: Simulated C2 beaconing domain used in DNS anomaly exercises.',
    source: 'Local SOC Feed',
    firstSeen: '2026-11-01T12:00:00Z',
    lastSeen: new Date().toISOString(),
    tags: ['c2-beacon', 'demo-seed'],
    createdBy: actor.uid,
  });

  recordAuditLogRecord({
    actorUid: actor.uid,
    actorName: actor.displayName,
    actorRole: actor.role,
    action: 'DEMO_BASELINE_SEEDED',
    targetType: 'environment',
    targetId: 'demo-lab',
    details: 'Initialized 5 demonstration endpoints and baseline threat intelligence IOCs (DEMO DATA).',
  });
}
