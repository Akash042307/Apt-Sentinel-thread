export type UserRole =
  | 'Super Administrator'
  | 'Company Owner'
  | 'Security Administrator'
  | 'IT Operator'
  | 'Security Analyst'
  | 'Read-Only Viewer'
  | 'Device User'
  | 'CEO'
  | 'IT Manager'
  | 'Analyst'
  | 'Viewer';

export type NavSection =
  | 'overview'
  | 'live-monitoring'
  | 'public-ip-monitor'
  | 'authorized-device-monitor'
  | 'network-gateway'
  | 'threat-detection'
  | 'apt-investigation'
  | 'mitre-attack'
  | 'network-security'
  | 'endpoints'
  | 'malware-scanner'
  | 'host-defense'
  | 'usb-guard'
  | 'android-scanner'
  | 'threat-intelligence'
  | 'incident-response'
  | 'reports'
  | 'settings';

export type Severity = 'critical' | 'high' | 'medium' | 'low';
export type EventSeverity = Severity | 'info';
export type EventSource = 'Python-Engine' | 'Endpoint' | 'Wazuh' | 'Suricata' | 'Zeek' | 'Auth' | 'Demo';
export type EventCategory = 'authentication' | 'process' | 'network' | 'dns' | 'file_integrity' | 'usb' | 'system_health';
export type EngineType = 'ML_ISOLATION_FOREST' | 'ML_RANDOM_FOREST' | 'RULE_BASED' | 'CORRELATION';
export type IncidentStatus = 'New' | 'Investigating' | 'Contained' | 'Resolved' | 'False Positive';

export interface SocUser {
  uid: string;
  email: string;
  phoneNumber?: string;
  displayName: string;
  photoURL?: string;
  emailVerified?: boolean;
  authProvider?: string;
  role: UserRole;
  department?: string;
  createdAt?: unknown;
  updatedAt?: unknown;
}

export interface AnalystDirectoryEntry {
  uid: string;
  displayName: string;
  role: UserRole;
  department?: string;
  orgId: 'apt-sentinel';
}

export interface EndpointRecord {
  id: string;
  endpointId?: string;
  deviceName?: string;
  hostname: string;
  ipAddress: string;
  lanIp?: string | null;
  vpnIp?: string | null;
  connectionMode?: 'LAN' | 'VPN' | 'LOCAL' | string;
  approvalStatus?: string;
  isAuthorized?: boolean;
  lastSeenAt?: string | null;
  ipAddresses?: string[];
  macAddress?: string | null;
  hostUsername?: string | null;
  os: 'Linux' | 'Windows' | 'macOS';
  osVersion?: string;
  architecture?: string;
  agentVersion?: string;
  wazuhAgentId?: string;
  status: 'active' | 'stale' | 'offline' | 'isolated' | 'warning' | 'disabled' | 'revoked';
  heartbeatState?: 'ONLINE' | 'STALE' | 'OFFLINE' | 'ISOLATED';
  healthScore: number;
  riskScore?: number;
  cpuUsage?: number;
  memUsage?: number;
  diskUsage?: number;
  lastHeartbeat?: string;
  lastHeartbeatSecondsAgo?: number | null;
  eventCount?: number;
  detectionCount?: number;
  alertCount?: number;
  incidentCount?: number;
  threatStatus?: 'CRITICAL_COMPROMISE' | 'SUSPICIOUS_ACTIVITY' | 'WARNING' | 'CLEAN' | string;
  lastScanStatus?: string;
  lastScanThreatsFound?: number;
  lastScanAt?: string | null;
  activeConnections?: number;
  windowsEventLogStatus?: { available?: boolean; status?: string; reason?: string; activeConnections?: number };
  fimMonitoredPaths?: string[];
  tags?: string[];
  orgId: 'apt-sentinel';
  createdBy: string;
  createdAt?: unknown;
}

export interface SecurityEventRecord {
  id: string;
  endpointId: string;
  hostname: string;
  source: EventSource;
  category: EventCategory;
  severity: EventSeverity;
  action: string;
  summary: string;
  sourceIp?: string;
  destIp?: string;
  sourcePort?: number;
  destPort?: number;
  protocol?: string;
  connectionState?: string;
  username?: string;
  processName?: string;
  processId?: number;
  parentProcessId?: number;
  executablePath?: string;
  commandLine?: string;
  filePath?: string;
  hashBefore?: string;
  hashAfter?: string;
  bytesTransferred?: number;
  isDemo: boolean;
  isTest?: boolean;
  mitreTactic?: string;
  mitreTechniqueId?: string;
  mitreTechniqueName?: string;
  riskScore?: number;
  status?: string;
  acknowledgedBy?: string | null;
  acknowledgedAt?: string | null;
  acknowledgementNote?: string | null;
  timestampIso?: string;
  orgId: 'apt-sentinel';
  createdBy: string;
  createdAt?: unknown;
}

export interface DetectionRecord {
  id: string;
  ruleId?: string;
  eventId: string;
  endpointId: string;
  hostname: string;
  sourceIp?: string;
  destIp?: string;
  engineType: EngineType;
  threatCategory: string;
  riskScore: number;
  severity: Severity;
  confidence: number;
  reasons?: string[];
  evidence?: Record<string, unknown>;
  explanation: string;
  recommendedAction: string;
  mitreTactic?: string;
  mitreTechniqueId?: string;
  mitreTechniqueName?: string;
  relatedEventIds?: string[];
  isDemo: boolean;
  isTest?: boolean;
  detectedAtIso?: string;
  orgId: 'apt-sentinel';
  createdBy: string;
  createdAt?: unknown;
}

export interface AptInvestigationRecord {
  id: string;
  title: string;
  classification: 'Potential APT Activity' | 'Confirmed Incident' | 'Suspicious Sequence';
  confidence: number;
  stages: string[];
  affectedEndpoints: string[];
  suspiciousAccounts?: string[];
  relatedIps?: string[];
  mitreTechniques?: string[];
  evidenceSummary: string;
  firstSuspiciousAt?: string;
  isDemo: boolean;
  orgId: 'apt-sentinel';
  createdBy: string;
  createdAt?: unknown;
}

export interface AptTimelineStep {
  id: string;
  stage: string;
  mitreTechniqueId?: string;
  summary: string;
  endpoint?: string;
  account?: string;
  ipAddress?: string;
  eventTime: string;
  createdBy: string;
}

export interface IncidentRecord {
  id: string;
  title: string;
  description: string;
  severity: Severity;
  status: IncidentStatus;
  assignedToUid?: string;
  assignedToName?: string;
  endpointId?: string;
  sourceIp?: string;
  mitreTechniqueId?: string;
  containmentAction?: string;
  approvalRequired: boolean;
  approvedBy?: string;
  isDemo: boolean;
  orgId: 'apt-sentinel';
  createdBy: string;
  createdAtIso?: string;
  createdAt?: unknown;
  updatedAt?: unknown;
}

export interface IncidentNoteRecord {
  id: string;
  authorUid: string;
  authorName: string;
  noteType: 'note' | 'evidence' | 'response';
  content: string;
  createdAtIso?: string;
}

export interface ThreatIocRecord {
  id: string;
  indicatorType: 'ip' | 'domain' | 'url' | 'hash' | 'phone';
  indicatorValue: string;
  reputation: 'malicious' | 'suspicious' | 'benign' | 'unknown';
  verdict?: 'SAFE' | 'SUSPICIOUS' | 'MALICIOUS' | 'UNKNOWN';
  riskScore?: number;
  scanTimeMs?: number;
  confidence: number;
  threatContext: string;
  unknownReason?: string | null;
  detailedFindings?: string[];
  source: string;
  firstSeen?: string;
  lastSeen?: string;
  tags?: string[];
  resolvedIps?: string[];
  reverseDns?: string | null;
  networkScope?: string | null;
  httpSecurity?: {
    probed?: boolean;
    scheme?: string;
    httpsUsed?: boolean;
    statusCode?: number | null;
    hstsPresent?: boolean;
    redirects?: string[];
    blockedReason?: string;
    error?: string;
  } | null;
  rdapInfo?: {
    registrar?: string;
    registeredAt?: string | null;
    ageDays?: number | null;
    newlyRegistered?: boolean;
  } | null;
  typosquatting?: {
    suspicious?: boolean;
    matchedBrand?: string | null;
    findings?: string[];
  } | null;
  chromeScan?: {
    executed?: boolean;
    browser?: string | null;
    title?: string | null;
    hasPasswordForm?: boolean;
    externalFormAction?: string | null;
    brandMismatch?: string | null;
    obfuscatedJs?: boolean;
    domLength?: number;
    findings?: string[];
    scanDurationMs?: number;
    error?: string | null;
  } | null;
  alertCreated?: boolean;
  alertId?: string | null;
  detectionsCreated?: number;
  geoLocation?: {
    country?: string;
    region?: string;
    city?: string;
    isp?: string;
    org?: string;
    asn?: string;
  } | null;
  sslInfo?: {
    valid?: boolean;
    issuer?: string;
    subject?: string;
    expiresAt?: string;
    error?: string;
  } | null;
  phoneInfo?: {
    normalizedDigits?: string;
    countryRegion?: string;
    e164ValidLength?: boolean;
  } | null;
  localTelemetryHits?: {
    alerts: number;
    suricata: number;
    zeek: number;
    devices: number;
    arpMac?: string | null;
  };
  abuseIpdb?: {
    abuseConfidenceScore?: number;
    totalReports?: number;
    countryCode?: string | null;
    isp?: string | null;
    usageType?: string | null;
  } | null;
  checksPerformed?: Array<{ check: string; status: string; detail: string }>;
  orgId: 'apt-sentinel';
  createdBy: string;
}

export interface AuditLogRecord {
  id: string;
  actorUid: string;
  actorName: string;
  actorRole: string;
  action: string;
  targetType: string;
  targetId: string;
  details: string;
  orgId: 'apt-sentinel';
  createdAtIso?: string;
}

export interface IntegrationStatus {
  provider: 'wazuh' | 'suricata' | 'zeek' | 'opencti' | 'elasticsearch' | 'python_detection';
  name: string;
  status: 'connected' | 'disconnected' | 'auth_failed' | 'not_configured' | 'unconfigured' | 'unreachable' | 'error';
  endpointUrl: string;
  message: string;
  checkedAt: string;
  lastSyncedAt?: string;
}

export interface MlModelMetrics {
  dataset: string;
  trainedAt: string;
  trainSamples: number;
  testSamples: number;
  featureNames: string[];
  classes: string[];
  randomForest: {
    nTrees: number;
    accuracy: number;
    precision: number;
    recall: number;
    f1Score: number;
    falsePositiveRate: number;
    perClass: Record<string, { precision: number; recall: number; f1Score: number; support: number }>;
  };
  isolationForest: {
    nTrees: number;
    sampleSize: number;
    anomalyRecall: number;
    falsePositiveRate: number;
    threshold: number;
  };
  confusionMatrix: Record<string, Record<string, number>>;
}

export interface MitreTechnique {
  id: string;
  name: string;
  tactic: string;
  description: string;
  detectionCriteria: string;
}

export interface DetectionRuleConfig {
  id: string;
  ruleType: string;
  name: string;
  description: string;
  enabled: boolean;
  severity: Severity;
  threshold: number;
  windowMinutes: number;
  offHoursStartUtc?: number;
  offHoursEndUtc?: number;
  mitreTactic: string;
  mitreTechniqueId: string;
  mitreTechniqueName: string;
  recommendedAction: string;
}

