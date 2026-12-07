import 'dotenv/config';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import express, { type NextFunction, type Request, type Response } from 'express';
import { WebSocket, WebSocketServer } from 'ws';
import { createServer as createViteServer } from 'vite';
import {
  analyzeEventWithEngines,
  getDetectionRules,
  getMlMetrics,
  saveDetectionRules,
  trainMlModel,
  type MlFeatureVector,
} from './server/detectionEngine.ts';
import {
  getEnvIntegrationStatuses,
  getWazuhConnectorStatus,
  markIntegrationSynced,
  testExternalEndpoint,
  validateExternalIntegrationUrl,
} from './server/integrations.ts';
import { APT_STAGES, MITRE_TECHNIQUES } from './server/mitreCatalog.ts';
import { buildPythonAgentScript } from './server/agentTemplates.ts';
import { inspectRuntimeHostTelemetry } from './server/hostMonitor.ts';
import { runGeminiSocAnalysis } from './server/geminiAssistant.ts';
import {
  fetchMitreStixTechniquesCount,
  isDuplicateEvent,
  normalizeSuricataEveEntry,
  normalizeZeekLogEntry,
  readConfiguredLocalServerLogs,
  type SuricataEveRaw,
  type ZeekJsonRaw,
} from './server/logCollectors.ts';
import {
  getStoredTelemetryState,
  issueAgentEnrollmentToken,
  listEnrolledAgents,
  recordLiveTelemetry,
  verifyAgentToken,
} from './server/telemetryStore.ts';
import { normalizeWazuhAlert, pollWazuhManagerAgents, type WazuhRawAlert } from './server/wazuhCollector.ts';
import {
  addIncidentNoteRecord,
  createIncidentRecord,
  deleteEndpointRecord,
  ensureLocalOperatorProfile,
  getAptTimeline,
  getIncidentNotes,
  getSocCollection,
  persistAptInvestigationRecord,
  persistDetectionRecord,
  persistSecurityEventRecord,
  recordAuditLogRecord,
  seedBaselineDemoData,
  updateEndpointStatusRecord,
  updateIncidentRecord,
  updateLocalOperatorRole,
  upsertEndpointRecord,
  upsertThreatIocRecord,
} from './server/socLocalStore.ts';
import type {
  AptInvestigationRecord,
  AptTimelineStep,
  DetectionRecord,
  DetectionRuleConfig,
  EndpointRecord,
  IncidentNoteRecord,
  IncidentRecord,
  IntegrationStatus,
  SecurityEventRecord,
  Severity,
  SocUser,
  ThreatIocRecord,
  UserRole,
} from './src/types/soc.ts';

const PORT = Number(process.env.PORT || 3000);
const IS_PROD = process.env.NODE_ENV === 'production';

// Bounded in-memory telemetry ring buffer for correlation & WebSocket catch-up
const recentEventsBuffer: SecurityEventRecord[] = [];
const MAX_BUFFER = 250;

// Curated baseline Threat Intel IOCs (known malicious/benign references; unknown IPs stay 'unknown')
const KNOWN_THREAT_INTEL: Record<string, Omit<ThreatIocRecord, 'id' | 'orgId' | 'createdBy'>> = {
  '185.220.101.47': {
    indicatorType: 'ip',
    indicatorValue: '185.220.101.47',
    reputation: 'malicious',
    confidence: 92,
    threatContext: 'Tor exit node / observed credential stuffing and SSH brute-force origin.',
    source: 'Local SOC Feed',
    firstSeen: '2026-08-14T02:10:00Z',
    lastSeen: '2026-11-27T18:40:00Z',
    tags: ['brute-force', 'tor-exit'],
  },
  '198.51.100.203': {
    indicatorType: 'ip',
    indicatorValue: '198.51.100.203',
    reputation: 'suspicious',
    confidence: 74,
    threatContext: 'RFC5737 documentation/lab C2 simulation address flagged in multi-stage correlation drills.',
    source: 'Local SOC Feed',
    firstSeen: '2026-10-02T09:00:00Z',
    lastSeen: '2026-11-28T06:15:00Z',
    tags: ['c2-simulation', 'exfiltration-test'],
  },
  'cdn-telemetry-sync.example': {
    indicatorType: 'domain',
    indicatorValue: 'cdn-telemetry-sync.example',
    reputation: 'malicious',
    confidence: 88,
    threatContext: 'Suspected DGA/C2 beaconing domain pattern observed in DNS NXDOMAIN anomaly bursts.',
    source: 'Local SOC Feed',
    firstSeen: '2026-11-01T12:00:00Z',
    lastSeen: '2026-11-28T04:20:00Z',
    tags: ['c2-beacon', 'dns-tunnel'],
  },
  '8.8.8.8': {
    indicatorType: 'ip',
    indicatorValue: '8.8.8.8',
    reputation: 'benign',
    confidence: 99,
    threatContext: 'Google Public DNS resolver (known benign infrastructure).',
    source: 'Local SOC Feed',
    firstSeen: '2020-01-01T00:00:00Z',
    lastSeen: '2026-11-28T08:00:00Z',
    tags: ['dns-resolver', 'allowlist'],
  },
};

// Sliding-window rate limiter per IP
const rateMap = new Map<string, number[]>();
function rateLimit(maxPerMinute: number) {
  return (req: Request, res: Response, next: NextFunction) => {
    const ip = req.ip || req.socket.remoteAddress || 'unknown';
    const now = Date.now();
    const windowStart = now - 60_000;
    const hits = (rateMap.get(ip) ?? []).filter((t) => t > windowStart);
    if (hits.length >= maxPerMinute) {
      return res.status(429).json({ error: 'Rate limit exceeded. Please wait before retrying.' });
    }
    hits.push(now);
    rateMap.set(ip, hits);
    next();
  };
}

// Constant-time scrypt key verification for optional collector ingestion keys
function verifyIngestKey(providedKey: string | undefined): boolean {
  const configured = process.env.AGENT_INGEST_KEY;
  if (!configured) return true; // Open within authenticated SOC preview when AGENT_INGEST_KEY is unset
  if (!providedKey) return false;
  const salt = 'apt-sentinel-ingest-salt';
  const derivedA = crypto.scryptSync(providedKey, salt, 32);
  const derivedB = crypto.scryptSync(configured, salt, 32);
  return crypto.timingSafeEqual(derivedA, derivedB);
}

interface DemoScenarioTemplate {
  id: string;
  label: string;
  description: string;
  events: Array<{
    source: SecurityEventRecord['source'];
    category: SecurityEventRecord['category'];
    severity: SecurityEventRecord['severity'];
    action: string;
    summary: string;
    hostname: string;
    endpointId: string;
    sourceIp: string;
    destIp: string;
    sourcePort: number;
    destPort: number;
    protocol: string;
    username?: string;
    processName?: string;
    commandLine?: string;
    bytesTransferred?: number;
    mitreTactic: string;
    mitreTechniqueId: string;
    mitreTechniqueName: string;
    features: Partial<MlFeatureVector>;
  }>;
}

const DEMO_SCENARIOS: DemoScenarioTemplate[] = [
  {
    id: 'brute-force',
    label: 'Brute-Force SSH Login',
    description: 'High-frequency failed SSH authentication attempts against bastion host.',
    events: [
      {
        source: 'Demo',
        category: 'authentication',
        severity: 'high',
        action: 'SSH_AUTH_FAILURE_BURST',
        summary: 'DEMO DATA: 48 failed SSH password attempts for root/admin from 185.220.101.47 within 60s.',
        hostname: 'bastion-gw-01',
        endpointId: 'ep_bastion_01',
        sourceIp: '185.220.101.47',
        destIp: '10.14.2.10',
        sourcePort: 52194,
        destPort: 22,
        protocol: 'TCP',
        username: 'svc_deploy',
        mitreTactic: 'Credential Access',
        mitreTechniqueId: 'T1110',
        mitreTechniqueName: 'Brute Force',
        features: { login_freq_per_min: 52, failed_auth_ratio: 0.94, off_hours_score: 0.72 },
      },
    ],
  },
  {
    id: 'suspicious-login',
    label: 'Suspicious Off-Hours Login',
    description: 'Valid account authentication outside business window from anomalous ASN.',
    events: [
      {
        source: 'Demo',
        category: 'authentication',
        severity: 'medium',
        action: 'OFF_HOURS_PRIVILEGED_LOGIN',
        summary: 'DEMO DATA: Successful VPN/SSO login for privileged account j.miller at 03:14 UTC from unfamiliar IP.',
        hostname: 'dc-auth-01',
        endpointId: 'ep_dc_01',
        sourceIp: '203.0.113.88',
        destIp: '10.14.1.5',
        sourcePort: 49210,
        destPort: 443,
        protocol: 'HTTPS',
        username: 'j.miller',
        mitreTactic: 'Initial Access',
        mitreTechniqueId: 'T1078',
        mitreTechniqueName: 'Valid Accounts',
        features: { login_freq_per_min: 4.5, failed_auth_ratio: 0.15, off_hours_score: 0.92 },
      },
    ],
  },
  {
    id: 'port-scan',
    label: 'Internal Port Scanning',
    description: 'Rapid TCP SYN enumeration across internal database subnet ports.',
    events: [
      {
        source: 'Demo',
        category: 'network',
        severity: 'high',
        action: 'ZEEK_PORT_SCAN_DETECTED',
        summary: 'DEMO DATA: Host ws-fin-04 probed 480 distinct TCP ports across 10.14.3.0/24.',
        hostname: 'ws-fin-04',
        endpointId: 'ep_ws_fin_04',
        sourceIp: '10.14.4.44',
        destIp: '10.14.3.20',
        sourcePort: 41892,
        destPort: 3306,
        protocol: 'TCP',
        bytesTransferred: 18400,
        mitreTactic: 'Discovery',
        mitreTechniqueId: 'T1046',
        mitreTechniqueName: 'Network Service Discovery',
        features: { unique_dest_ports: 480, lateral_smb_rdp_count: 5 },
      },
    ],
  },
  {
    id: 'unusual-process',
    label: 'Unusual Process Execution',
    description: 'Encoded PowerShell stager spawned by office productivity parent process.',
    events: [
      {
        source: 'Demo',
        category: 'process',
        severity: 'critical',
        action: 'ENCODED_POWERSHELL_EXEC',
        summary: 'DEMO DATA: powershell.exe -NoP -W Hidden -EncodedCommand executed with high command entropy.',
        hostname: 'ws-fin-04',
        endpointId: 'ep_ws_fin_04',
        sourceIp: '10.14.4.44',
        destIp: '10.14.4.44',
        sourcePort: 0,
        destPort: 0,
        protocol: 'LOCAL',
        username: 'a.chen',
        processName: 'powershell.exe',
        commandLine: 'powershell.exe -NoP -W Hidden -EncodedCommand JABjAD0ATgBlAHcALQBPAGIAagBlAGMAdAAgAFMAeQBzAHQAZQBtAC4ATgBlAHQALgBXAGUAYgBDAGwAaQBlAG4AdAA=',
        mitreTactic: 'Execution',
        mitreTechniqueId: 'T1059',
        mitreTechniqueName: 'Command and Scripting Interpreter',
        features: { process_entropy: 6.8, off_hours_score: 0.65 },
      },
    ],
  },
  {
    id: 'c2-connection',
    label: 'Suspicious C2 Connection',
    description: 'Periodic DNS NXDOMAIN DGA bursts and encrypted outbound C2 beaconing.',
    events: [
      {
        source: 'Demo',
        category: 'dns',
        severity: 'high',
        action: 'SURICATA_C2_BEACON_ALERT',
        summary: 'DEMO DATA: Periodic 60s HTTPS/DNS beacon to cdn-telemetry-sync.example (198.51.100.203) with elevated NXDOMAIN ratio.',
        hostname: 'ws-fin-04',
        endpointId: 'ep_ws_fin_04',
        sourceIp: '10.14.4.44',
        destIp: '198.51.100.203',
        sourcePort: 54012,
        destPort: 443,
        protocol: 'TLS',
        bytesTransferred: 42000,
        mitreTactic: 'Command and Control',
        mitreTechniqueId: 'T1071',
        mitreTechniqueName: 'Application Layer Protocol',
        features: { dns_nxdomain_ratio: 0.64, process_entropy: 5.5, off_hours_score: 0.78 },
      },
    ],
  },
  {
    id: 'lateral-movement',
    label: 'Lateral Movement via SMB/RDP',
    description: 'East-west administrative protocol hops toward domain controller.',
    events: [
      {
        source: 'Demo',
        category: 'network',
        severity: 'critical',
        action: 'SMB_ADMIN_SHARE_LATERAL',
        summary: 'DEMO DATA: Unusual SMB (445) & WinRM (5985) lateral movement attempt from ws-fin-04 to dc-auth-01.',
        hostname: 'ws-fin-04',
        endpointId: 'ep_ws_fin_04',
        sourceIp: '10.14.4.44',
        destIp: '10.14.1.5',
        sourcePort: 51120,
        destPort: 445,
        protocol: 'SMB',
        username: 'svc_deploy',
        bytesTransferred: 312000,
        mitreTactic: 'Lateral Movement',
        mitreTechniqueId: 'T1021',
        mitreTechniqueName: 'Remote Services',
        features: { lateral_smb_rdp_count: 16, failed_auth_ratio: 0.35, process_entropy: 4.9 },
      },
    ],
  },
  {
    id: 'data-exfiltration',
    label: 'Abnormal Data Exfiltration',
    description: 'High-volume encrypted archive upload to uncategorized external endpoint.',
    events: [
      {
        source: 'Demo',
        category: 'network',
        severity: 'critical',
        action: 'BULK_EGRESS_ANOMALY',
        summary: 'DEMO DATA: 185 MB compressed archive transfer from app-vault-02 to external IP 198.51.100.203.',
        hostname: 'app-vault-02',
        endpointId: 'ep_vault_02',
        sourceIp: '10.14.2.25',
        destIp: '198.51.100.203',
        sourcePort: 59841,
        destPort: 443,
        protocol: 'HTTPS',
        bytesTransferred: 193986560,
        mitreTactic: 'Exfiltration',
        mitreTechniqueId: 'T1041',
        mitreTechniqueName: 'Exfiltration Over C2 Channel',
        features: { bytes_out_log10: 8.28, off_hours_score: 0.85, process_entropy: 5.1 },
      },
    ],
  },
  {
    id: 'full-apt-chain',
    label: 'Multi-Stage APT Kill Chain Drill',
    description: 'Correlated 4-stage sequence (Initial Access -> Execution -> Lateral Movement -> Exfiltration) on ws-fin-04.',
    events: [
      {
        source: 'Demo',
        category: 'authentication',
        severity: 'medium',
        action: 'OFF_HOURS_TOKEN_REUSE',
        summary: 'DEMO DATA [Stage 1]: Off-hours valid account login for a.chen on ws-fin-04 from 203.0.113.88.',
        hostname: 'ws-fin-04',
        endpointId: 'ep_ws_fin_04',
        sourceIp: '203.0.113.88',
        destIp: '10.14.4.44',
        sourcePort: 48122,
        destPort: 443,
        protocol: 'HTTPS',
        username: 'a.chen',
        mitreTactic: 'Initial Access',
        mitreTechniqueId: 'T1078',
        mitreTechniqueName: 'Valid Accounts',
        features: { off_hours_score: 0.88, failed_auth_ratio: 0.1 },
      },
      {
        source: 'Demo',
        category: 'process',
        severity: 'critical',
        action: 'ENCODED_STAGER_EXEC',
        summary: 'DEMO DATA [Stage 2]: Encoded PowerShell payload execution spawned on ws-fin-04.',
        hostname: 'ws-fin-04',
        endpointId: 'ep_ws_fin_04',
        sourceIp: '10.14.4.44',
        destIp: '10.14.4.44',
        sourcePort: 0,
        destPort: 0,
        protocol: 'LOCAL',
        username: 'a.chen',
        processName: 'powershell.exe',
        commandLine: 'powershell.exe -NoP -W Hidden -EncodedCommand aQBlAHgAIAAoAG4AZQB3AC0AbwBiAGoAZQBjAHQA',
        mitreTactic: 'Execution',
        mitreTechniqueId: 'T1059',
        mitreTechniqueName: 'Command and Scripting Interpreter',
        features: { process_entropy: 6.7, off_hours_score: 0.85 },
      },
      {
        source: 'Demo',
        category: 'network',
        severity: 'critical',
        action: 'EAST_WEST_SMB_PIVOT',
        summary: 'DEMO DATA [Stage 3]: East-west SMB/WinRM lateral movement from ws-fin-04 to dc-auth-01.',
        hostname: 'ws-fin-04',
        endpointId: 'ep_ws_fin_04',
        sourceIp: '10.14.4.44',
        destIp: '10.14.1.5',
        sourcePort: 50120,
        destPort: 445,
        protocol: 'SMB',
        username: 'a.chen',
        bytesTransferred: 480000,
        mitreTactic: 'Lateral Movement',
        mitreTechniqueId: 'T1021',
        mitreTechniqueName: 'Remote Services',
        features: { lateral_smb_rdp_count: 15, unique_dest_ports: 14, off_hours_score: 0.85 },
      },
      {
        source: 'Demo',
        category: 'network',
        severity: 'critical',
        action: 'STAGED_ARCHIVE_EXFIL',
        summary: 'DEMO DATA [Stage 4]: Bulk 145 MB encrypted exfiltration from ws-fin-04 to 198.51.100.203.',
        hostname: 'ws-fin-04',
        endpointId: 'ep_ws_fin_04',
        sourceIp: '10.14.4.44',
        destIp: '198.51.100.203',
        sourcePort: 60442,
        destPort: 443,
        protocol: 'HTTPS',
        username: 'a.chen',
        bytesTransferred: 152043520,
        mitreTactic: 'Exfiltration',
        mitreTechniqueId: 'T1041',
        mitreTechniqueName: 'Exfiltration Over C2 Channel',
        features: { bytes_out_log10: 8.18, off_hours_score: 0.9 },
      },
    ],
  },
];

async function bootstrapServer() {
  const initialStored = getStoredTelemetryState();
  for (const ev of [...initialStored.events].reverse().slice(-MAX_BUFFER)) {
    recentEventsBuffer.push(ev);
  }

  const app = express();
  app.use(express.json({ limit: '512kb' }));
  app.set('trust proxy', 1);

  const server = http.createServer(app);
  const wss = new WebSocketServer({ server, path: '/ws' });

  const broadcast = (type: string, payload: unknown) => {
    const message = JSON.stringify({ type, payload, sentAt: new Date().toISOString() });
    for (const client of wss.clients) {
      if (client.readyState === WebSocket.OPEN) {
        client.send(message);
      }
    }
  };

  wss.on('connection', (ws) => {
    ws.send(
      JSON.stringify({
        type: 'ws:connected',
        payload: { recentEvents: recentEventsBuffer.slice(-25), clientCount: wss.clients.size },
        sentAt: new Date().toISOString(),
      }),
    );
  });

  // Health & Telemetry Status
  app.get('/api/health', async (_req, res) => {
    try {
      const mlMetrics = await getMlMetrics();
      res.json({
        status: 'operational',
        wsClients: wss.clients.size,
        mlEngine: {
          status: 'ready',
          dataset: mlMetrics.dataset,
          accuracy: mlMetrics.randomForest.accuracy,
          trainedAt: mlMetrics.trainedAt,
        },
        integrations: getEnvIntegrationStatuses(),
      });
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Health check failed.' });
    }
  });

  // Integration Diagnostics
  app.get('/api/integrations/status', (_req, res) => {
    res.json({ integrations: getEnvIntegrationStatuses() });
  });

  app.post('/api/integrations/test', rateLimit(20), async (req, res) => {
    const { provider, endpointUrl, username, password, token } = req.body ?? {};
    const allowedProviders = new Set([
      'wazuh',
      'suricata',
      'zeek',
      'opencti',
      'elasticsearch',
      'python_detection',
    ]);
    if (typeof provider !== 'string' || !allowedProviders.has(provider)) {
      return res.status(400).json({ error: 'Invalid integration provider.' });
    }
    const urlStr = typeof endpointUrl === 'string' ? endpointUrl : '';
    const result = await testExternalEndpoint(
      provider as IntegrationStatus['provider'],
      urlStr,
      {
        username: typeof username === 'string' ? username : undefined,
        password: typeof password === 'string' ? password : undefined,
        token: typeof token === 'string' ? token : undefined,
      },
    );
    res.json(result);
  });

  // Server-Side Gemini SOC Assistant (strictly grounded in backend telemetry & integration status)
  app.post('/api/ai/analyze', rateLimit(20), async (req, res) => {
    const { mode, question, detection, incident, investigation, relatedEvents } = req.body ?? {};
    const allowedModes = new Set([
      'explain_detection',
      'summarize_incident',
      'compare_events',
      'mitre_explain',
      'ask',
    ]);
    if (typeof mode !== 'string' || !allowedModes.has(mode)) {
      return res.status(400).json({ error: 'Invalid AI analysis mode.' });
    }
    try {
      const result = await runGeminiSocAnalysis({
        mode: mode as 'explain_detection' | 'summarize_incident' | 'compare_events' | 'mitre_explain' | 'ask',
        question: typeof question === 'string' ? question.slice(0, 1000) : undefined,
        detection,
        incident,
        investigation,
        relatedEvents: Array.isArray(relatedEvents) ? relatedEvents : recentEventsBuffer.slice(-10),
        integrations: getEnvIntegrationStatuses(),
      });
      res.json(result);
    } catch (err) {
      res.status(502).json({ error: err instanceof Error ? err.message : 'Gemini SOC analysis error.' });
    }
  });

  // ML Training & Metrics
  app.get('/api/ml/metrics', async (_req, res) => {
    try {
      const metrics = await getMlMetrics();
      res.json(metrics);
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Failed to load ML metrics.' });
    }
  });

  app.post('/api/ml/train', rateLimit(10), async (req, res) => {
    const dataset = typeof req.body?.dataset === 'string' ? req.body.dataset : 'CIC-IDS2017';
    try {
      const metrics = await trainMlModel(dataset);
      broadcast('ml:trained', metrics);
      res.json(metrics);
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Training pipeline failed.' });
    }
  });

  // Configurable Python Detection Rules Engine
  app.get('/api/rules', async (_req, res) => {
    try {
      const rules = await getDetectionRules();
      res.json({ rules });
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Failed to load detection rules.' });
    }
  });

  app.put('/api/rules', rateLimit(20), async (req, res) => {
    const incoming = req.body?.rules;
    if (!Array.isArray(incoming) || incoming.length === 0) {
      return res.status(400).json({ error: 'Expected non-empty rules array.' });
    }
    try {
      const saved = await saveDetectionRules(incoming as DetectionRuleConfig[]);
      res.json({ rules: saved });
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Failed to save detection rules.' });
    }
  });

  // Wazuh Connector Status (always reports NOT CONNECTED until a real Wazuh Manager is configured)
  app.get('/api/wazuh/status', (_req, res) => {
    res.json(getWazuhConnectorStatus());
  });

  // MITRE ATT&CK Catalog & STIX 2.1 Bundle Verification
  app.get('/api/mitre/matrix', (_req, res) => {
    res.json({ stages: APT_STAGES, techniques: MITRE_TECHNIQUES });
  });

  app.post('/api/mitre/sync-stix', rateLimit(10), async (req, res) => {
    const stixUrl =
      typeof req.body?.stixUrl === 'string' && req.body.stixUrl.trim()
        ? req.body.stixUrl.trim()
        : 'https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json';
    const result = await fetchMitreStixTechniquesCount(stixUrl);
    if (!result.ok) {
      return res.status(502).json(result);
    }
    res.json({ ok: true, stixUrl, attackPatternCount: result.techniqueCount });
  });

  // Suricata EVE JSON Collector Endpoint
  app.post('/api/ingest/suricata-eve', rateLimit(120), async (req, res) => {
    if (!verifyIngestKey(req.header('x-sentinel-ingest-key'))) {
      return res.status(401).json({ error: 'Invalid ingestion key.' });
    }
    const rawList: SuricataEveRaw[] = Array.isArray(req.body)
      ? req.body.slice(0, 60)
      : req.body && typeof req.body === 'object'
        ? [req.body as SuricataEveRaw]
        : [];
    if (rawList.length === 0) {
      return res.status(400).json({ error: 'Expected Suricata EVE JSON object or array.' });
    }

    const events: SecurityEventRecord[] = [];
    const detections: DetectionRecord[] = [];
    let latestApt = null;

    for (const raw of rawList) {
      const { event, featureHints } = normalizeSuricataEveEntry(raw);
      if (isDuplicateEvent(event)) continue;
      const analysis = await analyzeEventWithEngines(event, recentEventsBuffer, featureHints);
      recentEventsBuffer.push(event);
      if (recentEventsBuffer.length > MAX_BUFFER) recentEventsBuffer.shift();
      events.push(event);
      detections.push(...analysis.detections);
      if (analysis.correlatedApt) latestApt = analysis.correlatedApt;
      broadcast('telemetry:event', event);
      for (const det of analysis.detections) broadcast('telemetry:detection', det);
      if (analysis.correlatedApt) broadcast('telemetry:apt', analysis.correlatedApt);
    }

    if (events.length > 0) {
      markIntegrationSynced('suricata');
      recordLiveTelemetry({ events, detections, correlatedApt: latestApt });
    }
    res.json({ ok: true, ingested: events.length, detectionCount: detections.length, events, detections });
  });

  // Zeek JSON Collector Endpoint (conn.log, dns.log, http.log, notice.log)
  app.post('/api/ingest/zeek', rateLimit(120), async (req, res) => {
    if (!verifyIngestKey(req.header('x-sentinel-ingest-key'))) {
      return res.status(401).json({ error: 'Invalid ingestion key.' });
    }
    const logType = ['conn', 'dns', 'http', 'notice'].includes(req.body?.logType)
      ? (req.body.logType as 'conn' | 'dns' | 'http' | 'notice')
      : 'conn';
    const rawPayload = req.body?.records ?? req.body;
    const rawList: ZeekJsonRaw[] = Array.isArray(rawPayload)
      ? rawPayload.slice(0, 60)
      : rawPayload && typeof rawPayload === 'object'
        ? [rawPayload as ZeekJsonRaw]
        : [];
    if (rawList.length === 0) {
      return res.status(400).json({ error: 'Expected Zeek JSON record(s).' });
    }

    const events: SecurityEventRecord[] = [];
    const detections: DetectionRecord[] = [];
    let latestApt = null;

    for (const raw of rawList) {
      const { event, featureHints } = normalizeZeekLogEntry(raw, logType, recentEventsBuffer);
      if (isDuplicateEvent(event)) continue;
      const analysis = await analyzeEventWithEngines(event, recentEventsBuffer, featureHints);
      recentEventsBuffer.push(event);
      if (recentEventsBuffer.length > MAX_BUFFER) recentEventsBuffer.shift();
      events.push(event);
      detections.push(...analysis.detections);
      if (analysis.correlatedApt) latestApt = analysis.correlatedApt;
      broadcast('telemetry:event', event);
      for (const det of analysis.detections) broadcast('telemetry:detection', det);
      if (analysis.correlatedApt) broadcast('telemetry:apt', analysis.correlatedApt);
    }

    if (events.length > 0) {
      markIntegrationSynced('zeek');
      recordLiveTelemetry({ events, detections, correlatedApt: latestApt });
    }
    res.json({ ok: true, ingested: events.length, detectionCount: detections.length, events, detections });
  });

  // Local Ubuntu Security Server Log Collector Pull (reads configured WAZUH_ALERTS_JSON_PATH / SURICATA_EVE_LOG_PATH / ZEEK_LOG_DIR)
  app.post('/api/collectors/ingest-local', rateLimit(20), async (_req, res) => {
    const readRes = readConfiguredLocalServerLogs(recentEventsBuffer);
    const events: SecurityEventRecord[] = [];
    const detections: DetectionRecord[] = [];
    let latestApt = null;

    for (const item of readRes.items) {
      const analysis = await analyzeEventWithEngines(item.event, recentEventsBuffer, item.featureHints);
      recentEventsBuffer.push(item.event);
      if (recentEventsBuffer.length > MAX_BUFFER) recentEventsBuffer.shift();
      events.push(item.event);
      detections.push(...analysis.detections);
      if (analysis.correlatedApt) latestApt = analysis.correlatedApt;
      broadcast('telemetry:event', item.event);
      for (const det of analysis.detections) broadcast('telemetry:detection', det);
      if (analysis.correlatedApt) broadcast('telemetry:apt', analysis.correlatedApt);
    }

    if (events.length > 0) {
      recordLiveTelemetry({ events, detections, correlatedApt: latestApt });
    }
    res.json({
      ok: true,
      sourcesRead: readRes.sourcesRead,
      errors: readRes.errors,
      ingested: events.length,
      detectionCount: detections.length,
    });
  });

  // Threat Intelligence IOC Lookup (OpenCTI GraphQL when configured, otherwise local feed; unknown stays unknown)
  app.post('/api/threat-intel/lookup', rateLimit(40), async (req, res) => {
    const rawValue = typeof req.body?.indicatorValue === 'string' ? req.body.indicatorValue.trim() : '';
    const indicatorType =
      typeof req.body?.indicatorType === 'string' ? req.body.indicatorType.trim().toLowerCase() : 'ip';
    if (!rawValue || rawValue.length > 300) {
      return res.status(400).json({ error: 'Indicator value must be 1-300 characters.' });
    }
    if (!['ip', 'domain', 'url', 'hash'].includes(indicatorType)) {
      return res.status(400).json({ error: 'Invalid indicator type.' });
    }

    const openctiUrl = process.env.OPENCTI_URL;
    const openctiToken = process.env.OPENCTI_TOKEN;
    if (openctiUrl && openctiToken) {
      const check = validateExternalIntegrationUrl(openctiUrl);
      if (check.ok && check.url) {
        try {
          const gqlResp = await fetch(`${check.url.origin}/graphql`, {
            method: 'POST',
            headers: {
              'Content-Type': 'application/json',
              Authorization: `Bearer ${openctiToken}`,
            },
            body: JSON.stringify({
              query: `query ($search: String) { stixCyberObservables(search: $search, first: 3) { edges { node { observable_value entity_type x_opencti_score } } } }`,
              variables: { search: rawValue },
            }),
          });
          if (gqlResp.ok) {
            const data = (await gqlResp.json()) as {
              data?: { stixCyberObservables?: { edges?: Array<{ node?: { x_opencti_score?: number } }> } };
            };
            const firstNode = data.data?.stixCyberObservables?.edges?.[0]?.node;
            if (firstNode) {
              const score = firstNode.x_opencti_score ?? 50;
              return res.json({
                indicatorType,
                indicatorValue: rawValue,
                reputation: score >= 75 ? 'malicious' : score >= 45 ? 'suspicious' : 'benign',
                confidence: score,
                threatContext: `Matched in OpenCTI STIX2 observable graph (x_opencti_score: ${score}).`,
                source: 'OpenCTI',
                firstSeen: new Date().toISOString(),
                lastSeen: new Date().toISOString(),
              });
            }
          }
        } catch {
          // Fall through cleanly to local feed with honest context
        }
      }
    }

    const localMatch = KNOWN_THREAT_INTEL[rawValue.toLowerCase()];
    if (localMatch) {
      return res.json(localMatch);
    }

    // Never automatically treat unfamiliar IP/domain as malicious
    return res.json({
      indicatorType,
      indicatorValue: rawValue,
      reputation: 'unknown',
      confidence: 0,
      threatContext:
        'No malicious telemetry or OpenCTI STIX2 match found. Unfamiliar indicators are not flagged malicious without corroborating evidence.',
      source: openctiUrl ? 'OpenCTI + Local SOC Feed' : 'Local SOC Feed (OpenCTI Unconfigured)',
      firstSeen: new Date().toISOString(),
      lastSeen: new Date().toISOString(),
      tags: ['unverified'],
    });
  });

  // Real Event Ingestion Endpoint (Wazuh / Suricata / Zeek / Custom Collectors / Workspace Operator)
  app.post('/api/ingest/events', rateLimit(120), async (req, res) => {
    const ingestKey = req.header('x-sentinel-ingest-key');
    if (process.env.AGENT_INGEST_KEY && req.header('X-Requested-With') !== 'XMLHttpRequest' && !verifyIngestKey(ingestKey)) {
      return res.status(401).json({ error: 'Valid ingestion key required.' });
    }

    const body = req.body ?? {};
    const hostname = typeof body.hostname === 'string' ? body.hostname.slice(0, 128) : '';
    const summary = typeof body.summary === 'string' ? body.summary.slice(0, 500) : '';
    const action = typeof body.action === 'string' ? body.action.slice(0, 120) : 'TELEMETRY_EVENT';
    if (!hostname || !summary) {
      return res.status(400).json({ error: 'Both hostname and summary are required.' });
    }

    const eventRecord: SecurityEventRecord = {
      id: `ev_${Date.now()}_${crypto.randomBytes(3).toString('hex')}`,
      endpointId: typeof body.endpointId === 'string' ? body.endpointId.slice(0, 128) : `ep_${hostname}`,
      hostname,
      source: ['Python-Engine', 'Endpoint', 'Wazuh', 'Suricata', 'Zeek', 'Auth', 'Demo'].includes(body.source)
        ? body.source
        : 'Python-Engine',
      category: ['authentication', 'process', 'network', 'dns', 'file_integrity'].includes(body.category)
        ? body.category
        : 'process',
      severity: ['critical', 'high', 'medium', 'low', 'info'].includes(body.severity) ? body.severity : 'info',
      action,
      summary,
      sourceIp: typeof body.sourceIp === 'string' ? body.sourceIp.slice(0, 45) : undefined,
      destIp: typeof body.destIp === 'string' ? body.destIp.slice(0, 45) : undefined,
      sourcePort: typeof body.sourcePort === 'number' ? body.sourcePort : undefined,
      destPort: typeof body.destPort === 'number' ? body.destPort : undefined,
      protocol: typeof body.protocol === 'string' ? body.protocol.slice(0, 16) : undefined,
      username: typeof body.username === 'string' ? body.username.slice(0, 128) : undefined,
      processName: typeof body.processName === 'string' ? body.processName.slice(0, 200) : undefined,
      commandLine: typeof body.commandLine === 'string' ? body.commandLine.slice(0, 500) : undefined,
      bytesTransferred: typeof body.bytesTransferred === 'number' ? body.bytesTransferred : undefined,
      isDemo: Boolean(body.isDemo),
      mitreTactic: typeof body.mitreTactic === 'string' ? body.mitreTactic.slice(0, 80) : undefined,
      mitreTechniqueId: typeof body.mitreTechniqueId === 'string' ? body.mitreTechniqueId.slice(0, 32) : undefined,
      mitreTechniqueName: typeof body.mitreTechniqueName === 'string' ? body.mitreTechniqueName.slice(0, 120) : undefined,
      timestampIso: new Date().toISOString(),
      orgId: 'apt-sentinel',
      createdBy: typeof body.createdBy === 'string' ? body.createdBy.slice(0, 128) : 'collector',
    };

    try {
      const analysis = await analyzeEventWithEngines(eventRecord, recentEventsBuffer);
      recentEventsBuffer.push(eventRecord);
      if (recentEventsBuffer.length > MAX_BUFFER) recentEventsBuffer.shift();

      recordLiveTelemetry({
        events: [eventRecord],
        detections: analysis.detections,
        correlatedApt: analysis.correlatedApt ?? null,
      });

      broadcast('telemetry:event', eventRecord);
      for (const det of analysis.detections) {
        broadcast('telemetry:detection', det);
      }
      if (analysis.correlatedApt) {
        broadcast('telemetry:apt', analysis.correlatedApt);
      }

      res.json({
        event: eventRecord,
        detections: analysis.detections,
        mlPrediction: analysis.mlPrediction,
        correlatedApt: analysis.correlatedApt ?? null,
      });
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Detection pipeline error.' });
    }
  });

  // Monitored Device Event Ingestion API (standalone without Wazuh; supports single event or batch)
  app.post('/api/devices/events', rateLimit(180), async (req, res) => {
    const agentToken = req.header('x-sentinel-agent-token');
    const verifiedAgent = agentToken ? verifyAgentToken(agentToken) : null;
    const ingestKey = req.header('x-sentinel-ingest-key');
    if (agentToken && !verifiedAgent) {
      return res.status(401).json({ error: 'Invalid device token (x-sentinel-agent-token).' });
    }
    if (process.env.AGENT_INGEST_KEY && !verifiedAgent && !verifyIngestKey(ingestKey)) {
      return res.status(401).json({ error: 'Valid device token or ingest key required.' });
    }

    const body = req.body ?? {};
    const rawItems = Array.isArray(body.events)
      ? body.events.slice(0, 50)
      : body && typeof body === 'object'
        ? [body]
        : [];

    if (rawItems.length === 0) {
      return res.status(400).json({ error: 'Expected event object or { events: [...] } batch.' });
    }

    const defaultHostname =
      (typeof body.hostname === 'string' && body.hostname.trim().slice(0, 128)) ||
      verifiedAgent?.hostname ||
      '';
    const defaultIp = typeof body.ipAddress === 'string' ? body.ipAddress.trim().slice(0, 45) : undefined;
    const defaultEndpointId =
      verifiedAgent?.endpointId ||
      (typeof body.endpointId === 'string' && body.endpointId.trim().slice(0, 128)) ||
      (defaultHostname ? `ep_${defaultHostname}` : '');

    const savedEvents: SecurityEventRecord[] = [];
    const savedDetections: DetectionRecord[] = [];
    let latestApt = null;

    for (const raw of rawItems) {
      if (!raw || typeof raw !== 'object') continue;
      const rec = raw as Record<string, unknown>;
      const evHostname =
        (typeof rec.hostname === 'string' && rec.hostname.trim().slice(0, 128)) || defaultHostname;
      const evSummary = typeof rec.summary === 'string' ? rec.summary.trim().slice(0, 500) : '';
      if (!evHostname || !evSummary) continue;

      const ev: SecurityEventRecord = {
        id: `dev_${Date.now()}_${crypto.randomBytes(3).toString('hex')}`,
        endpointId:
          (typeof rec.endpointId === 'string' && rec.endpointId.trim().slice(0, 128)) ||
          defaultEndpointId ||
          `ep_${evHostname}`,
        hostname: evHostname,
        source: ['Python-Engine', 'Endpoint', 'Wazuh', 'Suricata', 'Zeek', 'Auth', 'Demo'].includes(
          String(rec.source),
        )
          ? (rec.source as SecurityEventRecord['source'])
          : 'Endpoint',
        category: ['authentication', 'process', 'network', 'dns', 'file_integrity'].includes(String(rec.category))
          ? (rec.category as SecurityEventRecord['category'])
          : 'process',
        severity: ['critical', 'high', 'medium', 'low', 'info'].includes(String(rec.severity))
          ? (rec.severity as SecurityEventRecord['severity'])
          : 'info',
        action: typeof rec.action === 'string' ? rec.action.slice(0, 120) : 'DEVICE_SECURITY_EVENT',
        summary: evSummary,
        sourceIp: typeof rec.sourceIp === 'string' ? rec.sourceIp.slice(0, 45) : defaultIp,
        destIp: typeof rec.destIp === 'string' ? rec.destIp.slice(0, 45) : undefined,
        sourcePort: typeof rec.sourcePort === 'number' ? rec.sourcePort : undefined,
        destPort: typeof rec.destPort === 'number' ? rec.destPort : undefined,
        protocol: typeof rec.protocol === 'string' ? rec.protocol.slice(0, 16) : undefined,
        username: typeof rec.username === 'string' ? rec.username.slice(0, 128) : undefined,
        processName: typeof rec.processName === 'string' ? rec.processName.slice(0, 200) : undefined,
        commandLine: typeof rec.commandLine === 'string' ? rec.commandLine.slice(0, 500) : undefined,
        bytesTransferred: typeof rec.bytesTransferred === 'number' ? rec.bytesTransferred : undefined,
        isDemo: Boolean(rec.isDemo),
        mitreTactic: typeof rec.mitreTactic === 'string' ? rec.mitreTactic.slice(0, 80) : undefined,
        mitreTechniqueId: typeof rec.mitreTechniqueId === 'string' ? rec.mitreTechniqueId.slice(0, 32) : undefined,
        mitreTechniqueName: typeof rec.mitreTechniqueName === 'string' ? rec.mitreTechniqueName.slice(0, 120) : undefined,
        timestampIso:
          typeof rec.timestampIso === 'string' && rec.timestampIso.trim()
            ? rec.timestampIso.trim()
            : new Date().toISOString(),
        orgId: 'apt-sentinel',
        createdBy: verifiedAgent?.endpointId || (typeof rec.createdBy === 'string' ? rec.createdBy.slice(0, 80) : 'device-api'),
      };

      const analysis = await analyzeEventWithEngines(ev, recentEventsBuffer);
      recentEventsBuffer.push(ev);
      if (recentEventsBuffer.length > MAX_BUFFER) recentEventsBuffer.shift();
      savedEvents.push(ev);
      savedDetections.push(...analysis.detections);
      if (analysis.correlatedApt) latestApt = analysis.correlatedApt;

      broadcast('telemetry:event', ev);
      for (const det of analysis.detections) broadcast('telemetry:detection', det);
      if (analysis.correlatedApt) broadcast('telemetry:apt', analysis.correlatedApt);
    }

    if (savedEvents.length === 0) {
      return res.status(400).json({ error: 'Each device event requires both hostname and summary.' });
    }

    markIntegrationSynced('python_detection');
    recordLiveTelemetry({
      events: savedEvents,
      detections: savedDetections,
      correlatedApt: latestApt,
    });

    res.json({
      ok: true,
      processedBy: 'python-security-engine',
      ingested: savedEvents.length,
      detectionCount: savedDetections.length,
      events: savedEvents,
      detections: savedDetections,
      correlatedApt: latestApt,
    });
  });

  // Local SOC Collections Persistence API (replaces Firebase Firestore without external keys)
  app.get('/api/soc/collections/:name', (req, res) => {
    const name = String(req.params.name || '').trim();
    const limitVal = Number(req.query.limit) || 120;
    const rows = getSocCollection(name, limitVal);
    res.json({ rows });
  });

  app.post('/api/soc/operator', (req, res) => {
    const { uid, email, displayName, role, department } = req.body ?? {};
    const operator = ensureLocalOperatorProfile({
      uid: typeof uid === 'string' ? uid : undefined,
      email: typeof email === 'string' ? email : 'operator@aptsentinel.local',
      displayName: typeof displayName === 'string' ? displayName : 'SOC Operator',
      role: typeof role === 'string' ? (role as UserRole) : undefined,
      department: typeof department === 'string' ? department : undefined,
    });
    res.json({ operator });
  });

  app.post('/api/soc/operator/role', (req, res) => {
    const { targetUid, newRole } = req.body ?? {};
    if (typeof targetUid !== 'string' || typeof newRole !== 'string') {
      return res.status(400).json({ error: 'targetUid and newRole are required.' });
    }
    updateLocalOperatorRole(targetUid, newRole as UserRole);
    res.json({ ok: true });
  });

  app.post('/api/soc/endpoints', (req, res) => {
    const ep = req.body?.endpoint as Omit<EndpointRecord, 'orgId' | 'createdAt'> | undefined;
    if (!ep || typeof ep !== 'object') {
      return res.status(400).json({ error: 'Invalid endpoint payload.' });
    }
    const saved = upsertEndpointRecord(ep, Boolean(req.body?.preserveIfIsolated));
    res.json({ endpoint: saved });
  });

  app.patch('/api/soc/endpoints/:id', (req, res) => {
    const status = req.body?.status as EndpointRecord['status'] | undefined;
    if (!status || !['active', 'offline', 'isolated', 'warning'].includes(status)) {
      return res.status(400).json({ error: 'Invalid endpoint status.' });
    }
    updateEndpointStatusRecord(String(req.params.id), status);
    res.json({ ok: true });
  });

  app.delete('/api/soc/endpoints/:id', (req, res) => {
    deleteEndpointRecord(String(req.params.id));
    res.json({ ok: true });
  });

  app.post('/api/soc/events', (req, res) => {
    const ev = req.body as SecurityEventRecord | undefined;
    if (!ev || typeof ev.id !== 'string') {
      return res.status(400).json({ error: 'Invalid security event.' });
    }
    persistSecurityEventRecord(ev);
    res.json({ ok: true });
  });

  app.post('/api/soc/detections', (req, res) => {
    const det = req.body as DetectionRecord | undefined;
    if (!det || typeof det.id !== 'string') {
      return res.status(400).json({ error: 'Invalid detection record.' });
    }
    persistDetectionRecord(det);
    res.json({ ok: true });
  });

  app.post('/api/soc/investigations', (req, res) => {
    const { investigation, steps } = req.body ?? {};
    if (!investigation || typeof investigation.id !== 'string') {
      return res.status(400).json({ error: 'Invalid investigation payload.' });
    }
    persistAptInvestigationRecord(
      investigation as AptInvestigationRecord,
      Array.isArray(steps) ? (steps as AptTimelineStep[]) : [],
    );
    res.json({ ok: true });
  });

  app.get('/api/soc/investigations/:id/timeline', (req, res) => {
    res.json({ steps: getAptTimeline(String(req.params.id)) });
  });

  app.post('/api/soc/incidents', (req, res) => {
    const { title, description, severity, endpointId, sourceIp, mitreTechniqueId, isDemo, createdBy } = req.body ?? {};
    if (typeof title !== 'string' || typeof description !== 'string') {
      return res.status(400).json({ error: 'Incident title and description are required.' });
    }
    const incident = createIncidentRecord({
      title,
      description,
      severity: (['critical', 'high', 'medium', 'low'].includes(severity) ? severity : 'medium') as Severity,
      endpointId: typeof endpointId === 'string' ? endpointId : undefined,
      sourceIp: typeof sourceIp === 'string' ? sourceIp : undefined,
      mitreTechniqueId: typeof mitreTechniqueId === 'string' ? mitreTechniqueId : undefined,
      isDemo: Boolean(isDemo),
      createdBy: typeof createdBy === 'string' ? createdBy : 'operator',
    });
    res.json({ incident });
  });

  app.patch('/api/soc/incidents/:id', (req, res) => {
    const updated = updateIncidentRecord(
      String(req.params.id),
      (req.body ?? {}) as Partial<IncidentRecord>,
    );
    if (!updated) return res.status(404).json({ error: 'Incident not found.' });
    res.json({ incident: updated });
  });

  app.get('/api/soc/incidents/:id/notes', (req, res) => {
    res.json({ notes: getIncidentNotes(String(req.params.id)) });
  });

  app.post('/api/soc/incidents/:id/notes', (req, res) => {
    const body = req.body as Omit<IncidentNoteRecord, 'id' | 'createdAtIso'> | undefined;
    if (!body || typeof body.content !== 'string') {
      return res.status(400).json({ error: 'Note content is required.' });
    }
    const note = addIncidentNoteRecord(String(req.params.id), body);
    res.json({ note });
  });

  app.post('/api/soc/iocs', (req, res) => {
    const ioc = req.body as Omit<ThreatIocRecord, 'orgId'> | undefined;
    if (!ioc || typeof ioc.id !== 'string' || typeof ioc.indicatorValue !== 'string') {
      return res.status(400).json({ error: 'Invalid IOC payload.' });
    }
    const saved = upsertThreatIocRecord(ioc);
    res.json({ ioc: saved });
  });

  app.post('/api/soc/audit', (req, res) => {
    const entry = recordAuditLogRecord(req.body ?? {});
    res.json({ audit: entry });
  });

  app.post('/api/soc/seed-baseline', (req, res) => {
    const actor = req.body?.actor as SocUser | undefined;
    if (!actor || typeof actor.uid !== 'string') {
      return res.status(400).json({ error: 'Actor profile is required.' });
    }
    seedBaselineDemoData(actor);
    res.json({ ok: true });
  });

  // Real Server-Persisted Telemetry Hydration
  app.get('/api/telemetry/state', (_req, res) => {
    const stored = getStoredTelemetryState();
    res.json({
      ...stored,
      enrolledAgents: listEnrolledAgents(),
    });
  });

  // Enroll any real computer (Windows / Linux / macOS) and issue an scrypt-hashed agent token
  app.post('/api/agent/enroll', rateLimit(25), (req, res) => {
    const rawHost = typeof req.body?.hostname === 'string' ? req.body.hostname.trim() : '';
    const hostname = rawHost.slice(0, 64) || 'my-computer';
    const { endpointId, rawToken } = issueAgentEnrollmentToken(hostname);
    const proto = req.header('x-forwarded-proto') || req.protocol || 'https';
    const host = req.header('x-forwarded-host') || req.get('host') || `localhost:${PORT}`;
    const serverUrl = process.env.APP_URL && !process.env.APP_URL.includes('MY_APP_URL')
      ? process.env.APP_URL.replace(/\/+$/, '')
      : `${proto}://${host}`;
    const downloadUrl = `${serverUrl}/api/agent/download?token=${encodeURIComponent(rawToken)}&endpointId=${encodeURIComponent(endpointId)}`;

    res.json({
      endpointId,
      hostname,
      token: rawToken,
      serverUrl,
      downloadUrl,
      linuxMacCommand: `curl -fsSL "${downloadUrl}" -o sentinel_agent.py && python3 sentinel_agent.py`,
      windowsCommand: `Invoke-WebRequest -Uri "${downloadUrl}" -OutFile sentinel_agent.py; python sentinel_agent.py`,
    });
  });

  // Download ready-to-run zero-dependency Python OS Telemetry Agent
  app.get('/api/agent/download', (req, res) => {
    const token = typeof req.query.token === 'string' ? req.query.token : 'REPLACE_WITH_ENROLL_TOKEN';
    const endpointId = typeof req.query.endpointId === 'string' ? req.query.endpointId : 'ep_local_host';
    const proto = req.header('x-forwarded-proto') || req.protocol || 'https';
    const host = req.header('x-forwarded-host') || req.get('host') || `localhost:${PORT}`;
    const serverUrl = process.env.APP_URL && !process.env.APP_URL.includes('MY_APP_URL')
      ? process.env.APP_URL.replace(/\/+$/, '')
      : `${proto}://${host}`;

    const script = buildPythonAgentScript(serverUrl, token, endpointId);
    res.setHeader('Content-Type', 'text/x-python; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="sentinel_agent.py"');
    res.send(script);
  });

  // Real Endpoint Sensor Telemetry Ingestion (processes, network ports, auth logs, FIM)
  app.post('/api/ingest/agent-telemetry', rateLimit(180), async (req, res) => {
    const tokenHeader = req.header('x-sentinel-agent-token');
    const verified = verifyAgentToken(tokenHeader);
    if (!verified) {
      return res.status(401).json({ error: 'Invalid or missing x-sentinel-agent-token.' });
    }

    const body = req.body ?? {};
    const hostname = typeof body.hostname === 'string' ? body.hostname.slice(0, 128) : verified.hostname;
    const ipAddress = typeof body.ipAddress === 'string' ? body.ipAddress.slice(0, 45) : '0.0.0.0';
    const osName: EndpointRecord['os'] =
      body.os === 'Windows' || body.os === 'macOS' || body.os === 'Linux' ? body.os : 'Linux';

    const endpoint: EndpointRecord = {
      id: verified.endpointId,
      hostname,
      ipAddress,
      os: osName,
      osVersion: typeof body.osVersion === 'string' ? body.osVersion.slice(0, 100) : osName,
      agentVersion: 'APT-Sentinel Python Sensor v1.0',
      wazuhAgentId: verified.endpointId.slice(-6),
      status: 'active',
      healthScore: 96,
      cpuUsage: typeof body.cpuUsage === 'number' ? Math.min(100, Math.max(0, body.cpuUsage)) : 12,
      memUsage: typeof body.memUsage === 'number' ? Math.min(100, Math.max(0, body.memUsage)) : 40,
      lastHeartbeat: new Date().toISOString(),
      tags: ['real-agent', osName.toLowerCase()],
      orgId: 'apt-sentinel',
      createdBy: 'agent-sensor',
    };

    const incomingEvents = Array.isArray(body.events) ? body.events.slice(0, 40) : [];
    const savedEvents: SecurityEventRecord[] = [];
    const savedDetections: DetectionRecord[] = [];
    let latestApt = null;

    for (const raw of incomingEvents) {
      if (!raw || typeof raw !== 'object' || typeof raw.summary !== 'string') continue;
      const ev: SecurityEventRecord = {
        id: `real_${Date.now()}_${crypto.randomBytes(3).toString('hex')}`,
        endpointId: endpoint.id,
        hostname,
        source: ['Python-Engine', 'Endpoint', 'Wazuh', 'Suricata', 'Zeek', 'Auth'].includes(raw.source)
          ? raw.source
          : 'Endpoint',
        category: ['authentication', 'process', 'network', 'dns', 'file_integrity'].includes(raw.category)
          ? raw.category
          : 'process',
        severity: ['critical', 'high', 'medium', 'low', 'info'].includes(raw.severity) ? raw.severity : 'info',
        action: typeof raw.action === 'string' ? raw.action.slice(0, 120) : 'AGENT_EVENT',
        summary: raw.summary.slice(0, 500),
        sourceIp: typeof raw.sourceIp === 'string' ? raw.sourceIp.slice(0, 45) : ipAddress,
        destIp: typeof raw.destIp === 'string' ? raw.destIp.slice(0, 45) : undefined,
        sourcePort: typeof raw.sourcePort === 'number' ? raw.sourcePort : undefined,
        destPort: typeof raw.destPort === 'number' ? raw.destPort : undefined,
        protocol: typeof raw.protocol === 'string' ? raw.protocol.slice(0, 16) : undefined,
        username: typeof raw.username === 'string' ? raw.username.slice(0, 128) : undefined,
        processName: typeof raw.processName === 'string' ? raw.processName.slice(0, 200) : undefined,
        commandLine: typeof raw.commandLine === 'string' ? raw.commandLine.slice(0, 500) : undefined,
        bytesTransferred: typeof raw.bytesTransferred === 'number' ? raw.bytesTransferred : undefined,
        isDemo: false,
        mitreTactic: typeof raw.mitreTactic === 'string' ? raw.mitreTactic.slice(0, 80) : undefined,
        mitreTechniqueId: typeof raw.mitreTechniqueId === 'string' ? raw.mitreTechniqueId.slice(0, 32) : undefined,
        timestampIso: new Date().toISOString(),
        orgId: 'apt-sentinel',
        createdBy: 'agent-sensor',
      };

      const analysis = await analyzeEventWithEngines(ev, recentEventsBuffer);
      recentEventsBuffer.push(ev);
      if (recentEventsBuffer.length > MAX_BUFFER) recentEventsBuffer.shift();

      savedEvents.push(ev);
      savedDetections.push(...analysis.detections);
      if (analysis.correlatedApt) latestApt = analysis.correlatedApt;

      broadcast('telemetry:event', ev);
      for (const det of analysis.detections) {
        broadcast('telemetry:detection', det);
      }
      if (analysis.correlatedApt) {
        broadcast('telemetry:apt', analysis.correlatedApt);
      }
    }

    if (savedDetections.some((d) => d.severity === 'critical' || d.severity === 'high')) {
      endpoint.status = 'warning';
      endpoint.healthScore = 68;
    }

    recordLiveTelemetry({
      endpoint,
      events: savedEvents,
      detections: savedDetections,
      correlatedApt: latestApt,
    });
    broadcast('telemetry:endpoint', endpoint);

    res.json({
      ok: true,
      endpointId: endpoint.id,
      ingested: savedEvents.length,
      detections: savedDetections.length,
    });
  });

  // Native Wazuh alerts.json / Wazuh Integrator Webhook Receiver
  app.post('/api/wazuh/alerts', rateLimit(120), async (req, res) => {
    const ingestKey = req.header('x-sentinel-ingest-key');
    if (!verifyIngestKey(ingestKey)) {
      return res.status(401).json({ error: 'Invalid Wazuh ingestion key.' });
    }

    const rawList: WazuhRawAlert[] = Array.isArray(req.body)
      ? req.body.slice(0, 50)
      : req.body && typeof req.body === 'object'
        ? [req.body as WazuhRawAlert]
        : [];

    if (rawList.length === 0) {
      return res.status(400).json({ error: 'Expected Wazuh alert JSON object or array.' });
    }

    const events: SecurityEventRecord[] = [];
    const detections: DetectionRecord[] = [];
    let latestApt = null;

    for (const rawAlert of rawList) {
      const { event, featureHints } = normalizeWazuhAlert(rawAlert);
      if (isDuplicateEvent(event)) continue;
      const analysis = await analyzeEventWithEngines(event, recentEventsBuffer, featureHints);
      recentEventsBuffer.push(event);
      if (recentEventsBuffer.length > MAX_BUFFER) recentEventsBuffer.shift();

      events.push(event);
      detections.push(...analysis.detections);
      if (analysis.correlatedApt) latestApt = analysis.correlatedApt;

      broadcast('telemetry:event', event);
      for (const det of analysis.detections) {
        broadcast('telemetry:detection', det);
      }
      if (analysis.correlatedApt) {
        broadcast('telemetry:apt', analysis.correlatedApt);
      }
    }

    const lastRaw = rawList[rawList.length - 1];
    const lastEv = events[events.length - 1];
    const wazuhEndpoint: EndpointRecord | undefined = lastEv
      ? {
          id: lastEv.endpointId,
          hostname: lastEv.hostname,
          ipAddress: lastRaw?.agent?.ip || lastEv.destIp || lastEv.sourceIp || '0.0.0.0',
          os: 'Linux',
          osVersion: 'Wazuh Monitored Host',
          agentVersion: 'Wazuh Agent',
          wazuhAgentId: lastRaw?.agent?.id || lastEv.endpointId,
          status: detections.some((d) => d.severity === 'critical' || d.severity === 'high') ? 'warning' : 'active',
          healthScore: detections.some((d) => d.severity === 'critical' || d.severity === 'high') ? 72 : 95,
          lastHeartbeat: new Date().toISOString(),
          tags: ['wazuh-live'],
          orgId: 'apt-sentinel',
          createdBy: 'wazuh-collector',
        }
      : undefined;

    if (events.length > 0) {
      markIntegrationSynced('wazuh');
    }
    recordLiveTelemetry({ endpoint: wazuhEndpoint, events, detections, correlatedApt: latestApt });
    if (wazuhEndpoint) {
      broadcast('telemetry:endpoint', wazuhEndpoint);
    }
    res.json({ ok: true, ingested: events.length, detectionCount: detections.length, events, detections });
  });

  // Poll Wazuh Manager REST API for registered agents (uses server env or validated public URL)
  app.post('/api/wazuh/sync', rateLimit(15), async (req, res) => {
    const { baseUrl, username, password } = req.body ?? {};
    const hasBodyUrl = typeof baseUrl === 'string' && baseUrl.trim().length > 0;
    const result = await pollWazuhManagerAgents({
      baseUrl: hasBodyUrl ? baseUrl : undefined,
      username: typeof username === 'string' ? username : undefined,
      password: typeof password === 'string' ? password : undefined,
      allowEnvPrivate: !hasBodyUrl,
    });

    if (!result.connected) {
      return res.status(502).json(result);
    }

    for (const agent of result.agents) {
      const ep: EndpointRecord = {
        id: `wazuh_${agent.id}`,
        hostname: agent.name,
        ipAddress: agent.ip,
        os: /win/i.test(agent.os) ? 'Windows' : /mac|darwin/i.test(agent.os) ? 'macOS' : 'Linux',
        osVersion: agent.os,
        agentVersion: agent.version,
        wazuhAgentId: agent.id,
        status: agent.status === 'active' ? 'active' : 'offline',
        healthScore: agent.status === 'active' ? 95 : 0,
        lastHeartbeat: new Date().toISOString(),
        tags: ['wazuh-synced'],
        orgId: 'apt-sentinel',
        createdBy: 'wazuh-api',
      };
      recordLiveTelemetry({ endpoint: ep, events: [], detections: [] });
      broadcast('telemetry:endpoint', ep);
    }

    markIntegrationSynced('wazuh');
    res.json(result);
  });

  // Live Runtime Host Telemetry Scan (inspects active processes, sockets, and CPU/RAM)
  app.post('/api/host/scan-now', rateLimit(20), async (req, res) => {
    const actorUid = typeof req.body?.actorUid === 'string' ? req.body.actorUid.slice(0, 128) : 'soc-operator';
    try {
      const hostScan = await inspectRuntimeHostTelemetry(actorUid);
      const detections: DetectionRecord[] = [];
      let latestApt = null;

      for (const ev of hostScan.events) {
        const analysis = await analyzeEventWithEngines(ev, recentEventsBuffer);
        recentEventsBuffer.push(ev);
        if (recentEventsBuffer.length > MAX_BUFFER) recentEventsBuffer.shift();
        detections.push(...analysis.detections);
        if (analysis.correlatedApt) latestApt = analysis.correlatedApt;

        broadcast('telemetry:event', ev);
        for (const det of analysis.detections) {
          broadcast('telemetry:detection', det);
        }
        if (analysis.correlatedApt) {
          broadcast('telemetry:apt', analysis.correlatedApt);
        }
      }

      recordLiveTelemetry({
        endpoint: hostScan.endpoint,
        events: hostScan.events,
        detections,
        correlatedApt: latestApt,
      });
      broadcast('telemetry:endpoint', hostScan.endpoint);

      res.json({
        endpoint: hostScan.endpoint,
        snapshot: hostScan.snapshot,
        events: hostScan.events,
        detections,
        correlatedApt: latestApt,
      });
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Host scan failed.' });
    }
  });

  // Controlled Demonstration Scenario Runner (Always explicitly marked DEMO DATA / isDemo: true)
  app.get('/api/demo/scenarios', (_req, res) => {
    res.json({
      scenarios: DEMO_SCENARIOS.map(({ id, label, description, events }) => ({
        id,
        label,
        description,
        stepCount: events.length,
      })),
    });
  });

  app.post('/api/demo/simulate', rateLimit(30), async (req, res) => {
    const scenarioId = typeof req.body?.scenarioId === 'string' ? req.body.scenarioId : '';
    const actorUid = typeof req.body?.actorUid === 'string' ? req.body.actorUid.slice(0, 128) : 'demo-operator';
    const scenario = DEMO_SCENARIOS.find((s) => s.id === scenarioId);
    if (!scenario) {
      return res.status(404).json({ error: 'Unknown demonstration scenario.' });
    }

    try {
      const generatedEvents: SecurityEventRecord[] = [];
      const generatedDetections = [];
      let latestApt = null;

      for (const tpl of scenario.events) {
        const ev: SecurityEventRecord = {
          id: `demo_${Date.now()}_${crypto.randomBytes(3).toString('hex')}`,
          endpointId: tpl.endpointId,
          hostname: tpl.hostname,
          source: 'Demo',
          category: tpl.category,
          severity: tpl.severity,
          action: tpl.action,
          summary: tpl.summary,
          sourceIp: tpl.sourceIp,
          destIp: tpl.destIp,
          sourcePort: tpl.sourcePort,
          destPort: tpl.destPort,
          protocol: tpl.protocol,
          username: tpl.username,
          processName: tpl.processName,
          commandLine: tpl.commandLine,
          bytesTransferred: tpl.bytesTransferred,
          isDemo: true,
          mitreTactic: tpl.mitreTactic,
          mitreTechniqueId: tpl.mitreTechniqueId,
          mitreTechniqueName: tpl.mitreTechniqueName,
          timestampIso: new Date().toISOString(),
          orgId: 'apt-sentinel',
          createdBy: actorUid,
        };

        const analysis = await analyzeEventWithEngines(ev, recentEventsBuffer, tpl.features);
        recentEventsBuffer.push(ev);
        if (recentEventsBuffer.length > MAX_BUFFER) recentEventsBuffer.shift();

        generatedEvents.push(ev);
        generatedDetections.push(...analysis.detections);
        if (analysis.correlatedApt) {
          latestApt = analysis.correlatedApt;
        }

        broadcast('telemetry:event', ev);
        for (const det of analysis.detections) {
          broadcast('telemetry:detection', det);
        }
        if (analysis.correlatedApt) {
          broadcast('telemetry:apt', analysis.correlatedApt);
        }
      }

      recordLiveTelemetry({
        events: generatedEvents,
        detections: generatedDetections,
        correlatedApt: latestApt,
      });

      res.json({
        scenario: scenario.label,
        isDemo: true,
        events: generatedEvents,
        detections: generatedDetections,
        correlatedApt: latestApt,
      });
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Simulation failed.' });
    }
  });

  // Frontend Serving (Vite Dev Middleware vs Production Build)
  if (!IS_PROD) {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      const indexHtml = path.join(distDir, 'index.html');
      if (fs.existsSync(indexHtml)) {
        res.sendFile(indexHtml);
      } else {
        res.status(404).send('Build output not found.');
      }
    });
  }

  server.listen(PORT, '0.0.0.0', () => {
    console.log(`APT Sentinel server listening on http://0.0.0.0:${PORT}`);
  });
}

bootstrapServer().catch((err) => {
  console.error('Failed to start APT Sentinel server:', err);
  process.exit(1);
});
