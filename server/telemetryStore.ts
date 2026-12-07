import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type {
  AptInvestigationRecord,
  AptTimelineStep,
  DetectionRecord,
  EndpointRecord,
  SecurityEventRecord,
} from '../src/types/soc.ts';

const DATA_DIR = path.resolve(process.cwd(), 'data');
const STATE_FILE = path.join(DATA_DIR, 'telemetry_state.json');
const TOKENS_FILE = path.join(DATA_DIR, 'agent_tokens.json');

interface StoredAgentToken {
  endpointId: string;
  hostname: string;
  salt: string;
  hash: string;
  createdAt: string;
}

interface TelemetryState {
  endpoints: EndpointRecord[];
  events: SecurityEventRecord[];
  detections: DetectionRecord[];
  investigations: Array<{ investigation: AptInvestigationRecord; steps: AptTimelineStep[] }>;
}

const MAX_EVENTS = 300;
const MAX_DETECTIONS = 300;
const MAX_INVESTIGATIONS = 50;

function ensureDataDir() {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
}

function loadState(): TelemetryState {
  ensureDataDir();
  if (!fs.existsSync(STATE_FILE)) {
    return { endpoints: [], events: [], detections: [], investigations: [] };
  }
  try {
    const raw = fs.readFileSync(STATE_FILE, 'utf-8');
    return JSON.parse(raw) as TelemetryState;
  } catch {
    return { endpoints: [], events: [], detections: [], investigations: [] };
  }
}

function saveState(state: TelemetryState) {
  ensureDataDir();
  fs.writeFileSync(STATE_FILE, JSON.stringify(state, null, 2), 'utf-8');
}

function loadTokens(): StoredAgentToken[] {
  ensureDataDir();
  if (!fs.existsSync(TOKENS_FILE)) return [];
  try {
    return JSON.parse(fs.readFileSync(TOKENS_FILE, 'utf-8')) as StoredAgentToken[];
  } catch {
    return [];
  }
}

function saveTokens(tokens: StoredAgentToken[]) {
  ensureDataDir();
  fs.writeFileSync(TOKENS_FILE, JSON.stringify(tokens, null, 2), 'utf-8');
}

export function issueAgentEnrollmentToken(hostname: string): {
  endpointId: string;
  rawToken: string;
} {
  const safeHost = hostname.replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 64) || 'host';
  const endpointId = `ep_${safeHost}_${crypto.randomBytes(2).toString('hex')}`;
  const rawToken = `snt_${crypto.randomBytes(24).toString('hex')}`;
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(rawToken, salt, 32).toString('hex');

  const tokens = loadTokens().filter((t) => t.hostname !== hostname);
  tokens.push({
    endpointId,
    hostname,
    salt,
    hash,
    createdAt: new Date().toISOString(),
  });
  saveTokens(tokens);
  return { endpointId, rawToken };
}

export function verifyAgentToken(rawToken: string | undefined): StoredAgentToken | null {
  if (!rawToken || typeof rawToken !== 'string') return null;
  const tokens = loadTokens();
  for (const entry of tokens) {
    const derived = crypto.scryptSync(rawToken, entry.salt, 32);
    const expected = Buffer.from(entry.hash, 'hex');
    if (derived.length === expected.length && crypto.timingSafeEqual(derived, expected)) {
      return entry;
    }
  }
  return null;
}

export function listEnrolledAgents(): Array<{ endpointId: string; hostname: string; createdAt: string }> {
  return loadTokens().map(({ endpointId, hostname, createdAt }) => ({ endpointId, hostname, createdAt }));
}

export function recordLiveTelemetry(params: {
  endpoint?: EndpointRecord;
  events: SecurityEventRecord[];
  detections: DetectionRecord[];
  correlatedApt?: { investigation: AptInvestigationRecord; steps: AptTimelineStep[] } | null;
}) {
  const state = loadState();

  if (params.endpoint) {
    const idx = state.endpoints.findIndex(
      (e) => e.id === params.endpoint!.id || e.hostname === params.endpoint!.hostname,
    );
    if (idx >= 0) {
      state.endpoints[idx] = { ...state.endpoints[idx], ...params.endpoint };
    } else {
      state.endpoints.unshift(params.endpoint);
    }
  }

  for (const ev of params.events) {
    if (!state.events.some((x) => x.id === ev.id)) {
      state.events.unshift(ev);
    }
  }
  state.events = state.events.slice(0, MAX_EVENTS);

  for (const det of params.detections) {
    if (!state.detections.some((x) => x.id === det.id)) {
      state.detections.unshift(det);
    }
  }
  state.detections = state.detections.slice(0, MAX_DETECTIONS);

  if (params.correlatedApt) {
    state.investigations.unshift(params.correlatedApt);
    state.investigations = state.investigations.slice(0, MAX_INVESTIGATIONS);
  }

  saveState(state);
}

export function getStoredTelemetryState(): TelemetryState {
  return loadState();
}

export function clearDemoTelemetryFromStore(): void {
  const state = loadState();
  state.events = state.events.filter((e) => !e.isDemo);
  state.detections = state.detections.filter((d) => !d.isDemo);
  state.investigations = state.investigations.filter((i) => !i.investigation.isDemo);
  saveState(state);
}
