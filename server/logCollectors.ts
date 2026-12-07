import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type { SecurityEventRecord } from '../src/types/soc.ts';
import type { MlFeatureVector } from './detectionEngine.ts';
import { validateExternalIntegrationUrl } from './integrations.ts';
import { normalizeWazuhAlert, type WazuhRawAlert } from './wazuhCollector.ts';

// Bounded SHA-256 deduplication window to prevent duplicate event ingestion
const seenEventFingerprints = new Set<string>();
const MAX_FINGERPRINTS = 5000;

export function isDuplicateEvent(ev: SecurityEventRecord): boolean {
  const key = [
    ev.source,
    ev.hostname,
    ev.action,
    ev.sourceIp ?? '',
    ev.destIp ?? '',
    String(ev.destPort ?? ''),
    ev.summary.slice(0, 120),
    (ev.timestampIso ?? '').slice(0, 19),
  ].join('|');
  const hash = crypto.createHash('sha256').update(key).digest('hex');
  if (seenEventFingerprints.has(hash)) return true;
  if (seenEventFingerprints.size >= MAX_FINGERPRINTS) {
    const first = seenEventFingerprints.values().next().value;
    if (first) seenEventFingerprints.delete(first);
  }
  seenEventFingerprints.add(hash);
  return false;
}

function safeIsoTimestamp(raw: unknown): string {
  if (typeof raw === 'number' && Number.isFinite(raw)) {
    const ms = raw > 1e12 ? raw : raw * 1000;
    const d = new Date(ms);
    if (!Number.isNaN(d.getTime())) return d.toISOString();
  }
  if (typeof raw === 'string' && raw.trim()) {
    const d = new Date(raw.trim());
    if (!Number.isNaN(d.getTime())) return d.toISOString();
  }
  return new Date().toISOString();
}

export interface SuricataEveRaw {
  timestamp?: string;
  event_type?: string;
  src_ip?: string;
  src_port?: number;
  dest_ip?: string;
  dest_port?: number;
  proto?: string;
  host?: string;
  alert?: {
    signature_id?: number;
    signature?: string;
    category?: string;
    severity?: number;
  };
  dns?: {
    rrname?: string;
    rrtype?: string;
    rcode?: string;
  };
  http?: {
    hostname?: string;
    url?: string;
    http_method?: string;
    status?: number;
  };
  flow?: {
    bytes_toserver?: number;
    bytes_toclient?: number;
  };
}

export function normalizeSuricataEveEntry(raw: SuricataEveRaw): {
  event: SecurityEventRecord;
  featureHints: Partial<MlFeatureVector>;
} {
  const evType = (raw.event_type || 'flow').toLowerCase();
  const suriSev = raw.alert?.severity ?? 3;
  const severity: SecurityEventRecord['severity'] =
    evType === 'alert'
      ? suriSev <= 1
        ? 'critical'
        : suriSev === 2
          ? 'high'
          : 'medium'
      : evType === 'dns' && raw.dns?.rcode === 'NXDOMAIN'
        ? 'medium'
        : 'info';

  const category: SecurityEventRecord['category'] = evType === 'dns' ? 'dns' : 'network';
  const hostname = raw.host || raw.src_ip || 'suricata-sensor';
  const bytesTransferred =
    typeof raw.flow?.bytes_toserver === 'number' || typeof raw.flow?.bytes_toclient === 'number'
      ? (raw.flow?.bytes_toserver ?? 0) + (raw.flow?.bytes_toclient ?? 0)
      : undefined;

  let summary = `Suricata ${evType.toUpperCase()} ${raw.src_ip ?? ''}:${raw.src_port ?? ''} -> ${raw.dest_ip ?? ''}:${raw.dest_port ?? ''}`;
  if (raw.alert?.signature) {
    summary = `Suricata SID ${raw.alert.signature_id ?? 'N/A'}: ${raw.alert.signature} (${raw.alert.category ?? 'Network Alert'})`;
  } else if (evType === 'dns' && raw.dns?.rrname) {
    summary = `Suricata DNS ${raw.dns.rrtype ?? 'QUERY'} ${raw.dns.rrname} (${raw.dns.rcode ?? 'NOERROR'})`;
  } else if (evType === 'http' && raw.http?.hostname) {
    summary = `Suricata HTTP ${raw.http.http_method ?? 'GET'} ${raw.http.hostname}${raw.http.url ?? ''} [${raw.http.status ?? ''}]`;
  }

  const sigLower = (raw.alert?.signature ?? '').toLowerCase();
  const mitreTactic =
    sigLower.includes('scan') ? 'Discovery' : sigLower.includes('c2') || sigLower.includes('beacon') ? 'Command and Control' : undefined;
  const mitreTechniqueId =
    sigLower.includes('scan') ? 'T1046' : sigLower.includes('c2') || sigLower.includes('beacon') ? 'T1071' : undefined;

  const event: SecurityEventRecord = {
    id: `suri_${Date.now()}_${crypto.randomBytes(3).toString('hex')}`,
    endpointId: `ep_${hostname.replace(/[^a-zA-Z0-9_-]/g, '_')}`,
    hostname,
    source: 'Suricata',
    category,
    severity,
    action: raw.alert?.signature_id ? `SURICATA_SID_${raw.alert.signature_id}` : `SURICATA_${evType.toUpperCase()}`,
    summary: summary.slice(0, 500),
    sourceIp: raw.src_ip,
    destIp: raw.dest_ip,
    sourcePort: typeof raw.src_port === 'number' ? raw.src_port : undefined,
    destPort: typeof raw.dest_port === 'number' ? raw.dest_port : undefined,
    protocol: raw.proto,
    bytesTransferred,
    isDemo: false,
    mitreTactic,
    mitreTechniqueId,
    timestampIso: safeIsoTimestamp(raw.timestamp),
    orgId: 'apt-sentinel',
    createdBy: 'suricata-collector',
  };

  const featureHints: Partial<MlFeatureVector> = {};
  if (raw.dns?.rcode === 'NXDOMAIN') {
    featureHints.dns_nxdomain_ratio = 0.62;
  }
  if (bytesTransferred && bytesTransferred > 0) {
    featureHints.bytes_out_log10 = Number(Math.log10(bytesTransferred).toFixed(3));
  }

  return { event, featureHints };
}

export interface ZeekJsonRaw {
  ts?: number | string;
  uid?: string;
  'id.orig_h'?: string;
  'id.orig_p'?: number;
  'id.resp_h'?: string;
  'id.resp_p'?: number;
  proto?: string;
  service?: string;
  orig_bytes?: number;
  resp_bytes?: number;
  query?: string;
  qtype_name?: string;
  rcode_name?: string;
  host?: string;
  uri?: string;
  method?: string;
  note?: string;
  msg?: string;
  sensor?: string;
}

export function normalizeZeekLogEntry(
  raw: ZeekJsonRaw,
  logType: 'conn' | 'dns' | 'http' | 'notice' = 'conn',
  recentEvents: SecurityEventRecord[] = [],
): {
  event: SecurityEventRecord;
  featureHints: Partial<MlFeatureVector>;
  correlatedSuricataId?: string;
} {
  const srcIp = raw['id.orig_h'];
  const dstIp = raw['id.resp_h'];
  const srcPort = typeof raw['id.orig_p'] === 'number' ? raw['id.orig_p'] : undefined;
  const dstPort = typeof raw['id.resp_p'] === 'number' ? raw['id.resp_p'] : undefined;
  const bytesTransferred =
    typeof raw.orig_bytes === 'number' || typeof raw.resp_bytes === 'number'
      ? (raw.orig_bytes ?? 0) + (raw.resp_bytes ?? 0)
      : undefined;

  const suricataMatch = recentEvents.find(
    (e) =>
      e.source === 'Suricata' &&
      ((srcIp && e.sourceIp === srcIp) || (dstIp && e.destIp === dstIp)),
  );

  const isNx = logType === 'dns' && raw.rcode_name === 'NXDOMAIN';
  const isScanNotice = logType === 'notice' && /scan|brute|port/i.test(`${raw.note ?? ''} ${raw.msg ?? ''}`);

  let severity: SecurityEventRecord['severity'] = 'info';
  if (isScanNotice || suricataMatch?.severity === 'critical') severity = 'high';
  else if (isNx || (bytesTransferred ?? 0) > 25_000_000 || logType === 'notice') severity = 'medium';

  const hostname = raw.sensor || srcIp || 'zeek-sensor';
  let summary = `Zeek ${logType}.log ${srcIp ?? ''}:${srcPort ?? ''} -> ${dstIp ?? ''}:${dstPort ?? ''}`;
  if (logType === 'dns' && raw.query) {
    summary = `Zeek dns.log: ${raw.qtype_name ?? 'A'} ${raw.query} (${raw.rcode_name ?? 'NOERROR'})`;
  } else if (logType === 'http' && (raw.host || raw.uri)) {
    summary = `Zeek http.log: ${raw.method ?? 'GET'} ${raw.host ?? ''}${raw.uri ?? ''}`;
  } else if (logType === 'notice' && (raw.note || raw.msg)) {
    summary = `Zeek notice.log [${raw.note ?? 'Notice'}]: ${raw.msg ?? ''}`;
  }
  if (suricataMatch) {
    summary += ` [Correlated with Suricata ${suricataMatch.action}]`;
  }

  const event: SecurityEventRecord = {
    id: `zeek_${raw.uid || Date.now()}_${crypto.randomBytes(2).toString('hex')}`,
    endpointId: `ep_${hostname.replace(/[^a-zA-Z0-9_-]/g, '_')}`,
    hostname,
    source: 'Zeek',
    category: logType === 'dns' ? 'dns' : 'network',
    severity,
    action: `ZEEK_${logType.toUpperCase()}_${raw.note || raw.service || 'FLOW'}`.toUpperCase().slice(0, 80),
    summary: summary.slice(0, 500),
    sourceIp: srcIp,
    destIp: dstIp,
    sourcePort: srcPort,
    destPort: dstPort,
    protocol: raw.proto?.toUpperCase() || raw.service?.toUpperCase(),
    bytesTransferred,
    isDemo: false,
    mitreTactic: isScanNotice ? 'Discovery' : isNx ? 'Command and Control' : undefined,
    mitreTechniqueId: isScanNotice ? 'T1046' : isNx ? 'T1071' : undefined,
    timestampIso: safeIsoTimestamp(raw.ts),
    orgId: 'apt-sentinel',
    createdBy: 'zeek-collector',
  };

  const featureHints: Partial<MlFeatureVector> = {};
  if (isNx) featureHints.dns_nxdomain_ratio = 0.65;
  if (isScanNotice) featureHints.unique_dest_ports = 80;
  if (bytesTransferred && bytesTransferred > 0) {
    featureHints.bytes_out_log10 = Number(Math.log10(bytesTransferred).toFixed(3));
  }

  return { event, featureHints, correlatedSuricataId: suricataMatch?.id };
}

function readTailJsonLines<T>(filePath: string, maxLines = 40): T[] {
  const resolved = path.resolve(filePath);
  if (!fs.existsSync(resolved)) return [];
  const raw = fs.readFileSync(resolved, 'utf-8');
  const lines = raw.trim().split('\n').slice(-maxLines);
  const parsed: T[] = [];
  for (const line of lines) {
    if (!line.trim()) continue;
    try {
      parsed.push(JSON.parse(line) as T);
    } catch {
      // Skip partial/corrupt JSON line safely
    }
  }
  return parsed;
}

export function readConfiguredLocalServerLogs(recentEvents: SecurityEventRecord[]): {
  items: Array<{ event: SecurityEventRecord; featureHints: Partial<MlFeatureVector> }>;
  sourcesRead: string[];
  errors: string[];
} {
  const items: Array<{ event: SecurityEventRecord; featureHints: Partial<MlFeatureVector> }> = [];
  const sourcesRead: string[] = [];
  const errors: string[] = [];

  const wazuhPath = process.env.WAZUH_ALERTS_JSON_PATH?.trim();
  if (wazuhPath) {
    try {
      const rows = readTailJsonLines<WazuhRawAlert>(wazuhPath, 30);
      if (rows.length > 0) sourcesRead.push(`Wazuh (${wazuhPath})`);
      for (const r of rows) {
        const norm = normalizeWazuhAlert(r);
        if (!isDuplicateEvent(norm.event)) items.push(norm);
      }
    } catch (err) {
      errors.push(`Wazuh file error: ${err instanceof Error ? err.message : String(err)}`);
    }
  }

  const suriPath = process.env.SURICATA_EVE_LOG_PATH?.trim();
  if (suriPath) {
    try {
      const rows = readTailJsonLines<SuricataEveRaw>(suriPath, 40);
      if (rows.length > 0) sourcesRead.push(`Suricata (${suriPath})`);
      for (const r of rows) {
        const norm = normalizeSuricataEveEntry(r);
        if (!isDuplicateEvent(norm.event)) items.push(norm);
      }
    } catch (err) {
      errors.push(`Suricata EVE file error: ${err instanceof Error ? err.message : String(err)}`);
    }
  }

  const zeekDir = process.env.ZEEK_LOG_DIR?.trim();
  if (zeekDir) {
    const resolvedDir = path.resolve(zeekDir);
    for (const logType of ['notice', 'dns', 'http', 'conn'] as const) {
      const candidate = path.join(resolvedDir, `${logType}.log`);
      if (fs.existsSync(candidate)) {
        try {
          const rows = readTailJsonLines<ZeekJsonRaw>(candidate, 25);
          if (rows.length > 0) sourcesRead.push(`Zeek ${logType}.log`);
          for (const r of rows) {
            const norm = normalizeZeekLogEntry(r, logType, recentEvents);
            if (!isDuplicateEvent(norm.event)) {
              items.push({ event: norm.event, featureHints: norm.featureHints });
            }
          }
        } catch (err) {
          errors.push(`Zeek ${logType}.log error: ${err instanceof Error ? err.message : String(err)}`);
        }
      }
    }
  }

  return { items, sourcesRead, errors };
}

export async function fetchMitreStixTechniquesCount(stixUrl: string): Promise<{
  ok: boolean;
  techniqueCount?: number;
  error?: string;
}> {
  const check = validateExternalIntegrationUrl(stixUrl);
  if (!check.ok || !check.url) {
    return { ok: false, error: check.error || 'Invalid STIX 2.1 URL.' };
  }
  try {
    const resp = await fetch(check.url.toString(), { headers: { Accept: 'application/json' } });
    if (!resp.ok) {
      return { ok: false, error: `STIX source returned HTTP ${resp.status}.` };
    }
    const json = (await resp.json()) as { objects?: Array<{ type?: string }> };
    const count = (json.objects || []).filter((o) => o.type === 'attack-pattern').length;
    return { ok: true, techniqueCount: count };
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : 'Unable to fetch STIX bundle.' };
  }
}
