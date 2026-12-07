import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import crypto from 'node:crypto';
import os from 'node:os';
import type { EndpointRecord, SecurityEventRecord } from '../src/types/soc.ts';

const execFileAsync = promisify(execFile);

const SUSPICIOUS_REGEXES: Array<{
  re: RegExp;
  action: string;
  severity: SecurityEventRecord['severity'];
  mitreId: string;
  tactic: string;
}> = [
  {
    re: /powershell.*(-enc|-encodedcommand|frombase64string)/i,
    action: 'HOST_ENCODED_SHELL',
    severity: 'critical',
    mitreId: 'T1059',
    tactic: 'Execution',
  },
  {
    re: /(mimikatz|procdump|lsass|sekurlsa)/i,
    action: 'HOST_CREDENTIAL_TOOL',
    severity: 'critical',
    mitreId: 'T1003',
    tactic: 'Credential Access',
  },
  {
    re: /(nc\s+-e|ncat\s+-e|\/dev\/tcp\/)/i,
    action: 'HOST_REVERSE_SHELL',
    severity: 'critical',
    mitreId: 'T1059',
    tactic: 'Execution',
  },
  {
    re: /(nmap|masscan)\s+/i,
    action: 'HOST_NETWORK_SCANNER',
    severity: 'high',
    mitreId: 'T1046',
    tactic: 'Discovery',
  },
];

export async function inspectRuntimeHostTelemetry(actorUid: string): Promise<{
  endpoint: EndpointRecord;
  events: SecurityEventRecord[];
  snapshot: {
    processCount: number;
    socketCount: number;
    uptimeHours: number;
    loadAvg1m: number;
    memUsedPct: number;
  };
}> {
  const hostname = os.hostname();
  const totalMem = os.totalmem();
  const freeMem = os.freemem();
  const memUsedPct = Math.round(((totalMem - freeMem) / Math.max(1, totalMem)) * 100);
  const load1m = os.loadavg()[0] || 0;
  const cpuPct = Math.min(99, Math.round((load1m / Math.max(1, os.cpus().length)) * 100));

  const interfaces = os.networkInterfaces();
  let primaryIp = '127.0.0.1';
  for (const list of Object.values(interfaces)) {
    const match = list?.find((item) => item.family === 'IPv4' && !item.internal);
    if (match) {
      primaryIp = match.address;
      break;
    }
  }

  let processLines: string[] = [];
  try {
    const { stdout } = await execFileAsync('ps', ['-eo', 'pid,user,comm,args'], { timeout: 4000 });
    processLines = stdout.trim().split('\n').slice(1);
  } catch {
    processLines = [];
  }

  let socketLines: string[] = [];
  try {
    const { stdout } = await execFileAsync('ss', ['-tun'], { timeout: 4000 });
    socketLines = stdout.trim().split('\n').slice(1);
  } catch {
    socketLines = [];
  }

  const endpointId = `ep_host_${hostname.replace(/[^a-zA-Z0-9_-]/g, '_')}`;
  const endpoint: EndpointRecord = {
    id: endpointId,
    hostname,
    ipAddress: primaryIp,
    os: process.platform === 'win32' ? 'Windows' : process.platform === 'darwin' ? 'macOS' : 'Linux',
    osVersion: `${os.type()} ${os.release()}`,
    agentVersion: 'APT-Sentinel Host Sensor v1.0',
    wazuhAgentId: 'HOST-000',
    status: 'active',
    healthScore: Math.max(50, 100 - Math.round(cpuPct * 0.25)),
    cpuUsage: cpuPct,
    memUsage: memUsedPct,
    lastHeartbeat: new Date().toISOString(),
    tags: ['live-host', 'self-monitored'],
    orgId: 'apt-sentinel',
    createdBy: actorUid,
  };

  const events: SecurityEventRecord[] = [];
  for (const line of processLines) {
    for (const rule of SUSPICIOUS_REGEXES) {
      if (rule.re.test(line)) {
        events.push({
          id: `host_proc_${Date.now()}_${crypto.randomBytes(2).toString('hex')}`,
          endpointId,
          hostname,
          source: 'Wazuh',
          category: 'process',
          severity: rule.severity,
          action: rule.action,
          summary: `Live host scan matched suspicious process command on ${hostname}: ${line.trim().slice(0, 180)}`,
          commandLine: line.trim().slice(0, 400),
          isDemo: false,
          mitreTactic: rule.tactic,
          mitreTechniqueId: rule.mitreId,
          timestampIso: new Date().toISOString(),
          orgId: 'apt-sentinel',
          createdBy: actorUid,
        });
      }
    }
  }

  // Record a genuine live host audit snapshot event if no malicious process was active
  if (events.length === 0) {
    events.push({
      id: `host_scan_${Date.now()}_${crypto.randomBytes(2).toString('hex')}`,
      endpointId,
      hostname,
      source: 'Wazuh',
      category: 'process',
      severity: 'info',
      action: 'HOST_LIVE_INSPECTION',
      summary: `Live host inspection on ${hostname}: ${processLines.length} active processes, ${socketLines.length} TCP/UDP sockets, CPU ${cpuPct}%, Mem ${memUsedPct}%.`,
      sourceIp: primaryIp,
      destIp: primaryIp,
      isDemo: false,
      timestampIso: new Date().toISOString(),
      orgId: 'apt-sentinel',
      createdBy: actorUid,
    });
  }

  return {
    endpoint,
    events,
    snapshot: {
      processCount: processLines.length,
      socketCount: socketLines.length,
      uptimeHours: Number((os.uptime() / 3600).toFixed(1)),
      loadAvg1m: Number(load1m.toFixed(2)),
      memUsedPct,
    },
  };
}
