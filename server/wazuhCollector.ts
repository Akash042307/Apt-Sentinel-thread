import crypto from 'node:crypto';
import type { SecurityEventRecord } from '../src/types/soc.ts';
import type { MlFeatureVector } from './detectionEngine.ts';
import { validateExternalIntegrationUrl } from './integrations.ts';

export interface WazuhRawAlert {
  id?: string;
  timestamp?: string;
  rule?: {
    id?: string;
    level?: number;
    description?: string;
    groups?: string[];
    mitre?: {
      id?: string[];
      tactic?: string[];
      technique?: string[];
    };
  };
  agent?: {
    id?: string;
    name?: string;
    ip?: string;
  };
  data?: {
    srcip?: string;
    dstip?: string;
    srcport?: string | number;
    dstport?: string | number;
    protocol?: string;
    dstuser?: string;
    srcuser?: string;
    command?: string;
    win?: {
      eventdata?: {
        targetUserName?: string;
        ipAddress?: string;
        commandLine?: string;
        image?: string;
      };
    };
  };
  syscheck?: {
    path?: string;
    event?: string;
  };
  full_log?: string;
}

export function normalizeWazuhAlert(raw: WazuhRawAlert): {
  event: SecurityEventRecord;
  featureHints: Partial<MlFeatureVector>;
} {
  const level = raw.rule?.level ?? 5;
  const severity: SecurityEventRecord['severity'] =
    level >= 12 ? 'critical' : level >= 9 ? 'high' : level >= 6 ? 'medium' : level >= 3 ? 'low' : 'info';

  const groups = (raw.rule?.groups || []).map((g) => g.toLowerCase());
  let category: SecurityEventRecord['category'] = 'process';
  if (raw.syscheck?.path || groups.includes('syscheck')) category = 'file_integrity';
  else if (groups.some((g) => ['authentication_failed', 'authentication_success', 'pam', 'sshd', 'win_authentication'].includes(g)))
    category = 'authentication';
  else if (groups.some((g) => ['dns', 'named'].includes(g))) category = 'dns';
  else if (groups.some((g) => ['firewall', 'suricata', 'ids', 'network'].includes(g))) category = 'network';

  const hostname = raw.agent?.name || 'wazuh-agent-host';
  const sourceIp = raw.data?.srcip || raw.data?.win?.eventdata?.ipAddress || raw.agent?.ip;
  const destIp = raw.data?.dstip || raw.agent?.ip;
  const username = raw.data?.dstuser || raw.data?.srcuser || raw.data?.win?.eventdata?.targetUserName;
  const commandLine = raw.data?.command || raw.data?.win?.eventdata?.commandLine || raw.full_log?.slice(0, 300);
  const processName = raw.data?.win?.eventdata?.image;

  const mitreId = raw.rule?.mitre?.id?.[0];
  const mitreTactic = raw.rule?.mitre?.tactic?.[0];
  const mitreName = raw.rule?.mitre?.technique?.[0];

  const desc = raw.rule?.description || raw.full_log || 'Wazuh security alert';
  const summary = raw.syscheck?.path ? `Wazuh FIM (${raw.syscheck.event || 'modified'}): ${raw.syscheck.path} — ${desc}` : desc;

  const event: SecurityEventRecord = {
    id: `wazuh_${raw.id || Date.now()}_${crypto.randomBytes(3).toString('hex')}`,
    endpointId: raw.agent?.id ? `wazuh_${raw.agent.id}` : `ep_${hostname}`,
    hostname,
    source: 'Wazuh',
    category,
    severity,
    action: `WAZUH_RULE_${raw.rule?.id || 'EVENT'}`,
    summary: summary.slice(0, 500),
    sourceIp,
    destIp,
    sourcePort: raw.data?.srcport ? Number(raw.data.srcport) : undefined,
    destPort: raw.data?.dstport ? Number(raw.data.dstport) : undefined,
    protocol: raw.data?.protocol,
    username,
    processName,
    commandLine,
    isDemo: false,
    mitreTactic,
    mitreTechniqueId: mitreId,
    mitreTechniqueName: mitreName,
    timestampIso: raw.timestamp || new Date().toISOString(),
    orgId: 'apt-sentinel',
    createdBy: 'wazuh-collector',
  };

  const featureHints: Partial<MlFeatureVector> = {};
  if (groups.includes('authentication_failed') || level >= 10) {
    featureHints.failed_auth_ratio = groups.includes('authentication_failed') ? 0.85 : 0.2;
    featureHints.login_freq_per_min = groups.includes('authentication_failed') ? 32 : 4;
  }
  if (level >= 11 && category === 'process') {
    featureHints.process_entropy = 6.2;
  }

  return { event, featureHints };
}

export async function pollWazuhManagerAgents(params: {
  baseUrl?: string;
  username?: string;
  password?: string;
  allowEnvPrivate?: boolean;
}): Promise<{
  connected: boolean;
  agents: Array<{ id: string; name: string; ip: string; os: string; status: string; version: string }>;
  error?: string;
}> {
  const urlStr = params.baseUrl?.trim() || process.env.WAZUH_API_URL || '';
  const user = params.username?.trim() || process.env.WAZUH_API_USER || '';
  const pass = params.password?.trim() || process.env.WAZUH_API_PASSWORD || '';

  if (!urlStr || !user || !pass) {
    return {
      connected: false,
      agents: [],
      error: 'Wazuh Manager credentials not configured (WAZUH_API_URL / WAZUH_API_USER / WAZUH_API_PASSWORD).',
    };
  }

  // Enforce SSRF validation on user-provided URLs (env URLs are server-controlled)
  if (!params.allowEnvPrivate && params.baseUrl) {
    const check = validateExternalIntegrationUrl(urlStr);
    if (!check.ok) {
      return { connected: false, agents: [], error: check.error };
    }
  }

  try {
    const base = urlStr.replace(/\/+$/, '');
    const authResp = await fetch(`${base}/security/user/authenticate?raw=true`, {
      method: 'POST',
      headers: {
        Authorization: `Basic ${Buffer.from(`${user}:${pass}`).toString('base64')}`,
      },
    });
    if (!authResp.ok) {
      return {
        connected: false,
        agents: [],
        error: `Wazuh authentication failed (HTTP ${authResp.status}).`,
      };
    }
    const jwt = (await authResp.text()).trim();
    const agentsResp = await fetch(`${base}/agents?limit=50`, {
      headers: { Authorization: `Bearer ${jwt}` },
    });
    if (!agentsResp.ok) {
      return {
        connected: false,
        agents: [],
        error: `Wazuh /agents query failed (HTTP ${agentsResp.status}).`,
      };
    }
    const json = (await agentsResp.json()) as {
      data?: {
        affected_items?: Array<{
          id?: string;
          name?: string;
          ip?: string;
          os?: { name?: string; platform?: string; version?: string };
          status?: string;
          version?: string;
        }>;
      };
    };
    const items = json.data?.affected_items || [];
    return {
      connected: true,
      agents: items.map((a) => ({
        id: a.id || '000',
        name: a.name || 'unknown',
        ip: a.ip || '0.0.0.0',
        os: a.os?.name || a.os?.platform || 'Linux',
        status: a.status || 'disconnected',
        version: a.version || 'Wazuh',
      })),
    };
  } catch (err) {
    return {
      connected: false,
      agents: [],
      error: err instanceof Error ? err.message : 'Unable to reach Wazuh Manager API.',
    };
  }
}
