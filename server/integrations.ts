import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import type { IntegrationStatus } from '../src/types/soc.ts';
import { getMlMetrics } from './detectionEngine.ts';

function isPrivateOrLoopbackHost(hostname: string): boolean {
  const lower = hostname.toLowerCase();
  if (
    lower === 'localhost' ||
    lower === '::1' ||
    lower.endsWith('.local') ||
    lower.endsWith('.internal') ||
    lower === 'metadata.google.internal'
  ) {
    return true;
  }
  if (net.isIPv4(lower)) {
    const parts = lower.split('.').map(Number);
    if (parts[0] === 127) return true;
    if (parts[0] === 10) return true;
    if (parts[0] === 169 && parts[1] === 254) return true;
    if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) return true;
    if (parts[0] === 192 && parts[1] === 168) return true;
    if (parts[0] === 0) return true;
  }
  if (net.isIPv6(lower)) {
    if (lower === '::1' || lower.startsWith('fe80:') || lower.startsWith('fc') || lower.startsWith('fd')) {
      return true;
    }
  }
  return false;
}

export function validateExternalIntegrationUrl(rawUrl: string): { ok: boolean; url?: URL; error?: string } {
  if (!rawUrl || !rawUrl.trim()) {
    return { ok: false, error: 'Integration URL is empty.' };
  }
  try {
    const parsed = new URL(rawUrl.trim());
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
      return { ok: false, error: 'Only http:// and https:// schemes are permitted.' };
    }
    if (isPrivateOrLoopbackHost(parsed.hostname)) {
      return {
        ok: false,
        error:
          'Loopback and private RFC1918/link-local addresses are blocked by outbound SSRF protection. Configure on-premise collectors via server environment variables.',
      };
    }
    return { ok: true, url: parsed };
  } catch {
    return { ok: false, error: 'Invalid URL format.' };
  }
}

const lastSyncTimestamps: Partial<Record<IntegrationStatus['provider'], string>> = {};

export function markIntegrationSynced(provider: IntegrationStatus['provider']) {
  lastSyncTimestamps[provider] = new Date().toISOString();
}

function isConfiguredEndpoint(rawUrl?: string): boolean {
  const val = rawUrl?.trim() || '';
  if (!val) return false;
  const upper = val.toUpperCase();
  if (
    upper.includes('YOUR_SERVER_IP') ||
    upper.includes('YOUR_') ||
    upper.includes('<') ||
    upper.includes('EXAMPLE.COM') ||
    upper.includes('CHANGE_ME')
  ) {
    return false;
  }
  return true;
}

export function getEnvIntegrationStatuses(): IntegrationStatus[] {
  const now = new Date().toISOString();
  const suriPath = process.env.SURICATA_EVE_LOG_PATH?.trim() || '';
  const zeekDir = process.env.ZEEK_LOG_DIR?.trim() || '';
  const pyUrl = process.env.PYTHON_DETECTION_URL?.trim() || '';

  const defs: Array<{
    provider: IntegrationStatus['provider'];
    name: string;
    envUrl?: string;
    localExists?: boolean;
    hint: string;
  }> = [
    {
      provider: 'wazuh',
      name: 'Wazuh Manager API (Optional Connector)',
      envUrl: process.env.WAZUH_API_URL,
      hint: 'NOT CONNECTED — Platform runs independently with the Python Security Engine. Set WAZUH_API_URL, WAZUH_API_USER, and WAZUH_API_PASSWORD later when ready to link Wazuh.',
    },
    {
      provider: 'suricata',
      name: 'Suricata IDS (EVE JSON)',
      envUrl: suriPath,
      localExists: suriPath ? fs.existsSync(path.resolve(suriPath)) : false,
      hint: 'Set SURICATA_EVE_LOG_PATH or stream EVE JSON alerts via sentinel_agent.py / /api/ingest/suricata-eve.',
    },
    {
      provider: 'zeek',
      name: 'Zeek Network Monitor',
      envUrl: zeekDir,
      localExists: zeekDir ? fs.existsSync(path.resolve(zeekDir)) : false,
      hint: 'Set ZEEK_LOG_DIR (conn.log / dns.log / http.log / notice.log) or stream via sentinel_agent.py / /api/ingest/zeek.',
    },
    {
      provider: 'opencti',
      name: 'OpenCTI Threat Intelligence',
      envUrl: process.env.OPENCTI_URL,
      hint: 'Set OPENCTI_URL and OPENCTI_TOKEN on the server to enable live GraphQL STIX2 lookups.',
    },
    {
      provider: 'python_detection',
      name: 'Python Security & AI Detection Engine',
      envUrl: pyUrl || 'local://ml/python_security_engine.py',
      localExists: true,
      hint: 'Independent Python 3.11 Monitoring, Configurable Rules & Scikit-Learn ML Engine active (no Wazuh required).',
    },
    {
      provider: 'elasticsearch',
      name: 'Elasticsearch Event Store',
      envUrl: process.env.ELASTICSEARCH_URL,
      hint: 'Set ELASTICSEARCH_URL and ELASTICSEARCH_API_KEY for full-text security log indexing.',
    },
  ];

  return defs.map((item) => {
    const configured = isConfiguredEndpoint(item.envUrl);
    if (!configured) {
      return {
        provider: item.provider,
        name: item.name,
        status: 'not_configured',
        endpointUrl: '',
        message: item.provider === 'wazuh' ? item.hint : `Not Configured. ${item.hint}`,
        checkedAt: now,
        lastSyncedAt: lastSyncTimestamps[item.provider],
      };
    }

    if (item.provider === 'python_detection' && !pyUrl) {
      return {
        provider: item.provider,
        name: item.name,
        status: 'connected',
        endpointUrl: 'local://ml/python_security_engine.py',
        message: 'Independent Python 3.11 Monitoring, Configurable Rule & ML Engine active (no Wazuh required).',
        checkedAt: now,
        lastSyncedAt: lastSyncTimestamps[item.provider] || now,
      };
    }

    if ((item.provider === 'suricata' || item.provider === 'zeek') && item.envUrl && !item.envUrl.startsWith('http')) {
      return {
        provider: item.provider,
        name: item.name,
        status: item.localExists ? 'connected' : 'disconnected',
        endpointUrl: item.envUrl,
        message: item.localExists
          ? `Local log path verified on server (${item.envUrl}).`
          : `Configured path "${item.envUrl}" not found on this host.`,
        checkedAt: now,
        lastSyncedAt: lastSyncTimestamps[item.provider],
      };
    }

    return {
      provider: item.provider,
      name: item.name,
      status: 'disconnected',
      endpointUrl: item.envUrl!,
      message: `Configured (${item.envUrl}); run Test Connection to verify reachability and credentials.`,
      checkedAt: now,
      lastSyncedAt: lastSyncTimestamps[item.provider],
    };
  });
}

export function getWazuhConnectorStatus() {
  const rawUrl = process.env.WAZUH_API_URL?.trim() || '';
  const configured = isConfiguredEndpoint(rawUrl);
  const syncedAt = lastSyncTimestamps.wazuh ?? null;
  const connected = configured && Boolean(syncedAt);
  return {
    connected,
    configured,
    integrationReady: true,
    status: connected ? 'CONNECTED' : 'NOT CONNECTED',
    endpointUrl: configured ? rawUrl : '',
    webhookEndpoint: '/api/wazuh/alerts',
    lastSyncedAt: syncedAt,
    message: connected
      ? 'Wazuh Manager connected and actively synced.'
      : 'NOT CONNECTED — No Wazuh Manager server configured. APT Sentinel is monitoring devices independently using the Python Security Engine.',
  };
}

export async function testExternalEndpoint(
  provider: IntegrationStatus['provider'],
  endpointUrl: string,
  options?: { username?: string; password?: string; token?: string },
): Promise<IntegrationStatus> {
  const checkedAt = new Date().toISOString();
  const nameMap: Record<IntegrationStatus['provider'], string> = {
    wazuh: 'Wazuh Manager API',
    suricata: 'Suricata IDS (EVE JSON)',
    zeek: 'Zeek Network Monitor',
    opencti: 'OpenCTI Threat Intelligence',
    python_detection: 'Python AI Detection Service',
    elasticsearch: 'Elasticsearch Event Store',
  };

  // Embedded Python detection service check when no external PYTHON_DETECTION_URL is supplied
  if (provider === 'python_detection' && (!endpointUrl || endpointUrl.startsWith('local://'))) {
    try {
      const metrics = await getMlMetrics();
      markIntegrationSynced('python_detection');
      return {
        provider,
        name: nameMap[provider],
        status: 'connected',
        endpointUrl: 'local://ml/apt_ml_engine.py',
        message: `Python ML engine healthy (${metrics.dataset}, RF Accuracy ${(metrics.randomForest.accuracy * 100).toFixed(2)}%).`,
        checkedAt,
        lastSyncedAt: lastSyncTimestamps.python_detection,
      };
    } catch (err) {
      return {
        provider,
        name: nameMap[provider],
        status: 'error',
        endpointUrl: 'local://ml/apt_ml_engine.py',
        message: err instanceof Error ? err.message : 'Python ML engine probe failed.',
        checkedAt,
      };
    }
  }

  // Server-configured file path probes for Suricata/Zeek when no public HTTP collector URL is given
  if ((provider === 'suricata' || provider === 'zeek') && !endpointUrl.trim()) {
    const envPath =
      provider === 'suricata' ? process.env.SURICATA_EVE_LOG_PATH?.trim() : process.env.ZEEK_LOG_DIR?.trim();
    if (!envPath) {
      return {
        provider,
        name: nameMap[provider],
        status: 'not_configured',
        endpointUrl: '',
        message: `Not Configured. Set ${provider === 'suricata' ? 'SURICATA_EVE_LOG_PATH' : 'ZEEK_LOG_DIR'} or run sentinel_agent.py on the collector host.`,
        checkedAt,
      };
    }
    const exists = fs.existsSync(path.resolve(envPath));
    if (exists) markIntegrationSynced(provider);
    return {
      provider,
      name: nameMap[provider],
      status: exists ? 'connected' : 'disconnected',
      endpointUrl: envPath,
      message: exists
        ? `Verified local ${provider} log source at ${envPath}.`
        : `Path "${envPath}" is not present on this runtime filesystem.`,
      checkedAt,
      lastSyncedAt: lastSyncTimestamps[provider],
    };
  }

  const effectiveUrl =
    endpointUrl.trim() ||
    (provider === 'wazuh'
      ? process.env.WAZUH_API_URL || ''
      : provider === 'opencti'
        ? process.env.OPENCTI_URL || ''
        : provider === 'elasticsearch'
          ? process.env.ELASTICSEARCH_URL || ''
          : provider === 'python_detection'
            ? process.env.PYTHON_DETECTION_URL || ''
            : '');

  if (!isConfiguredEndpoint(effectiveUrl)) {
    return {
      provider,
      name: nameMap[provider],
      status: 'not_configured',
      endpointUrl: '',
      message:
        provider === 'wazuh'
          ? 'NOT CONNECTED — No real Wazuh Manager server is configured. APT Sentinel runs independently with the Python Security Engine.'
          : 'Not Configured. Provide an endpoint URL or set server environment variables.',
      checkedAt,
    };
  }

  // Allow server env URLs (which may be Docker/internal) while strictly validating user-supplied URLs for SSRF
  const isUserProvided = Boolean(endpointUrl.trim());
  if (isUserProvided) {
    const validated = validateExternalIntegrationUrl(effectiveUrl);
    if (!validated.ok) {
      return {
        provider,
        name: nameMap[provider],
        status: 'error',
        endpointUrl: effectiveUrl,
        message: validated.error ?? 'Invalid integration URL.',
        checkedAt,
      };
    }
  }

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 5000);
    const cleanBase = effectiveUrl.replace(/\/+$/, '');

    // Provider-specific real authentication & health probes
    if (provider === 'wazuh') {
      const user = options?.username?.trim() || process.env.WAZUH_API_USER?.trim() || '';
      const pass = options?.password?.trim() || process.env.WAZUH_API_PASSWORD?.trim() || '';
      if (user && pass) {
        const authResp = await fetch(`${cleanBase}/security/user/authenticate?raw=true`, {
          method: 'POST',
          signal: controller.signal,
          headers: { Authorization: `Basic ${Buffer.from(`${user}:${pass}`).toString('base64')}` },
        });
        clearTimeout(timer);
        if (authResp.ok) {
          markIntegrationSynced('wazuh');
          return {
            provider,
            name: nameMap[provider],
            status: 'connected',
            endpointUrl: effectiveUrl,
            message: 'Wazuh Manager authenticated successfully via JWT.',
            checkedAt,
            lastSyncedAt: lastSyncTimestamps.wazuh,
          };
        }
        if (authResp.status === 401 || authResp.status === 403) {
          return {
            provider,
            name: nameMap[provider],
            status: 'auth_failed',
            endpointUrl: effectiveUrl,
            message: `Authentication Failed (HTTP ${authResp.status}). Verify Wazuh API username and password.`,
            checkedAt,
          };
        }
        return {
          provider,
          name: nameMap[provider],
          status: 'error',
          endpointUrl: effectiveUrl,
          message: `Wazuh API returned HTTP ${authResp.status}.`,
          checkedAt,
        };
      }
    }

    if (provider === 'opencti') {
      const token = options?.token?.trim() || process.env.OPENCTI_TOKEN?.trim() || '';
      if (token) {
        const gqlResp = await fetch(`${cleanBase}/graphql`, {
          method: 'POST',
          signal: controller.signal,
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
          body: JSON.stringify({ query: '{ about { version } }' }),
        });
        clearTimeout(timer);
        if (gqlResp.ok) {
          const json = (await gqlResp.json()) as { data?: { about?: { version?: string } }; errors?: unknown[] };
          if (json.data?.about) {
            markIntegrationSynced('opencti');
            return {
              provider,
              name: nameMap[provider],
              status: 'connected',
              endpointUrl: effectiveUrl,
              message: `OpenCTI GraphQL connected (v${json.data.about.version || 'unknown'}).`,
              checkedAt,
              lastSyncedAt: lastSyncTimestamps.opencti,
            };
          }
          return {
            provider,
            name: nameMap[provider],
            status: 'auth_failed',
            endpointUrl: effectiveUrl,
            message: 'Authentication Failed: OpenCTI rejected the GraphQL token or query.',
            checkedAt,
          };
        }
        if (gqlResp.status === 401 || gqlResp.status === 403) {
          return {
            provider,
            name: nameMap[provider],
            status: 'auth_failed',
            endpointUrl: effectiveUrl,
            message: `Authentication Failed (HTTP ${gqlResp.status}). Check OPENCTI_TOKEN.`,
            checkedAt,
          };
        }
      }
    }

    const probeUrl =
      provider === 'python_detection'
        ? `${cleanBase}/health`
        : provider === 'elasticsearch'
          ? `${cleanBase}/_cluster/health`
          : cleanBase;

    const response = await fetch(probeUrl, {
      method: 'GET',
      signal: controller.signal,
      headers: { Accept: 'application/json' },
    });
    clearTimeout(timer);

    if (response.ok) {
      markIntegrationSynced(provider);
      return {
        provider,
        name: nameMap[provider],
        status: 'connected',
        endpointUrl: effectiveUrl,
        message: `Connected cleanly (HTTP ${response.status}).`,
        checkedAt,
        lastSyncedAt: lastSyncTimestamps[provider],
      };
    }
    if (response.status === 401 || response.status === 403) {
      return {
        provider,
        name: nameMap[provider],
        status: 'auth_failed',
        endpointUrl: effectiveUrl,
        message: `Endpoint reachable but Authentication Failed (HTTP ${response.status}). Supply valid credentials.`,
        checkedAt,
      };
    }
    return {
      provider,
      name: nameMap[provider],
      status: 'error',
      endpointUrl: effectiveUrl,
      message: `Endpoint responded with HTTP ${response.status} (${response.statusText}).`,
      checkedAt,
    };
  } catch (err) {
    return {
      provider,
      name: nameMap[provider],
      status: 'disconnected',
      endpointUrl: effectiveUrl,
      message: `Disconnected: ${err instanceof Error ? err.message : 'Host unreachable or timed out.'}`,
      checkedAt,
    };
  }
}
