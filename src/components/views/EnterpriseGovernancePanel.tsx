import { useCallback, useEffect, useState } from 'react';
import { Building2, Database, KeyRound, Lock, Play, Plug, RefreshCw, ShieldCheck } from 'lucide-react';
import { safeFetchJson } from '../../lib/apiClient.ts';
import type { UserRole } from '../../types/soc.ts';

interface TenantProfile {
  id: number;
  tenantUid: string;
  companyName: string;
  slug: string;
  isolationMode: string;
  userCount: number;
  deviceCount: number;
  alertCount: number;
}

interface PlaybookItem {
  playbookUid: string;
  name: string;
  description: string;
  triggerSeverity: string;
  actionType: string;
  requireAdminApproval: boolean;
  enabled: boolean;
  executionCount: number;
}

interface PluginItem {
  plugin_id: string;
  name: string;
  version: string;
  category: string;
  enabled: boolean;
}

export function EnterpriseGovernancePanel({ userRole }: { userRole: UserRole }) {
  const isAdmin = ['Super Administrator', 'Security Administrator', 'CEO', 'IT Manager'].includes(userRole);
  const [tenant, setTenant] = useState<TenantProfile | null>(null);
  const [posture, setPosture] = useState<Record<string, unknown> | null>(null);
  const [esStatus, setEsStatus] = useState<{ status: string; message: string } | null>(null);
  const [playbooks, setPlaybooks] = useState<PlaybookItem[]>([]);
  const [plugins, setPlugins] = useState<PluginItem[]>([]);
  const [ruleVersions, setRuleVersions] = useState<Array<{ versionTag: string; changeSummary: string; createdAt: string }>>([]);
  const [mlVersions, setMlVersions] = useState<Array<{ modelVersion: string; dataset: string; isActive: boolean }>>([]);
  const [mfaSetup, setMfaSetup] = useState<{ secret: string; otpauthUri: string } | null>(null);
  const [mfaCode, setMfaCode] = useState('');
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const loadAll = useCallback(async () => {
    try {
      const [tRes, pRes, esRes, pbRes, plRes, rvRes, mvRes] = await Promise.all([
        safeFetchJson<{ tenant: TenantProfile }>('/api/v1/tenants/me'),
        safeFetchJson<Record<string, unknown>>('/api/v1/enterprise/security-posture'),
        safeFetchJson<{ status: string; message: string }>('/api/v1/integrations/elasticsearch/status'),
        safeFetchJson<{ playbooks: PlaybookItem[] }>('/api/v1/playbooks'),
        safeFetchJson<{ plugins: PluginItem[] }>('/api/v1/enterprise/plugins'),
        safeFetchJson<{ versions: Array<{ versionTag: string; changeSummary: string; createdAt: string }> }>('/api/v1/enterprise/rules/versions'),
        safeFetchJson<{ versions: Array<{ modelVersion: string; dataset: string; isActive: boolean }> }>('/api/v1/enterprise/ml/versions'),
      ]);
      setTenant(tRes.tenant);
      setPosture(pRes);
      setEsStatus(esRes);
      setPlaybooks(pbRes.playbooks || []);
      setPlugins(plRes.plugins || []);
      setRuleVersions(rvRes.versions || []);
      setMlVersions(mvRes.versions || []);
    } catch {
      // handled silently
    }
  }, []);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const handleMfaSetup = async () => {
    setError(null);
    const res = await safeFetchJson<{ secret: string; otpauthUri: string }>('/api/auth/mfa/setup', { method: 'POST' });
    setMfaSetup(res);
  };

  const handleMfaVerify = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      await safeFetchJson('/api/auth/mfa/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ code: mfaCode }),
      });
      setNotice('TOTP MFA enabled and encrypted at rest on your account.');
      setMfaSetup(null);
      setMfaCode('');
      void loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'MFA verification failed.');
    }
  };

  const handleBackup = async () => {
    setError(null);
    try {
      const res = await safeFetchJson<{ backupUid: string; sizeBytes: number; sha256: string }>('/api/v1/enterprise/backup', {
        method: 'POST',
      });
      setNotice(`Backup created: ${res.backupUid} (${res.sizeBytes} bytes, SHA-256 ${res.sha256.slice(0, 16)}...)`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Backup failed.');
    }
  };

  const handleRunPlaybook = async (uid: string) => {
    setError(null);
    try {
      const res = await safeFetchJson<{ actionType: string; target: string }>(`/api/v1/playbooks/${uid}/execute`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ target: 'manual-soc-trigger', confirm_approval: true }),
      });
      setNotice(`Executed approved playbook '${res.actionType}' cleanly.`);
      void loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Playbook execution failed.');
    }
  };

  return (
    <div className="p-5 rounded-md bg-[#09180F] border border-[#04BF55]/30 space-y-5 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="text-base font-bold text-[#FFFFFF] flex items-center gap-2">
            <Building2 className="w-4 h-4 text-[#04BF55]" />
            Enterprise Multi-Tenant Governance, MFA, Playbooks &amp; Versioning (/api/v1)
          </h2>
          <p className="text-[#8EB89C] mt-0.5">
            Company isolation, RFC 6238 TOTP MFA, Elasticsearch SIEM status, configurable playbooks, SQLite/PG backup &amp; plugin architecture.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void loadAll()}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-[#0D2215] border border-[#04BF55]/35 text-[#12DB69]"
        >
          <RefreshCw className="w-3.5 h-3.5" />
          Refresh Governance
        </button>
      </div>

      {notice && <div className="p-2.5 rounded bg-[#04BF55]/15 border border-[#04BF55]/40 font-mono text-[#12DB69]">{notice}</div>}
      {error && <div className="p-2.5 rounded bg-[#FF5252]/15 border border-[#FF5252]/40 font-mono text-[#FF8A8A]">{error}</div>}

      {/* Tenant & Elasticsearch & Encryption Cards */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
        <div className="p-3.5 rounded bg-[#0D2215]/70 border border-[#04BF55]/25 space-y-1">
          <div className="font-semibold text-[#FFFFFF] flex items-center gap-1.5">
            <Building2 className="w-3.5 h-3.5 text-[#04BF55]" />
            Active Company Tenant
          </div>
          <div className="font-mono text-[#12DB69]">{tenant?.companyName || 'Default Organization'} (ID #{tenant?.id ?? 1})</div>
          <div className="font-mono text-[#8EB89C]">
            Users: {tenant?.userCount ?? 0} · Devices: {tenant?.deviceCount ?? 0} · Alerts: {tenant?.alertCount ?? 0}
          </div>
        </div>

        <div className="p-3.5 rounded bg-[#0D2215]/70 border border-[#04BF55]/25 space-y-1">
          <div className="font-semibold text-[#FFFFFF] flex items-center gap-1.5">
            <Database className="w-3.5 h-3.5 text-[#04BF55]" />
            Elasticsearch SIEM Adapter
          </div>
          <div className={`font-mono uppercase ${esStatus?.status === 'connected' ? 'text-[#12DB69]' : 'text-[#FDE047]'}`}>
            {esStatus?.status || 'not_configured'}
          </div>
          <div className="text-[#8EB89C]">{esStatus?.message}</div>
        </div>

        <div className="p-3.5 rounded bg-[#0D2215]/70 border border-[#04BF55]/25 space-y-1.5">
          <div className="font-semibold text-[#FFFFFF] flex items-center gap-1.5">
            <ShieldCheck className="w-3.5 h-3.5 text-[#04BF55]" />
            Encryption, MFA &amp; Backup
          </div>
          <div className="font-mono text-[#8EB89C]">
            {(posture?.encryption as { fieldEncryption?: string } | undefined)?.fieldEncryption || 'HMAC-SHA256-CTR'} · Dialect:{' '}
            {String(posture?.databaseDialect || 'sqlite')}
          </div>
          <div className="flex flex-wrap gap-2 pt-1">
            <button type="button" onClick={() => void handleMfaSetup()} className="px-2.5 py-1 rounded bg-[#09180F] border border-[#04BF55]/40 text-[#12DB69]">
              <KeyRound className="w-3 h-3 inline mr-1" />
              Setup TOTP MFA
            </button>
            {isAdmin && (
              <button type="button" onClick={() => void handleBackup()} className="px-2.5 py-1 rounded bg-[#04A84B] text-[#FFFFFF] font-semibold">
                Create Backup
              </button>
            )}
          </div>
        </div>
      </div>

      {mfaSetup && (
        <form onSubmit={handleMfaVerify} className="p-3.5 rounded bg-[#0D2215] border border-[#04BF55]/40 space-y-2 font-mono">
          <div className="text-[#12DB69] font-semibold">Authenticator TOTP Secret: {mfaSetup.secret}</div>
          <div className="text-[#8EB89C] break-all text-[11px]">{mfaSetup.otpauthUri}</div>
          <div className="flex gap-2">
            <input
              type="text"
              value={mfaCode}
              onChange={(e) => setMfaCode(e.target.value)}
              placeholder="Enter 6-digit TOTP code"
              className="px-3 py-1.5 rounded bg-[#09180F] border border-[#04BF55]/30 text-[#FFFFFF]"
            />
            <button type="submit" className="px-3 py-1.5 rounded bg-[#04A84B] text-[#FFFFFF] font-semibold">
              Verify &amp; Enable MFA
            </button>
          </div>
        </form>
      )}

      {/* Defense Playbooks & Plugins / Versions */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="p-3.5 rounded bg-[#0D2215]/60 border border-[#04BF55]/20 space-y-2">
          <div className="font-semibold text-[#FFFFFF] flex items-center gap-1.5">
            <Lock className="w-3.5 h-3.5 text-[#04BF55]" />
            Automated Defense Playbooks (Approval-Gated)
          </div>
          <div className="space-y-2">
            {playbooks.map((pb) => (
              <div key={pb.playbookUid} className="p-2.5 rounded bg-[#09180F] border border-[#04BF55]/20 flex items-center justify-between gap-2">
                <div>
                  <div className="font-semibold text-[#FFFFFF]">{pb.name}</div>
                  <div className="text-[#8EB89C] font-mono">
                    Trigger: {pb.triggerSeverity} · Action: {pb.actionType} · Runs: {pb.executionCount}
                  </div>
                </div>
                {isAdmin && (
                  <button
                    type="button"
                    onClick={() => void handleRunPlaybook(pb.playbookUid)}
                    className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-[#04A84B] text-[#FFFFFF] font-semibold shrink-0"
                  >
                    <Play className="w-3 h-3" />
                    Approve &amp; Run
                  </button>
                )}
              </div>
            ))}
          </div>
        </div>

        <div className="p-3.5 rounded bg-[#0D2215]/60 border border-[#04BF55]/20 space-y-2">
          <div className="font-semibold text-[#FFFFFF] flex items-center gap-1.5">
            <Plug className="w-3.5 h-3.5 text-[#04BF55]" />
            Extensible Plugins, Rule Versions ({ruleVersions.length}) &amp; ML Versions ({mlVersions.length})
          </div>
          <div className="space-y-1.5 max-h-48 overflow-y-auto font-mono">
            {plugins.map((pl) => (
              <div key={pl.plugin_id} className="flex items-center justify-between px-2 py-1 rounded bg-[#09180F] border border-[#04BF55]/15">
                <span className="text-[#EBF5EE]">
                  {pl.name} <span className="text-[#8EB89C]">v{pl.version}</span>
                </span>
                <span className={pl.enabled ? 'text-[#12DB69]' : 'text-[#8EB89C]'}>
                  {pl.enabled ? 'ACTIVE' : 'DISABLED'}
                </span>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
