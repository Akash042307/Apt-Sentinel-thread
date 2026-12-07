import { useEffect, useState } from 'react';
import { FolderLock, KeyRound, RefreshCw, ShieldBan } from 'lucide-react';
import { safeFetchJson } from '../../lib/apiClient.ts';
import type { UserRole } from '../../types/soc.ts';

interface LoginSysmonResponse {
  webLoginHistory: Array<{ id: number; email: string; success: boolean; reason?: string; ipAddress?: string; timestampIso: string }>;
  sysmonStatus: string;
  sysmonEvents: Array<Record<string, unknown>>;
  windowsLogonStatus: string;
  windowsLogonEvents: Array<Record<string, unknown>>;
}

interface FirewallResponse {
  status: string;
  profiles: Array<Record<string, unknown>>;
  rules: Array<Record<string, unknown>>;
  actionHistory: Array<{
    id: string;
    actionType: string;
    targetIp: string;
    direction: string;
    ruleName: string;
    reason: string;
    status: string;
    executedBy: string;
    commandOutput?: string;
    createdAt: string;
  }>;
}

interface FimResponse {
  monitoredRoots: string[];
  baselineCount: number;
  events: Array<{
    eventId: string;
    watchRoot: string;
    filePath: string;
    changeType: string;
    previousSha256?: string | null;
    currentSha256?: string | null;
    severity: string;
    detectedAt: string;
  }>;
}

export function HostDefenseView({ userRole }: { userRole: UserRole }) {
  const [loginSysmon, setLoginSysmon] = useState<LoginSysmonResponse | null>(null);
  const [firewall, setFirewall] = useState<FirewallResponse | null>(null);
  const [fim, setFim] = useState<FimResponse | null>(null);

  const [fimPath, setFimPath] = useState('');
  const [fwIp, setFwIp] = useState('');
  const [fwType, setFwType] = useState<'block_ip' | 'allow_ip'>('block_ip');
  const [fwReason, setFwReason] = useState('');
  const [fwConfirm, setFwConfirm] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const isAdmin = userRole === 'Super Administrator' || userRole === 'Security Administrator';
  const canScan = userRole !== 'Read-Only Viewer';

  const loadAll = () => {
    void safeFetchJson<LoginSysmonResponse>('/api/apd/login-sysmon').then(setLoginSysmon).catch(() => undefined);
    void safeFetchJson<FirewallResponse>('/api/apd/firewall').then(setFirewall).catch(() => undefined);
    void safeFetchJson<FimResponse>('/api/apd/fim/status').then(setFim).catch(() => undefined);
  };

  useEffect(() => {
    loadAll();
  }, []);

  const handleFimScan = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!fimPath.trim() || !canScan) return;
    setBusy(true);
    setNotice(null);
    try {
      const res = await safeFetchJson<{ watchRoot: string; mode: string; filesIndexed: number; changesDetected: number }>('/api/apd/fim/scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ path: fimPath.trim(), createBaselineIfMissing: true }),
      });
      setNotice(`FIM (${res.mode}) on ${res.watchRoot}: ${res.filesIndexed} file(s) hashed, ${res.changesDetected} integrity change(s) detected.`);
      loadAll();
    } catch (err) {
      setNotice(err instanceof Error ? err.message : 'FIM scan failed.');
    } finally {
      setBusy(false);
    }
  };

  const handleFirewallAction = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!fwIp.trim() || !isAdmin) return;
    setBusy(true);
    setNotice(null);
    try {
      const res = await safeFetchJson<{ actionType: string; targetIp: string; status: string; commandOutput?: string }>('/api/apd/firewall/action', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          actionType: fwType,
          targetIp: fwIp.trim(),
          direction: 'in',
          reason: fwReason.trim() || 'Authorized SOC firewall policy update',
          confirm: fwConfirm,
        }),
      });
      setNotice(`Firewall ${res.actionType} (${res.targetIp}) -> ${res.status}${res.commandOutput ? ` | ${res.commandOutput}` : ''}`);
      setFwConfirm(false);
      loadAll();
    } catch (err) {
      setNotice(err instanceof Error ? err.message : 'Firewall action failed.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold text-[#FFFFFF]">Host Defense: Login Security, Sysmon, Firewall &amp; FIM</h1>
          <p className="text-xs text-[#8EB89C] mt-1">
            Real Windows Event Log (4624/4625 &amp; Sysmon), Windows Defender Firewall inspection + confirmed rule control,
            and SHA-256 File Integrity Monitoring.
          </p>
        </div>
        <button
          type="button"
          onClick={loadAll}
          className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-semibold rounded-md bg-[#09180F] hover:bg-[#04A84B] text-[#FFFFFF] border border-[#04BF55]/30 transition-colors w-fit"
        >
          <RefreshCw className="w-3.5 h-3.5" />
          Refresh Telemetry
        </button>
      </div>

      {notice && (
        <div className="p-3 rounded-md bg-[#09180F] border border-[#04BF55]/40 text-xs font-mono text-[#12DB69]">{notice}</div>
      )}

      {/* Status Strip */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs">
        <div className="p-4 rounded-md bg-[#09180F] border border-[#04BF55]/25 space-y-1">
          <div className="font-semibold text-[#FFFFFF] flex items-center gap-2">
            <KeyRound className="w-4 h-4 text-[#04BF55]" />
            Windows Logon (4624 / 4625)
          </div>
          <div className="font-mono text-[#12DB69]">{loginSysmon?.windowsLogonStatus || 'loading'}</div>
          <div className="text-[#8EB89C]">{loginSysmon?.windowsLogonEvents.length ?? 0} Windows event(s) collected</div>
        </div>
        <div className="p-4 rounded-md bg-[#09180F] border border-[#04BF55]/25 space-y-1">
          <div className="font-semibold text-[#FFFFFF] flex items-center gap-2">
            <ShieldBan className="w-4 h-4 text-[#04BF55]" />
            Sysmon &amp; Defender Firewall
          </div>
          <div className="text-[#8EB89C]">
            Sysmon: <span className="font-mono text-[#FACC15]">{loginSysmon?.sysmonStatus || 'loading'}</span> · Firewall:{' '}
            <span className="font-mono text-[#12DB69]">{firewall?.status || 'loading'}</span>
          </div>
          <div className="text-[#8EB89C]">{firewall?.profiles.length ?? 0} profile(s), {firewall?.rules.length ?? 0} active rules sampled</div>
        </div>
        <div className="p-4 rounded-md bg-[#09180F] border border-[#04BF55]/25 space-y-1">
          <div className="font-semibold text-[#FFFFFF] flex items-center gap-2">
            <FolderLock className="w-4 h-4 text-[#04BF55]" />
            File Integrity Monitoring (SHA-256)
          </div>
          <div className="font-mono text-[#12DB69]">{fim?.baselineCount ?? 0} files baselined</div>
          <div className="text-[#8EB89C]">{fim?.events.length ?? 0} file integrity change event(s)</div>
        </div>
      </div>

      {/* FIM & Firewall Controls */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 text-xs">
        {canScan && (
          <form onSubmit={handleFimScan} className="p-4 rounded-md bg-[#09180F] border border-[#04BF55]/25 space-y-3">
            <div className="font-semibold text-[#FFFFFF]">File Integrity Monitoring (Baseline &amp; Verify Folder)</div>
            <input
              type="text"
              value={fimPath}
              onChange={(e) => setFimPath(e.target.value)}
              placeholder="Enter folder or file path on host (e.g. C:\Users\...\important_docs)"
              className="w-full px-3 py-2 rounded bg-[#0D2215] border border-[#04BF55]/30 text-[#FFFFFF] font-mono"
              required
            />
            <button
              type="submit"
              disabled={busy}
              className="px-4 py-2 rounded bg-[#04A84B] hover:bg-[#05C257] disabled:opacity-50 text-[#FFFFFF] font-semibold"
            >
              {busy ? 'Hashing...' : 'Baseline / Verify SHA-256 Changes'}
            </button>
          </form>
        )}

        {isAdmin && (
          <form onSubmit={handleFirewallAction} className="p-4 rounded-md bg-[#09180F] border border-[#04BF55]/25 space-y-3">
            <div className="font-semibold text-[#FFFFFF]">Controlled Windows Firewall Action (Requires Explicit Approval)</div>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
              <select
                value={fwType}
                onChange={(e) => setFwType(e.target.value as 'block_ip' | 'allow_ip')}
                className="px-2.5 py-2 rounded bg-[#0D2215] border border-[#04BF55]/30 text-[#FFFFFF]"
              >
                <option value="block_ip">Block IP (Inbound)</option>
                <option value="allow_ip">Allow IP (Inbound)</option>
              </select>
              <input
                type="text"
                value={fwIp}
                onChange={(e) => setFwIp(e.target.value)}
                placeholder="Target IP (e.g. 203.0.113.50)"
                className="sm:col-span-2 px-3 py-2 rounded bg-[#0D2215] border border-[#04BF55]/30 text-[#FFFFFF] font-mono"
                required
              />
            </div>
            <input
              type="text"
              value={fwReason}
              onChange={(e) => setFwReason(e.target.value)}
              placeholder="Justification / incident reference"
              className="w-full px-3 py-2 rounded bg-[#0D2215] border border-[#04BF55]/30 text-[#FFFFFF]"
            />
            <label className="flex items-center gap-2 text-[#EBF5EE]">
              <input type="checkbox" checked={fwConfirm} onChange={(e) => setFwConfirm(e.target.checked)} />
              <span>I explicitly authorize modifying Windows Defender Firewall rules (logged to Audit Logs).</span>
            </label>
            <button
              type="submit"
              disabled={!fwConfirm || busy}
              className="px-4 py-2 rounded bg-[#04A84B] hover:bg-[#05C257] disabled:opacity-50 text-[#FFFFFF] font-semibold"
            >
              Execute Confirmed Firewall Rule
            </button>
          </form>
        )}
      </div>

      {/* Tables: FIM Events & Web Login Audit */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 text-xs">
        <div className="rounded-md bg-[#09180F] border border-[#04BF55]/25 overflow-hidden">
          <div className="px-4 py-3 border-b border-[#04BF55]/20 font-semibold text-[#FFFFFF]">File Integrity Change Events</div>
          <div className="overflow-x-auto max-h-64">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-[#04BF55]/30 bg-[#0D2215] text-[#12DB69]">
                  <th className="py-2 px-3">Change</th>
                  <th className="py-2 px-3">File Path</th>
                  <th className="py-2 px-3">New SHA-256</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#04BF55]/15">
                {!fim?.events.length ? (
                  <tr>
                    <td colSpan={3} className="py-6 text-center text-[#8EB89C]">No file integrity changes recorded yet.</td>
                  </tr>
                ) : (
                  fim.events.map((ev) => (
                    <tr key={ev.eventId}>
                      <td className="py-2 px-3 font-mono font-bold text-[#FDBA74] uppercase">{ev.changeType}</td>
                      <td className="py-2 px-3 font-mono text-[#FFFFFF]">{ev.filePath}</td>
                      <td className="py-2 px-3 font-mono text-[#8EB89C]">{ev.currentSha256 ? `${ev.currentSha256.slice(0, 14)}...` : 'deleted'}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>

        <div className="rounded-md bg-[#09180F] border border-[#04BF55]/25 overflow-hidden">
          <div className="px-4 py-3 border-b border-[#04BF55]/20 font-semibold text-[#FFFFFF]">Authentication &amp; Login History</div>
          <div className="overflow-x-auto max-h-64">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-[#04BF55]/30 bg-[#0D2215] text-[#12DB69]">
                  <th className="py-2 px-3">Account</th>
                  <th className="py-2 px-3">Result</th>
                  <th className="py-2 px-3">Source IP</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#04BF55]/15">
                {!loginSysmon?.webLoginHistory.length ? (
                  <tr>
                    <td colSpan={3} className="py-6 text-center text-[#8EB89C]">No login events recorded yet.</td>
                  </tr>
                ) : (
                  loginSysmon.webLoginHistory.map((row) => (
                    <tr key={row.id}>
                      <td className="py-2 px-3 text-[#FFFFFF]">{row.email}</td>
                      <td className={`py-2 px-3 font-mono font-semibold ${row.success ? 'text-[#12DB69]' : 'text-[#FF8A8A]'}`}>
                        {row.success ? 'SUCCESS' : `FAILED (${row.reason || 'denied'})`}
                      </td>
                      <td className="py-2 px-3 font-mono text-[#8EB89C]">{row.ipAddress || 'unknown'}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {/* Firewall Action History & Rollback Control */}
      <div className="rounded-md bg-[#09180F] border border-[#04BF55]/25 overflow-hidden text-xs">
        <div className="px-4 py-3 border-b border-[#04BF55]/20 flex items-center justify-between">
          <span className="font-semibold text-[#FFFFFF]">Governed Firewall Rule Audit &amp; Rollback History</span>
          <span className="font-mono text-[#8EB89C]">{firewall?.actionHistory.length ?? 0} action(s)</span>
        </div>
        <div className="overflow-x-auto max-h-60">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-[#04BF55]/30 bg-[#0D2215] text-[#12DB69]">
                <th className="py-2 px-3">Action</th>
                <th className="py-2 px-3">Target IP</th>
                <th className="py-2 px-3">Rule / Reason</th>
                <th className="py-2 px-3">Status</th>
                <th className="py-2 px-3 text-right">Rollback</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#04BF55]/15">
              {!firewall?.actionHistory.length ? (
                <tr>
                  <td colSpan={5} className="py-6 text-center text-[#8EB89C]">
                    No firewall rule actions executed yet.
                  </td>
                </tr>
              ) : (
                firewall.actionHistory.map((act) => (
                  <tr key={act.id}>
                    <td className="py-2 px-3 font-mono font-bold text-[#12DB69] uppercase">{act.actionType}</td>
                    <td className="py-2 px-3 font-mono text-[#FFFFFF]">{act.targetIp}</td>
                    <td className="py-2 px-3 text-[#EBF5EE]">
                      <div className="font-mono text-[11px] text-[#8EB89C]">{act.ruleName}</div>
                      <div>{act.reason}</div>
                    </td>
                    <td className="py-2 px-3 font-mono text-[#FDE047]">{act.status}</td>
                    <td className="py-2 px-3 text-right">
                      {isAdmin && act.actionType !== 'remove_rule' && (
                        <button
                          type="button"
                          disabled={busy}
                          onClick={async () => {
                            setBusy(true);
                            try {
                              const res = await safeFetchJson<{ status: string; commandOutput?: string }>('/api/apd/firewall/action', {
                                method: 'POST',
                                headers: { 'Content-Type': 'application/json' },
                                body: JSON.stringify({
                                  actionType: 'remove_rule',
                                  targetIp: act.targetIp,
                                  direction: act.direction || 'in',
                                  reason: `Rollback firewall rule ${act.ruleName}`,
                                  confirm: true,
                                }),
                              });
                              setNotice(`Firewall remove_rule (${act.targetIp}) -> ${res.status}${res.commandOutput ? ` | ${res.commandOutput}` : ''}`);
                              loadAll();
                            } catch (err) {
                              setNotice(err instanceof Error ? err.message : 'Rollback failed.');
                            } finally {
                              setBusy(false);
                            }
                          }}
                          className="px-2.5 py-1 rounded bg-[#0D2215] hover:bg-[#DC2626] text-[#FACC15] hover:text-[#FFFFFF] border border-[#FACC15]/35 font-semibold cursor-pointer"
                        >
                          Remove Rule
                        </button>
                      )}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
