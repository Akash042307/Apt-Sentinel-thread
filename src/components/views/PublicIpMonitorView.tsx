import { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Globe,
  Info,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import { safeFetchJson } from '../../lib/apiClient.ts';
import type { UserRole } from '../../types/soc.ts';

interface PublicIpDetectionPreview {
  ipAddress: string;
  directPeerIp: string;
  viaTrustedProxy: boolean;
  ignoredSpoofedHeaders: boolean;
  ipVersion: number;
  classification: string;
  scopeLabel: string;
  country?: string | null;
  city?: string | null;
  isp?: string | null;
  asn?: string | null;
  geoStatus?: string | null;
  reputation: string;
  detectedAt: string;
  stored: boolean;
  requiresConsent: boolean;
  privacyNotice: string;
  geoDisclaimer: string;
  isSuspicious: boolean;
  anomalyReason?: string | null;
  riskScore: number;
  severity: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL' | string;
}

interface VisitorIpHistoryRecord {
  recordUid: string;
  ipAddress: string;
  directPeerIp?: string | null;
  viaTrustedProxy: boolean;
  ignoredSpoofedHeaders: boolean;
  ipVersion: number;
  classification: string;
  scopeLabel: string;
  country?: string | null;
  city?: string | null;
  isp?: string | null;
  asn?: string | null;
  consentGranted: boolean;
  consentVersion: string;
  consentTimestamp?: string | null;
  sessionLabel?: string | null;
  isSuspicious: boolean;
  anomalyReason?: string | null;
  riskScore: number;
  severity: string;
  userEmail?: string | null;
  detectedAt?: string | null;
}

export function PublicIpMonitorView({ userRole }: { userRole: UserRole }) {
  const [preview, setPreview] = useState<PublicIpDetectionPreview | null>(null);
  const [history, setHistory] = useState<VisitorIpHistoryRecord[]>([]);
  const [summary, setSummary] = useState({ totalRecords: 0, suspiciousCount: 0, uniqueIps: 0 });
  const [consentChecked, setConsentChecked] = useState(false);
  const [sessionLabel, setSessionLabel] = useState('');
  const [suspiciousOnly, setSuspiciousOnly] = useState(false);
  const [loading, setLoading] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const canDelete = userRole === 'Super Administrator' || userRole === 'Security Administrator' || userRole === 'Security Analyst';

  const loadData = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [detRes, histRes] = await Promise.all([
        safeFetchJson<{ detection: PublicIpDetectionPreview }>('/api/public-ip/detect'),
        safeFetchJson<{
          records: VisitorIpHistoryRecord[];
          summary: { totalRecords: number; suspiciousCount: number; uniqueIps: number };
        }>(`/api/public-ip/history?limit=100&suspicious_only=${suspiciousOnly ? 'true' : 'false'}`),
      ]);
      setPreview(detRes.detection);
      setHistory(histRes.records || []);
      setSummary(histRes.summary || { totalRecords: 0, suspiciousCount: 0, uniqueIps: 0 });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to reach Public IP Monitor API.');
    } finally {
      setLoading(false);
    }
  }, [suspiciousOnly]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  const handleSaveWithConsent = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!consentChecked) {
      setError('You must review the Privacy Notice and explicitly check the consent box before storing your IP.');
      return;
    }
    setSubmitting(true);
    setError(null);
    setNotice(null);
    try {
      const res = await safeFetchJson<{
        stored: boolean;
        record: VisitorIpHistoryRecord;
        alert?: { id: string; severity: string; title: string } | null;
      }>('/api/public-ip/consent', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          consent_granted: true,
          consent_version: 'v1.0',
          session_label: sessionLabel.trim() || null,
        }),
      });
      setConsentChecked(false);
      setSessionLabel('');
      setNotice(
        res.alert
          ? `Consented IP ${res.record.ipAddress} stored in database. Suspicious pattern triggered ${res.alert.severity.toUpperCase()} APT alert (${res.alert.id}).`
          : `Consented IP ${res.record.ipAddress} securely stored in database (${res.record.recordUid}).`,
      );
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to store consented IP record.');
    } finally {
      setSubmitting(false);
    }
  };

  const handleDeleteRecord = async (recordUid: string) => {
    setError(null);
    try {
      await safeFetchJson(`/api/public-ip/history/${encodeURIComponent(recordUid)}`, { method: 'DELETE' });
      setNotice(`Removed visitor IP record ${recordUid} from PostgreSQL history.`);
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to delete record.');
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold text-[#FFFFFF] flex items-center gap-2">
            <Globe className="w-5 h-5 text-[#12DB69]" />
            Public IP Monitor
          </h1>
          <p className="text-xs text-[#8EB89C] mt-0.5">
            Backend HTTP public IP detection with trusted reverse-proxy validation, explicit consent-before-storage, and anomalous IP change correlation.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void loadData()}
          disabled={loading}
          className="cyber-btn-tactile inline-flex items-center gap-1.5 px-3 py-2 rounded-md bg-[#09180F] border border-[#04BF55]/40 text-xs font-semibold text-[#12DB69] hover:border-[#12DB69] cursor-pointer w-fit"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          Re-detect Current IP
        </button>
      </div>

      {error && (
        <div className="p-3 rounded-md bg-[#FF5252]/15 border border-[#FF5252]/40 text-xs font-mono text-[#FF8A8A] flex items-center gap-2">
          <AlertTriangle className="w-4 h-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}
      {notice && (
        <div className="p-3 rounded-md bg-[#04BF55]/15 border border-[#04BF55]/40 text-xs font-mono text-[#12DB69] flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 shrink-0" />
          <span>{notice}</span>
        </div>
      )}

      {/* Detected Live HTTP IP Card */}
      {preview && (
        <div className="p-5 rounded-lg bg-[#09180F] border border-[#04BF55]/35 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#04BF55]/20 pb-3">
            <div>
              <div className="text-xs text-[#8EB89C] uppercase tracking-wider font-semibold">
                Detected Visitor HTTP Address (Preview — Not Stored Yet)
              </div>
              <div className="text-2xl font-bold font-mono text-[#FFFFFF] mt-1 flex items-center gap-2">
                <span>{preview.ipAddress}</span>
                <span className="text-xs px-2 py-0.5 rounded bg-[#0D2215] border border-[#04BF55]/35 text-[#12DB69]">
                  IPv{preview.ipVersion} · {preview.classification}
                </span>
              </div>
            </div>
            <div className="flex flex-wrap items-center gap-2 font-mono text-xs">
              <span
                className={`px-2.5 py-1 rounded border ${
                  preview.viaTrustedProxy
                    ? 'bg-[#38BDF8]/15 border-[#38BDF8]/40 text-[#38BDF8]'
                    : 'bg-[#0D2215] border-[#04BF55]/30 text-[#12DB69]'
                }`}
              >
                {preview.viaTrustedProxy ? `Trusted Proxy (${preview.directPeerIp})` : `Direct Peer (${preview.directPeerIp})`}
              </span>
              <span
                className={`px-2.5 py-1 rounded font-bold border ${
                  preview.severity === 'CRITICAL' || preview.severity === 'HIGH'
                    ? 'bg-[#FF5252]/20 border-[#FF5252]/50 text-[#FF8A8A]'
                    : preview.severity === 'MEDIUM'
                      ? 'bg-[#FACC15]/20 border-[#FACC15]/50 text-[#FDE047]'
                      : 'bg-[#04BF55]/20 border-[#04BF55]/50 text-[#12DB69]'
                }`}
              >
                Risk: {preview.riskScore}/100 ({preview.severity})
              </span>
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3 text-xs font-mono">
            <div className="p-3 rounded bg-[#06110A] border border-[#04BF55]/20">
              <div className="text-[#8EB89C]">Approx. Country</div>
              <div className="text-[#FFFFFF] font-semibold mt-1">{preview.country || 'Not available (Private/Unconfigured)'}</div>
            </div>
            <div className="p-3 rounded bg-[#06110A] border border-[#04BF55]/20">
              <div className="text-[#8EB89C]">Approx. City</div>
              <div className="text-[#FFFFFF] font-semibold mt-1">{preview.city || 'Not available'}</div>
            </div>
            <div className="p-3 rounded bg-[#06110A] border border-[#04BF55]/20">
              <div className="text-[#8EB89C]">ISP / Organization</div>
              <div className="text-[#12DB69] font-semibold mt-1">{preview.isp || 'Not available'}</div>
            </div>
            <div className="p-3 rounded bg-[#06110A] border border-[#04BF55]/20">
              <div className="text-[#8EB89C]">ASN / Reputation</div>
              <div className="text-[#FFFFFF] font-semibold mt-1">{preview.asn || 'N/A'} · {preview.reputation.toUpperCase()}</div>
            </div>
            <div className="p-3 rounded bg-[#06110A] border border-[#04BF55]/20">
              <div className="text-[#8EB89C]">Detection Timestamp</div>
              <div className="text-[#EBF5EE] mt-1">{new Date(preview.detectedAt).toLocaleString()}</div>
            </div>
          </div>

          {preview.ignoredSpoofedHeaders && (
            <div className="p-3 rounded bg-[#FF5252]/15 border border-[#FF5252]/40 text-xs font-mono text-[#FF8A8A] flex items-center gap-2">
              <ShieldAlert className="w-4 h-4 shrink-0" />
              <span>
                Security Guard: Untrusted X-Forwarded-For / X-Real-IP headers were detected from peer {preview.directPeerIp} and safely ignored to prevent IP spoofing.
              </span>
            </div>
          )}

          {preview.isSuspicious && preview.anomalyReason && (
            <div className="p-3 rounded bg-[#FACC15]/15 border border-[#FACC15]/40 text-xs font-mono text-[#FDE047] flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 shrink-0" />
              <span>Unusual Access Pattern Detected: {preview.anomalyReason}</span>
            </div>
          )}

          {/* Privacy Notice & Explicit Consent Form */}
          <form onSubmit={handleSaveWithConsent} className="p-4 rounded bg-[#06110A] border border-[#04BF55]/30 space-y-3 text-xs">
            <div className="flex items-start gap-2 text-[#EBF5EE]">
              <Info className="w-4 h-4 text-[#38BDF8] shrink-0 mt-0.5" />
              <div className="space-y-1">
                <p className="font-semibold text-[#FFFFFF]">Privacy Notice &amp; Explicit Consent Required</p>
                <p className="text-[#8EB89C]">{preview.privacyNotice}</p>
                <p className="text-[#38BDF8] font-mono text-[11px]">{preview.geoDisclaimer}</p>
              </div>
            </div>

            <div className="flex flex-col sm:flex-row sm:items-center gap-3 pt-1">
              <label className="flex items-center gap-2 text-[#FFFFFF] cursor-pointer select-none">
                <input
                  type="checkbox"
                  checked={consentChecked}
                  onChange={(e) => setConsentChecked(e.target.checked)}
                  className="accent-[#04BF55] w-4 h-4"
                />
                <span>I understand the privacy notice and consent to storing my IP &amp; approximate network metadata.</span>
              </label>
              <input
                type="text"
                value={sessionLabel}
                onChange={(e) => setSessionLabel(e.target.value)}
                placeholder="Optional label (e.g. Office Wi-Fi)"
                maxLength={128}
                className="px-3 py-1.5 rounded bg-[#0D2215] border border-[#04BF55]/30 text-[#FFFFFF] font-mono text-xs sm:w-56"
              />
              <button
                type="submit"
                disabled={submitting || !consentChecked}
                className="cyber-btn-tactile px-4 py-2 rounded bg-[#04A84B] hover:bg-[#05C257] disabled:opacity-50 text-[#FFFFFF] font-semibold cursor-pointer whitespace-nowrap"
              >
                {submitting ? 'Storing...' : 'Grant Consent & Store IP'}
              </button>
            </div>
          </form>
        </div>
      )}

      {/* Summary KPIs */}
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 text-xs font-mono">
        <div className="p-4 rounded-lg bg-[#09180F] border border-[#04BF55]/25">
          <div className="text-[#8EB89C]">Consented Visitor Records</div>
          <div className="text-2xl font-bold text-[#FFFFFF] mt-1">{summary.totalRecords}</div>
        </div>
        <div className="p-4 rounded-lg bg-[#09180F] border border-[#04BF55]/25">
          <div className="text-[#8EB89C]">Unique Observed IPs</div>
          <div className="text-2xl font-bold text-[#12DB69] mt-1">{summary.uniqueIps}</div>
        </div>
        <div className="p-4 rounded-lg bg-[#09180F] border border-[#FF5252]/30">
          <div className="text-[#8EB89C]">Suspicious IP Changes / Patterns</div>
          <div className="text-2xl font-bold text-[#FF8A8A] mt-1">{summary.suspiciousCount}</div>
        </div>
      </div>

      {/* Visitor IP History Table */}
      <div className="rounded-lg bg-[#09180F] border border-[#04BF55]/30 overflow-hidden">
        <div className="px-4 py-3 bg-[#0D2215] border-b border-[#04BF55]/20 flex flex-wrap items-center justify-between gap-2">
          <div className="text-sm font-semibold text-[#FFFFFF] flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-[#12DB69]" />
            Visitor IP History (Permitted Records)
          </div>
          <label className="inline-flex items-center gap-2 text-xs text-[#EBF5EE] cursor-pointer">
            <input
              type="checkbox"
              checked={suspiciousOnly}
              onChange={(e) => setSuspiciousOnly(e.target.checked)}
              className="accent-[#04BF55]"
            />
            <span>Show Suspicious Only</span>
          </label>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs font-mono">
            <thead>
              <tr className="border-b border-[#04BF55]/25 text-[#12DB69] bg-[#06110A]">
                <th className="py-2.5 px-3">IP Address</th>
                <th className="py-2.5 px-3">Approx. Location</th>
                <th className="py-2.5 px-3">ISP / ASN</th>
                <th className="py-2.5 px-3">Proxy Check</th>
                <th className="py-2.5 px-3">Anomaly / Severity</th>
                <th className="py-2.5 px-3">Operator / Label</th>
                <th className="py-2.5 px-3">Detected At</th>
                {canDelete && <th className="py-2.5 px-3 text-right">Action</th>}
              </tr>
            </thead>
            <tbody className="divide-y divide-[#04BF55]/15">
              {history.length === 0 ? (
                <tr>
                  <td colSpan={canDelete ? 8 : 7} className="py-8 text-center text-[#8EB89C]">
                    No consented visitor IP records stored yet. Review the privacy notice above and grant consent to record an entry.
                  </td>
                </tr>
              ) : (
                history.map((r) => (
                  <tr key={r.recordUid} className="hover:bg-[#0D2215]/50">
                    <td className="py-2.5 px-3">
                      <div className="text-[#FFFFFF] font-semibold">{r.ipAddress}</div>
                      <div className="text-[10px] text-[#8EB89C]">{r.classification}</div>
                    </td>
                    <td className="py-2.5 px-3 text-[#EBF5EE]">
                      {r.country || '—'}{r.city ? `, ${r.city}` : ''}
                    </td>
                    <td className="py-2.5 px-3 text-[#8EB89C]">
                      <div>{r.isp || '—'}</div>
                      {r.asn && <div className="text-[10px] text-[#38BDF8]">{r.asn}</div>}
                    </td>
                    <td className="py-2.5 px-3">
                      {r.ignoredSpoofedHeaders ? (
                        <span className="px-2 py-0.5 rounded bg-[#FF5252]/20 text-[#FF8A8A]">SPOOFED HEADER IGNORED</span>
                      ) : r.viaTrustedProxy ? (
                        <span className="px-2 py-0.5 rounded bg-[#38BDF8]/15 text-[#38BDF8]">TRUSTED PROXY</span>
                      ) : (
                        <span className="px-2 py-0.5 rounded bg-[#04BF55]/15 text-[#12DB69]">DIRECT</span>
                      )}
                    </td>
                    <td className="py-2.5 px-3">
                      <span
                        className={`px-2 py-0.5 rounded font-bold ${
                          r.severity === 'CRITICAL' || r.severity === 'HIGH'
                            ? 'bg-[#FF5252]/20 text-[#FF8A8A]'
                            : r.severity === 'MEDIUM'
                              ? 'bg-[#FACC15]/20 text-[#FDE047]'
                              : 'bg-[#04BF55]/20 text-[#12DB69]'
                        }`}
                      >
                        {r.severity} ({r.riskScore})
                      </span>
                      {r.anomalyReason && <div className="text-[10px] text-[#FDE047] mt-1 max-w-xs">{r.anomalyReason}</div>}
                    </td>
                    <td className="py-2.5 px-3 text-[#EBF5EE]">
                      <div>{r.userEmail || 'operator'}</div>
                      {r.sessionLabel && <div className="text-[10px] text-[#12DB69]">{r.sessionLabel}</div>}
                    </td>
                    <td className="py-2.5 px-3 text-[#8EB89C]">
                      {r.detectedAt ? new Date(r.detectedAt).toLocaleString() : '—'}
                    </td>
                    {canDelete && (
                      <td className="py-2.5 px-3 text-right">
                        <button
                          type="button"
                          onClick={() => void handleDeleteRecord(r.recordUid)}
                          className="p-1.5 rounded bg-[#0D2215] border border-[#FF5252]/30 text-[#FF8A8A] hover:bg-[#FF5252]/20 cursor-pointer"
                          title="Delete record"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </td>
                    )}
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
