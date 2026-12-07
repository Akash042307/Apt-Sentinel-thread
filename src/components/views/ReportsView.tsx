import { useEffect, useState } from 'react';
import { CheckCircle2, Download, FileText, ShieldCheck } from 'lucide-react';
import { safeFetchJson } from '../../lib/apiClient.ts';
import { API_BASE_URL, getJwtToken } from '../../lib/http.ts';
import { generateSecurityPdfReport } from '../../lib/reportGenerator.ts';
import { fetchBackendReports, generateBackendReport } from '../../services/api.ts';
import type {
  AptInvestigationRecord,
  DetectionRecord,
  EndpointRecord,
  IncidentRecord,
  SecurityEventRecord,
  SocUser,
} from '../../types/soc.ts';

interface ReportsViewProps {
  currentUser: SocUser;
  endpoints: EndpointRecord[];
  events: SecurityEventRecord[];
  detections: DetectionRecord[];
  investigations: AptInvestigationRecord[];
  incidents: IncidentRecord[];
  onRecordAudit: (action: string, details: string) => Promise<void>;
}

const REPORT_TYPES = [
  'Device Security Report',
  'Malware Scan Report',
  'Threat Detection Report',
  'Network Security Report',
  'USB Security Report',
  'Incident Report',
  'Daily Security Summary',
  'Weekly Security Summary',
  'Monthly Security Summary',
] as const;

export function ReportsView({
  currentUser,
  endpoints,
  events,
  detections,
  investigations,
  incidents,
  onRecordAudit,
}: ReportsViewProps) {
  const [cadence, setCadence] = useState<'Daily' | 'Weekly' | 'Monthly'>('Daily');
  const [reportType, setReportType] = useState<string>('Daily Security Summary');
  const [downloading, setDownloading] = useState(false);
  const [savedReports, setSavedReports] = useState<Array<{ id: string; title: string; cadence: string; severity: string; summary: string; createdAt: string }>>([]);
  const [compliance, setCompliance] = useState<{
    totalDevices: number;
    consentedDevices: number;
    mfaAdoptionPct: number;
    auditTrailEntries: number;
    usbPolicyMode: string;
    openCriticalHighAlerts: number;
    controls: Array<{ id: string; control: string; status: string; detail: string }>;
  } | null>(null);

  useEffect(() => {
    void fetchBackendReports()
      .then((rows) => setSavedReports(rows))
      .catch(() => undefined);
    void safeFetchJson<NonNullable<typeof compliance>>('/api/reports/compliance')
      .then((res) => {
        if (Array.isArray(res?.controls)) setCompliance(res);
      })
      .catch(() => undefined);
  }, [endpoints.length, incidents.length]);

  const handleExportSavedReport = async (reportId: string, fmt: 'json' | 'csv') => {
    const token = getJwtToken();
    const resp = await fetch(`${API_BASE_URL}/api/reports/${encodeURIComponent(reportId)}/export?fmt=${fmt}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!resp.ok) return;
    const blob = await resp.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${reportId}.${fmt}`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const criticalCount = detections.filter((d) => d.severity === 'critical').length;
  const highCount = detections.filter((d) => d.severity === 'high').length;
  const demoCount = events.filter((e) => e.isDemo).length;
  const uniqueMitre = Array.from(
    new Set(detections.map((d) => `${d.mitreTechniqueId || 'N/A'} (${d.mitreTactic || 'Unmapped'})`)),
  );

  const handleDownload = async () => {
    setDownloading(true);
    try {
      const persisted = await generateBackendReport(cadence, reportType).catch(() => null);
      if (persisted) {
        setSavedReports((prev) => [persisted, ...prev]);
      }
      generateSecurityPdfReport({
        cadence,
        reportType,
        generatedBy: `${currentUser.displayName} (${currentUser.role})`,
        endpoints,
        events,
        detections,
        investigations,
        incidents,
      });
      await onRecordAudit('REPORT_EXPORTED', `Downloaded ${reportType} (${cadence}) PDF report.`);
    } finally {
      setDownloading(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-[#FFFFFF]">Security Reporting &amp; Compliance</h1>
          <p className="text-xs text-[#8EB89C] mt-1">
            Generate executive-ready downloadable PDF, CSV, and JSON reports across all 9 security report categories.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <select
            aria-label="Report Type"
            value={reportType}
            onChange={(e) => setReportType(e.target.value)}
            className="px-3 py-1.5 text-xs font-medium rounded-md bg-[#09180F] border border-[#04BF55]/30 text-[#FFFFFF] focus:outline-none focus:border-[#04BF55]"
          >
            {REPORT_TYPES.map((rt) => (
              <option key={rt} value={rt}>
                {rt}
              </option>
            ))}
          </select>

          <div className="flex items-center gap-1 p-1 bg-[#09180F] border border-[#04BF55]/25 rounded-md">
            {(['Daily', 'Weekly', 'Monthly'] as const).map((c) => (
              <button
                key={c}
                type="button"
                onClick={() => {
                  setCadence(c);
                  if (reportType.endsWith('Security Summary')) {
                    setReportType(`${c} Security Summary`);
                  }
                }}
                className={`px-3 py-1.5 text-xs font-semibold rounded transition-colors whitespace-nowrap ${
                  cadence === c ? 'bg-[#04A84B] text-[#FFFFFF]' : 'text-[#8EB89C] hover:text-[#FFFFFF] hover:bg-[#0D2215]'
                }`}
              >
                {c}
              </button>
            ))}
          </div>

          <button
            type="button"
            disabled={downloading}
            onClick={handleDownload}
            className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold rounded-md bg-[#04A84B] hover:bg-[#05C257] disabled:opacity-50 text-[#FFFFFF] transition-colors whitespace-nowrap"
          >
            <Download className="w-3.5 h-3.5" />
            {downloading ? 'Generating PDF...' : `Download ${cadence} PDF`}
          </button>
        </div>
      </div>

      {/* Live Report Preview */}
      <div className="p-6 rounded-md bg-[#09180F] border border-[#04BF55]/25 space-y-6">
        <div className="flex items-center justify-between border-b border-[#04BF55]/20 pb-4">
          <div className="flex items-center gap-2.5">
            <FileText className="w-5 h-5 text-[#04BF55]" />
            <div>
              <h2 className="text-base font-bold text-[#FFFFFF] flex flex-wrap items-center gap-2">
                <span className="inline-flex items-center px-2 py-0.5 rounded bg-[#040B06] border border-[#04BF55]/45 text-xs font-mono tracking-wider">
                  <span className="text-[#FFFFFF]">APT</span>
                  <span className="text-[#12DB69] ml-1">SENTINEL</span>
                </span>
                <span>— {reportType} ({cadence})</span>
              </h2>
              <div className="text-xs text-[#8EB89C] mt-0.5">
                Prepared by {currentUser.displayName} · {new Date().toISOString().slice(0, 10)}
              </div>
            </div>
          </div>
          {demoCount > 0 && (
            <span className="text-xs font-mono text-[#FDBA74] font-semibold">Includes {demoCount} DEMO DATA events</span>
          )}
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-4 gap-4 text-xs">
          <div className="p-3.5 rounded bg-[#0D2215] border border-[#04BF55]/20">
            <div className="text-[#8EB89C] font-medium">Monitored Endpoints</div>
            <div className="text-xl font-bold font-mono tabular-nums text-[#FFFFFF] mt-1">{endpoints.length}</div>
          </div>
          <div className="p-3.5 rounded bg-[#0D2215] border border-[#04BF55]/20">
            <div className="text-[#8EB89C] font-medium">Critical / High Alerts</div>
            <div className="text-xl font-bold font-mono tabular-nums text-[#FF8A8A] mt-1">
              {criticalCount} / {highCount}
            </div>
          </div>
          <div className="p-3.5 rounded bg-[#0D2215] border border-[#04BF55]/20">
            <div className="text-[#8EB89C] font-medium">APT Dossiers</div>
            <div className="text-xl font-bold font-mono tabular-nums text-[#12DB69] mt-1">{investigations.length}</div>
          </div>
          <div className="p-3.5 rounded bg-[#0D2215] border border-[#04BF55]/20">
            <div className="text-[#8EB89C] font-medium">Tracked Incidents</div>
            <div className="text-xl font-bold font-mono tabular-nums text-[#FFFFFF] mt-1">{incidents.length}</div>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-6 text-xs">
          <div className="space-y-2">
            <h3 className="font-semibold text-[#FFFFFF]">Observed MITRE ATT&amp;CK Techniques</h3>
            {uniqueMitre.length === 0 ? (
              <p className="text-[#8EB89C]">No techniques mapped in current window.</p>
            ) : (
              <ul className="space-y-1 text-[#12DB69] font-mono">
                {uniqueMitre.map((m) => (
                  <li key={m}>• {m}</li>
                ))}
              </ul>
            )}
          </div>

          <div className="space-y-2">
            <h3 className="font-semibold text-[#FFFFFF]">Prioritized Defensive Recommendations</h3>
            <ul className="space-y-1.5 text-[#EBF5EE]/85">
              <li>1. Enforce MFA and rate-limiting across external SSH/VPN bastion endpoints (T1110, T1078).</li>
              <li>2. Enable PowerShell ScriptBlock logging and Constrained Language Mode (T1059).</li>
              <li>3. Restrict workstation-to-DC SMB/WinRM lateral paths via host firewall segmentation (T1021).</li>
              <li>4. Monitor bulk outbound TLS sessions via Zeek conn.log and egress DLP policies (T1041).</li>
            </ul>
          </div>
        </div>
      </div>

      {/* Live SOC Compliance & Control Readiness */}
      {compliance && (
        <div className="p-5 rounded-md bg-[#09180F] border border-[#04BF55]/25 space-y-3 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-sm font-semibold text-[#FFFFFF] flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-[#12DB69]" />
              Live SOC Compliance &amp; Control Readiness
            </h3>
            <span className="font-mono text-[#8EB89C]">
              Consent: {compliance.consentedDevices}/{compliance.totalDevices} · MFA: {compliance.mfaAdoptionPct}% · Audit Records:{' '}
              {compliance.auditTrailEntries} · USB Policy: {compliance.usbPolicyMode}
            </span>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-2.5">
            {compliance.controls.map((c) => (
              <div key={c.id} className="p-3 rounded bg-[#0D2215] border border-[#04BF55]/20 space-y-1">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold text-[#FFFFFF]">{c.control}</span>
                  <span
                    className={`px-2 py-0.5 rounded font-mono text-[10px] font-bold ${
                      c.status === 'PASS'
                        ? 'bg-[#04BF55]/20 text-[#12DB69]'
                        : c.status === 'ATTENTION'
                          ? 'bg-[#FF5252]/20 text-[#FF8A8A]'
                          : 'bg-[#FACC15]/20 text-[#FDE047]'
                    }`}
                  >
                    {c.status}
                  </span>
                </div>
                <div className="text-[#8EB89C] flex items-start gap-1.5">
                  <CheckCircle2 className="w-3.5 h-3.5 text-[#04BF55] shrink-0 mt-0.5" />
                  <span>{c.detail}</span>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Persisted PostgreSQL Report History */}
      <div className="p-5 rounded-md bg-[#09180F] border border-[#04BF55]/25 space-y-3">
        <h3 className="text-sm font-semibold text-[#FFFFFF]">Saved Security Reports (Database-Backed)</h3>
        {savedReports.length === 0 ? (
          <p className="text-xs text-[#8EB89C]">Generate a report above to persist it to the database.</p>
        ) : (
          <div className="space-y-2">
            {savedReports.slice(0, 10).map((r) => (
              <div key={r.id} className="p-3 rounded bg-[#0D2215] border border-[#04BF55]/20 text-xs space-y-1.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-semibold text-[#FFFFFF]">{r.title}</span>
                  <div className="flex items-center gap-2 font-mono">
                    <span className="text-[#12DB69]">{r.cadence} · {r.createdAt.slice(0, 19).replace('T', ' ')}</span>
                    <button
                      type="button"
                      onClick={() => void handleExportSavedReport(r.id, 'json')}
                      className="px-2 py-0.5 rounded bg-[#09180F] hover:bg-[#04A84B] text-[#EBF5EE] border border-[#04BF55]/30 cursor-pointer"
                    >
                      JSON
                    </button>
                    <button
                      type="button"
                      onClick={() => void handleExportSavedReport(r.id, 'csv')}
                      className="px-2 py-0.5 rounded bg-[#09180F] hover:bg-[#04A84B] text-[#12DB69] hover:text-[#FFFFFF] border border-[#04BF55]/30 cursor-pointer"
                    >
                      CSV
                    </button>
                  </div>
                </div>
                <p className="text-[#8EB89C]">{r.summary}</p>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
