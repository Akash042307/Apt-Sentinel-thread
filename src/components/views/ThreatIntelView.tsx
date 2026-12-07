import { useEffect, useState } from 'react';
import { Globe, Plus, Search } from 'lucide-react';
import { safeFetchJson } from '../../lib/apiClient.ts';
import type { IntegrationStatus, ThreatIocRecord, UserRole } from '../../types/soc.ts';

interface ThreatIntelViewProps {
  iocs: ThreatIocRecord[];
  integrations: IntegrationStatus[];
  userRole: UserRole;
  onLookupIoc: (indicatorType: ThreatIocRecord['indicatorType'], indicatorValue: string) => Promise<ThreatIocRecord>;
  onSaveIoc: (ioc: Omit<ThreatIocRecord, 'id' | 'orgId' | 'createdBy'>) => Promise<void>;
}

const REP_COLOR: Record<ThreatIocRecord['reputation'], string> = {
  malicious: 'text-[#FF8A8A]',
  suspicious: 'text-[#FDBA74]',
  benign: 'text-[#12DB69]',
  unknown: 'text-[#8EB89C]',
};

export function ThreatIntelView({
  iocs,
  integrations,
  userRole,
  onLookupIoc,
  onSaveIoc,
}: ThreatIntelViewProps) {
  const [indicatorType, setIndicatorType] = useState<ThreatIocRecord['indicatorType']>('ip');
  const [indicatorValue, setIndicatorValue] = useState('');
  const [lookupResult, setLookupResult] = useState<ThreatIocRecord | null>(null);
  const [lookupError, setLookupError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  // Batch Multi-URL / Multi-Domain Scanner state
  const [batchTargets, setBatchTargets] = useState('');
  const [batchResults, setBatchResults] = useState<ThreatIocRecord[]>([]);
  const [batchErrors, setBatchErrors] = useState<Array<{ target: string; error: string }>>([]);
  const [batchLoading, setBatchLoading] = useState(false);

  // Live TI Summary & IOC Filter state
  const [tiSummary, setTiSummary] = useState<{
    totalIndicators: number;
    countsByReputation: Record<string, number>;
    feeds: Array<{ provider: string; name: string; status: string }>;
  } | null>(null);
  const [iocRepFilter, setIocRepFilter] = useState<string>('all');
  const [iocSearch, setIocSearch] = useState<string>('');

  useEffect(() => {
    void safeFetchJson<NonNullable<typeof tiSummary>>('/api/threat-intelligence/summary')
      .then((res) => {
        if (typeof res?.totalIndicators === 'number') setTiSummary(res);
      })
      .catch(() => undefined);
  }, [iocs.length, lookupResult?.id, batchResults.length]);

  const filteredIocs = iocs.filter((ioc) => {
    if (iocRepFilter !== 'all' && ioc.reputation !== iocRepFilter) return false;
    if (iocSearch.trim()) {
      const q = iocSearch.toLowerCase();
      if (!`${ioc.indicatorValue} ${ioc.indicatorType} ${ioc.source} ${ioc.threatContext}`.toLowerCase().includes(q)) {
        return false;
      }
    }
    return true;
  });

  const handleBatchScan = async (e: React.FormEvent) => {
    e.preventDefault();
    const lines = batchTargets
      .split(/[\n,;]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    if (lines.length === 0) return;
    setBatchLoading(true);
    setBatchErrors([]);
    try {
      const res = await safeFetchJson<{ results?: ThreatIocRecord[]; errors?: Array<{ target: string; error: string }> }>(
        '/api/scanner/scan',
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ targets: lines, indicator_type: 'auto' }),
        },
      );
      setBatchResults(res.results || []);
      setBatchErrors(res.errors || []);
    } catch (err) {
      setBatchResults([]);
      setBatchErrors([{ target: 'scanner', error: err instanceof Error ? err.message : 'Batch scan failed.' }]);
    } finally {
      setBatchLoading(false);
    }
  };

  const opencti = integrations.find((i) => i.provider === 'opencti');
  const canMutate = userRole !== 'Read-Only Viewer';

  const handleLookup = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!indicatorValue.trim()) return;
    setLoading(true);
    setLookupError(null);
    try {
      const res = await onLookupIoc(indicatorType, indicatorValue.trim());
      setLookupResult(res);
    } catch (err) {
      setLookupError(err instanceof Error ? err.message : 'Indicator lookup failed.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold text-[#FFFFFF]">Threat Intelligence &amp; IOC Enrichment</h1>
        <p className="text-xs text-[#8EB89C] mt-1">
          Analyze IP addresses, domains, URLs, and file hashes via OpenCTI STIX2 GraphQL (when configured) and curated
          SOC feeds. Unknown indicators are never automatically classified malicious.
        </p>
      </div>

      {/* OpenCTI & External TI Connector Status + Live IOC Metrics */}
      <div className="p-4 rounded-md bg-[#09180F] border border-[#04BF55]/25 space-y-3 text-xs">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div>
            <span className="font-semibold text-[#FFFFFF]">OpenCTI Connector: </span>
            <span className={opencti?.status === 'connected' ? 'text-[#12DB69] font-semibold' : 'text-[#FDBA74] font-semibold'}>
              {opencti?.status || 'not_configured'}
            </span>
          </div>
          <div className="text-[#8EB89C]">{opencti?.message}</div>
        </div>
        {tiSummary && (
          <div className="pt-2 border-t border-[#04BF55]/15 flex flex-wrap items-center justify-between gap-2 font-mono">
            <div className="flex flex-wrap gap-2">
              {tiSummary.feeds.map((f) => (
                <span
                  key={f.provider}
                  className={`px-2 py-0.5 rounded border ${
                    f.status === 'configured' || f.status === 'connected'
                      ? 'bg-[#04BF55]/15 text-[#12DB69] border-[#04BF55]/40'
                      : 'bg-[#0D2215] text-[#8EB89C] border-[#04BF55]/20'
                  }`}
                >
                  {f.name}: {f.status === 'not_configured' ? 'NOT CONFIGURED' : f.status.toUpperCase()}
                </span>
              ))}
            </div>
            <div className="text-[#EBF5EE]">
              Tracked: {tiSummary.totalIndicators} · Malicious:{' '}
              <span className="text-[#FF8A8A] font-bold">{tiSummary.countsByReputation.malicious ?? 0}</span> · Suspicious:{' '}
              <span className="text-[#FDBA74] font-bold">{tiSummary.countsByReputation.suspicious ?? 0}</span>
            </div>
          </div>
        )}
      </div>

      {/* Lookup Workbench */}
      <form onSubmit={handleLookup} className="p-5 rounded-md bg-[#09180F] border border-[#04BF55]/25 space-y-4">
        <div className="text-sm font-semibold text-[#FFFFFF]">Indicator Reputation Lookup</div>
        <div className="flex flex-col sm:flex-row gap-3">
          <select
            value={indicatorType}
            onChange={(e) => setIndicatorType(e.target.value as ThreatIocRecord['indicatorType'])}
            className="px-3 py-2 text-xs bg-[#0D2215] border border-[#04BF55]/30 rounded-md text-[#FFFFFF] focus:outline-none focus:border-[#04BF55]"
          >
            <option value="ip">IP Address (Public / LAN / Phone IP)</option>
            <option value="domain">Domain</option>
            <option value="url">Website URL</option>
            <option value="hash">File Hash (SHA256/SHA1/MD5)</option>
            <option value="phone">Phone Number</option>
          </select>
          <div className="relative flex-1">
            <Search className="w-3.5 h-3.5 text-[#8EB89C] absolute left-3 top-2.5" />
            <input
              type="text"
              value={indicatorValue}
              onChange={(e) => setIndicatorValue(e.target.value)}
              placeholder="Enter any IP (185.220.101.47, 192.168.1.x), domain, website URL, hash, or phone (+91...)"
              className="w-full pl-8 pr-3 py-2 text-xs bg-[#0D2215] border border-[#04BF55]/30 rounded-md text-[#FFFFFF] font-mono placeholder:text-[#8EB89C]/60 focus:outline-none focus:border-[#04BF55]"
              required
            />
          </div>
          <button
            type="submit"
            disabled={loading}
            className="px-4 py-2 text-xs font-semibold rounded-md bg-[#04A84B] hover:bg-[#05C257] disabled:opacity-50 text-[#FFFFFF] whitespace-nowrap transition-colors"
          >
            {loading ? 'Querying...' : 'Analyze Indicator'}
          </button>
        </div>

        {lookupError && (
          <div className="p-3 rounded bg-[#FF5252]/15 border border-[#FF5252]/40 text-xs text-[#FF8A8A]">
            {lookupError}
          </div>
        )}

        {lookupResult && (
          <div className="p-4 rounded bg-[#0D2215] border border-[#04BF55]/25 space-y-3 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="font-mono text-sm font-semibold text-[#12DB69]">{lookupResult.indicatorValue}</div>
              <div className="flex items-center gap-3">
                <span className={`font-bold uppercase ${REP_COLOR[lookupResult.reputation]}`}>
                  {lookupResult.verdict || (lookupResult.reputation === 'benign' ? 'SAFE' : lookupResult.reputation.toUpperCase())}
                </span>
                {typeof lookupResult.riskScore === 'number' && (
                  <span className="text-[#FDBA74] font-mono tabular-nums font-semibold">
                    Risk: {lookupResult.riskScore}/100
                  </span>
                )}
                <span className="text-[#8EB89C] font-mono tabular-nums">
                  Confidence: {lookupResult.confidence}%
                  {typeof lookupResult.scanTimeMs === 'number' ? ` · ${lookupResult.scanTimeMs}ms` : ''}
                </span>
                {canMutate && (
                  <button
                    type="button"
                    onClick={() => onSaveIoc(lookupResult)}
                    className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-[#09180F] hover:bg-[#04A84B] text-[#FFFFFF] border border-[#04BF55]/35 hover:border-[#12DB69] transition-colors font-medium"
                  >
                    <Plus className="w-3 h-3" />
                    Save to Watchlist
                  </button>
                )}
              </div>
            </div>
            <p className="text-[#EBF5EE] leading-relaxed">{lookupResult.threatContext}</p>

            {lookupResult.unknownReason && (
              <div className="p-2.5 rounded bg-[#09180F] border border-[#FACC15]/35 text-[#FDE047] leading-relaxed">
                <span className="font-semibold">Why {lookupResult.verdict || lookupResult.reputation.toUpperCase()}: </span>
                {lookupResult.unknownReason}
              </div>
            )}

            {lookupResult.alertCreated && (
              <div className="p-2.5 rounded bg-[#FF5252]/15 border border-[#FF5252]/40 text-[#FF8A8A] font-semibold">
                SOC Alert &amp; Detection Created ({lookupResult.alertId}) — logged to Overview, Live Monitoring, and Threat Detection.
              </div>
            )}

            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-2.5 pt-1">
              {lookupResult.networkScope && (
                <div className="p-2.5 rounded bg-[#09180F] border border-[#04BF55]/20">
                  <div className="text-[#8EB89C]">Network Scope</div>
                  <div className="text-[#FFFFFF] font-medium mt-0.5">{lookupResult.networkScope}</div>
                </div>
              )}
              {lookupResult.resolvedIps && lookupResult.resolvedIps.length > 0 && (
                <div className="p-2.5 rounded bg-[#09180F] border border-[#04BF55]/20">
                  <div className="text-[#8EB89C]">Resolved IP(s)</div>
                  <div className="font-mono text-[#12DB69] font-semibold mt-0.5">{lookupResult.resolvedIps.join(', ')}</div>
                </div>
              )}
              {lookupResult.reverseDns && (
                <div className="p-2.5 rounded bg-[#09180F] border border-[#04BF55]/20">
                  <div className="text-[#8EB89C]">Reverse DNS (PTR)</div>
                  <div className="font-mono text-[#FFFFFF] mt-0.5">{lookupResult.reverseDns}</div>
                </div>
              )}
              {lookupResult.geoLocation && (
                <div className="p-2.5 rounded bg-[#09180F] border border-[#04BF55]/20">
                  <div className="text-[#8EB89C]">GeoIP / ISP / ASN</div>
                  <div className="text-[#FFFFFF] mt-0.5">
                    {[lookupResult.geoLocation.city, lookupResult.geoLocation.country].filter(Boolean).join(', ') || 'Unknown'}{' '}
                    · {lookupResult.geoLocation.isp || lookupResult.geoLocation.org || 'N/A'}{' '}
                    {lookupResult.geoLocation.asn ? `(${lookupResult.geoLocation.asn})` : ''}
                  </div>
                </div>
              )}
              {lookupResult.sslInfo && (
                <div className="p-2.5 rounded bg-[#09180F] border border-[#04BF55]/20">
                  <div className="text-[#8EB89C]">SSL / TLS Certificate</div>
                  <div className="text-[#FFFFFF] mt-0.5">
                    {lookupResult.sslInfo.valid
                      ? `${lookupResult.sslInfo.issuer} (${lookupResult.sslInfo.subject})`
                      : lookupResult.sslInfo.error || 'Unavailable'}
                  </div>
                </div>
              )}
              {lookupResult.rdapInfo && (
                <div className="p-2.5 rounded bg-[#09180F] border border-[#04BF55]/20">
                  <div className="text-[#8EB89C]">WHOIS / RDAP Domain Age</div>
                  <div className="text-[#FFFFFF] mt-0.5">
                    {lookupResult.rdapInfo.ageDays != null
                      ? `${lookupResult.rdapInfo.ageDays} days old${lookupResult.rdapInfo.newlyRegistered ? ' (NEWLY REGISTERED)' : ''}`
                      : 'Registered date unavailable'}
                  </div>
                </div>
              )}
              {lookupResult.httpSecurity && (
                <div className="p-2.5 rounded bg-[#09180F] border border-[#04BF55]/20">
                  <div className="text-[#8EB89C]">HTTP Security / Redirects</div>
                  <div className="text-[#FFFFFF] mt-0.5">
                    {lookupResult.httpSecurity.probed
                      ? `HTTP ${lookupResult.httpSecurity.statusCode ?? ''} · HTTPS=${lookupResult.httpSecurity.httpsUsed ? 'Yes' : 'No'} · Redirects=${lookupResult.httpSecurity.redirects?.length ?? 0}`
                      : lookupResult.httpSecurity.blockedReason || lookupResult.httpSecurity.error || 'Not probed'}
                  </div>
                </div>
              )}
              {lookupResult.typosquatting && (
                <div className="p-2.5 rounded bg-[#09180F] border border-[#04BF55]/20">
                  <div className="text-[#8EB89C]">Typosquatting / Brand Check</div>
                  <div className={`mt-0.5 ${lookupResult.typosquatting.suspicious ? 'text-[#FDBA74] font-semibold' : 'text-[#FFFFFF]'}`}>
                    {lookupResult.typosquatting.suspicious
                      ? (lookupResult.typosquatting.findings || []).join('; ')
                      : 'No typosquatting or homoglyph detected'}
                  </div>
                </div>
              )}
              {lookupResult.chromeScan && (
                <div className="p-2.5 rounded bg-[#09180F] border border-[#04BF55]/20">
                  <div className="text-[#8EB89C]">{lookupResult.chromeScan.browser || 'Real Chrome Headless Scan'}</div>
                  <div className={`mt-0.5 ${lookupResult.chromeScan.findings?.length ? 'text-[#FF8A8A] font-semibold' : 'text-[#FFFFFF]'}`}>
                    {lookupResult.chromeScan.executed
                      ? `Title: ${lookupResult.chromeScan.title || 'None'} · PasswordForm=${lookupResult.chromeScan.hasPasswordForm ? 'YES' : 'No'} · BrandMismatch=${lookupResult.chromeScan.brandMismatch || 'None'} (${lookupResult.chromeScan.scanDurationMs ?? 0}ms)`
                      : lookupResult.chromeScan.error || 'Chrome scan skipped.'}
                  </div>
                </div>
              )}
              {lookupResult.phoneInfo && (
                <div className="p-2.5 rounded bg-[#09180F] border border-[#04BF55]/20">
                  <div className="text-[#8EB89C]">Phone Region / Format</div>
                  <div className="text-[#FFFFFF] mt-0.5">
                    {lookupResult.phoneInfo.countryRegion} ({lookupResult.phoneInfo.normalizedDigits})
                  </div>
                </div>
              )}
              {lookupResult.localTelemetryHits && (
                <div className="p-2.5 rounded bg-[#09180F] border border-[#04BF55]/20">
                  <div className="text-[#8EB89C]">Local Network &amp; Telemetry Hits</div>
                  <div className="font-mono text-[#FFFFFF] mt-0.5">
                    Alerts: {lookupResult.localTelemetryHits.alerts} · Suricata: {lookupResult.localTelemetryHits.suricata} · Zeek: {lookupResult.localTelemetryHits.zeek}
                    {lookupResult.localTelemetryHits.arpMac ? ` · LAN MAC: ${lookupResult.localTelemetryHits.arpMac}` : ''}
                  </div>
                </div>
              )}
              {lookupResult.abuseIpdb && (
                <div className="p-2.5 rounded bg-[#09180F] border border-[#04BF55]/20">
                  <div className="text-[#8EB89C]">AbuseIPDB Confidence</div>
                  <div className="text-[#FFFFFF] mt-0.5">
                    Score: {lookupResult.abuseIpdb.abuseConfidenceScore ?? 0}/100 · Reports: {lookupResult.abuseIpdb.totalReports ?? 0} ·{' '}
                    {lookupResult.abuseIpdb.isp || 'Unknown ISP'}
                  </div>
                </div>
              )}
            </div>

            {lookupResult.checksPerformed && lookupResult.checksPerformed.length > 0 && (
              <div className="pt-2 border-t border-[#04BF55]/15 space-y-1.5">
                <div className="text-[#12DB69] font-semibold">Inspection Checks Performed</div>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
                  {lookupResult.checksPerformed.map((chk) => (
                    <div key={chk.check} className="p-2 rounded bg-[#09180F] border border-[#04BF55]/15 flex flex-col gap-0.5">
                      <div className="flex items-center justify-between">
                        <span className="font-semibold text-[#FFFFFF]">{chk.check}</span>
                        <span className="font-mono uppercase text-[10px] text-[#12DB69]">{chk.status}</span>
                      </div>
                      <span className="text-[#8EB89C]">{chk.detail}</span>
                    </div>
                  ))}
                </div>
              </div>
            )}

            <div className="text-[#8EB89C]">
              Source: {lookupResult.source} · Detected Type: {lookupResult.indicatorType.toUpperCase()}
            </div>
          </div>
        )}
      </form>

      {/* Multi-URL & Domain Security Batch Scanner */}
      <form onSubmit={handleBatchScan} className="p-5 rounded-md bg-[#09180F] border border-[#04BF55]/25 space-y-3">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div className="flex items-center gap-2 text-sm font-semibold text-[#FFFFFF]">
            <Globe className="w-4 h-4 text-[#04BF55]" />
            <span>Multi-URL, Domain &amp; IP Batch Security Scanner (Safe Browsing, RDAP, TLS, Typosquatting &amp; SSRF Guard)</span>
          </div>
          <button
            type="submit"
            disabled={batchLoading}
            className="px-4 py-1.5 text-xs font-semibold rounded-md bg-[#04A84B] hover:bg-[#05C257] disabled:opacity-50 text-[#FFFFFF] whitespace-nowrap transition-colors"
          >
            {batchLoading ? 'Scanning...' : 'Scan All Targets'}
          </button>
        </div>
        <textarea
          rows={3}
          value={batchTargets}
          onChange={(e) => setBatchTargets(e.target.value)}
          placeholder="Enter multiple URLs, domains, or IPs (one per line or comma-separated)&#10;e.g. https://example.com&#10;g00gle-verify.xyz&#10;185.220.101.47"
          className="w-full px-3 py-2 text-xs bg-[#0D2215] border border-[#04BF55]/30 rounded-md text-[#FFFFFF] font-mono placeholder:text-[#8EB89C]/60 focus:outline-none focus:border-[#04BF55]"
        />
        {batchErrors.length > 0 && (
          <div className="p-2.5 rounded bg-[#FF5252]/15 border border-[#FF5252]/40 text-xs text-[#FF8A8A] space-y-1">
            {batchErrors.map((er) => (
              <div key={er.target}>
                <span className="font-mono font-semibold">{er.target}:</span> {er.error}
              </div>
            ))}
          </div>
        )}
        {batchResults.length > 0 && (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-[#04BF55]/30 bg-[#0D2215] text-[#12DB69] font-semibold">
                  <th className="py-2 px-3">Target</th>
                  <th className="py-2 px-3">Type</th>
                  <th className="py-2 px-3">Verdict</th>
                  <th className="py-2 px-3">Risk</th>
                  <th className="py-2 px-3">Resolved IP(s)</th>
                  <th className="py-2 px-3">Scan Time</th>
                  <th className="py-2 px-3">Findings</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#04BF55]/15">
                {batchResults.map((r) => (
                  <tr key={r.id} className="hover:bg-[#0D2215]/70">
                    <td className="py-2 px-3 font-mono text-[#FFFFFF] font-semibold">{r.indicatorValue}</td>
                    <td className="py-2 px-3 font-mono uppercase text-[#8EB89C]">{r.indicatorType}</td>
                    <td className={`py-2 px-3 font-bold uppercase ${REP_COLOR[r.reputation]}`}>
                      {r.verdict || r.reputation.toUpperCase()}
                    </td>
                    <td className="py-2 px-3 font-mono tabular-nums text-[#FDBA74]">{r.riskScore ?? 0}/100</td>
                    <td className="py-2 px-3 font-mono text-[#12DB69]">{(r.resolvedIps || []).join(', ') || 'None'}</td>
                    <td className="py-2 px-3 font-mono tabular-nums text-[#8EB89C]">{r.scanTimeMs ?? 0}ms</td>
                    <td className="py-2 px-3 text-[#EBF5EE]">{r.threatContext}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </form>

      {/* Persisted IOC Feed */}
      <div className="rounded-md bg-[#09180F] border border-[#04BF55]/25 overflow-hidden">
        <div className="px-4 py-3 border-b border-[#04BF55]/20 flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-sm font-semibold text-[#FFFFFF]">Tracked Indicators of Compromise (IOCs)</h3>
          <div className="flex flex-wrap items-center gap-2">
            <input
              type="text"
              value={iocSearch}
              onChange={(e) => setIocSearch(e.target.value)}
              placeholder="Filter watchlist..."
              className="px-2.5 py-1 text-xs bg-[#0D2215] border border-[#04BF55]/25 rounded text-[#FFFFFF] placeholder:text-[#8EB89C]/60 focus:outline-none focus:border-[#04BF55]"
            />
            <select
              value={iocRepFilter}
              onChange={(e) => setIocRepFilter(e.target.value)}
              className="px-2.5 py-1 text-xs bg-[#0D2215] border border-[#04BF55]/25 rounded text-[#FFFFFF] focus:outline-none focus:border-[#04BF55]"
            >
              <option value="all">All Reputations</option>
              <option value="malicious">Malicious</option>
              <option value="suspicious">Suspicious</option>
              <option value="benign">Benign</option>
              <option value="unknown">Unknown</option>
            </select>
            <span className="text-xs text-[#12DB69] font-mono tabular-nums">{filteredIocs.length} indicators</span>
          </div>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-[#04BF55]/30 bg-[#0D2215] text-[#12DB69] font-semibold">
                <th className="py-2.5 px-3">Type</th>
                <th className="py-2.5 px-3">Indicator Value</th>
                <th className="py-2.5 px-3">Reputation</th>
                <th className="py-2.5 px-3">Confidence</th>
                <th className="py-2.5 px-3">Source</th>
                <th className="py-2.5 px-3">First / Last Seen</th>
                <th className="py-2.5 px-3">Threat Context</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#04BF55]/15">
              {filteredIocs.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-8 text-center text-[#8EB89C]">
                    No IOCs match current filters. Run a lookup above or save indicators to the watchlist.
                  </td>
                </tr>
              ) : (
                filteredIocs.map((ioc) => (
                  <tr key={ioc.id} className="hover:bg-[#0D2215]/80 transition-colors">
                    <td className="py-2.5 px-3 font-mono uppercase text-[#8EB89C]">{ioc.indicatorType}</td>
                    <td className="py-2.5 px-3 font-mono text-[#FFFFFF] font-semibold">{ioc.indicatorValue}</td>
                    <td className={`py-2.5 px-3 font-bold uppercase ${REP_COLOR[ioc.reputation]}`}>
                      {ioc.reputation}
                    </td>
                    <td className="py-2.5 px-3 font-mono tabular-nums text-[#EBF5EE]">{ioc.confidence}%</td>
                    <td className="py-2.5 px-3 text-[#8EB89C]">{ioc.source}</td>
                    <td className="py-2.5 px-3 font-mono tabular-nums text-[#8EB89C] whitespace-nowrap">
                      {(ioc.lastSeen || ioc.firstSeen || '').slice(0, 10) || 'N/A'}
                    </td>
                    <td className="py-2.5 px-3 text-[#EBF5EE]/90 max-w-md">{ioc.threatContext}</td>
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
