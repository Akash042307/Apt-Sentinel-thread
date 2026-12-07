import { useState } from 'react';
import { Bell, CheckCircle2, Clock, Pause, Play, Search, Send, Sparkles, Volume2, VolumeX, X } from 'lucide-react';
import type { EndpointRecord, IntegrationStatus, SecurityEventRecord, UserRole } from '../../types/soc.ts';
import { GeminiAssistantPanel } from '../GeminiAssistantPanel.tsx';
import { WebGLShaderButton } from '../WebGLShaderButton.tsx';

interface LiveMonitoringViewProps {
  events: SecurityEventRecord[];
  endpoints: EndpointRecord[];
  integrations?: IntegrationStatus[];
  wsConnected: boolean;
  wsStatus?: 'connecting' | 'connected' | 'reconnecting' | 'disconnected';
  streamPaused: boolean;
  onTogglePause: () => void;
  alertSoundEnabled?: boolean;
  sirenEnabled?: boolean;
  onToggleAlertSound?: () => void;
  onToggleSiren?: () => void;
  userRole: UserRole;
  onSendTestEvent?: () => Promise<void>;
  onAcknowledgeAlert?: (alertId: string, note?: string) => Promise<void>;
  onIngestManualEvent: (payload: {
    hostname: string;
    source: SecurityEventRecord['source'];
    category: SecurityEventRecord['category'];
    severity: SecurityEventRecord['severity'];
    action: string;
    summary: string;
    sourceIp?: string;
    destIp?: string;
    destPort?: number;
    protocol?: string;
    username?: string;
    processName?: string;
    commandLine?: string;
    bytesTransferred?: number;
  }) => Promise<void>;
}

const SEV_TEXT: Record<string, string> = {
  critical: 'text-[#FF8A8A]',
  high: 'text-[#FDBA74]',
  medium: 'text-[#FDE047]',
  low: 'text-[#12DB69]',
  info: 'text-[#8EB89C]',
};

export function LiveMonitoringView({
  events,
  endpoints,
  integrations = [],
  wsConnected,
  wsStatus,
  streamPaused,
  onTogglePause,
  alertSoundEnabled = true,
  sirenEnabled = false,
  onToggleAlertSound,
  onToggleSiren,
  userRole,
  onSendTestEvent,
  onAcknowledgeAlert,
  onIngestManualEvent,
}: LiveMonitoringViewProps) {
  const effectiveWsStatus = wsStatus || (wsConnected ? 'connected' : 'reconnecting');
  const [testingPipeline, setTestingPipeline] = useState(false);
  const [viewMode, setViewMode] = useState<'table' | 'timeline'>('table');
  const [acknowledgingId, setAcknowledgingId] = useState<string | null>(null);
  const [ackNote, setAckNote] = useState('');
  const [search, setSearch] = useState('');
  const [endpointFilter, setEndpointFilter] = useState('all');
  const [categoryFilter, setCategoryFilter] = useState('all');
  const [severityFilter, setSeverityFilter] = useState('all');
  const [dateFilter, setDateFilter] = useState('');
  const [selectedEvent, setSelectedEvent] = useState<SecurityEventRecord | null>(null);
  const [inspectWithAi, setInspectWithAi] = useState(false);
  const [showIngestForm, setShowIngestForm] = useState(false);

  // Manual collector event submission state
  const [hostname, setHostname] = useState(endpoints[0]?.hostname || 'bastion-gw-01');
  const [source, setSource] = useState<SecurityEventRecord['source']>('Python-Engine');
  const [category, setCategory] = useState<SecurityEventRecord['category']>('authentication');
  const [severity, setSeverity] = useState<SecurityEventRecord['severity']>('medium');
  const [action, setAction] = useState('SSH_LOGIN_ATTEMPT');
  const [summary, setSummary] = useState('');
  const [sourceIp, setSourceIp] = useState('192.0.2.45');
  const [destIp, setDestIp] = useState('10.14.2.10');
  const [destPort, setDestPort] = useState('22');
  const [username, setUsername] = useState('ops_admin');
  const [commandLine, setCommandLine] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const canMutate = userRole !== 'Read-Only Viewer';

  const filtered = events.filter((ev) => {
    if (endpointFilter !== 'all' && ev.hostname !== endpointFilter) return false;
    if (categoryFilter !== 'all' && ev.category !== categoryFilter) return false;
    if (severityFilter !== 'all' && ev.severity !== severityFilter) return false;
    if (dateFilter && !(ev.timestampIso || '').startsWith(dateFilter)) return false;
    if (search.trim()) {
      const q = search.toLowerCase();
      const hay = `${ev.hostname} ${ev.action} ${ev.summary} ${ev.sourceIp || ''} ${ev.destIp || ''} ${ev.username || ''} ${ev.processName || ''}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  const handleSubmitEvent = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!summary.trim() || !hostname.trim()) return;
    setSubmitting(true);
    try {
      await onIngestManualEvent({
        hostname: hostname.trim(),
        source,
        category,
        severity,
        action: action.trim() || 'SECURITY_EVENT',
        summary: summary.trim(),
        sourceIp: sourceIp.trim() || undefined,
        destIp: destIp.trim() || undefined,
        destPort: destPort ? Number(destPort) : undefined,
        protocol: category === 'network' || category === 'dns' ? 'TCP' : 'LOCAL',
        username: username.trim() || undefined,
        commandLine: commandLine.trim() || undefined,
      });
      setSummary('');
      setCommandLine('');
      setShowIngestForm(false);
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-[#FFFFFF]">Real-Time Security Monitoring</h1>
          <div className="flex items-center gap-2 text-xs text-[#8EB89C] mt-1">
            <span className="inline-flex items-center gap-1.5">
              <span
                className={`inline-block w-2 h-2 rounded-full ${
                  effectiveWsStatus === 'connected' && !streamPaused
                    ? 'bg-[#04BF55] animate-pulse'
                    : effectiveWsStatus === 'connected'
                      ? 'bg-[#8EB89C]'
                      : effectiveWsStatus === 'disconnected'
                        ? 'bg-[#FF5252]'
                        : 'bg-[#FACC15] animate-pulse'
                }`}
                aria-hidden="true"
              />
              <span
                className={
                  effectiveWsStatus === 'connected'
                    ? 'text-[#12DB69] font-semibold'
                    : effectiveWsStatus === 'disconnected'
                      ? 'text-[#FF8A8A] font-semibold'
                      : 'text-[#FACC15] font-semibold'
                }
              >
                WebSocket{' '}
                {effectiveWsStatus === 'connected'
                  ? 'Connected'
                  : effectiveWsStatus === 'reconnecting'
                    ? 'Reconnecting'
                    : effectiveWsStatus === 'connecting'
                      ? 'Connecting'
                      : 'Disconnected'}
              </span>
            </span>
            <span aria-hidden="true">·</span>
            <span className="font-mono tabular-nums">{filtered.length} matching events</span>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          {onToggleAlertSound && (
            <button
              type="button"
              onClick={onToggleAlertSound}
              className={`cyber-btn-tactile inline-flex items-center gap-1.5 px-3 py-2 text-xs font-semibold rounded-md border whitespace-nowrap transition-colors ${
                alertSoundEnabled
                  ? 'bg-[#0D2215] text-[#12DB69] border-[#04BF55]/40'
                  : 'bg-[#09180F] text-[#8EB89C] border-[#04BF55]/20'
              }`}
              title="Toggle audio alert chime for HIGH/CRITICAL live threats"
            >
              {alertSoundEnabled ? <Volume2 className="w-3.5 h-3.5" /> : <VolumeX className="w-3.5 h-3.5" />}
              {alertSoundEnabled ? 'Sound On' : 'Muted'}
            </button>
          )}

          {onToggleSiren && (
            <button
              type="button"
              onClick={onToggleSiren}
              className={`cyber-btn-tactile inline-flex items-center gap-1.5 px-3 py-2 text-xs font-semibold rounded-md border whitespace-nowrap transition-colors ${
                sirenEnabled
                  ? 'bg-[#FF5252]/20 text-[#FF8A8A] border-[#FF5252]/50'
                  : 'bg-[#09180F] text-[#8EB89C] border-[#04BF55]/20'
              }`}
              title="Enable continuous siren pattern for CRITICAL alerts"
            >
              <Bell className="w-3.5 h-3.5" />
              {sirenEnabled ? 'Critical Siren On' : 'Siren Off'}
            </button>
          )}

          <button
            type="button"
            onClick={() => setViewMode((v) => (v === 'table' ? 'timeline' : 'table'))}
            className="cyber-btn-tactile inline-flex items-center gap-1.5 px-3 py-2 text-xs font-semibold rounded-md bg-[#09180F] hover:bg-[#0D2215] text-[#EBF5EE] border border-[#04BF55]/30 whitespace-nowrap transition-colors"
          >
            <Clock className="w-3.5 h-3.5 text-[#12DB69]" />
            {viewMode === 'table' ? 'Timeline View' : 'Table View'}
          </button>

          <button
            type="button"
            onClick={onTogglePause}
            className="cyber-btn-tactile inline-flex items-center gap-2 px-3.5 py-2 text-xs font-semibold rounded-md bg-[#09180F] hover:bg-[#04A84B] text-[#EBF5EE] hover:text-[#FFFFFF] border border-[#04BF55]/30 hover:border-[#12DB69] whitespace-nowrap transition-colors"
          >
            {streamPaused ? <Play className="w-3.5 h-3.5" /> : <Pause className="w-3.5 h-3.5" />}
            {streamPaused ? 'Resume Live Stream' : 'Pause Live Stream'}
          </button>

          {canMutate && onSendTestEvent && (
            <button
              type="button"
              disabled={testingPipeline}
              onClick={async () => {
                setTestingPipeline(true);
                try {
                  await onSendTestEvent();
                } finally {
                  setTestingPipeline(false);
                }
              }}
              className="cyber-btn-tactile inline-flex items-center gap-2 px-3.5 py-2 text-xs font-semibold rounded-md bg-[#0D2215] hover:bg-[#04A84B] disabled:opacity-50 text-[#12DB69] hover:text-[#FFFFFF] border border-[#04BF55]/35 whitespace-nowrap transition-colors"
            >
              <Send className="w-3.5 h-3.5" />
              {testingPipeline ? 'Sending Test...' : 'Send Test Event'}
            </button>
          )}

          {canMutate && (
            <WebGLShaderButton
              type="button"
              onClick={() => setShowIngestForm((v) => !v)}
              className="px-3.5 py-2 text-xs font-medium"
            >
              <Send className="w-3.5 h-3.5" />
              Ingest Telemetry Event
            </WebGLShaderButton>
          )}
        </div>
      </div>

      {showIngestForm && canMutate && (
        <form
          onSubmit={handleSubmitEvent}
          className="cyber-tab-enter p-5 rounded-md bg-[#09180F] border border-[#04BF55]/30 space-y-4"
        >
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-[#FFFFFF]">Submit Normalized Telemetry to Detection Pipeline</h3>
            <button type="button" onClick={() => setShowIngestForm(false)} className="text-[#8EB89C] hover:text-[#12DB69]">
              <X className="w-4 h-4" />
            </button>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
            <input
              type="text"
              value={hostname}
              onChange={(e) => setHostname(e.target.value)}
              placeholder="Hostname"
              className="px-3 py-2 text-xs bg-[#0D2215] border border-[#04BF55]/25 rounded-md text-[#FFFFFF] placeholder:text-[#8EB89C]/60 focus:outline-none focus:border-[#04BF55]"
              required
            />
            <select
              value={source}
              onChange={(e) => setSource(e.target.value as SecurityEventRecord['source'])}
              className="px-3 py-2 text-xs bg-[#0D2215] border border-[#04BF55]/25 rounded-md text-[#FFFFFF] focus:outline-none focus:border-[#04BF55]"
            >
              <option value="Python-Engine">Python-Engine</option>
              <option value="Endpoint">Endpoint</option>
              <option value="Auth">Auth</option>
              <option value="Suricata">Suricata</option>
              <option value="Zeek">Zeek</option>
              <option value="Wazuh">Wazuh (Optional)</option>
            </select>
            <select
              value={category}
              onChange={(e) => setCategory(e.target.value as SecurityEventRecord['category'])}
              className="px-3 py-2 text-xs bg-[#0D2215] border border-[#04BF55]/25 rounded-md text-[#FFFFFF] focus:outline-none focus:border-[#04BF55]"
            >
              <option value="authentication">Authentication</option>
              <option value="process">Process Execution</option>
              <option value="network">Network Connection</option>
              <option value="dns">DNS Request</option>
              <option value="file_integrity">File Integrity</option>
              <option value="usb">USB / Removable Media</option>
              <option value="system_health">System Health</option>
            </select>
            <select
              value={severity}
              onChange={(e) => setSeverity(e.target.value as SecurityEventRecord['severity'])}
              className="px-3 py-2 text-xs bg-[#0D2215] border border-[#04BF55]/25 rounded-md text-[#FFFFFF] focus:outline-none focus:border-[#04BF55]"
            >
              <option value="info">Info</option>
              <option value="low">Low</option>
              <option value="medium">Medium</option>
              <option value="high">High</option>
              <option value="critical">Critical</option>
            </select>
            <input
              type="text"
              value={action}
              onChange={(e) => setAction(e.target.value)}
              placeholder="Event Action Code"
              className="px-3 py-2 text-xs bg-[#0D2215] border border-[#04BF55]/25 rounded-md text-[#FFFFFF] placeholder:text-[#8EB89C]/60 focus:outline-none focus:border-[#04BF55]"
            />
            <input
              type="text"
              value={sourceIp}
              onChange={(e) => setSourceIp(e.target.value)}
              placeholder="Source IP"
              className="px-3 py-2 text-xs bg-[#0D2215] border border-[#04BF55]/25 rounded-md text-[#FFFFFF] placeholder:text-[#8EB89C]/60 font-mono focus:outline-none focus:border-[#04BF55]"
            />
            <input
              type="text"
              value={destIp}
              onChange={(e) => setDestIp(e.target.value)}
              placeholder="Destination IP"
              className="px-3 py-2 text-xs bg-[#0D2215] border border-[#04BF55]/25 rounded-md text-[#FFFFFF] placeholder:text-[#8EB89C]/60 font-mono focus:outline-none focus:border-[#04BF55]"
            />
            <input
              type="number"
              value={destPort}
              onChange={(e) => setDestPort(e.target.value)}
              placeholder="Dest Port"
              className="px-3 py-2 text-xs bg-[#0D2215] border border-[#04BF55]/25 rounded-md text-[#FFFFFF] placeholder:text-[#8EB89C]/60 font-mono focus:outline-none focus:border-[#04BF55]"
            />
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            <input
              type="text"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder="Account Username (optional)"
              className="px-3 py-2 text-xs bg-[#0D2215] border border-[#04BF55]/25 rounded-md text-[#FFFFFF] placeholder:text-[#8EB89C]/60 focus:outline-none focus:border-[#04BF55]"
            />
            <input
              type="text"
              value={commandLine}
              onChange={(e) => setCommandLine(e.target.value)}
              placeholder="Process Command Line (optional)"
              className="px-3 py-2 text-xs bg-[#0D2215] border border-[#04BF55]/25 rounded-md text-[#FFFFFF] placeholder:text-[#8EB89C]/60 font-mono focus:outline-none focus:border-[#04BF55]"
            />
          </div>
          <div className="flex flex-col sm:flex-row gap-3">
            <input
              type="text"
              value={summary}
              onChange={(e) => setSummary(e.target.value)}
              placeholder="Event Summary (e.g. Failed SSH authentication for svc_deploy from 185.220.101.47)"
              className="flex-1 px-3 py-2 text-xs bg-[#0D2215] border border-[#04BF55]/25 rounded-md text-[#FFFFFF] placeholder:text-[#8EB89C]/60 focus:outline-none focus:border-[#04BF55]"
              required
            />
            <WebGLShaderButton
              type="submit"
              disabled={submitting}
              className="px-4 py-2 text-xs font-medium"
            >
              {submitting ? 'Analyzing...' : 'Analyze & Stream'}
            </WebGLShaderButton>
          </div>
        </form>
      )}

      {/* Live Sensor & Integration Health Badges */}
      {integrations.length > 0 && (
        <div className="px-4 py-2.5 rounded-md bg-[#09180F] border border-[#04BF55]/20 flex flex-wrap items-center gap-2 text-[11px] font-mono">
          <span className="text-[#8EB89C] font-semibold mr-1">Telemetry Sources:</span>
          {integrations.map((intg) => (
            <span
              key={intg.provider}
              title={intg.message}
              className={`px-2 py-0.5 rounded border ${
                intg.status === 'connected'
                  ? 'bg-[#04BF55]/15 text-[#12DB69] border-[#04BF55]/40'
                  : intg.status === 'disconnected' || intg.status === 'error' || intg.status === 'unreachable' || intg.status === 'auth_failed'
                    ? 'bg-[#FF5252]/15 text-[#FF8A8A] border-[#FF5252]/35'
                    : 'bg-[#0D2215] text-[#8EB89C] border-[#04BF55]/20'
              }`}
            >
              {intg.name}: {intg.status.replace('_', ' ').toUpperCase()}
            </span>
          ))}
        </div>
      )}

      {/* Filter Bar */}
      <div className="p-4 rounded-md bg-[#09180F] border border-[#04BF55]/20 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3">
        <div className="relative">
          <Search className="w-3.5 h-3.5 text-[#8EB89C] absolute left-3 top-2.5" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search IP, user, process, summary"
            className="w-full pl-8 pr-3 py-2 text-xs bg-[#0D2215] border border-[#04BF55]/25 rounded-md text-[#FFFFFF] placeholder:text-[#8EB89C]/60 focus:outline-none focus:border-[#04BF55]"
          />
        </div>

        <select
          value={endpointFilter}
          onChange={(e) => setEndpointFilter(e.target.value)}
          className="px-3 py-2 text-xs bg-[#0D2215] border border-[#04BF55]/25 rounded-md text-[#FFFFFF] focus:outline-none focus:border-[#04BF55]"
        >
          <option value="all">All Endpoints</option>
          {Array.from(new Set([...endpoints.map((e) => e.hostname), ...events.map((e) => e.hostname)])).map((h) => (
            <option key={h} value={h}>
              {h}
            </option>
          ))}
        </select>

        <select
          value={categoryFilter}
          onChange={(e) => setCategoryFilter(e.target.value)}
          className="px-3 py-2 text-xs bg-[#0D2215] border border-[#04BF55]/25 rounded-md text-[#FFFFFF] focus:outline-none focus:border-[#04BF55]"
        >
          <option value="all">All Categories</option>
          <option value="authentication">Authentication</option>
          <option value="process">Process Execution</option>
          <option value="network">Network Connection</option>
          <option value="dns">DNS Request</option>
          <option value="file_integrity">File Integrity</option>
          <option value="usb">USB / Removable Media</option>
          <option value="system_health">System Health</option>
        </select>

        <select
          value={severityFilter}
          onChange={(e) => setSeverityFilter(e.target.value)}
          className="px-3 py-2 text-xs bg-[#0D2215] border border-[#04BF55]/25 rounded-md text-[#FFFFFF] focus:outline-none focus:border-[#04BF55]"
        >
          <option value="all">All Severities</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
          <option value="info">Info</option>
        </select>

        <input
          type="date"
          value={dateFilter}
          onChange={(e) => setDateFilter(e.target.value)}
          className="px-3 py-2 text-xs bg-[#0D2215] border border-[#04BF55]/25 rounded-md text-[#FFFFFF] font-mono focus:outline-none focus:border-[#04BF55]"
        />
      </div>

      {/* Live Events Table or Threat Timeline */}
      {viewMode === 'timeline' ? (
        <div className="p-5 rounded-md bg-[#09180F] border border-[#04BF55]/20 space-y-3">
          {filtered.length === 0 ? (
            <div className="py-8 text-center text-xs text-[#8EB89C]">
              No security events match your current filters.
            </div>
          ) : (
            <div className="relative pl-5 border-l border-[#04BF55]/30 space-y-3 max-h-[520px] overflow-y-auto">
              {filtered.slice(0, 60).map((ev) => (
                <div
                  key={ev.id}
                  onClick={() => {
                    setSelectedEvent(ev);
                    setInspectWithAi(false);
                  }}
                  className="relative p-3 rounded bg-[#0D2215] border border-[#04BF55]/20 hover:border-[#04BF55]/60 cursor-pointer transition-colors text-xs space-y-1"
                >
                  <span
                    className={`absolute -left-[25px] top-3.5 w-2.5 h-2.5 rounded-full border border-[#09180F] ${
                      ev.severity === 'critical'
                        ? 'bg-[#FF5252]'
                        : ev.severity === 'high'
                          ? 'bg-[#FB923C]'
                          : ev.severity === 'medium'
                            ? 'bg-[#FACC15]'
                            : 'bg-[#04BF55]'
                    }`}
                  />
                  <div className="flex flex-wrap items-center justify-between gap-2 font-mono">
                    <div className="flex items-center gap-2">
                      <span className={`font-bold uppercase ${SEV_TEXT[ev.severity]}`}>{ev.severity}</span>
                      <span className="text-[#12DB69] font-semibold">{ev.hostname}</span>
                      <span className="text-[#8EB89C]">({ev.source} · {ev.category})</span>
                      {ev.acknowledgedBy && (
                        <span className="px-1.5 py-0.5 rounded bg-[#04BF55]/15 text-[#12DB69] text-[10px]">
                          ACK: {ev.acknowledgedBy}
                        </span>
                      )}
                    </div>
                    <span className="text-[#8EB89C]">{(ev.timestampIso || '').replace('T', ' ').slice(0, 19) || 'Pending'}</span>
                  </div>
                  <div className="text-[#FFFFFF]">{ev.summary}</div>
                </div>
              ))}
            </div>
          )}
        </div>
      ) : (
        <div className="rounded-md bg-[#09180F] border border-[#04BF55]/20 overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-[#04BF55]/30 bg-[#0D2215] text-xs font-semibold text-[#12DB69]">
                  <th className="py-2.5 px-3">Timestamp</th>
                  <th className="py-2.5 px-3">Severity</th>
                  <th className="py-2.5 px-3">Source</th>
                  <th className="py-2.5 px-3">Category</th>
                  <th className="py-2.5 px-3">Endpoint</th>
                  <th className="py-2.5 px-3">Source / Dest IP</th>
                  <th className="py-2.5 px-3">Event Summary</th>
                  <th className="py-2.5 px-3">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#04BF55]/15 text-xs">
                {filtered.length === 0 ? (
                  <tr>
                    <td colSpan={8} className="py-10 text-center text-[#8EB89C]">
                      No security events match your current filters.
                    </td>
                  </tr>
                ) : (
                  filtered.slice(0, 80).map((ev) => (
                    <tr
                      key={ev.id}
                      onClick={() => {
                        setSelectedEvent(ev);
                        setInspectWithAi(false);
                      }}
                      className="hover:bg-[#0D2215]/80 cursor-pointer transition-colors"
                    >
                      <td className="py-2.5 px-3 font-mono tabular-nums text-[#8EB89C] whitespace-nowrap">
                        {(ev.timestampIso || '').replace('T', ' ').slice(0, 19) || 'Pending'}
                      </td>
                      <td className={`py-2.5 px-3 font-semibold uppercase whitespace-nowrap ${SEV_TEXT[ev.severity]}`}>
                        <span className="inline-flex items-center gap-1.5">
                          {(ev.severity === 'critical' || ev.severity === 'high') && (
                            <span
                              className={`inline-block w-1.5 h-1.5 rounded-full animate-pulse ${
                                ev.severity === 'critical' ? 'bg-[#FF5252]' : 'bg-[#FB923C]'
                              }`}
                              aria-hidden="true"
                            />
                          )}
                          {ev.severity}
                        </span>
                      </td>
                      <td className="py-2.5 px-3 text-[#EBF5EE] whitespace-nowrap">
                        {ev.source}
                        {ev.isDemo && <span className="text-[#12DB69] font-mono font-semibold ml-1.5">· DEMO DATA</span>}
                      </td>
                      <td className="py-2.5 px-3 text-[#8EB89C] whitespace-nowrap">{ev.category}</td>
                      <td className="py-2.5 px-3 font-mono font-semibold text-[#12DB69] whitespace-nowrap">{ev.hostname}</td>
                      <td className="py-2.5 px-3 font-mono tabular-nums text-[#8EB89C] whitespace-nowrap">
                        {ev.sourceIp || 'local'} → {ev.destIp || 'local'}
                        {ev.destPort ? `:${ev.destPort}` : ''}
                      </td>
                      <td className="py-2.5 px-3 text-[#FFFFFF] max-w-md truncate">{ev.summary}</td>
                      <td className="py-2.5 px-3 whitespace-nowrap font-mono">
                        {ev.acknowledgedBy ? (
                          <span className="px-2 py-0.5 rounded bg-[#04BF55]/15 text-[#12DB69] text-[10px]">
                            ACK
                          </span>
                        ) : (
                          <span className="px-2 py-0.5 rounded bg-[#0D2215] text-[#8EB89C] text-[10px]">
                            {(ev.status || 'OPEN').toUpperCase()}
                          </span>
                        )}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Selected Event Inspector */}
      {selectedEvent && (
        <div className="cyber-tab-enter p-5 rounded-md bg-[#09180F] border border-[#04BF55]/45 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="text-sm font-semibold text-[#FFFFFF]">
              Event Telemetry Detail — <span className="font-mono text-[#12DB69]">{selectedEvent.action}</span>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              {canMutate && onAcknowledgeAlert && !selectedEvent.acknowledgedBy && (
                <>
                  <input
                    type="text"
                    value={ackNote}
                    onChange={(e) => setAckNote(e.target.value)}
                    placeholder="Ack note (optional)"
                    className="px-2.5 py-1 text-xs bg-[#0D2215] border border-[#04BF55]/30 rounded text-[#FFFFFF] placeholder:text-[#8EB89C]/60 focus:outline-none focus:border-[#04BF55]"
                  />
                  <button
                    type="button"
                    disabled={acknowledgingId === selectedEvent.id}
                    onClick={async () => {
                      setAcknowledgingId(selectedEvent.id);
                      try {
                        await onAcknowledgeAlert(selectedEvent.id, ackNote.trim() || undefined);
                        setSelectedEvent((prev) =>
                          prev ? { ...prev, status: 'investigating', acknowledgedBy: 'Operator', acknowledgementNote: ackNote.trim() || undefined } : prev,
                        );
                        setAckNote('');
                      } finally {
                        setAcknowledgingId(null);
                      }
                    }}
                    className="inline-flex items-center gap-1.5 px-3 py-1 text-xs font-semibold rounded bg-[#0D2215] hover:bg-[#04A84B] text-[#12DB69] hover:text-[#FFFFFF] border border-[#04BF55]/40 transition-colors"
                  >
                    <CheckCircle2 className="w-3.5 h-3.5" />
                    {acknowledgingId === selectedEvent.id ? 'Acknowledging...' : 'Acknowledge Alert'}
                  </button>
                </>
              )}
              {selectedEvent.acknowledgedBy && (
                <span className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-[#04BF55]/15 text-[#12DB69] text-xs font-mono">
                  <CheckCircle2 className="w-3.5 h-3.5" />
                  Acknowledged by {selectedEvent.acknowledgedBy}
                </span>
              )}
              <button
                type="button"
                onClick={() => setInspectWithAi((prev) => !prev)}
                className="inline-flex items-center gap-1.5 px-3 py-1 text-xs font-semibold rounded bg-[#04A84B] hover:bg-[#05C257] text-[#FFFFFF] transition-colors"
              >
                <Sparkles className="w-3.5 h-3.5" />
                {inspectWithAi ? 'Hide AI Investigation' : 'Investigate Event with AI'}
              </button>
              <button
                type="button"
                onClick={() => {
                  setSelectedEvent(null);
                  setInspectWithAi(false);
                }}
                className="text-[#8EB89C] hover:text-[#12DB69]"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
          </div>
          <div className="grid grid-cols-2 md:grid-cols-4 gap-3 text-xs">
            <div>
              <div className="text-[#8EB89C]">Endpoint</div>
              <div className="font-mono text-[#12DB69] font-semibold">{selectedEvent.hostname}</div>
            </div>
            <div>
              <div className="text-[#8EB89C]">User Account</div>
              <div className="font-mono text-[#FFFFFF]">{selectedEvent.username || 'N/A'}</div>
            </div>
            <div>
              <div className="text-[#8EB89C]">Process</div>
              <div className="font-mono text-[#FFFFFF]">{selectedEvent.processName || 'N/A'}</div>
            </div>
            <div>
              <div className="text-[#8EB89C]">MITRE Mapping</div>
              <div className="font-mono text-[#12DB69] font-semibold">
                {selectedEvent.mitreTechniqueId || 'Unmapped'} · {selectedEvent.mitreTactic || 'N/A'}
              </div>
            </div>
          </div>
          <div className="text-xs text-[#EBF5EE]">{selectedEvent.summary}</div>
          {selectedEvent.commandLine && (
            <pre className="p-3 rounded bg-[#0D2215] border border-[#04BF55]/25 text-xs font-mono text-[#12DB69] overflow-x-auto">
              {selectedEvent.commandLine}
            </pre>
          )}
          {inspectWithAi && (
            <GeminiAssistantPanel
              title={`AI Event Investigation · ${selectedEvent.hostname}`}
              relatedEvents={events
                .filter((e) => e.id === selectedEvent.id || e.hostname === selectedEvent.hostname)
                .slice(0, 10)}
              defaultMode="ask"
            />
          )}
        </div>
      )}
    </div>
  );
}
