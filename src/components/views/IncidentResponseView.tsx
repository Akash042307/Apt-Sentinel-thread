import { useEffect, useState } from 'react';
import { Download, Plus, RotateCcw, ShieldAlert, MessageSquarePlus } from 'lucide-react';
import { safeFetchJson } from '../../lib/apiClient.ts';
import { GeminiAssistantPanel } from '../GeminiAssistantPanel.tsx';
import type {
  AnalystDirectoryEntry,
  IncidentNoteRecord,
  IncidentRecord,
  IncidentStatus,
  SecurityEventRecord,
  Severity,
  SocUser,
} from '../../types/soc.ts';
import { fetchIncidentNotes } from '../../lib/socStore.ts';

interface IncidentResponseViewProps {
  incidents: IncidentRecord[];
  events?: SecurityEventRecord[];
  analysts: AnalystDirectoryEntry[];
  currentUser: SocUser;
  onCreateIncident: (params: {
    title: string;
    description: string;
    severity: Severity;
    sourceIp?: string;
    mitreTechniqueId?: string;
  }) => Promise<void>;
  onUpdateIncident: (
    incidentId: string,
    updates: Partial<
      Pick<
        IncidentRecord,
        'status' | 'severity' | 'assignedToUid' | 'assignedToName' | 'containmentAction' | 'approvalRequired' | 'approvedBy'
      >
    >,
  ) => Promise<void>;
  onAddNote: (incidentId: string, noteType: IncidentNoteRecord['noteType'], content: string) => Promise<void>;
}

const STATUS_OPTIONS: IncidentStatus[] = ['New', 'Investigating', 'Contained', 'Resolved', 'False Positive'];

export function IncidentResponseView({
  incidents,
  events = [],
  analysts,
  currentUser,
  onCreateIncident,
  onUpdateIncident,
  onAddNote,
}: IncidentResponseViewProps) {
  const [selectedId, setSelectedId] = useState<string | null>(incidents[0]?.id || null);
  const [notes, setNotes] = useState<IncidentNoteRecord[]>([]);
  const [newNote, setNewNote] = useState('');
  const [noteType, setNoteType] = useState<IncidentNoteRecord['noteType']>('note');
  const [showCreate, setShowCreate] = useState(false);

  const [title, setTitle] = useState('');
  const [description, setDescription] = useState('');
  const [severity, setSeverity] = useState<Severity>('high');
  const [sourceIp, setSourceIp] = useState('');
  const [mitreId, setMitreId] = useState('T1059');

  const [approvalModalAction, setApprovalModalAction] = useState<{
    code: 'ISOLATE_ENDPOINT' | 'DISABLE_ACCOUNT' | 'BLOCK_IP' | 'WAZUH_ACTIVE_RESPONSE';
    label: string;
  } | null>(null);
  const [statusFilter, setStatusFilter] = useState<string>('all');
  const [dryRunMode, setDryRunMode] = useState(true);
  const [responseNotice, setResponseNotice] = useState<string | null>(null);
  const [responseActions, setResponseActions] = useState<
    Array<{ id: string; action: string; action_type: string; actor: string; details: string; rolled_back?: boolean; created_at: string }>
  >([]);

  const loadResponseActions = () => {
    void safeFetchJson<{ actions?: typeof responseActions }>('/api/response/actions')
      .then((res) => {
        if (Array.isArray(res.actions)) setResponseActions(res.actions);
      })
      .catch(() => undefined);
  };

  useEffect(() => {
    loadResponseActions();
  }, [incidents.length]);

  const visibleIncidents = statusFilter === 'all' ? incidents : incidents.filter((i) => i.status === statusFilter);
  const selected = visibleIncidents.find((i) => i.id === selectedId) || incidents.find((i) => i.id === selectedId) || visibleIncidents[0] || incidents[0] || null;
  const isAdmin = currentUser.role === 'Super Administrator' || currentUser.role === 'Security Administrator';
  const canOperate = currentUser.role !== 'Read-Only Viewer';

  useEffect(() => {
    if (!selected) {
      setNotes([]);
      return;
    }
    let cancelled = false;
    fetchIncidentNotes(selected.id)
      .then((rows) => {
        if (!cancelled) setNotes(rows);
      })
      .catch(() => {
        if (!cancelled) setNotes([]);
      });
    return () => {
      cancelled = true;
    };
  }, [selected?.id]);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!title.trim() || !description.trim()) return;
    await onCreateIncident({
      title: title.trim(),
      description: description.trim(),
      severity,
      sourceIp: sourceIp.trim() || undefined,
      mitreTechniqueId: mitreId.trim() || undefined,
    });
    setTitle('');
    setDescription('');
    setSourceIp('');
    setShowCreate(false);
  };

  const handlePostNote = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selected || !newNote.trim()) return;
    await onAddNote(selected.id, noteType, newNote.trim());
    setNewNote('');
    const refreshed = await fetchIncidentNotes(selected.id);
    setNotes(refreshed);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-[#FFFFFF]">Incident Response Center</h1>
          <p className="text-xs text-[#8EB89C] mt-1">
            Coordinate triage, analyst assignment, evidence collection, and administrator-approved containment actions.
          </p>
        </div>

        {canOperate && (
          <button
            type="button"
            onClick={() => setShowCreate((v) => !v)}
            className="cyber-btn-tactile inline-flex items-center gap-2 px-3.5 py-2 text-xs font-semibold rounded-md bg-[#04A84B] hover:bg-[#05C257] text-[#FFFFFF] whitespace-nowrap w-fit transition-colors"
          >
            <Plus className="w-3.5 h-3.5" />
            Create Incident
          </button>
        )}
      </div>

      {showCreate && canOperate && (
        <form onSubmit={handleCreate} className="cyber-tab-enter p-5 rounded-md bg-[#09180F] border border-[#04BF55]/25 space-y-3">
          <h3 className="text-sm font-semibold text-[#FFFFFF]">Open New Security Incident</h3>
          <div className="grid grid-cols-1 sm:grid-cols-4 gap-3">
            <input
              type="text"
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              placeholder="Incident Title"
              className="sm:col-span-2 px-3 py-2 text-xs bg-[#0D2215] border border-[#04BF55]/30 rounded-md text-[#FFFFFF] placeholder:text-[#8EB89C]/60 focus:outline-none focus:border-[#04BF55]"
              required
            />
            <select
              value={severity}
              onChange={(e) => setSeverity(e.target.value as Severity)}
              className="px-3 py-2 text-xs bg-[#0D2215] border border-[#04BF55]/30 rounded-md text-[#FFFFFF] focus:outline-none focus:border-[#04BF55]"
            >
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>
            <input
              type="text"
              value={mitreId}
              onChange={(e) => setMitreId(e.target.value)}
              placeholder="MITRE ID (e.g. T1059)"
              className="px-3 py-2 text-xs bg-[#0D2215] border border-[#04BF55]/30 rounded-md text-[#FFFFFF] font-mono placeholder:text-[#8EB89C]/60 focus:outline-none focus:border-[#04BF55]"
            />
          </div>
          <textarea
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            placeholder="Incident scope, indicators, and initial triage findings..."
            rows={3}
            className="w-full px-3 py-2 text-xs bg-[#0D2215] border border-[#04BF55]/30 rounded-md text-[#FFFFFF] placeholder:text-[#8EB89C]/60 focus:outline-none focus:border-[#04BF55]"
            required
          />
          <div className="flex justify-end gap-2">
            <button type="button" onClick={() => setShowCreate(false)} className="px-3 py-1.5 text-xs text-[#8EB89C] hover:text-[#FFFFFF]">
              Cancel
            </button>
            <button type="submit" className="px-4 py-1.5 text-xs font-semibold rounded-md bg-[#04A84B] hover:bg-[#05C257] text-[#FFFFFF] transition-colors">
              Open Incident
            </button>
          </div>
        </form>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* Incident Queue */}
        <div className="lg:col-span-5 space-y-2.5">
          <div className="flex flex-wrap gap-1.5 text-[11px] font-mono">
            {(['all', ...STATUS_OPTIONS] as const).map((st) => (
              <button
                key={st}
                type="button"
                onClick={() => setStatusFilter(st)}
                className={`px-2 py-1 rounded border cursor-pointer ${
                  statusFilter === st
                    ? 'bg-[#04A84B] text-[#FFFFFF] border-[#12DB69]'
                    : 'bg-[#09180F] text-[#8EB89C] border-[#04BF55]/25 hover:text-[#FFFFFF]'
                }`}
              >
                {st === 'all' ? `All (${incidents.length})` : st}
              </button>
            ))}
          </div>
          {visibleIncidents.length === 0 ? (
            <div className="p-8 rounded-md bg-[#09180F] border border-[#04BF55]/25 text-center text-xs text-[#8EB89C]">
              No incidents match this filter.
            </div>
          ) : (
            visibleIncidents.map((inc) => {
              const active = selected?.id === inc.id;
              return (
                <button
                  key={inc.id}
                  type="button"
                  onClick={() => setSelectedId(inc.id)}
                  className={`cyber-card-hover w-full text-left p-4 rounded-md border transition-colors space-y-1.5 ${
                    active ? 'bg-[#04A84B] border-[#12DB69]/70 text-[#FFFFFF]' : 'bg-[#09180F] border-[#04BF55]/25 hover:border-[#04BF55]'
                  }`}
                >
                  <div className="flex items-center justify-between text-xs">
                    <span
                      className={`inline-flex items-center gap-1.5 font-bold uppercase ${
                        active
                          ? 'text-[#FFFFFF]'
                          : inc.severity === 'critical'
                            ? 'text-[#FF8A8A]'
                            : inc.severity === 'high'
                              ? 'text-[#FDBA74]'
                              : 'text-[#12DB69]'
                      }`}
                    >
                      {(inc.severity === 'critical' || inc.severity === 'high') &&
                        !['Resolved', 'False Positive'].includes(inc.status) && (
                          <span
                            className={`inline-block w-1.5 h-1.5 rounded-full animate-pulse ${
                              active ? 'bg-[#FFFFFF]' : inc.severity === 'critical' ? 'bg-[#FF5252]' : 'bg-[#FB923C]'
                            }`}
                            aria-hidden="true"
                          />
                        )}
                      {inc.severity}
                    </span>
                    <span className={`font-mono ${active ? 'text-[#EBF5EE]' : 'text-[#8EB89C]'}`}>{inc.status}</span>
                  </div>
                  <div className="text-sm font-semibold text-[#FFFFFF]">{inc.title}</div>
                  <div className={`text-xs ${active ? 'text-[#EBF5EE]' : 'text-[#8EB89C]'}`}>
                    Assignee: {inc.assignedToName || 'Unassigned'}
                    {inc.isDemo ? ' · DEMO DATA' : ''}
                  </div>
                </button>
              );
            })
          )}
        </div>

        {/* Incident Workspace */}
        {selected && (
          <div className="lg:col-span-7 p-6 rounded-md bg-[#09180F] border border-[#04BF55]/25 space-y-5">
            <div className="border-b border-[#04BF55]/20 pb-4 space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                <span className="font-mono text-[#12DB69] font-semibold">
                  {selected.id} · {selected.mitreTechniqueId || 'Unmapped'}
                </span>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={async () => {
                      try {
                        const dossier = await safeFetchJson<Record<string, unknown>>(`/api/incidents/${encodeURIComponent(selected.id)}/export`);
                        const blob = new Blob([JSON.stringify(dossier, null, 2)], { type: 'application/json' });
                        const url = URL.createObjectURL(blob);
                        const a = document.createElement('a');
                        a.href = url;
                        a.download = `${selected.id}_dossier.json`;
                        a.click();
                        URL.revokeObjectURL(url);
                      } catch (err) {
                        setResponseNotice(err instanceof Error ? err.message : 'Export failed.');
                      }
                    }}
                    className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-[#0D2215] hover:bg-[#04A84B] border border-[#04BF55]/35 text-[#12DB69] hover:text-[#FFFFFF] font-mono text-[11px] cursor-pointer"
                  >
                    <Download className="w-3 h-3" />
                    Export Dossier
                  </button>
                  <span className="text-[#8EB89C]">
                    Status: <span className="text-[#FFFFFF] font-bold">{selected.status}</span>
                  </span>
                </div>
              </div>
              <h2 className="text-lg font-bold text-[#FFFFFF]">{selected.title}</h2>
              <p className="text-xs text-[#EBF5EE]/85 leading-relaxed">{selected.description}</p>
            </div>

            {canOperate && (
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
                <div>
                  <label className="block text-[#8EB89C] mb-1 font-medium">Incident Status</label>
                  <select
                    value={selected.status}
                    disabled={
                      !isAdmin && (selected.status === 'Resolved' || selected.status === 'False Positive')
                    }
                    onChange={(e) => onUpdateIncident(selected.id, { status: e.target.value as IncidentStatus })}
                    className="w-full px-3 py-2 bg-[#0D2215] border border-[#04BF55]/30 rounded-md text-[#FFFFFF] focus:outline-none focus:border-[#04BF55]"
                  >
                    {STATUS_OPTIONS.map((s) => (
                      <option key={s} value={s}>
                        {s}
                      </option>
                    ))}
                  </select>
                </div>

                <div>
                  <label className="block text-[#8EB89C] mb-1 font-medium">Assigned Analyst</label>
                  <select
                    value={selected.assignedToUid || ''}
                    onChange={(e) => {
                      const found = analysts.find((a) => a.uid === e.target.value);
                      if (found) {
                        void onUpdateIncident(selected.id, {
                          assignedToUid: found.uid,
                          assignedToName: found.displayName,
                        });
                      }
                    }}
                    className="w-full px-3 py-2 bg-[#0D2215] border border-[#04BF55]/30 rounded-md text-[#FFFFFF] focus:outline-none focus:border-[#04BF55]"
                  >
                    <option value="">Unassigned</option>
                    {analysts.map((a) => (
                      <option key={a.uid} value={a.uid}>
                        {a.displayName} ({a.role})
                      </option>
                    ))}
                  </select>
                </div>
              </div>
            )}

            {/* High-Impact Containment Actions (Explicit Admin Approval Gate + Dry-Run & Rollback) */}
            <div className="p-4 rounded bg-[#0D2215] border border-[#04BF55]/25 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="text-xs font-semibold text-[#FFFFFF]">Automated Defensive Response &amp; Containment</div>
                <div className="flex items-center gap-3">
                  <label className="inline-flex items-center gap-1.5 text-xs text-[#EBF5EE] cursor-pointer">
                    <input
                      type="checkbox"
                      checked={dryRunMode}
                      onChange={(e) => setDryRunMode(e.target.checked)}
                      className="accent-[#04BF55]"
                    />
                    Dry-Run Mode
                  </label>
                  <span className="text-xs text-[#FDBA74] font-semibold">Admin Approval Required for Live Execution</span>
                </div>
              </div>
              {selected.containmentAction && (
                <div className="text-xs text-[#12DB69] font-semibold">
                  Recorded Action: {selected.containmentAction}{' '}
                  {selected.approvedBy ? `(Approved by ${selected.approvedBy})` : '(Pending Admin Approval)'}
                </div>
              )}
              {responseNotice && (
                <div className="p-2.5 rounded bg-[#09180F] border border-[#04BF55]/30 text-xs font-mono text-[#12DB69]">
                  {responseNotice}
                </div>
              )}
              {canOperate && (
                <div className="flex flex-wrap gap-2">
                  {(
                    [
                      ['ISOLATE_ENDPOINT', 'Isolate Affected Host'],
                      ['DISABLE_ACCOUNT', 'Disable Compromised Account'],
                      ['BLOCK_IP', 'Block Source IP at Firewall'],
                      ['WAZUH_ACTIVE_RESPONSE', 'Wazuh Active Response'],
                    ] as const
                  ).map(([code, label]) => (
                    <button
                      key={code}
                      type="button"
                      onClick={async () => {
                        if (dryRunMode) {
                          setResponseNotice(null);
                          try {
                            const targetVal =
                              code === 'ISOLATE_ENDPOINT'
                                ? selected.endpointId || selected.title
                                : selected.sourceIp || selected.endpointId || selected.title;
                            const res = await safeFetchJson<{ summary: string }>('/api/response/execute', {
                              method: 'POST',
                              headers: { 'Content-Type': 'application/json' },
                              body: JSON.stringify({
                                action_type: code,
                                target_value: targetVal,
                                incident_id: selected.id,
                                endpoint_id: selected.endpointId,
                                dry_run: true,
                              }),
                            });
                            setResponseNotice(res.summary);
                            loadResponseActions();
                          } catch (err) {
                            setResponseNotice(err instanceof Error ? err.message : 'Dry-run simulation failed.');
                          }
                        } else if (isAdmin) {
                          setApprovalModalAction({ code, label });
                        } else {
                          void onUpdateIncident(selected.id, {
                            containmentAction: label,
                            approvalRequired: true,
                            status: 'Investigating',
                          });
                        }
                      }}
                      className="px-3 py-1.5 text-xs font-medium rounded bg-[#09180F] hover:bg-[#04A84B] text-[#FFFFFF] border border-[#04BF55]/30 hover:border-[#12DB69] whitespace-nowrap transition-colors"
                    >
                      {dryRunMode ? `Dry-Run: ${label}` : isAdmin ? `Approve & Execute: ${label}` : `Request Approval: ${label}`}
                    </button>
                  ))}
                </div>
              )}
              {responseActions.length > 0 && (
                <div className="pt-2 border-t border-[#04BF55]/15 space-y-1.5">
                  <div className="text-[11px] font-semibold text-[#8EB89C]">Recent Defensive Response Log</div>
                  <div className="space-y-1 max-h-32 overflow-y-auto">
                    {responseActions.slice(0, 6).map((act) => (
                      <div key={`${act.id}-${act.created_at}`} className="flex items-center justify-between gap-2 text-[11px] font-mono bg-[#09180F] px-2.5 py-1.5 rounded border border-[#04BF55]/15">
                        <span className="text-[#EBF5EE] truncate">{act.details}</span>
                        {act.rolled_back ? (
                          <span className="text-[10px] font-bold text-[#8EB89C] shrink-0">ROLLED BACK</span>
                        ) : (
                          isAdmin &&
                          act.action === 'RESPONSE_EXECUTED' && (
                            <button
                              type="button"
                              onClick={async () => {
                                try {
                                  const rb = await safeFetchJson<{ summary: string }>(`/api/response/${encodeURIComponent(act.id)}/rollback`, {
                                    method: 'POST',
                                  });
                                  setResponseNotice(rb.summary);
                                  loadResponseActions();
                                } catch (err) {
                                  setResponseNotice(err instanceof Error ? err.message : 'Rollback failed.');
                                }
                              }}
                              className="inline-flex items-center gap-1 text-[#FACC15] hover:text-[#FFFFFF] font-semibold shrink-0 cursor-pointer"
                            >
                              <RotateCcw className="w-3 h-3" />
                              Rollback
                            </button>
                          )
                        )}
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>

            {/* Gemini AI Investigation Copilot */}
            <GeminiAssistantPanel
              title="Gemini Incident Investigation Copilot"
              incident={selected}
              relatedEvents={events.filter(
                (ev) =>
                  (selected.endpointId && ev.endpointId === selected.endpointId) ||
                  (selected.sourceIp && (ev.sourceIp === selected.sourceIp || ev.destIp === selected.sourceIp)),
              )}
              defaultMode="summarize_incident"
            />

            {/* Investigation Notes & Response History */}
            <div className="space-y-3">
              <h3 className="text-xs font-semibold text-[#FFFFFF]">Investigation Notes, Evidence &amp; Response History</h3>
              <div className="space-y-2 max-h-56 overflow-y-auto">
                {notes.length === 0 ? (
                  <div className="text-xs text-[#8EB89C]">No investigation notes logged yet.</div>
                ) : (
                  notes.map((n) => (
                    <div key={n.id} className="p-3 rounded bg-[#0D2215] border border-[#04BF55]/20 text-xs space-y-1">
                      <div className="flex justify-between text-[#8EB89C]">
                        <span className="font-semibold text-[#12DB69] uppercase">
                          {n.noteType} · {n.authorName}
                        </span>
                        <span className="font-mono tabular-nums">
                          {(n.createdAtIso || '').replace('T', ' ').slice(0, 19)}
                        </span>
                      </div>
                      <div className="text-[#EBF5EE]">{n.content}</div>
                    </div>
                  ))
                )}
              </div>

              {canOperate && (
                <form onSubmit={handlePostNote} className="flex flex-col sm:flex-row gap-2 pt-2">
                  <select
                    value={noteType}
                    onChange={(e) => setNoteType(e.target.value as IncidentNoteRecord['noteType'])}
                    className="px-3 py-2 text-xs bg-[#0D2215] border border-[#04BF55]/30 rounded-md text-[#FFFFFF] focus:outline-none focus:border-[#04BF55]"
                  >
                    <option value="note">Investigation Note</option>
                    <option value="evidence">Forensic Evidence</option>
                    <option value="response">Response Action</option>
                  </select>
                  <input
                    type="text"
                    value={newNote}
                    onChange={(e) => setNewNote(e.target.value)}
                    placeholder="Record evidence hash, command output, or containment step..."
                    className="flex-1 px-3 py-2 text-xs bg-[#0D2215] border border-[#04BF55]/30 rounded-md text-[#FFFFFF] placeholder:text-[#8EB89C]/60 focus:outline-none focus:border-[#04BF55]"
                  />
                  <button
                    type="submit"
                    className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold rounded-md bg-[#04A84B] hover:bg-[#05C257] text-[#FFFFFF] whitespace-nowrap transition-colors"
                  >
                    <MessageSquarePlus className="w-3.5 h-3.5" />
                    Record
                  </button>
                </form>
              )}
            </div>
          </div>
        )}
      </div>

      {/* Explicit Admin Approval Modal */}
      {approvalModalAction && selected && (
        <div className="cyber-backdrop-enter fixed inset-0 z-50 bg-[#040B06]/80 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="cyber-modal-enter max-w-md w-full p-6 rounded-lg bg-[#09180F] border border-[#04BF55]/50 shadow-lg space-y-4">
            <div className="flex items-center gap-2.5 text-[#12DB69]">
              <ShieldAlert className="w-5 h-5" />
              <h3 className="text-base font-bold text-[#FFFFFF]">Confirm High-Impact Containment</h3>
            </div>
            <p className="text-xs text-[#EBF5EE]/85 leading-relaxed">
              Approve live execution of <strong className="text-[#12DB69]">{approvalModalAction.label}</strong> for incident{' '}
              <span className="font-mono text-[#FFFFFF] font-bold">{selected.title}</span>? This executes governed containment,
              marks the incident Contained, and records your administrator approval in the audit log.
            </p>
            <div className="flex justify-end gap-2.5">
              <button
                type="button"
                onClick={() => setApprovalModalAction(null)}
                className="cyber-btn-tactile px-4 py-2 text-xs font-medium rounded-md bg-[#0D2215] border border-[#04BF55]/30 text-[#EBF5EE] hover:border-[#04BF55]"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={async () => {
                  const act = approvalModalAction;
                  setApprovalModalAction(null);
                  setResponseNotice(null);
                  try {
                    const targetVal =
                      act.code === 'ISOLATE_ENDPOINT'
                        ? selected.endpointId || selected.title
                        : selected.sourceIp || selected.endpointId || selected.title;
                    const res = await safeFetchJson<{ summary: string }>('/api/response/execute', {
                      method: 'POST',
                      headers: { 'Content-Type': 'application/json' },
                      body: JSON.stringify({
                        action_type: act.code,
                        target_value: targetVal,
                        incident_id: selected.id,
                        endpoint_id: selected.endpointId,
                        dry_run: false,
                        confirm: true,
                        reason: `Approved via Incident Response Center by ${currentUser.displayName}`,
                      }),
                    });
                    setResponseNotice(res.summary);
                    loadResponseActions();
                  } catch (err) {
                    setResponseNotice(err instanceof Error ? err.message : 'Live containment execution failed.');
                  }
                  await onUpdateIncident(selected.id, {
                    containmentAction: act.label,
                    approvalRequired: false,
                    approvedBy: currentUser.displayName,
                    status: 'Contained',
                  });
                  await onAddNote(selected.id, 'response', `Administrator ${currentUser.displayName} approved: ${act.label}`);
                  const refreshed = await fetchIncidentNotes(selected.id);
                  setNotes(refreshed);
                }}
                className="cyber-btn-tactile px-4 py-2 text-xs font-semibold rounded-md bg-[#04A84B] hover:bg-[#05C257] text-[#FFFFFF]"
              >
                Approve &amp; Contain
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
