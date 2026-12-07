import {
  collection,
  deleteDoc,
  doc,
  getDoc,
  getDocs,
  limit,
  onSnapshot,
  orderBy,
  query,
  serverTimestamp,
  setDoc,
  updateDoc,
} from 'firebase/firestore';
import { apiFetch, parseApiResponse } from './apiClient.ts';
import { firebaseAuth, firestoreDb } from './firebase.ts';
import { getJwtToken } from './http.ts';
import type {
  AnalystDirectoryEntry,
  AptInvestigationRecord,
  AptTimelineStep,
  DetectionRecord,
  EndpointRecord,
  IncidentNoteRecord,
  IncidentRecord,
  SecurityEventRecord,
  Severity,
  SocUser,
  ThreatIocRecord,
  UserRole,
} from '../types/soc.ts';

export function makeSafeId(prefix: string): string {
  const rand = Math.random().toString(36).slice(2, 8);
  return `${prefix}_${Date.now()}_${rand}`.replace(/[^a-zA-Z0-9_-]/g, '_');
}

function stripUndefined<T extends Record<string, unknown>>(obj: T): Record<string, unknown> {
  const cleaned: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(obj)) {
    if (value !== undefined) {
      cleaned[key] = value;
    }
  }
  return cleaned;
}

function hasFastApiSession(): boolean {
  return Boolean(getJwtToken());
}

function activeActorUid(fallbackUid?: string): string {
  return firebaseAuth.currentUser?.uid || fallbackUid || 'system';
}

function withTimeout<T>(promise: Promise<T>, ms = 2500): Promise<T> {
  return Promise.race([
    promise,
    new Promise<T>((_, reject) => {
      window.setTimeout(() => reject(new Error('Firestore operation timed out')), ms);
    }),
  ]);
}

type SubscriberEntry = {
  maxRows: number;
  onData: (rows: unknown[]) => void;
  onError?: (err: Error) => void;
};

const fallbackSubscribers = new Map<string, Set<SubscriberEntry>>();

async function fetchBackendCollectionRows(collectionName: string, maxRows = 120): Promise<unknown[]> {
  if (!hasFastApiSession()) return [];
  const resp = await apiFetch(
    `/api/soc/collections/${encodeURIComponent(collectionName)}?limit=${encodeURIComponent(String(maxRows))}`,
  );
  if (!resp.ok) return [];
  const data = await parseApiResponse<{ rows?: unknown[] }>(resp);
  return Array.isArray(data.rows) ? data.rows : [];
}

async function refreshBackendCollection(collectionName: string): Promise<void> {
  const subs = fallbackSubscribers.get(collectionName);
  if (!subs || subs.size === 0) return;
  const maxRows = Math.max(...Array.from(subs).map((s) => s.maxRows));
  try {
    const rows = await fetchBackendCollectionRows(collectionName, maxRows);
    for (const sub of subs) {
      sub.onData(rows.slice(0, sub.maxRows));
    }
  } catch (err) {
    const wrapped = err instanceof Error ? err : new Error(String(err));
    for (const sub of subs) {
      sub.onError?.(wrapped);
    }
  }
}

export async function ensureUserProfile(input: {
  uid?: string;
  email: string;
  phoneNumber?: string;
  displayName: string;
  photoURL?: string;
  authProvider?: string;
  role?: UserRole;
  department?: string;
}): Promise<SocUser> {
  const fbUser = firebaseAuth.currentUser;
  const uid = fbUser?.uid || input.uid || 'op_local_admin';
  const defaultRole: UserRole = input.role || 'Security Analyst';

  let resolvedUser: SocUser = {
    uid,
    email: input.email || fbUser?.email || '',
    phoneNumber: input.phoneNumber || fbUser?.phoneNumber || undefined,
    displayName: input.displayName || fbUser?.displayName || 'SOC Operator',
    photoURL: input.photoURL || fbUser?.photoURL || undefined,
    emailVerified: fbUser?.emailVerified,
    authProvider: input.authProvider || 'firebase',
    role: defaultRole,
    department: input.department || 'SOC Operations',
  };

  // Primary Cloud Firestore user profile + non-PII analyst directory sync (bounded single 1.5s wait; writes sync async)
  if (fbUser && fbUser.uid === uid) {
    try {
      const userRef = doc(firestoreDb, 'users', uid);
      const existingSnap = await withTimeout(getDoc(userRef), 1500);
      const existingRole = existingSnap.exists()
        ? (existingSnap.data().role as UserRole | undefined)
        : undefined;
      const effectiveRole = existingRole || defaultRole;
      resolvedUser = {
        ...resolvedUser,
        role: effectiveRole,
        department: (existingSnap.exists() ? existingSnap.data().department : undefined) || resolvedUser.department,
      };

      const userDocPayload = stripUndefined({
        uid,
        email: resolvedUser.email || null,
        phoneNumber: resolvedUser.phoneNumber || null,
        displayName: resolvedUser.displayName.slice(0, 120) || 'SOC Operator',
        photoURL: resolvedUser.photoURL || null,
        authProvider: resolvedUser.authProvider || 'firebase',
        role: effectiveRole,
        department: resolvedUser.department || 'SOC Operations',
        orgId: 'apt-sentinel',
        createdAt: existingSnap.exists() ? existingSnap.data().createdAt : serverTimestamp(),
        updatedAt: serverTimestamp(),
      });

      const directoryRef = doc(firestoreDb, 'analyst_directory', uid);
      void setDoc(userRef, userDocPayload, { merge: true }).catch(() => undefined);
      void setDoc(
        directoryRef,
        stripUndefined({
          uid,
          displayName: resolvedUser.displayName.slice(0, 120) || 'SOC Operator',
          role: effectiveRole,
          department: resolvedUser.department || 'SOC Operations',
          orgId: 'apt-sentinel',
          updatedAt: serverTimestamp(),
        }),
        { merge: true },
      ).catch(() => undefined);
    } catch {
      // Firestore database may not yet be provisioned, timed out, or rules may deny; preserve session via FastAPI/local profile
    }
  }

  // Optional FastAPI operator synchronization when FastAPI JWT is present
  if (hasFastApiSession()) {
    try {
      const resp = await apiFetch('/api/soc/operator', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          uid,
          email: resolvedUser.email,
          displayName: resolvedUser.displayName,
          role: resolvedUser.role,
          department: resolvedUser.department,
        }),
      });
      if (resp.ok) {
        const data = await parseApiResponse<{ operator: SocUser }>(resp);
        if (data.operator) {
          resolvedUser = {
            ...data.operator,
            phoneNumber: resolvedUser.phoneNumber,
            photoURL: resolvedUser.photoURL,
            authProvider: resolvedUser.authProvider || data.operator.authProvider,
          };
        }
      }
    } catch {
      // Ignore if backend is offline when running Firebase-only
    }
  }

  return resolvedUser;
}

export async function recordAuditLog(params: {
  actorUid: string;
  actorName: string;
  actorRole: string;
  action: string;
  targetType: string;
  targetId: string;
  details: string;
}): Promise<void> {
  const actorUid = activeActorUid(params.actorUid);
  const id = makeSafeId('aud');
  const createdAtIso = new Date().toISOString();

  if (firebaseAuth.currentUser) {
    await setDoc(
      doc(firestoreDb, 'audit_logs', id),
      stripUndefined({
        id,
        actorUid,
        actorName: (params.actorName || 'SOC Operator').slice(0, 120),
        actorRole: (params.actorRole || 'Security Analyst').slice(0, 64),
        action: params.action.slice(0, 128),
        targetType: params.targetType.slice(0, 64),
        targetId: params.targetId.slice(0, 128),
        details: (params.details || '').slice(0, 2000),
        orgId: 'apt-sentinel',
        createdAtIso,
        createdAt: serverTimestamp(),
      }),
    ).catch(() => undefined);
  }

  if (hasFastApiSession()) {
    await apiFetch('/api/soc/audit', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(params),
    }).catch(() => undefined);
    void refreshBackendCollection('audit_logs');
  }
}

/**
 * Real-time collection listener backed by Cloud Firestore `onSnapshot`
 * (real-time snapshots are required for live SOC dashboards), with automatic
 * FastAPI `/api/soc/collections` fallback if Firestore is unavailable/unprovisioned.
 */
export function subscribeOrgCollection<T>(
  collectionName: string,
  onData: (rows: T[]) => void,
  onError?: (err: Error) => void,
  maxRows = 120,
): () => void {
  const fbUser = firebaseAuth.currentUser;
  let unsubFirestore: (() => void) | null = null;
  let timer: number | null = null;

  const entry: SubscriberEntry = {
    maxRows,
    onData: (rows) => onData(rows as T[]),
    onError,
  };

  const startBackendPollingFallback = () => {
    if (timer !== null) return;
    let set = fallbackSubscribers.get(collectionName);
    if (!set) {
      set = new Set();
      fallbackSubscribers.set(collectionName, set);
    }
    set.add(entry);

    void fetchBackendCollectionRows(collectionName, maxRows)
      .then((rows) => {
        if (rows.length > 0) entry.onData(rows);
      })
      .catch(() => undefined);

    timer = window.setInterval(() => {
      void fetchBackendCollectionRows(collectionName, maxRows)
        .then((rows) => {
          if (rows.length > 0) entry.onData(rows);
        })
        .catch(() => undefined);
    }, 12000);
  };

  if (fbUser) {
    if (hasFastApiSession()) {
      void fetchBackendCollectionRows(collectionName, maxRows)
        .then((rows) => {
          if (rows.length > 0) entry.onData(rows);
        })
        .catch(() => undefined);
    }
    try {
      const colRef = collection(firestoreDb, collectionName);
      const q =
        collectionName === 'analyst_directory'
          ? query(colRef, limit(maxRows))
          : query(colRef, orderBy('createdAt', 'desc'), limit(maxRows));

      unsubFirestore = onSnapshot(
        q,
        (snapshot) => {
          const rows = snapshot.docs.map((d) => ({
            id: d.id,
            ...d.data(),
          })) as T[];
          onData(rows);
        },
        (err) => {
          // If Firestore rules or database instance isn't configured yet, keep existing backend working and surface concise guidance once
          startBackendPollingFallback();
          onError?.(
            new Error(
              err.code === 'permission-denied'
                ? `Firestore rules denied read on "${collectionName}". Deploy firestore.rules to project apt-sentinel-thread.`
                : `Firestore listener notice (${collectionName}): ${err.message}`,
            ),
          );
        },
      );
    } catch {
      startBackendPollingFallback();
    }
  } else {
    startBackendPollingFallback();
  }

  return () => {
    unsubFirestore?.();
    if (timer !== null) {
      window.clearInterval(timer);
    }
    const current = fallbackSubscribers.get(collectionName);
    if (current) {
      current.delete(entry);
      if (current.size === 0) {
        fallbackSubscribers.delete(collectionName);
      }
    }
  };
}

export async function registerEndpoint(
  endpoint: Omit<EndpointRecord, 'orgId' | 'createdAt'>,
): Promise<void> {
  const actor = activeActorUid(endpoint.createdBy);
  if (firebaseAuth.currentUser) {
    const epRef = doc(firestoreDb, 'endpoints', endpoint.id);
    const snap = await getDoc(epRef).catch(() => null);
    await setDoc(
      epRef,
      stripUndefined({
        ...endpoint,
        orgId: 'apt-sentinel',
        createdBy: snap?.exists() ? snap.data().createdBy || actor : actor,
        createdAt: snap?.exists() ? snap.data().createdAt : serverTimestamp(),
        updatedAt: serverTimestamp(),
      }),
      { merge: true },
    ).catch((err) => {
      if (!hasFastApiSession()) throw err;
    });
  }

  if (hasFastApiSession()) {
    const resp = await apiFetch('/api/soc/endpoints', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ endpoint, preserveIfIsolated: false }),
    });
    if (!resp.ok && !firebaseAuth.currentUser) {
      throw new Error('Failed to register endpoint.');
    }
    await refreshBackendCollection('endpoints');
  }
}

export async function upsertEndpoint(
  endpoint: Omit<EndpointRecord, 'orgId' | 'createdAt'>,
): Promise<void> {
  const actor = activeActorUid(endpoint.createdBy);
  if (firebaseAuth.currentUser) {
    try {
      const epRef = doc(firestoreDb, 'endpoints', endpoint.id);
      const snap = await getDoc(epRef);
      const effectiveStatus =
        snap.exists() && snap.data().status === 'isolated' ? 'isolated' : endpoint.status;

      await setDoc(
        epRef,
        stripUndefined({
          ...endpoint,
          status: effectiveStatus,
          orgId: 'apt-sentinel',
          createdBy: snap.exists() ? snap.data().createdBy || actor : actor,
          createdAt: snap.exists() ? snap.data().createdAt : serverTimestamp(),
          updatedAt: serverTimestamp(),
        }),
        { merge: true },
      );
    } catch {
      // ignore if Firestore is not provisioned yet
    }
  }

  if (hasFastApiSession()) {
    await apiFetch('/api/soc/endpoints', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ endpoint, preserveIfIsolated: true }),
    }).catch(() => undefined);
    void refreshBackendCollection('endpoints');
  }
}

export async function updateEndpointStatus(
  endpointId: string,
  status: EndpointRecord['status'],
): Promise<void> {
  if (firebaseAuth.currentUser) {
    await updateDoc(doc(firestoreDb, 'endpoints', endpointId), {
      status,
      updatedAt: serverTimestamp(),
    }).catch(() => undefined);
  }

  if (hasFastApiSession()) {
    const resp = await apiFetch(`/api/soc/endpoints/${encodeURIComponent(endpointId)}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ status }),
    });
    if (!resp.ok && !firebaseAuth.currentUser) {
      throw new Error('Failed to update endpoint status.');
    }
    await refreshBackendCollection('endpoints');
  }
}

export async function deleteEndpoint(endpointId: string): Promise<void> {
  if (firebaseAuth.currentUser) {
    await deleteDoc(doc(firestoreDb, 'endpoints', endpointId)).catch(() => undefined);
  }

  if (hasFastApiSession()) {
    const resp = await apiFetch(`/api/soc/endpoints/${encodeURIComponent(endpointId)}`, {
      method: 'DELETE',
    });
    if (!resp.ok && !firebaseAuth.currentUser) {
      throw new Error('Failed to delete endpoint.');
    }
    await refreshBackendCollection('endpoints');
  }
}

export async function persistSecurityEvent(event: SecurityEventRecord): Promise<void> {
  const allowedSources = ['Python-Engine', 'Endpoint', 'Wazuh', 'Suricata', 'Zeek', 'Auth', 'Demo'];
  const sanitized: SecurityEventRecord = {
    ...event,
    source: (allowedSources.includes(event.source) ? event.source : 'Python-Engine') as SecurityEventRecord['source'],
  };

  if (firebaseAuth.currentUser) {
    await setDoc(
      doc(firestoreDb, 'security_events', sanitized.id),
      stripUndefined({
        ...sanitized,
        orgId: 'apt-sentinel',
        createdBy: activeActorUid(sanitized.createdBy),
        createdAt: serverTimestamp(),
      }),
    ).catch(() => undefined);
  }

  if (hasFastApiSession()) {
    await apiFetch('/api/soc/events', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(sanitized),
    }).catch(() => undefined);
    void refreshBackendCollection('security_events');
  }
}

export async function persistDetection(det: DetectionRecord): Promise<void> {
  if (firebaseAuth.currentUser) {
    await setDoc(
      doc(firestoreDb, 'detections', det.id),
      stripUndefined({
        ...det,
        orgId: 'apt-sentinel',
        createdBy: activeActorUid(det.createdBy),
        createdAt: serverTimestamp(),
      }),
    ).catch(() => undefined);
  }

  if (hasFastApiSession()) {
    await apiFetch('/api/soc/detections', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(det),
    }).catch(() => undefined);
    void refreshBackendCollection('detections');
  }
}

export async function persistAptInvestigation(
  investigation: AptInvestigationRecord,
  steps: AptTimelineStep[],
): Promise<void> {
  if (firebaseAuth.currentUser) {
    await setDoc(
      doc(firestoreDb, 'apt_investigations', investigation.id),
      stripUndefined({
        ...investigation,
        steps,
        orgId: 'apt-sentinel',
        createdBy: activeActorUid(investigation.createdBy),
        createdAt: serverTimestamp(),
      }),
      { merge: true },
    ).catch(() => undefined);
  }

  if (hasFastApiSession()) {
    await apiFetch('/api/soc/investigations', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ investigation, steps }),
    }).catch(() => undefined);
    void refreshBackendCollection('apt_investigations');
  }
}

export async function fetchAptTimeline(investigationId: string): Promise<AptTimelineStep[]> {
  if (firebaseAuth.currentUser) {
    try {
      const snap = await getDoc(doc(firestoreDb, 'apt_investigations', investigationId));
      if (snap.exists() && Array.isArray(snap.data().steps)) {
        return snap.data().steps as AptTimelineStep[];
      }
    } catch {
      // fall back to FastAPI
    }
  }

  if (!hasFastApiSession()) return [];
  const resp = await apiFetch(`/api/soc/investigations/${encodeURIComponent(investigationId)}/timeline`);
  if (!resp.ok) return [];
  const data = await parseApiResponse<{ steps?: AptTimelineStep[] }>(resp).catch(() => ({ steps: [] }));
  return Array.isArray(data.steps) ? data.steps : [];
}

export async function createIncident(params: {
  title: string;
  description: string;
  severity: Severity;
  endpointId?: string;
  sourceIp?: string;
  mitreTechniqueId?: string;
  isDemo: boolean;
  createdBy: string;
}): Promise<string> {
  const id = makeSafeId('inc');
  const createdAtIso = new Date().toISOString();

  if (firebaseAuth.currentUser) {
    await setDoc(
      doc(firestoreDb, 'incidents', id),
      stripUndefined({
        id,
        title: params.title.slice(0, 255),
        description: params.description.slice(0, 4000),
        severity: params.severity,
        status: 'New',
        endpointId: params.endpointId,
        sourceIp: params.sourceIp,
        mitreTechniqueId: params.mitreTechniqueId,
        isDemo: params.isDemo,
        orgId: 'apt-sentinel',
        createdBy: activeActorUid(params.createdBy),
        createdAtIso,
        createdAt: serverTimestamp(),
        updatedAt: serverTimestamp(),
      }),
    ).catch(() => undefined);
  }

  if (hasFastApiSession()) {
    const resp = await apiFetch('/api/soc/incidents', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(params),
    });
    if (resp.ok) {
      const data = await parseApiResponse<{ incident?: IncidentRecord; id?: string }>(resp);
      await refreshBackendCollection('incidents');
      return data.incident?.id || data.id || id;
    }
  }

  return id;
}

export async function updateIncidentFields(
  incidentId: string,
  updates: Partial<
    Pick<
      IncidentRecord,
      'status' | 'severity' | 'assignedToUid' | 'assignedToName' | 'containmentAction' | 'approvalRequired' | 'approvedBy'
    >
  >,
): Promise<void> {
  if (firebaseAuth.currentUser) {
    await updateDoc(
      doc(firestoreDb, 'incidents', incidentId),
      stripUndefined({
        ...updates,
        updatedAt: serverTimestamp(),
      }),
    ).catch(() => undefined);
  }

  if (hasFastApiSession()) {
    const resp = await apiFetch(`/api/soc/incidents/${encodeURIComponent(incidentId)}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(updates),
    });
    if (!resp.ok && !firebaseAuth.currentUser) {
      throw new Error('Failed to update incident.');
    }
    await refreshBackendCollection('incidents');
  }
}

export async function addIncidentNote(
  incidentId: string,
  note: Omit<IncidentNoteRecord, 'id' | 'createdAtIso'>,
): Promise<void> {
  const noteId = makeSafeId('note');
  const createdAtIso = new Date().toISOString();

  if (firebaseAuth.currentUser) {
    await setDoc(
      doc(firestoreDb, 'incidents', incidentId, 'notes', noteId),
      stripUndefined({
        id: noteId,
        authorUid: activeActorUid(note.authorUid),
        authorName: note.authorName,
        noteType: note.noteType,
        content: note.content,
        createdAtIso,
        createdAt: serverTimestamp(),
      }),
    ).catch(() => undefined);
  }

  if (hasFastApiSession()) {
    const resp = await apiFetch(`/api/soc/incidents/${encodeURIComponent(incidentId)}/notes`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(note),
    });
    if (!resp.ok && !firebaseAuth.currentUser) {
      throw new Error('Failed to save incident note.');
    }
  }
}

export async function fetchIncidentNotes(incidentId: string): Promise<IncidentNoteRecord[]> {
  if (firebaseAuth.currentUser) {
    try {
      const snap = await getDocs(
        query(collection(firestoreDb, 'incidents', incidentId, 'notes'), orderBy('createdAt', 'desc')),
      );
      if (!snap.empty) {
        return snap.docs.map((d) => ({ id: d.id, ...d.data() }) as IncidentNoteRecord);
      }
    } catch {
      // fall back to FastAPI
    }
  }

  if (!hasFastApiSession()) return [];
  const resp = await apiFetch(`/api/soc/incidents/${encodeURIComponent(incidentId)}/notes`);
  if (!resp.ok) return [];
  const data = await parseApiResponse<{ notes?: IncidentNoteRecord[] }>(resp).catch(() => ({ notes: [] }));
  return Array.isArray(data.notes) ? data.notes : [];
}

export async function upsertThreatIoc(ioc: Omit<ThreatIocRecord, 'orgId'>): Promise<void> {
  if (firebaseAuth.currentUser) {
    const iocRef = doc(firestoreDb, 'threat_iocs', ioc.id);
    const snap = await getDoc(iocRef).catch(() => null);
    await setDoc(
      iocRef,
      stripUndefined({
        ...ioc,
        orgId: 'apt-sentinel',
        createdBy: snap?.exists() ? snap.data().createdBy || activeActorUid(ioc.createdBy) : activeActorUid(ioc.createdBy),
        createdAt: snap?.exists() ? snap.data().createdAt : serverTimestamp(),
        updatedAt: serverTimestamp(),
      }),
      { merge: true },
    ).catch(() => undefined);
  }

  if (hasFastApiSession()) {
    const resp = await apiFetch('/api/soc/iocs', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(ioc),
    });
    if (!resp.ok && !firebaseAuth.currentUser) {
      throw new Error('Failed to save threat IOC.');
    }
    await refreshBackendCollection('threat_iocs');
  }
}

export async function updateOperatorRole(
  targetUid: string,
  newRole: UserRole,
  _actorUid: string,
): Promise<void> {
  if (firebaseAuth.currentUser) {
    await updateDoc(doc(firestoreDb, 'users', targetUid), {
      role: newRole,
      updatedAt: serverTimestamp(),
    }).catch(() => undefined);
    await updateDoc(doc(firestoreDb, 'analyst_directory', targetUid), {
      role: newRole,
      updatedAt: serverTimestamp(),
    }).catch(() => undefined);
  }

  if (hasFastApiSession()) {
    const resp = await apiFetch('/api/soc/operator/role', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ targetUid, newRole }),
    });
    if (!resp.ok && !firebaseAuth.currentUser) {
      throw new Error('Failed to update operator role.');
    }
    await refreshBackendCollection('analyst_directory');
  }
}

export async function seedBaselineDemoEnvironment(actor: SocUser): Promise<void> {
  if (hasFastApiSession()) {
    const resp = await apiFetch('/api/soc/seed-baseline', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ actor }),
    });
    if (!resp.ok) {
      throw new Error('Failed to seed demonstration baseline.');
    }
    await Promise.all([
      refreshBackendCollection('endpoints'),
      refreshBackendCollection('threat_iocs'),
      refreshBackendCollection('audit_logs'),
    ]);
  }
}

export type { AnalystDirectoryEntry };
