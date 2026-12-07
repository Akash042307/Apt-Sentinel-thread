# APT Sentinel Security Specification (Phase 0 TDD)

## 1. Data Invariants
1. **Identity Integrity**: Every user-created document (`endpoints`, `security_events`, `detections`, `apt_investigations`, `incidents`, `threat_iocs`, `audit_logs`) must record `createdBy == request.auth.uid` (or `actorUid == request.auth.uid`) matching the authenticated Firebase user, with `email_verified == true`.
2. **No Self-Assigned Admin Escalation**: A non-bootstrap user creating `/users/{userId}` or `/analyst_directory/{userId}` can only assign themselves `'Security Analyst'` or `'Read-Only Viewer'` roles, never `'Super Administrator'` or `'Security Administrator'`.
3. **PII Isolation**: `/users/{userId}` contains `email` and is readable ONLY by the document owner (`request.auth.uid == userId`) or an administrator. Publicly assignable operator profiles live in `/analyst_directory/{userId}` without PII.
4. **Terminal Incident Locking & Containment Approval**: Resolved or False Positive incidents cannot be modified by non-administrators. High-impact containment actions (`Isolate Host`, `Disable Account`, `Block IP`) require administrator privileges.
5. **Audit Log Immutability**: Documents in `/audit_logs/{logId}` are append-only (`allow update, delete: if false`).
6. **Temporal Integrity**: `createdAt` and `updatedAt` timestamps on Firestore writes are strictly validated against `request.time`.

## 2. The "Dirty Dozen" Adversarial Payloads
1. Unauthenticated read on `/users/uid1` -> `PERMISSION_DENIED`.
2. Non-owner analyst reading `/users/otherUid` (PII leak) -> `PERMISSION_DENIED`.
3. Non-admin self-assigning `role: "Super Administrator"` on `/users/attacker` create -> `PERMISSION_DENIED`.
4. Unverified email account (`email_verified: false`) writing `/incidents/inc_1` -> `PERMISSION_DENIED`.
5. Shadow update injecting ghost field `isVerified: true` into `/incidents/inc_1` -> `PERMISSION_DENIED`.
6. Oversized ID poisoning (`1500` chars) on `/endpoints/{id}` -> `PERMISSION_DENIED`.
7. Spoofed `createdBy` (`"victim_uid"`) on `/security_events/ev_1` create -> `PERMISSION_DENIED`.
8. Client-spoofed `createdAt` timestamp (`1999-01-01`) instead of `request.time` -> `PERMISSION_DENIED`.
9. Read-Only Viewer attempting to create or update `/incidents/inc_1` -> `PERMISSION_DENIED`.
10. Analyst attempting to mutate or delete `/audit_logs/log_1` -> `PERMISSION_DENIED`.
11. Analyst attempting to modify `/integration_settings/wazuh` -> `PERMISSION_DENIED`.
12. Creating `/apt_investigations/inv_1/timeline/step_1` without an existing parent investigation -> `PERMISSION_DENIED`.
