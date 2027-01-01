# Bastion Security Specification

## 1. Data Invariants
1. Every document lives under `/users/{userId}` and carries an immutable `ownerId` strictly equal to `userId` and `request.auth.uid`.
2. Zero PII (no `email`, `phone`, `address`) is persisted in Firestore; authentication identity remains solely inside Firebase Auth.
3. All document writes require a verified signed-in user (`request.auth != null && request.auth.token.email_verified == true`).
4. All path document IDs and referenced IDs (`serverId`, `ruleId`) must pass `isValidId()` (`^[a-zA-Z0-9_\-]+$`, max 128 chars).
5. All timestamps (`createdAt`, `updatedAt`, `lastScanAt`) are validated against `request.time`.
6. Once a `ThreatAlert` reaches a terminal status (`mitigated` or `dismissed`), no further client mutations are allowed.
7. Once a `BlockedIp` reaches `released`, no further client mutations are allowed.
8. `AuditLog` entries are strictly append-only (`update` and `delete` denied).

## 2. The "Dirty Dozen" Rejected Payloads
1. **Cross-tenant Read**: User B attempts `GET /users/userA/servers/srv-1` -> DENIED (`userId != request.auth.uid`).
2. **Owner Spoofing**: User A attempts `CREATE /users/userA/servers/srv-2` with `{ ownerId: "userB" }` -> DENIED (`data.ownerId == request.auth.uid`).
3. **Unverified Email Write**: Signed-in token with `email_verified: false` writes any document -> DENIED.
4. **Shadow Field Injection**: `CREATE /users/userA/rules/rule-1` with extra field `isAdmin: true` -> DENIED (`hasOnly`).
5. **ID Poisoning**: `CREATE /users/userA/servers/<200-char string>` or `srv$1` -> DENIED (`isValidId`).
6. **Value Poisoning on Update**: `UPDATE /users/userA/servers/srv-1` setting `cpuUsage: 999` -> DENIED (`isValidServerNode`).
7. **Timestamp Forgery**: `CREATE /users/userA/threats/t-1` with client-backdated `createdAt` -> DENIED (`createdAt == request.time`).
8. **Immutable Field Overwrite**: `UPDATE /users/userA/rules/r-1` attempting to alter `ownerId` or `createdAt` -> DENIED (`affectedKeys().hasOnly`).
9. **Terminal State Reopening**: `UPDATE /users/userA/threats/t-1` when existing `status == "mitigated"` -> DENIED.
10. **Audit Log Tampering**: `UPDATE` or `DELETE /users/userA/auditLogs/log-1` -> DENIED (`if false`).
11. **Oversized Raw Log**: `CREATE /users/userA/threats/t-2` with `rawLog` > 1200 chars -> DENIED (size bound).
12. **Blanket List Query**: User B executes `LIST /users/userA/threats` -> DENIED (`isOwner(userId)`).
