# V0.7.1 controlled Neon initialization readiness — HOLD

Preparation only. No execution approval, persistent database mutation, LOGIN creation, seeded records, hosted deployment, OAuth registration, external CRM/Sheet access, additional resource, paid upgrade, or recovery operation is authorized by this document. The existing rollback-only runner remains unchanged.

## Evidence and scope

- Existing Neon Free fictional testing resource: deal-tracker-v070-testing; endpoint ID ep-polished-forest-bmt7a13f; direct connection, neondb, neondb_owner, AWS US East 1 (Washington DC/Northern Virginia). No pooled endpoint or other database. Owner is a migration/maintenance identity only.
- Reviewed rehearsal source: 5ac68501b4bfdba13b39681127341bfd284df62a; V0.7.0 rollback source: 050010f3d29668eee3ab1c76780e0e8cde8ed896.
- GitHub offline CI: https://github.com/rikki-hooker/Deal-Tracker/actions/runs/52219705666 (success, matched source commit).
- Operator supplied live result: PASS, transaction_attempted=true, explicit_rollback=true, independent_cleanup_verified=true, migrations_rehearsed=12, permanent_initialization_authorized=false. This is operator-supplied evidence, not an independently observed database connection. The fresh observer compared catalog inventory, public ACL and managed-auth relation fingerprint; this is not a full backup/restore.
- Operator reported PostgreSQL 18.7, verified client TLS 1.3, 112 total connections (4 superuser-reserved, 0 privileged-reserved), empty public and tracker role inventory, Better Auth disabled, Data API off and no Vercel project connection. Recheck before any initialization. Database branch name main is not production authorization.

## Migration manifest

Only the ordered, SHA-256-pinned SQL below, as checked by v071/rehearsal.js's prepare(). No original migration edits, additional local lifecycle SQL or arbitrary SQL accepted.

| # | Path | Purpose | SHA-256 |
|---|---|---|---|
| 1 | `v04/schema.sql` | Core records and audit tables | `8b4263196d8a3fe4a44441d9d1211da1f3860df0e39cec13608e14d4b042b104` |
| 2 | `v042/policies.sql` | Authorization mappings, forced row-level security | `cbc443e25177f13da2de06526ebde61b218a9aab648dce99d023b71523422a49` |
| 3 | `v043/security.sql` | Audit trigger and separate authentication/audit roles | `d4bd1278a8bcc6820cfb770e5a3acc46eeaac7c00956ce86ace28458d42b4a26` |
| 4 | `v045/distributed.sql` | Replay/bootstrap and rate limiting | `e0af02326d83fe940723e0770d273f56f50b8a29db1cf4ebce26cad182b54d28` |
| 5 | `v045/oauth-state.sql` | OAuth state storage (empty) | `62568cd221b3857920a07d8d3af1408538256fa74c4006c4999a9f472772c8b4` |
| 6 | `v046/migration.sql` | Token storage (empty) and rate-window cleanup privilege | `0a0cc7d43c7a60bdb182191ce9acb89cb05ad7e1d0f4c6d03ff93c986b0c203c` |
| 7 | `v047/atomic.sql` | Disabled authorization grants | `9cd470ededfdad6b87f82decd60c6b7bb6bc2162f3bf64b77e8aa80ea938f788` |
| 8 | `v048/reenable.sql` | Controlled re-enable audit and operator role | `337863091c73efc0d08b1386e808839be0b1aa4ac53ea258bd0ab54a57af9bdd` |
| 9 | `v049/gate.sql` | Disabled release gate | `8c2d68ffcda649e5eb7b08d03ff118e33a906ba590cd0fe9bcf70c341faad454` |
| 10 | `v049/operator.sql` | Separate operator/approver authorization | `5fa1391fd89d9d0f89d12b56b9e3a8fcc7afefb26f10ae4455bd10d754215ec1` |
| 11 | `v049/browser.sql` | Browser handoff storage (empty) | `651e4edd01cfb0ea47c09034a47ec5b3b42b959353ed58a624f30b9876286e86` |
| 12 | `v050/gate.sql` | Drain-aware release controls | `560f16ac38bbfbe774f4c51cdfdbf8cf893879314ebfb347ef61eea714b38390` |

Review: outer transaction wrappers on v046/migration.sql and v050/gate.sql must be stripped only after source hash verification, preserving one caller-controlled transaction. The audit transfer in v043/security.sql needs temporary auditor SET authority plus schema USAGE and CREATE; revoke CREATE immediately after transfer. Revoke PUBLIC schema CREATE before migrations. The rehearsed owner grants were acceptable only because rollback removed them. Permanent initialization must separately inspect grantor-specific pg_auth_members rows and remove temporary self-granted SET/INHERIT rights while preserving only unavoidable provider/bootstrap administrative membership. Do not assume all grants share a grantor; do not use CASCADE or alter provider roles. Validate the effective SET and USAGE membership checks and catalog before commit. No persistent runtime test membership. A PostgreSQL 18 role creator can retain administrative authority; never claim the owner is restricted.

## Exact proposed initialization outcome

First permanent phase is schema-only; fictional data will be exercised inside a savepoint, then rolled back before commit. Persist sixteen application tables, five security-definer functions, audit trigger, forced RLS on the three transaction tables and five NOLOGIN group roles only. A single release-gate control row must be disabled/draining; all fifteen other tables must have zero rows. No actual FUB IDs, user accounts, OAuth tokens or credentials; no application logins. Separate authorization is required to persist synthetic fixtures or create restricted LOGIN roles.

| NOLOGIN role | Allowed duties |
|---|---|
| tracker_runtime | Select transaction records/access/audit and gate; update only field_values, revision, updated_at on authorized records; no direct audit inserts or auth writes. |
| tracker_auth | Narrow auth/session/replay/rate/token/state/browser/disabled-grant operations and gate read only; no transaction data. |
| tracker_auditor | Select transaction_access, insert transaction_audit subject to policy; owns only audit function, no schema CREATE. |
| tracker_release_operator | Selected disabled-grant read/delete, re-enable audit insert; execute only drain start/finish and release enable functions. |
| tracker_release_approver | Execute only approval function; no direct table rights. |

All five: no LOGIN, superuser, BYPASSRLS, CREATEROLE, CREATEDB, replication, schema CREATE or membership in elevated roles; verify no unexpected role edges and no PUBLIC application table/column/function authorization. Audit trigger enabled with correct function owner; pin all five function signatures, definitions/security-definer search paths and exact EXECUTE matrix including operator/approver. Validate full table and column matrix including PG18 MAINTAIN; RLS policy definitions and checks as well as enabled/forced flags. Separate future gate/auth/runtime LOGINs require verified TLS, independent non-owner identities, narrow explicit membership, no shared secrets, a Neon-specific adaptation of v053/privileges.js (currently expects tracker_staging, backend TLS and seven table privileges), and independent acceptance. Keep release functions uninvoked, gate disabled/draining.

## Credential, isolation and recovery gates before approval to execute

- HOLD: owner credential appeared in operator transcript repeatedly; require rotation AFTER last exposure and restart of the existing compute to terminate existing sessions; no new resource. Operator must confirm and clear clipboard/avoid shell history; do not copy any secret to chat or Git. Fresh validated connection and sanitized negative result for old credential if safely available; never ask for old secret. Verify no unexpected active application sessions or project connections. Any sign of unauthorized data/object/privilege or configuration drift is HOLD, never delete it to force acceptance.
- Verify current Free plan, exact project/branch/endpoint, disabled Better Auth and Data API, disconnected Vercel, expected empty baseline and absence of tracker roles. Record provider restore-window setting, timestamp in UTC and pre-init catalog/ACL/role membership fingerprint. Six-hour window was observed previously, not a recovery guarantee. Do not create hosted branch/snapshot, modify existing settings, or attempt provider restore without separate approval.
- v064/local.js and v063/backup-cli.js are explicitly loopback-only, PostgreSQL 16/controlled local credentials, not compatible Neon recovery tooling as-is. v063 encrypted authenticated archive and separate private encryption-key pattern is reusable; do not execute vendor role exports or capture password hashes. PostgreSQL 18-compatible isolated local recovery rehearsal with reviewed non-login role reconstruction (including owner mapping and ACLs), pg_dump/pg_restore, backup authenticity, restore inventory, RLS, audit and dark-gate behavior is required before recommending a permanent commit. No paid/new hosted infrastructure. A database dump alone does not preserve cluster roles; separately inventory/recreate only reviewed application roles. No blanket pg_dumpall of managed Neon. No actual Neon recovery or backup has been verified in this phase.
- v051/recovery.sql is for an independently identified disconnected restore target, not neondb: it disables/drains and resets auth/session state. Never execute it on the source.
- Develop and independently review a separate explicit-approval initializer and a read-only observer. Keep rollback-only runner unchanged. Tests must demonstrate wrong target/dirty baseline/hash mismatch/invalid approval deny before DDL; any failure or rejected checks before commit rolls back; post-rollback observer compares original inventory; interrupted/uncertain commit result does not auto-retry. Run offline tests and actual isolated PG18 recovery test; verify deployment hold remains. No hosted connection or credential in CI. No COMMIT-capable runner is supplied here.

## Future execution protocol (not authorized by this document)

1. Record explicit user approval of exact target, committed schema-only scope, pinned source and newly reviewed initializer commit; require all gates above satisfied. Use privately supplied freshly rotated direct credential, Node 22 and locked dependencies; never log a raw URL/error or enable pooling.
2. Confirm authenticated client TLS certificate/hostname and exact server/database/owner. Capture strict empty baseline, role/ACL/catalog inventory, no active clients or integration; use transaction lock 490049 with bounded lock, statement and idle timeouts. Recheck baseline inside one transaction. Reject any source hash mismatch. Apply approved pinned migrations and restricted-role transitions; no external calls.
3. Verify complete expected schema/roles/privileges; execute only synthetic tests in a savepoint (64 synthetic audit keys, same-account edit, cross-account and unknown actor denial). Roll back to savepoint, confirm no synthetic data or temporary runtime membership; remove transient auditor memberships and schema CREATE. Reverify all exact persistent invariants including release gate disabled/draining and zero non-gate rows. Never commit if any check/approval mismatch.
4. Only the reviewed approved initializer may issue a single COMMIT. Close migration connection. A fresh verified read-only observer must validate the exact committed state (inventory, memberships, grants, functions, RLS, trigger, disabled/draining, empty application data). Report sanitized results only. If precommit failure, rollback and separately verify baseline. If COMMIT outcome uncertain or postcommit verification fails, HOLD and investigate read-only, no rerun, DROP, destructive recovery, or automatic restoration. Separate explicit approval is required for any corrective persistent change.
5. After successful initialization, validate backup and restore of the initialized schema to an independent isolated local target before additional use, then prepare separate restricted login and fictional seed acceptance. Hosting, actual FUB access, OAuth and real data remain forbidden pending separate approvals.

## Status

Migration rehearsal PASS (operator-supplied); source and offline CI reviewed. Persistent role cleanup/negative authorization checks, PG18 recovery validation, credential remediation evidence, reviewed initializer and new explicit execution approval remain pending. **HOLD.** No permanent initialization performed or authorized. Preserve deploymentEnabled=false and original main branch.

References: PostgreSQL 18 role membership and attributes (https://www.postgresql.org/docs/18/role-membership.html, https://www.postgresql.org/docs/18/role-attributes.html, https://www.postgresql.org/docs/18/sql-grant.html), dump/role separation (https://www.postgresql.org/docs/18/backup-dump.html, https://www.postgresql.org/docs/18/app-pg-dumpall.html), Neon credential/session guidance (https://neon.com/docs/security/security-overview).
