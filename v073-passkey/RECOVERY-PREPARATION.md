# Updated provisioned-state recovery preparation

This is a read-only backup of the exact verified testing state (public 16
tables, one fictional record, one access row, closed release gate) followed
by new socket-only PostgreSQL 18 restoration. Not a migration or live write.
Prior original BACKUP_RESTORE_PASS is retained; it cannot certify the new
one-record state. Mac execution requires separate operator approval and
the exact validated commit. No automatic invocation in CI or Vercel.

Run from clean pinned checkout using node 22; no new packages needed if
the previously provisioned Mac checkout's pg dependency remains installed:
  node v073-passkey/mac-provisioned-recovery.cjs <validated commit SHA>

Require existing owner-only roles.verified.json evidence, pinned testing
endpoint and catalog fingerprint 1df992acd1a4b9cf8cba54eeb49ef0fddbbc4f6e1554ad6b590b3481bf879639,
no other SQL sessions, exact role and fixture delta, two independent
read-only owner observations. Uses the reviewed pg_dump authenticated TLS
and snapshot-binding options, existing authenticated AES-GCM backup helper,
separate private key directory, new uniquely named archive and key,
and no password verifiers stored. Temporary password file mode 0600,
removed after snapshot; no connection string printed. Restore creates only
disposable local synthetic login identities without passwords, matches
original role attributes and grantors, no TCP. The complete restored catalog
hash must equal the pinned source hash; grant, ACL, fixture or other
difference results in HOLD rather than ignoring the difference. If local
database-level or managed defaults need additional reconstruction, do
not silently normalize them. Report only the differing section labels
and fix the isolated restore; preserve the encrypted archive.

Expected output PROVISIONED_BACKUP_RESTORE_PASS with authenticated archive,
verified complete catalog restore, independent source recheck and temporary
cluster cleanup. A HOLD is not sufficient for live migration approval.
New expanded-schema recovery after migration is a separate required gate.
Source capture and restore have not been executed in this preparation
environment; CI only tests the pure role-plan and guard logic. No live
database or provider access by CI.
