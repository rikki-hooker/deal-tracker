# V0.6.3 development validation — PASS (isolated fictional development only)

Verified December 21, 2026. Repository rikki-hooker/Deal-Tracker; development branch v0.6.3-local-completion. No purchase, hosted infrastructure, deployment, OAuth registration, FUB action, original Google Sheet change, or installation on the user's machine was performed.

## Immutable test evidence

- First run [50845613546](https://github.com/rikki-hooker/Deal-Tracker/actions/runs/50845613546), commit ef2072e6c7803a74e30a3ee3280dad953214da7b: security job passed; full regression stopped at V0.6.3 guard reporting Wrong isolated fixture. Prior tests populated other fictional accounts in the temporary database template. The guard correctly rejected them.
- Corrected run [50845983076](https://github.com/rikki-hooker/Deal-Tracker/actions/runs/50845983076), tested commit a2a96cb7c38c84ae6df755fb1b4f3b3c2d5eaee0: completed SUCCESS, both jobs passed (security 156930217312; full-regression 156930217908). Completed 08:28:14 PST December 21, 2026. Verified completed job steps and inspected final logs. Correction removes only unrelated fictional test rows in the guarded ephemeral CI clone before applying the migration; no migration guard relaxation.
- Both jobs ran locked npm ci --ignore-scripts; each core suite reported 25 tests, 25 pass, 0 fail. Security logs reported 0 dependency vulnerabilities at scan time, 0 provider-pattern candidate blobs and 0 high-entropy assignment candidate blobs. Counts-only scanning is not proof of absence of every secret.
- Previous regression suite passed, including actual Chromium, OAuth mocks, PostgreSQL TLS wrong-name/wrong-CA/plaintext rejection, restricted roles, forced RLS, gate/drain, audit and recovery. No live OAuth or FUB operations.
- New Chromium acceptance passed: controlled TEST-labelled creation with all 64 fields, invalid creation rejection, revision clash, archived edit refusal, archive/restore confirmation, read-only archived detail, lifecycle history, direct DB insert denial, runtime privilege drift rejection and restart persistence.
- Durable file acceptance passed: actual local PostgreSQL custom archive plus password-free role definitions, AES-256-GCM file round trip, mode 0600, no overwrite, wrong key and altered ciphertext rejected, restoration into an independent temporary PostgreSQL cluster, 17-table data comparison, source-name rejection, disabled/draining gate, generation advance, stale auth/approval purge and durable lifecycle/field history retention.

## Branch preservation

Before/after verified identical refs:
- main: 9cb83457e830b8d8b5b16d6c0b2ce4cfecc0aabf
- v0.6.2-standalone: 0e629ff72acdb703ee6f0c04f410bfa1c5fce83c
- rollback-v0.6.2: 2a17e7770ce5dfe61b9151d31ff2e3b029d30c0c
- rollback-v0.6.1: aaa3a99dd5f60cb04e306931eea1552177cc4d3b

New rollback-v0.6.3 points to the exact successfully tested commit a2a96cb7c38c84ae6df755fb1b4f3b3c2d5eaee0. This report is a documentation-only follow-up; source code and workflow remain unchanged.

## Security delta and remaining gates

- Lifecycle creation is limited to fixed fictional tenant/actor, known deal ID range (100 new deals), server-owned field schema, explicit fictional confirmation and TEST labels; no delete path. Dedicated no-login manager performs bounded RLS-protected insertion and archive/restore. Runtime cannot insert records/events directly. Archive serial and revision checks plus transaction advisory lock and update guard preserve history and prevent stale writes to archived records. There is no user role management or arbitrary tenant onboarding.
- Scope remains single-user loopback. The local access key and PostgreSQL credentials require separate secure storage. The HTTP loopback session is not encrypted; direct local DB TLS is mandatory. No claims of resistance to compromised device/admin, all possible schema drift, or live-production readiness. An independent human security review is still outstanding. Labels alone cannot prove data is fictional.
- INSTALLATION.md provides the reviewed-order setup/rollback/backup commands and read-only preflight. It is not a one-click installer. The CI recovery test exercises the actual durable backup library and independent restoration with PostgreSQL utilities; the command-line orchestration and preflight against an actual Mac have not been independently exercised end-to-end. Local prerequisite checks, cluster/role setup, CLI recovery rehearsal, fresh backup credentials/key custody, storage retention, and actual hardware performance must be validated under separate authorization before operational use. Suggested RPO/RTO are targets, not guarantees.
- No automatic scheduled backups or migration from original sheet. No live or customer data approved. No purchase, subscription, hosted database, deployment, or device installation approved. Development gate PASS; local installation and real-data operational gates remain HOLD.
