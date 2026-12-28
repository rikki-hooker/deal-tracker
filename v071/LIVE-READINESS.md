# V0.7.1 final readiness and approval boundary

**HOLD — no permanent initialization authorized.** The previously observed rollback-only Neon rehearsal reported 12 migrations, explicit rollback and independent cleanup. Permanent commits have been exercised only in disposable PostgreSQL 18 fixtures. The current release has an empty approval record and hard-disabled live execution. No production deployment, OAuth registration, CRM or original spreadsheet changes, paid upgrades, new hosted resources, or real data are authorized.

## Operator: read-only validation
From the existing V0.7.1 source directory on the Mac, after CI passes:

    git pull --ff-only && node v071/mac-readiness.js

When prompted, open the existing testing Neon project, click Connect, turn pooling OFF and copy the **new** direct connection string. Do not paste it into Terminal or chat. The launcher first clears any stale clipboard content, waits up to two minutes for a new copy, clears the clipboard again, passes the URL privately through stdin, and outputs sanitized checks only. A rejected clipboard reports only a fixed diagnostic category, never the URL. Share only the JSON result. No secrets in source, command line, screenshots, or logs.

The probe enforces Node 22, exact host, database and owner, certificate validation, PostgreSQL 18, expected owner privileges, no other client sessions, and two independent read-only repeatable-read inventory snapshots. It checks zero public relations, functions, types, tracker roles, other schemas and default ACLs. The baseline fingerprint binds catalog state, not customer data. The migration digest binds all twelve reviewed migrations. A HOLD is not permission to retry initialization or delete objects.

## Before approval
Review the fresh read-only result and independently confirm in the dashboards: correct project and branch, Free plan, no connected Vercel project, Better Auth disabled, Data API disabled, password rotated and compute restarted, recovery window available, fictional-only isolation. SQL alone does not confirm provider configuration. The bootstrap role discovered by the probe must be superuser; actual migration-created membership grantors must match at precommit.

## Future initializer (disabled in this release)
A separate reviewed activation must transition the hard-off switch and fill neon-release.json only after explicit user approval. Bind exact target identifiers, approved candidate commit, source hashes, migration and baseline fingerprints, bootstrap grantor, explicit scope and manual attestations, and a maximum six-hour expiry. Review activation diff and CI; reject unauthorized or altered inputs before reading credentials or connecting. The CLI has no implicit approval or generic environment switch. The one-attempt local receipt is exclusive and retained even on failure; it is a local safeguard, not a global distributed lock. Database initialization additionally checks pristine baseline and advisory transaction lock, rechecks baseline, runs pinned migrations in one transaction, rolls fictional checks back to a savepoint, verifies five NOLOGIN roles and exact grants, validates application tables empty and release gate disabled/draining, checks approval again before committing, then independently observes persisted schema or original baseline. Any ambiguity remains HOLD without automatic retry. Recovery requires separate review; do not perform a restore/drop or retry automatically.

The live branch of the candidate cannot be executed in this release. Provider-specific behavior and live activation require additional review; isolated tests do not establish live commit success.

Inventory HOLD diagnostics report counts, explicit blockers, sanitized SQLSTATE, and a bounded role-category default ACL summary when present. They do not change permissions or bypass any pristine-baseline checks. Close other connected sessions (including the SQL Editor) before the readiness check. Do not remove unexpected objects or grants without review.
