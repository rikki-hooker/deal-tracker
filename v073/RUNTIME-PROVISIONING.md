# V0.7.3 controlled runtime provisioning — preparation only

Approved scope (2026-12-29): existing disconnected Neon testing project only, three independent logins (gate 6, auth 10, runtime 6), one fictional transaction and one matching access row. No release activation, deployment, FUB changes, purchases, production Vercel changes, or original sheet changes.

Operator-reported recovery receipt: BACKUP_RESTORE_PASS, TLSv1.3, backup authenticated, isolated restore verified, temporary cluster removed, 16 tables, 0 application rows, no Neon write attempted. Exact baseline fingerprint: `3a29a893b46ee08cd488095e12cb3da5e962655513712ce03db2c0cdd944de43`. This is the original pre-provisioning fingerprint, not an expected post-provisioning fingerprint (it includes ACLs, memberships and row counts).

Candidate module: provision-plan.js. This is an offline change-set generator, not an executable migration. It intentionally has no live CLI or automatic connection. Do not print its output; generated URLs and SCRAM verifiers are sensitive. Do not run the SQL individually.

Required before execution:
- Pin clean reviewed source; retain null activation and initialization release records and disabled Git deployment configuration. Confirm target project/branch, direct host, database, owner, TLS, no connected Vercel project, Auth/Data API off, no concurrent sessions and no changes to the existing recovery evidence.
- Use the existing read-only schema snapshot inspector immediately before mutation; exact recovery fingerprint, all existing permissions and closed gate must match. Acquire the existing advisory transaction lock and protect against concurrent changes. Revalidate the full baseline inside a serializable transaction without weakening the existing read-only inspector.
- Generate three independent random credentials on the operator Mac, stage them in an exclusive owner-only secure storage location before committing. Do not log or transmit passwords or verifier strings. Use the fixed nine statements in the candidate module only.
- Before committing, compare structural catalog, all existing grants, role attributes, direct and inherited grants and full row counts against the expected exact delta; verify the gate stays disabled/draining. Roll back on any precommit failure, independently verify original state. Include isolated PG18 regression coverage of the actual transaction and rollback before making a live operator command available.
- After successful commit, close the owner connection and independently reconnect with new restricted roles using the existing V0.7.2 dark-state privilege probe with limits 6/10/6 and budget 30. Separately verify exact fixture rows and unchanged schema structure, prior grants, and gate using a new read-only owner connection. Use a one-attempt receipt; if commit outcome is ambiguous or verification fails after commit, HOLD without retrying or silently compensating.
- A failed postcommit check cannot be rolled back as if the transaction were still open. Preserve credentials and evidence, stop and review the independently observed state before separately authorizing any correction.

Vercel: three eventual Preview-only names are TRACKER_DB_GATE_URL, TRACKER_AUTH_DATABASE_URL and TRACKER_RUNTIME_DATABASE_URL. Do not set any environment variables or change deployment configuration during this phase. No owner credential in Vercel. No release operator/approver logins in scope.

Fixture: FUB deal 115, account 1578419160, user 2, person 911, "101 Example Street — TEST", "Deal Tracker TEST", Pending, Buyer, purchase price 500000; no closing date, all tasks false, conditions TBD, other dates null. Existing fictional FUB record only; no FUB call or mutation needed.

Status: preparation candidate; live provisioning is HOLD until the guarded actual transaction has isolated evidence. Offline plan tests alone do not constitute execution approval or PostgreSQL integration evidence.
