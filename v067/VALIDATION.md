# V0.6.7 — Usability acceptance report
Date: 2026-12-23 (Pacific time)
Disposition: accepted for isolated fictional-data local development only. No real customer data, shared access, production, or integration activation approved.

## Version preservation
- Exact tested executable: 87dca252be61f40f4d78078cfab7942abc9ee7a6 (v0.6.7-usability and rollback-v0.6.7).
- Parent acceptance milestone: v0.6.6-mac-pilot at 76395f1659150b4fb05dadae8a722b805aaa5a98.
- Earlier executable rollback preserved: rollback-v0.6.4 at 57cc2f889e9c80c23597cebc82a606e54006cc66.
- Main remains 9cb83457e830b8d8b5b16d6c0b2ce4cfecc0aabf. Verified before validation branch creation.
- This file is documentation only on a separate branch; the executable branch and rollback point do not change.

## Automated acceptance
[GitHub Actions run 51526823727](https://github.com/rikki-hooker/Deal-Tracker/actions/runs/51526823727), push of exact executable commit above. Both jobs completed successfully. Job logs were reviewed during development; job results rechecked at final acceptance.
- [Security job](https://github.com/rikki-hooker/Deal-Tracker/actions/runs/51526823727/job/159243465834): 25/25 Node tests passed, zero failures; syntax checks, prior security and operator tests, dependency audit (zero findings at execution), historical credential pattern scan (counts only) and staging configuration tests completed.
- [Full regression job](https://github.com/rikki-hooker/Deal-Tracker/actions/runs/51526823727/job/159243465259): 25/25 Node tests passed, zero failures; expanded actual Chromium local application tests (session-facing presentation, filters, navigation, desktop/mobile overflow, fictional create, full 64 fields, archive/restore, edit/history, role drift rejection, restart); actual TLS local isolated PostgreSQL and encrypted backup with independent 17-table restore comparison; earlier regression coverage completed.
- No claim of zero future vulnerabilities or an independent third-party security assessment.

## Physical Mac acceptance
The operator cloned the exact candidate in a distinct checkout, ran npm ci --ignore-scripts (17 packages, 0 reported vulnerabilities) and prerequisite doctor (Node 22, PostgreSQL 16 and OpenSSL passed), then initialized a new dedicated fictional database with separate unused ports and used the simplified launcher. Prior source and recovery clusters were not reused. Screenshots and sanitized terminal excerpts reviewed in conversation; later functional checks are explicit operator confirmations, not remotely executed tests or independent raw logs.

| Acceptance group | Result | Evidence |
|---|---|---|
| 1. Installation and prerequisites | Pass | Clone/install/doctor terminal output |
| 2. Simplified launch | Pass | Operator followed new launch/key instructions; authenticated local dashboard visible |
| 3. Authentication and dashboard | Pass | Screenshot of version-labelled authenticated dashboard and separate sign-out action |
| 4. Two-column layout and expanded fields | Pass | Screenshots of left-side deal list, right-side detail, expanded sections, all-fields option and non-applicable fields |
| 5. Dashboard workflow | Pass | Operator confirmed fictional create, search, representation filters, property and closing-date sorting, Closed Deals navigation |
| 6. Editing and persistence | Pass | Operator confirmed edits, checklist progress, audit history and refresh persistence |
| 7. Sign-out and restart | Pass | Operator confirmed sign-out and full application restart with intact data |

Mac pilot acceptance is based on the above operator evidence and CI. A new physical-Mac encrypted backup/recovery drill on this exact candidate was not performed in this phase: prior V0.6.6 Mac drill and current V0.6.7 isolated automated backup/recovery are separate evidence. No changes to database schema, backup format, dependencies or authorization endpoints were introduced. Reminder is manual guidance, not scheduling or freshness monitoring.

## Boundaries and follow-up
No purchases, hosted infrastructure, public access, production deployment, live OAuth registration, FUB records/settings/automations/integrations changes, or original Google Sheet changes included in this phase. Fictional data only. Preserve local folders, databases, backups, and encryption keys separately; do not recreate or overwrite the prior clusters. No secrets or local data enter this public repository.

Future work remains subject to approval: team/company ownership and handover, account-specific access controls and multi-user architecture, independent security review, credential rotation, off-device encrypted backups and separate custody, certificate renewal, operational monitoring and incident response, migration validation and explicit production/real-data authorization. Local Mac pilot acceptance is not production approval. 
