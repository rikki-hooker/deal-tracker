# V0.6.8 — Workflow efficiency and deadline management acceptance
Date: 2026-12-23 Pacific / 2026-12-24 UTC
Disposition: accepted for isolated fictional-data Mac development only. Not production, real-data, shared-user or integration approval.

## Version integrity
- Exact tested executable: 1d40bdbbfc3322cdf4faf574174160950105cf2f (v0.6.8-workflow and rollback-v0.6.8).
- Previous rollback-v0.6.7: 87dca252be61f40f4d78078cfab7942abc9ee7a6; v0.6.7-validation: 527cec16b862053f9ccf90cbfbbdbd14d82522b7.
- Earlier rollback-v0.6.4: 57cc2f889e9c80c23597cebc82a606e54006cc66; main: 9cb83457e830b8d8b5b16d6c0b2ce4cfecc0aabf. Observed unchanged at final verification before documentation.
- Validation branch contains documentation only; executable branch and rollback point are unchanged.

## Automated evidence
[GitHub Actions run 51530132106](https://github.com/rikki-hooker/Deal-Tracker/actions/runs/51530132106) completed both jobs successfully on exact candidate; reviewed logs during development and rechecked job conclusions at final acceptance.
- [Security job](https://github.com/rikki-hooker/Deal-Tracker/actions/runs/51530132106/job/159254249089): 25/25 existing Node tests and 5/5 new workflow unit tests (calendar validity, deadline window/boundaries and applicability, sorting/filtering, formula-neutralized CSV). Zero failures and zero dependency audit vulnerabilities at execution. Existing security, gate, operator, staging and count-only credential scan steps completed.
- [Full regression job](https://github.com/rikki-hooker/Deal-Tracker/actions/runs/51530132106/job/159254249539): 25/25 existing Node tests, expanded actual Chromium deadline classification/filtering, completed task removal, real downloaded filtered CSV, archived/closed suppression and restart. Existing fictional create/edit, 64-field and lifecycle/role drift tests. Independent real PostgreSQL backup and restoration, wrong-key/tamper/nonempty rejection, distinct cluster and 17-table comparison. New explicit one-shot backup wrapper passed real cluster test including running-source and shared-key-directory refusal and authenticated archive.
- Audit result is time-bound, not proof of zero vulnerabilities or third-party security certification.

## Physical Mac evidence
Operator confirmed candidate checkout/prerequisite completion and separately initialized version-specific fictional source. Authenticated V0.6.8 dashboard screenshot shows expected upcoming deadline and date-relative classification. Prior running V0.6.7 was stopped cleanly with identity-checked SIGTERM; repeated keyboard shutdown difficulty on V0.6.8 was addressed with the same controlled process-specific shutdown. No forced termination or database replacement was requested. No user identifiers, local paths, credentials, filenames, or raw screenshots are committed to this public repository.

| Check | Result | Evidence |
|---|---|---|
| Installation, launch, authentication | Pass | Operator confirmation and authenticated dashboard screenshot |
| Deadline classification and task completion removal | Pass | Operator explicitly confirmed |
| Deadline filtering, urgency and completion sorting | Pass | Operator explicitly confirmed |
| Filtered local CSV and Closed Deals exclusion | Pass | Operator explicitly confirmed |
| Full application restart and transaction persistence | Pass | Operator confirmed successful restart/sign-in and deals intact; separate on-Mac before/after deadline, progress or history details were not individually reported. Exact candidate automated restart and later local source-versus-restored comparison supplement evidence. |
| One-command encrypted backup and authentication | Pass | Operator supplied sanitized success messages indicating encrypted backup created and verified, with unique dated file |
| Independent local restore | Pass | Operator confirmed successful restore to new isolated target |
| Read-only recovery comparison | Pass | Operator confirmed comparison passed: distinct cluster IDs and credentials, all 17 public tables, persistent transaction/deadline/audit rows, ownership/RLS flags, cleared stale auth/approval tables, disabled/draining gate with incremented generation |

Local checks were operator-executed and reported; no remote agent accessed the Mac or collected full comparison logs. Comparison used reviewed helper and read-only SQL, sequentially starting/stopping dedicated source and recovery clusters; no application launch/cutover from recovery. This verifies same-device recovery, not off-device resilience or all effective privilege grants. CSV captures current filtered fictional summary only. Deadline classification uses Mac calendar date at render, inclusive next-seven-day window, explicit date plus paired applicable incomplete task; missing/invalid dates are not overdue; refresh after midnight. Not a contractual due-date calculator or communication scheduler.

## Limits and remaining gates
No purchases, hosted infrastructure, public endpoints, production deployment, live OAuth registration, FUB records/settings/automation/integration changes, or original Google Sheet changes. No schema, dependency or authorization-policy change in this candidate. Fictional data only.

Future improvements: verified standalone shutdown/status command (avoid manual PID handling), controlled access-key rotation and revocation (a prior isolated version key was reported exposed; keep that version stopped pending rotation), company ownership/access succession, independent security review, off-device encrypted backups with separate key custody and restore drills, local certificate renewal, monitoring/incident response, shared-user/network architecture and migration approval. Separate written approval required before real data, integrations or production use. No hidden provision/deployment or automatic backup scheduling.
