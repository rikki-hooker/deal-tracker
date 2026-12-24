# V0.6.8 — Transaction workflow and deadline candidate (acceptance pending)
Base: V0.6.7 validation at 527cec16b862053f9ccf90cbfbbdbd14d82522b7. Exact executable rollback-v0.6.7 is 87dca252be61f40f4d78078cfab7942abc9ee7a6. No main merge/deployment.

## Scope
- Open dated deadlines: closing, earnest money, inspections, appraisal, repair completion. Explicit date only; paired task completion/waiver/N/A, applicability, closed or archived exclude the entry. Dates interpreted as calendar days on the Mac, not UTC elapsed hours; overdue is before today, today separate, upcoming is tomorrow through seven days inclusive, later beyond that. Invalid/blank dates are not counted or treated as overdue. Dashboard summary counts individual deadlines in the current search/representation scope *before* deadline filtering; no claim of missing-date validation. Refresh after midnight. Date-only model, not contractual legal deadline calculation or notification scheduler.
- Urgency and low-to-high completion sort, deadline-state filter, earliest deadline on cards, open deadline detail, section progress bars, readable audit history.
- Local CSV summary of exactly the current filtered fictional list (including an archive indicator), fresh authenticated read, escaped spreadsheet formula prefixes/quotes, no automatic upload/import, no secrets, no original Google Sheet changes. No new endpoint, schema, dependency or authorization policy; workflow script is a fixed same-origin static asset.
- Explicit dated encrypted backup helper (no automated schedules, no new backup format). Separate pre-existing private backup/key folders, source must already be stopped, no overwrites. Ctrl+C is the unchanged clean shutdown; launch helper remains v067/start-local.sh.

## Mac candidate workflow after CI succeeds
Use a separate checkout and newly initialized dedicated fictional source cluster on distinct free ports (e.g. 55438/55439), preserving old folders. Use the reviewed prerequisite PATH and locked npm installation. Run v064/local.js doctor, init new-only cluster, then sh v067/start-local.sh with the new absolute cluster path. Verify layout and deadlines with fictional past/today/future dates, completed task clearing, sorting, filtered CSV, archive/closed suppression, edits/history, sign-out/restart. Never include real customer data or credentials.
After clean shutdown and port check, create separate private key and backup directories (new-only, permissions 0700) and generate a private key with v063/backup-cli.js keygen; keep it separate from archive. Then run:
```sh
node v068/backup-local.js "$HOME/DealTrackerV068Fictional" "$HOME/DealTrackerV068Backups" "$HOME/DealTrackerV068Keys/tracker.key"
```
The helper creates one unique encrypted file and authenticates it; preserve any partial files on failure and review. Verify an independent restore with reviewed v064 commands in a distinct cluster on free ports before finalizing physical Mac backup/recovery acceptance. Same-device rehearsal is not off-device disaster recovery.

## Acceptance
Require complete security and regression CI for exact candidate plus physical Mac pilot. No production/real customer data authorization, FUB/OAuth changes, original Google Sheet modifications, purchases, hosted infrastructure, public exposure, or automatic schedules. No secret/local data files in repository. Preserve accepted earlier branches. No final validation report until actual acceptance evidence is available.
