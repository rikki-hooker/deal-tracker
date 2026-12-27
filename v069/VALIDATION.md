# V0.6.9 development validation — local fictional sandbox

**Decision:** PASS for the isolated local fictional-data pilot only; production, live customer data, remote access, and integrations remain out of scope and unapproved.
**Mac operator acceptance:** 2026-12-26 (Pacific time; backup verified 2026-12-27 UTC).

## Reproducible baseline
- Candidate: `3025b4538bee6a095cad26399b509a31c520abd6`, branch `v0.6.9-local-management`.
- Rollback: `rollback-v0.6.9` at precisely that executable commit; this report is documentation only on a separate validation branch.
- Previous rollback: `rollback-v0.6.8` at `1d40bdbbfc3322cdf4faf574174160950105cf2f`.
- Previous validation: `v0.6.8-validation` at `7852a400089a6194549c024d809508ff88beeaf7`.
- Production branch `main` verified unchanged at `9cb83457e830b8d8b5b16d6c0b2ce4cfecc0aabf` before finalization.

## Automated evidence
[Acceptance run 51541265580](https://github.com/rikki-hooker/Deal-Tracker/actions/runs/51541265580), verified against candidate: completed, success.
- [Security job 159290508250](https://github.com/rikki-hooker/Deal-Tracker/actions/runs/51541265580/job/159290508250): success, locked installation, syntax and unit tests, dependency advisory review and historical credential pattern scan (counts only). At-run findings are not a perpetual security guarantee.
- [Full regression job 159290507922](https://github.com/rikki-hooker/Deal-Tracker/actions/runs/51541265580/job/159290507922): success; actual isolated PostgreSQL/Chromium regression and V0.6.9 local management acceptance, including private manager startup/status/control shutdown, duplicate/unmanaged/stale-operation refusal, key rotation and interrupted publication recovery, session invalidation, persistence, verified encrypted backup and independent 17-table recovery.
- Both job conclusions and individual step conclusions were rechecked before finalization. Earlier execution log review confirmed 25 baseline and five deadline unit tests and the successful manager acceptance completion message.

## Physical Mac acceptance
The following are operator-provided evidence rather than direct remote control or an independent examination of the physical Mac. Screenshots and sanitized terminal results showed installation of 17 locked packages, zero reported npm vulnerabilities at installation, prerequisite check, manager menu, authenticated V0.6.9 fictional dashboard, RUNNING status, backup verification record and STOPPED status, and separate restore completion. The operator subsequently confirmed the functional steps and read-only recovery acceptance result.

| Test | Result | Evidence |
| --- | --- | --- |
| Exact source checkout and prerequisites | PASS | Terminal screenshot: pinned commit chain, npm ci --ignore-scripts, doctor |
| New isolated source and managed launch | PASS | Launcher menu and authenticated dashboard screenshot |
| Status and graceful shutdown | PASS | RUNNING screenshot; operator confirmed stop and restart; later STOPPED screenshot |
| Fictional creation/editing, progress, audit history and restart persistence | PASS | Operator confirmed tests 4 and 5 |
| Local access-key replacement, old-key rejection and new-key sign-in with data intact | PASS | Operator confirmed test 6 |
| Encrypted backup and on-demand monitoring | PASS | Terminal screenshot; verified 2026-12-27T03:02:54.056Z; source stopped |
| Independent restore into separate cluster | PASS | Terminal screenshot: isolated restore completed |
| Read-only comparison of all 17 public tables | PASS | Operator reported RECOVERY ACCEPTANCE PASSED after comparison command |

The comparison verifies different database identity and generated secrets, table names/owners/row-security flags, exact persistent row content, cleared stale authentication/session/approval tables, and recovery gate disabled/draining with generation incremented. It is not an exhaustive production authorization assessment. No credentials, raw transaction data, screenshots or backup files are included in this report.

## Operational security and residual limits
- Use `v069/Manage Deal Tracker.command` for start, graceful stop, status, private clipboard copy, and verified backup; start leaves a foreground window open, other actions run in a separate launcher window. No global database service or public listener required.
- Keep the dedicated root private. Use only the reviewed manager and never run earlier code simultaneously against the same root. Rotation requires a verified stopped source and explicit confirmation; interrupted publication fails closed and requires the explicit reviewed recover-key procedure. Rotation does not change database role credentials or credentials of other sandboxes. Revoke any previously exposed local keys separately before reuse. Clear the clipboard after sign-in; never place secrets in logs, source control or support chat.
- Backup verification record is on-demand and advisory. It does not check continued archive availability, off-device copies, or uptime; it is not a monitoring service or backup scheduler. Archive and key are kept in separate private locations; both remain on the same Mac unless separately approved secure off-device custody is arranged. Test recovery periodically.
- Recovery stays disconnected and disabled; never use a restore as a live application or overwrite the source. Do not remove guard/socket files or force-kill as routine troubleshooting.
- Same-user local trust boundary only; not approved for shared access, real client data, live OAuth, internet exposure, team custody or production. Company-managed ownership, independent security review, credential custody and off-device recovery planning remain separate approvals. No new purchases, hosted infrastructure, production deployment, FUB/Google Sheet modifications or live OAuth registration were performed in this validation. Zero additional service cost.

**Final gate:** isolated fictional local acceptance passed; preserve the executable rollback without merging into main. Any future expansion must occur on a separate development branch and pass its own acceptance.
