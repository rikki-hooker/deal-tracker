# V0.6.6 — Controlled Mac pilot validation
Date: 2026-12-23 (Pacific time)
Disposition: fictional-data local pilot accepted, operator-reported; production and real-data use NOT approved.

## Scope and evidence
V0.6.6 is a documentation-only acceptance milestone, not a new executable release. The operator cloned the preserved V0.6.4 rollback ref, checked commit 57cc2f889e9c80c23597cebc82a606e54006cc66, installed locked dependencies, and ran the prerequisite check. The UI identifies its V0.6.3 standalone application baseline. V0.6.5 Mac pilot preparation is the parent of this documentation branch.

Prior isolated CI: [run 50867799168](https://github.com/rikki-hooker/Deal-Tracker/actions/runs/50867799168), security and full-regression jobs both completed successfully (rechecked via GitHub). See [reviewed local setup](../v064/LOCAL-SETUP.md). The local pilot was manually executed by the operator, not by CI or a remote agent. Installation and UI screenshots/terminal excerpts were reviewed in the conversation; subsequent acceptance confirmations were operator reports. Full local backup and comparison terminal logs were not independently collected. No sensitive logs, actual credentials, device identifiers, or local data files are committed to this public repository.

## Manual acceptance matrix
| Test | Result | Evidence |
|---|---|---|
| A — Local launch and authentication | Pass | Operator terminal launch output and authenticated fictional dashboard screenshot; initial cross-site request denied and corrected by direct local navigation |
| B — Checklist, fields and progress | Pass | Checklist and saved-local UI screenshots; operator confirmation of workflow |
| C — Fictional deal creation and editing | Pass | Screenshot of newly created fictional deal, edited price, progress and local save indicator |
| D — Refresh persistence, archive, read-only archive, restore | Pass | Operator explicitly confirmed |
| E — Closed Deals navigation | Pass | Operator explicitly confirmed |
| F — Full shutdown/relaunch and persistence | Pass | Post-restart login screen and operator confirmation that transactions, progress and audit history survived; incorrect working-directory launch resolved without reinstall |
| G — Encrypted backup and integrity verification | Pass | Operator confirmed successful private key generation, encrypted backup and verification commands |
| H — Independent isolated database recovery | Pass | Operator confirmed restore and subsequent comparison passed; comparison checks distinct cluster identity and credentials, 17 public tables, unchanged persistent rows/audit history, matching table owners and RLS flags, empty stale auth/approval tables, disabled/draining release gate and incremented generation |

The read-only comparison starts and stops the two dedicated clusters sequentially through the reviewed identity/TLS-checking helper; it uses read-only SQL and prints only pass/fail summaries. This is not a fresh independent security audit or proof of all effective grants on the Mac. Recovery remains disconnected: no application launch from restored cluster and no cutover.

## Operational boundary
- Apple Silicon Mac with user-approved free prerequisites; Node 22, PostgreSQL 16, OpenSSL 3, Git, and FileVault reported enabled. No global PostgreSQL service was required. Dedicated source and recovery clusters only; loopback browser access, TLS-verified local database connections.
- No purchases, hosted infrastructure, public exposure, production deployment, live OAuth registration, FUB changes, or original Google Sheet changes authorized or included in this pilot. Fictional data only.
- The local backup and key are separate private folders on the same disk. This tests recovery, not resilience to loss of the device or encryption key. No disaster recovery SLA, automatic backups, continuous hosting, multi-user access or public network security is established.

## Release gates still closed
Before real data or shared/production usage: company ownership and access succession, independent security assessment and remediation, approved credential rotation (including any historically exposed credentials), durable off-device encrypted backups with separately controlled key custody and regular restore drills, local certificate renewal procedures, OS patching/access control, logging/monitoring and incident response, network and multi-user architecture if required, applicable data/privacy approvals, migration and rollback plan, and separate written authorization for any integration or production change. No approval to execute those actions is implied by this report.

## Rollback
Preserve rollback-v0.6.4 at 57cc2f889e9c80c23597cebc82a606e54006cc66 and main at 9cb83457e830b8d8b5b16d6c0b2ce4cfecc0aabf (observed immediately before creating this documentation branch). No source or workflow edits, merges, deploys, or destructive database rollback in this milestone.
