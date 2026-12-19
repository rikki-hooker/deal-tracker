# V0.5.0 controlled production approval checklist

**Release decision: NO-GO.** This checklist is not permission to purchase, provision, deploy, register live OAuth, modify FUB or change the original Google Sheet. Each gate requires dated evidence and explicit approval; no box is pre-approved by a successful development test.

| Gate | Required evidence | Accountable approval |
|---|---|---|
| Independent security assessment | Reviewer independent of implementation validates threat model, findings and remediations, including failover, transaction and connection boundaries, browser flow, RLS, audit, and operator separation | Security reviewer + business owner |
| Repository protection | Confirm public/private visibility decision, branch/ruleset protection, required passing checks and reviewer, least-privilege CI, protected release tags, MFA and access inventory; rotate any exposed credential through approved process | Repository owner + security reviewer |
| Hosting design | Written provider ingress guarantee, TLS and direct-origin denial, callback log redaction, request/time/connection limits, session-affine PostgreSQL pools, isolated staging/production environments and secrets | Hosting owner + security reviewer |
| Spend and provisioning | Written provider selection, current costs, budget cap, ownership, billing and cancellation plan; approval before any purchase or hosted resource provisioning | Business owner |
| Credential management | Approved secret storage/KMS, separate environment keys, rotation/revocation runbook, audited operator/approver identities with MFA, no credentials in code or logs | Security + system owner |
| Database | Private networking, TLS, isolated migration owner/auth/runtime/gate/operator identities, pool constraints, encrypted backups, point-in-time recovery, independent restore drill and documented RPO/RTO | Database owner + security reviewer |
| FUB authorization | Confirm documented OAuth and embedded-app requirements with FUB; approve registered system, permitted scopes, live client, exact redirect and consent/revocation strategy | FUB system owner + business owner |
| Staging browser acceptance | Fictional first-party launch/return experience, browser matrix (Chromium, Safari, Firefox and mobile), CSRF, replay, session, scope, expiry, denial, logout, disconnect, refresh, provider revocation, gateway failover and rate/admission controls | Technical reviewer + security reviewer |
| Incident readiness | Exercise stop/drain with timeout/retry, monitoring and escalation, provider outage, pool exhaustion, crash/failover, credential compromise and recovery under actual hosting constraints | Operations + security reviewer |
| Controlled live pilot | Explicit bounded cohort, fictional dry run first, read-only reconciliation, separate written authorization for any live write, monitored rollback triggers, no automation/integration changes without approval | Business owner + FUB owner |
| Migration | Original Sheet remains authoritative; approve data mapping, source backup, reconciliation of counts/fields, duplicates and audit, dry-run export, controlled cutover and rollback window | Business owner + data owner |
| Final release | Every blocker closed or explicitly remediated; signed go/no-go, exact source SHA and schema, release rollback point, change window, monitoring owner and emergency contacts | Business owner + security + operations |

## Operator sequence (design; execute only after separate approval)

1. Verify identity and authority; record incident/change ticket. Invoke operator-only begin drain and record generation. The database immediately rejects new guarded work once disabled.
2. Finish the same generation under the exclusive advisory lock; if timeout, report **still draining**, do not approve/re-enable. Investigate pools and work, then retry; a new begin invalidates older completions and approval tickets.
3. Only when drainage is confirmed and the incident is resolved, an independently authenticated approver issues a fresh expiring ticket for that generation. A distinct operator consumes it once. Confirm current gate and audit record; monitor before expanding scope.
4. On recovery, use a stopped isolated restore; clear sessions, OAuth states, tokens, challenges, handoffs and approvals, bump generation, leave disabled/draining, retain durable record, replay and audit history. Verify schema, role grants, integrity, and only then perform explicit fresh drain and separate approval.
5. Never infer FUB-side revocation from local disconnect. For a provider compromise, obtain authorization for provider revocation and secret rotation; keep local release disabled until validated.

## Rollback boundaries

V0.4.9 source is preserved independently. V0.5.0 gate migration changes operator SQL functions and adds a drain column; rolling application code back on top of a migrated database is not automatically compatible. An approved rollback must pair the exact V0.4.9 source with a separately restored/tested compatible schema, invalidate all active credentials/approvals, preserve audit/replay/data reconciliation, and keep the release stopped. Never restore old OAuth credentials, enabled flags, or approval tickets into service. No live rollback or migration was executed.
