# V0.5.2 independent security review packet — owner/reviewer action required

Scope: isolated code and fictional data only. No cloud account or provider resources, live deployment, live OAuth registration, FUB changes or original Google Sheet changes are authorized.

## Threat and control matrix
| Threat | Current control | Evidence required before hosted pilot |
|---|---|---|
| Database interception or wrong endpoint | Direct, independent DSNs with CA and hostname verification; TLS required additionally at login probe | Provider CA/chain, hostname validation, TLS minimum/configuration and real isolated stage connection tests |
| DB overprivilege or drift | Real independent login checks: session/current identity, TLS, role flags, membership, table/record-update privileges and no release function access; gate disabled | Managed-provider role matrix and deny/allow probes, RLS and schema-owner review, non-default schema access review |
| Proxy spoofing or bypass | Dark version never accepts forwarding headers to authorize or route a business request. Exact Host required; no application/OAuth route | Obtain documented peer addresses and header overwrite semantics, reject spoofed headers/alternate hostname/edge bypass; no wildcard trust |
| Health flood or stalled DB | Bounded socket/admission, coalesced single pending probe, deadlines, fail closed, no identifying telemetry | Actual edge rate limits, connection/timeouts load test, monitor for health-induced denial of service |
| Process shutdown or rollout | Dark-only shutdown, stop admission, close idle connections, bounded socket closure, watchdog; prior durable fleet gate tested separately | Test real signal/order and overlapping processes, monitor 60s provider shutdown, log forced stop and reconcile |
| Authorization resurrection | Existing distributed stop and independent restore invalidate credentials, handoffs, approvals, advance generation | Hosted recovery rehearsal, independent reapproval and no stale session, no live auth in staging |
| Secret disclosure | No credentials in templates/logs; counts-only historical scanner; synthetic generated CI values | Owner revokes and replaces any potentially disclosed historical credentials, verifies provider secret scanning and access controls |
| Supply-chain compromise | npm ci with locked dependencies, review advisory scan, pinned Actions and test DB image | Independent approval of runner/action updates, SBOM/advisories and release integrity |
| Unauthorized release | Separate development branch and exact rollback point; no root blueprint or deploy job | Owner applies repository protections and access policy; no auto deploy; signed approvals and artifact integrity |
| Monitoring data leak | Fixed-schema counts/status/duration | Confirm provider logs and third-party monitoring retention, redaction and restricted access; deliver test incident alert |

Independent human reviewer is not a substitute for CI and has not signed. The dark probe checks the known table/role matrix, not every database grant, function, schema, owner, extension or network policy. The operator/approver functions are checked for denial but no live operators or credentials are created. A health endpoint may report availability without authorizing any business route.

## Provider-specific review

Official Render documentation: https://render.com/docs/tls ; https://render.com/docs/health-checks ; https://render.com/docs/postgresql-creating-connecting ; https://render.com/docs/deploys ; https://render.com/docs/blueprint-spec
Reviewed 2026-12-20. Render documents edge-managed TLS for domains, HTTP health checks and TLS for external Postgres connections. This does not attest the identity of the socket peer, overwrite behavior for forwarding headers, CA/name verification on internal Postgres endpoints, or the actual account configuration. Do not enable business ingress based on these documents. If internal direct connection cannot verify certificate and hostname, obtain provider-approved alternative with restricted endpoint access or reject provider; never disable validation. Validate custom domain Host for probes, disable provider subdomain after confirmation, and enforce network isolation. The example configuration remains dark and non-auto-deploy. No hosted provider contract has been tested.
 
## Repository security findings and proposed rules

Read-only GitHub metadata showed no repository rulesets and the main, V0.5.0/V0.5.1 release/rollback branch refs were not protected. Treat this as a release blocker, not proof of repository-wide exposure; owner must inspect inherited rules, collaborator/repo visibility, token and integration access, Actions permissions, audit history and active security features. Require protected main and rollback refs (no force pushes or deletion), required independent PR review and status checks mapped to unique workflow/job identity, require resolved review comments, restrict bypass and creation of release refs, verify commit signature policy, secret scanning/push protection where available and least-privilege Actions. Apply only under explicit owner approval; current restrictions prohibit settings changes. Do not assume availability of plan-specific controls. Docs: https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-protected-branches/about-protected-branches ; https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/about-rulesets

## Credential remediation

Before any live pilot, owner identifies exposed/potentially exposed prior system, app and API credentials without reproducing them. Identify issuer/owner, scopes, consumers, expiration, rotate and test replacements in approved environment; revoke old credentials at the issuing service and validate rejection; invalidate local sessions, grants, handoffs, states and approvals; document time, owner, identifier fingerprint (not secret), evidence and exceptions. Keep credentials out of Git, GitHub issues, chat, test results and shell history; never reuse production credentials in staging. If compromise suspected, shut down first and coordinate with issuer/security owner. Existing prohibitions mean no revocation, creation, or issuer settings modification was performed. Scanner success is not proof that previously shared credentials are uncompromised.

## Review signoff (all pending)
- Independent reviewer: identity, scope, code commit, findings severity/disposition, date and signoff.
- Owner: repository rules, credential remediation, provider choice, budget and infrastructure authorization.
- DBA: actual independent login matrix, TLS proof, private access, backup and independent restoration.
- Operator and approver: tested runbook, incident escalation, distributed gate and rollback.
