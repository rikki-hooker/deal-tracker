# V0.4.9 independent security review package

Status: isolated development acceptance PASSED, independent review NOT PERFORMED, production release BLOCKED. Reviewer should be independent of implementation, classify findings, attach remediation evidence and sign off explicitly. No certification or live authorization is implied.

## Evidence and scope

Validated source 82e90071ae9b7f4175e7a47a5cebf47e6b3bd686; [run 50452234078](https://github.com/rikki-hooker/Deal-Tracker/actions/runs/50452234078), security job 155672762986 and full-regression job 155672763229. See VALIDATION.md for inspected results, failed run correction and rollback references. All tests used fictional data, isolated CI services and no live FUB operations. Dependency audit: zero reported vulnerabilities at test time; historical scan: zero matches for its four limited pattern families, not a comprehensive secret or supply-chain review.

## Browser authentication and trust model

- Browser mode of the candidate gateway requires explicit verified ingress and release enabled; exact host/protocol and trusted platform IP, bounded UTF-8 request body and PostgreSQL shared shutdown gate. Legacy bearer/fictional POST completion routes must not be mounted with browser mode. No hosting endpoint is mounted.
- The server creates a cryptographically random short-lived host-only binding cookie and hashes state/binding. Signed launch context is sealed with a separate AES-GCM key, bound to state/binding as associated data; the existing state row is consumed once by PostgreSQL. Consent denial omits code and consumes matching state. Exact origin/path, distinct documented parameters, navigation metadata, expiry and binding are enforced; callback uses fixed clean redirect with no token or code in response body.
- Existing server authorization validates signed context, account/user/person, membership, and mocked FUB identity and person access; grant publication and session issuance are atomic. The server stores encrypted OAuth credentials and hashed session identifiers. Session cookie is host-only, Secure, HttpOnly, SameSite=Lax, Path=/, 15 minutes; browser JavaScript receives no bearer token. Exact same-origin JSON/custom-header mutations protect cookie-backed edits; storage preserves scoped RLS and atomic audit/revision semantics.
- Per-binding advisory lock serializes callbacks and pending logout; handoff record stores only session digest to cancel the session even if delivery races logout. Sweep retains expired handoffs for maximum session lifetime. Account-level disconnect rejects subsequent credential access and revokes local state/tokens/sessions; upstream FUB revocation is NOT verified. Browser logout is local session revocation, not provider consent revocation.
- Architecture decision: first-party top-level navigation, not third-party iframe cookies or unrestricted popup messages. The test intercepts an external consent redirect in Chromium and mocks the server token/identity/person requests. The legacy iframe test is regression evidence, not actual FUB SDK launch behavior; the browser candidate returns a session-ready endpoint, not a deployed end-user launch/return page. The supported embedded launch-to-top-level transition, return UX and browser matrix are required before live pilot.
- Shared advisory lock requires a dedicated session-affine pool; transaction-mode pooling is unsafe. Separate restricted auth/runtime DB logins are tested. Distinct approver/operator roles, generation-bound short-lived single-use tickets and audit events tested. Persistent stop plus drain barrier is tested separately; production failover, concurrent stop/enable ordering with new approvals during drain, pool saturation, and crash boundaries need independent validation. Prior v048 scope re-enable path not approved for live use.
- Recovery: disposable independent PostgreSQL cluster, roles and 16 tables compared, local active credential and handoff rows invalidated, release gate disabled. Actual managed-provider backup, failover, point-in-time recovery, TLS and key restoration must be separately witnessed. Recovery should invalidate approvals, bump gate generation and retain audit/replay history.

## Open production requirements (not authorization to execute)

| Priority | Requirement / acceptance evidence |
|---|---|
| Blocker | Independent application/security assessment of authentication, replay/CSRF, cookie and callback handling, signed context freshness, cross-account/person isolation, DB permissions, storage editing and audit integrity; record evidence, findings and signoff. |
| Blocker | Hosting platform owner verifies trusted ingress header guarantees, TLS, alternate/direct origin denial, request-size/time limits, callback query and credential log redaction, session-affine pool bounds and runtime configuration. Test actual staging only after approval. |
| Blocker | Confirm current FUB OAuth terms, public HTTPS GET redirect, registered-system identification, real token lifetimes, refresh/revocation and permission behavior. Actual SDK context launch, first-party transition/return UX, Chromium/Safari/Firefox and mobile privacy behavior need controlled validation. No live registrations until approved. |
| Blocker | Threat-model crash between grant and handoff commit (undisclosed session can live until expiry), disconnect/refresh/authorization and stop/re-enable concurrency across DB failover, lock timeouts/pool exhaustion. Schedule sweepBrowser with existing state/token maintenance; verify alerting and safe failure. |
| Blocker | Review repository access/rulesets, public commit history, generic/high-entropy secrets, provider keys, CI permissions, action/image provenance and immutable pins. Restrict protected branches and require CI/reviewer checks only with owner approval. Rotate any exposed credential through an owner-approved process; do not disclose secrets. |
| Blocker | Approve infrastructure budget, independently authenticated operator identities/MFA, separate DB logins, KMS-backed encryption/key rotation, operational alerting, incident runbook and monitored staging recovery. Test upstream revocation; document emergency local shutdown, provider-side revocation and recovery separately. |
| Blocker | Controlled fictional/live pilot approval, read-only reconciliation and migration plan; explicit data scope, rollback criteria, owner/FUB authorization and backups. Original Google Sheet remains authoritative and untouched until separately approved migration. |

## Official documentation reviewed

- https://docs.followupboss.com/docs/getting-started-with-oauth
- https://docs.followupboss.com/docs/oauth-authentication-and-authorization
- https://docs.followupboss.com/reference/embedded-apps
- https://vercel.com/docs/headers/request-headers
- https://vercel.com/docs/functions/limitations

FUB documentation specifies auth_code consent, state and response parameters, POST Basic token exchange, Bearer API authentication, and publicly reachable GET callback; denial omits code. PKCE is not described in the reviewed OAuth documents; confirm provider support and security requirements before live registration. No production credentials or real callback were used.

## Reviewer handoff

Review source in v049/browser-session.js, browser.sql, vercel-adapter.js, barrier.js, gate.sql, operator.sql, scan.py, and v047/atomic-flow.js, atomic.js, credentials.js, authorization.js; follow the complete regression and new acceptance in .github/workflows/v049-security.yml. Compare exact accepted rollback commit with main and V0.4.8. Record severity, proof or reproduction, remediation commit/test run, reviewer and date. Until all blockers are signed off and owner gives separate deployment authorization, release remains NO-GO. No purchases, hosted infrastructure provisioning, production deployment, live OAuth registration, FUB modification or original Sheet changes.
