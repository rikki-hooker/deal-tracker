# V0.5.2 staged acceptance and deployment approval — HOLD

V0.5.2 is not an authorization to provision or deploy. Follow V0.5.1 HOSTING, STAGING and OPERATIONS documents; all approvals below are explicit separate decisions. Fictional data and mock provider only. Owner must approve provider quote, budget, security review, account configuration, region and resources; no original Google Sheet, FUB, or live OAuth operations.

## Pre-deployment gates (unchecked)
- [ ] Independent security review accepted; high-risk findings closed or release blocked.
- [ ] Repository access, protected main/rollback branches, status checks and release artifact integrity verified.
- [ ] Historical credential incident/remediation completed by authorized owner; staging-only credentials generated only after approval.
- [ ] Confirm actual provider ingress contract and alternative ingress/edge bypass rejection. Dark mode must remain in place until attested.
- [ ] Obtain provider TLS/CA/hostname support for direct PG with all three independent logins; deny public DB access where supported.
- [ ] Approve plan/quote, spending ceiling, separate staging workspace and database.
- [ ] Owner separately authorizes provisioning and then explicit manual dark deployment of exact tested commit. No auto deployment.

## After separately authorized dark deployment
- [ ] Verify exact commit, locked dependencies, Node runtime, custom domain TLS, provider health Host and disabled provider subdomain. No FUB or OAuth credentials loaded.
- [ ] Initialize staged-only DB with fictional data using reviewed least-privilege role mappings; gate direct SELECT only (no runtime group); runtime and auth use their separate groups. No elevated privileges, no schema CREATE, correct RLS and owner/application isolation.
- [ ] Verify positive health and wrong CA/name/role, revoked connection, privilege drift, global stop state, over-capacity, stalled connection, invalid Host/body, denied application paths, restart/drain/rollout and cost alerts.
- [ ] Verify independent hosted restore to disconnected staging target and compare durable record/access/audit/replay; purge staged credentials and approvals, advance generation, verify gate disabled/draining. Record RPO/RTO.
- [ ] Deliver actual sanitized incident alerts to authorized operator; measure acknowledgement and remediation. No sensitive headers or records.
- [ ] Record timestamp, operator, exact commit, environment identifier, evidence, result and reviewer for every gate.

## Mock browser pilot (requires new reviewed entrypoint/authorization; not present in current dark code)
- [ ] Explicit owner and independent reviewer approval for fictional-only OAuth simulator, no real OAuth endpoints.
- [ ] Separate config and tests for mock authorization, deny consent/expiry/replay/state/cookie/CSRF, logout, reload, cross-instance and revoked session, malicious headers; browser coverage for desktop/mobile/iframe as relevant.
- [ ] Test fictional record read/edit/64-field checklist, buyer/seller applicability, stale edits, RLS membership, audit trail, export preview, rollback and recovery. No sheet migration or real data.
- [ ] Confirm no outbound requests to FUB or original Sheet; no writes or real contacts; capture counts-only evidence and owner pilot acceptance.
- [ ] Production deployment, live OAuth registration, FUB/Sheet modification and migration require subsequent separate approvals. Stay dark if any test fails.

## Rollback stop condition
On any failure stop admission; use durable operator gate and drain prior to rollback of application routes (not available in dark mode). Preserve evidence and recover with credential invalidation. V0.5.1 is rollback code only; previous dark adapter should be used only after reviewing its weaker readiness checks. If safety cannot be maintained, remain offline. Never change main or production resources automatically.
