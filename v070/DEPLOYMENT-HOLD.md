# V0.7.0 accelerated FUB readiness — HOLD, not a production release

Base: V0.6.9 validation 55328ef2d8bbc6084f70b539c58a43989c6e7320; rollback 3025b4538bee6a095cad26399b509a31c520abd6. Main remains unchanged. This branch explicitly sets Vercel git.deploymentEnabled=false; no deployment workflow or active production endpoint is added. The candidate refuses non-CI/non-loopback use. Retain all previous restrictions.

## Scope of the minimum pilot
- Actual browser test of signed FUB contact sidebar -> user-initiated first-party tab -> mock FUB OAuth consent -> HttpOnly session -> existing DB-backed 64-field dashboard. No third-party cookie dependency or token in JS, no local shared sign-in key. Launch fragment avoids a second query-string copy; existing signed FUB URL and real callback log redaction remain provider gates. SDK is mocked in CI; actual SDK/iframe/return UX must pass a separately approved hosted test.
- Fixed approved account, user, person and deal, verified signed launch + OAuth identity/person + explicit current GET /v1/deals?personId association; no fallback, pagination or unapproved IDs, RLS and audit checked again at storage. A removed link denies direct reads, history, and writes. Native Details fields remain read-only **stored reference snapshots**; current FUB values are not synchronized or imported by this candidate. Inspect/reconcile native snapshot before pilot; do not infer missing fields. Supplement edits are scoped to applicable checklist fields with revision and audit, only in the tracker DB. No CRM writes, archive/creation, CSV export, synchronization or migration routes. Lifecycle controls deferred deliberately, standalone V0.6.9 unchanged.
- The earlier /api/embedded endpoint and vercel rewrite are not the production mounting for this new code. Do not simply deploy this branch or turn up the old live-read value. Build/verify the actual hosted composition first. Never expose Mac ports or reuse sandbox secrets.

## Hosting audit (2026-12-26 Pacific)
Repository shows old Vercel rewrite and old read-only pilot entry, no current hosted composition for V0.7.0. Vercel dashboard requires authentication; current account plan, project ownership, root/build settings, production commit, auto-preview policy, env variable names/presence, usage and database are NOT verified. Owner must provide read-only dashboard access or sanitized settings. Never share secret values. No service account or project setting changed. Auto-deployment disabled in this candidate's root config as documented; independently confirm the linked project honors that root before any approved deployment.

Vercel Pro base $20/month, one deploying seat and $20 included usage credit; extra use/seats/tax extra; Hobby restricted to personal/noncommercial. Neon Free advertises 100 CU-hours and 1GB/project; eligibility, actual availability/restore window, network controls, TLS/roles and backup requirements must be verified before selection. Neon Launch example 0.25 CU × 300h × $0.106 + 1GB × $0.35 = $8.30/mo DB; continuously active 730h = $19.70 DB. Illustrative Vercel+Neon total $28.30–$39.70/month plus charges, not quote/cap. $20 + $0 only if free DB meets every required gate. No purchase or provision authorized. Obtain real checkout/usage estimate, owner payer, budget, cancellation and spend controls. Existing paid eligible plan may reduce incremental cost; not verified.

Direct PostgreSQL connections mandatory for session advisory locks, not transaction pooler. Existing maxActive 2 per instance needs gate/auth/runtime pools (3/5/3 = 11 per instance) plus migration, monitoring, operator, and recovery reserves. Vercel Fluid compute can scale and share instances; per-process cap is not global. Prove total connection/admission budget, role independence, direct verified TLS/CA, proxy header overwrite and alternate origin rejection, failover/drain safety. If provider cannot prove this, select persistent single-instance architecture after approval; no weakening safeguards. Serverless callback/query logging and runtime timeout must be validated. Existing local/CI recovery does not prove hosted independent recovery.

Official references:
- https://docs.followupboss.com/reference/embedded-apps
- https://docs.followupboss.com/reference/deals-get
- https://docs.followupboss.com/docs/oauth-authentication-and-authorization
- https://vercel.com/docs/project-configuration/git-configuration
- https://vercel.com/pricing
- https://vercel.com/legal/terms
- https://vercel.com/docs/fluid-compute
- https://neon.com/pricing
- https://neon.com/docs/connect/connection-pooling

## Go/no-go actions (each requires separate approval)
1. Read-only account audit: verify commercial plan, company ownership/MFA, root, production branch, deployment settings, domains, env-name inventory only, existing database/usage. Reconcile FUB registration and actual approved account/owner/role. Independent reviewer reviews code, signed launch freshness, URL-context logging, provider identity and least privilege. Rotate/revoke previously exposed credentials at issuer through owner-led separate approval, verify old credentials refused.
2. Approve exact provider/quote/budget and separately authorize creation of isolated staging resources; direct TLS, distinct migration/gate/auth/runtime/operator/approver logins, key custody, encrypted backup, restore and stop/drain evidence. No existing local DB copied or customer data loaded.
3. Approve specific immutable commit and dark deployment (no live provider transport or gate enabled); verify actual ingress, HTTPS, hostname, alternate routes, safe logging, runtime duration, total pool/admission limits, incident monitoring. Then separately approve actual hosted mock browser candidate and recovery, independent reviewer signoff, Chromium/Safari/Firefox checks. Never equate mock test with live approval.
4. Approve specific live OAuth registration and credential installation/rotation; approve exact pilot user/contact/deal and GET-only scope. Reconcile read-only snapshot against FUB. Use separate gate approver/operator, rollback trigger and named monitoring owner. Begin with fictional test contact only; no FUB writes or automations.
5. Only after all gates pass and owner affirmatively approves, enable controlled pilot. Stop/drain and rollback on auth mismatch, leakage, data inconsistency, pool saturation, or unknown provider behavior. Original Sheet authoritative; real customer data, native FUB writes, team rollout and migration are separately gated.

24 hours is a target for preparation/controlled pilot, not an entitlement to skip gates. Finalize only after exact CI results and independent approval; no signed packet or live deployment created here.
