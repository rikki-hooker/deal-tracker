# Team Elysse Deal Tracker V0.7.2 — hosted development checkpoint

Exact intended GitHub parent: `ea47ba1592dacdc5d878c401910b759d1e4846d2`
(`v0.7.1-neon-integration`; validated CI run 52455134693).
Intended new branch: `v0.7.2-hosted-integration`. No main merge.

## Scope
- Reuse the V0.7.0 browser/auth/storage composition and the existing 64-field
  UI, workflow, revisions, audit, session/replay, authorization and RLS checks.
- Introduce bounded, direct Neon PG18 connections for three distinct least-
  privilege logins. Verify server identity, client TLS and role restrictions
  on every checkout. No owner connection, pooler, migration or role creation.
- Adapt the prior dark privilege matrix probe to PG18 (including MAINTAIN).
- Keep the existing distributed drain lock, plus at most two admitted requests
  across instances, with nonblocking advisory slots and local backpressure.
- Compose the existing Vercel ingress/browser adapter with a strictly bounded
  pilot FUB read transport (OAuth token exchange/refresh only POST exception).
- Public Vercel function returns 503 unconditionally; original legacy endpoint
  is also held on this branch, with its identical original implementation
  preserved in v072/legacy-embedded.js. Neither environment flags nor a
  non-null activation file can activate the public entry. The hosted candidate
  is executable in dependency-injected tests, not reachable from public routes.
- No new dependencies, changes to migration SQL, production, FUB, Sheets or
  live Neon. No deployment or remote branch creation from this checkpoint.

## Validation performed
Source reviewed using a hash-verified local subset of the exact GitHub tree;
all three modified original files match their GitHub blob SHA. The local Git
commit is not the actual GitHub parent, so publish by applying the patch to the
specified exact parent, not pushing the local history. Node v24.24.0:
- `npm test`: schema/fictional/progress checks and 25/25 regression tests.
- `node v070/scope-test.js`: passed.
- `node --test v072/hosted.test.js`: 8/8 targeted mocked tests.
- No actual Neon connection, browser cloud acceptance, Vercel build or Node22
  run performed. Added pinned Node22 GitHub workflow, not executed yet.

## Before publication
The base and proposed root vercel.json both have git.deploymentEnabled=false.
Deployment safety is not fully verified without inspecting the current linked
Vercel project(s), including root directory and Git automatic deployment
settings. Do not push or create a remote branch until that is verified. Then
apply this patch on the exact parent, verify diff and publish only the separate
branch. CI runs the targeted tests; no deployment workflow is added.

## Before separate hosted preview approval
Confirm the exact Vercel routing/build and trusted ingress header behavior;
verify environment scopes without exposing secrets. Confirm the approved Neon
target, role provisioning and schema fingerprints, connection budget across
instances, current backup/recovery, and credential rotations; this patch
performs none of those live actions. Inspect the exact live role/privilege
matrix while the release gate is disabled/draining, using prepareRuntime
only after separate permission. Its dark probe is deliberately not a
cold-start mechanism for an already enabled gate; a reviewed activation diff
must implement lifecycle and provider connection limits before public wiring.
The production entry is intentionally not yet functional: it returns 503.
Approval for a restricted hosted preview, role provisioning, activation and
FUB configuration must be separate from this development-only checkpoint.
