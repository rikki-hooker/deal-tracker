# V0.5.1 development validation — PASS (isolated acceptance only)

Verified 2026-12-20, 00:44:36 Pacific. [Integrated GitHub Actions run 50603326256](https://github.com/rikki-hooker/Deal-Tracker/actions/runs/50603326256) completed successfully against `334b993970153bb118d8e1e8ff20711ee2460e86` on v0.5.1-staging. Both jobs and completed execution logs were inspected; 16 and 34 successful job steps respectively (includes setup/cleanup, not a test count). No failed steps.

| Acceptance area | Verified result |
|---|---|
| Security job 156142997098 | PASS; npm ci locked installation, 25/25 core tests, zero failures; V0.4.9 operator/callback and V0.5.0 gate/release tests. |
| Dependency audit | PASS; npm reported 0 vulnerabilities at execution time. |
| Credential checks | PASS; historical limited pattern matches 0; 223 reachable blobs scanned, 0 oversized skipped, 0 provider-pattern candidates, 0 high-entropy assignment candidates; synthetic scanner checks passed. Counts-only; not a proof of no credentials. |
| V0.5.1 staging configuration | PASS; rejects live OAuth/production mode, unverified ingress, shared role URL, insufficient pool budget, transaction pooler fixture, insecure TLS query and invalid CA. Login probe is mocked; actual provider connection untested. |
| Adapter and operations | PASS; wrong host, forwarded chain, protocol spoof, header normalization, dual cookies, dark route denial, health failure/recovery, bounded concurrency, request draining and redacted telemetry/alert transitions. Tests use isolated Node HTTP/loopback fixture; no real provider edge. |
| Full regression job 156142997265 | PASS; 25/25 core tests, all prior PostgreSQL, HTTP, V0.4.4–V0.5.0 Chromium/OAuth/session, TLS, revocation, audit, authorization, recovery suites. |
| V0.5.1 browser | PASS; actual Render-style Node adapter via isolated TLS Chromium fixture and mock OAuth provider; not the dark deployment entrypoint or hosted service. |
| V0.5.1 independent recovery | PASS; separate local PostgreSQL cluster, 16-table/role restoration, source-name refusal (expected error), credential/approval invalidation, generation advance, durable history preservation. No provider PITR or remote database exercised. |

Logs also contain a non-fatal runner-action punycode deprecation; review runtime updates before release. No open acceptance failure. The verified code commit is the intended rollback-v0.5.1 point. V0.5.0 rollback baseline 6517ffe33ec19485ca799acf88c4d62e8bb6f27c; V0.5.0 final docs branch ffb5611d713fdeaec920f7f59bb01f6214c1e6a8; previous production/main baseline 9cb83457e830b8d8b5b16d6c0b2ce4cfecc0aabf.

## Release gate

**PASS development; HOLD hosted staging and production.** Hosting recommendation, configuration and procedures are documented in HOSTING.md, STAGING.md and OPERATIONS.md. Independent human review, repository access/protection review, credential revocation/replacement of previously disclosed or potentially compromised credentials, verified actual provider TLS & ingress, role privilege matrix, provider backup/PITR and restore, external alert delivery, rollout/drain limits, spend approval, separate staging deployment approval and fictional hosted pilot remain outstanding. The current adapter starts in dark mode only; browser routes are deliberately not mounted. No live deployment or provider attestation is claimed. No purchases, hosted resources, OAuth registration, FUB changes, or original Google Sheet changes occurred. Existing restrictions continue.

Documents added after accepted code are documentation only; they do not change the tested runtime, dependencies, or workflow.
