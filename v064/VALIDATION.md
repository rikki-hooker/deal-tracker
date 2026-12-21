# V0.6.4 development validation — PASS, isolated fictional local installation preparation

Verified December 21, 2026, 10:21 PST. Repository rikki-hooker/Deal-Tracker; v0.6.4-local-installation. No purchase, hosted infrastructure provision, production deployment, live OAuth registration, Follow Up Boss or original Google Sheet modification, or installation on the user's computer.

## Verified execution evidence

- First candidate 81323981272fae4b831939b4f53e52768547f2de, run [50866637525](https://github.com/rikki-hooker/Deal-Tracker/actions/runs/50866637525): security and inherited acceptance passed; new isolated initialization failed.
- Diagnostic candidate eebad8d48753dc42a2ead731175817c30367d7b4, run [50867216696](https://github.com/rikki-hooker/Deal-Tracker/actions/runs/50867216696): safe stage-specific diagnostics isolated failure to first verified connection/identity check of fresh fixture. No secret output. Explicitly bound TLS certificate identity verification to literal 127.0.0.1, strengthened separate identity predicates and error classification; no TLS bypass or weaker validation.
- Final tested commit **57cc2f889e9c80c23597cebc82a606e54006cc66**, run [50867799168](https://github.com/rikki-hooker/Deal-Tracker/actions/runs/50867799168): verified completed SUCCESS at 10:21:12 PST. Both jobs passed: security 157006393526 and full-regression 157006394237. Inspected actual completed logs. Both locked npm ci --ignore-scripts core suites 25 pass / 0 fail; dependency audit 0 vulnerabilities reported at execution; credential pattern scan 0 provider-pattern / 0 high-entropy candidates (not proof of absence of all secrets).
- Inherited V0.6.3 browser, privilege/RLS, TLS and security regressions and 17-table independent encrypted recovery passed. New v064/acceptance.js used actual installed PostgreSQL 16 binaries, actual initdb/pg_ctl, TLS certificate, PostgreSQL queries, real Chromium browser, Node CLI backup/restore plus actual pg_dump, pg_dumpall --no-role-passwords and pg_restore rather than mocks.
- Verified new-directory-only setup and explicit confirmation, restricted runtime role checks, browser login, two initial fixture records, controlled creation with all 64 fields, persistent purchase price and archived state, orderly stop and restart, backup refused while launcher running, private encrypted archive and no overwrite, authenticated backup verification, wrong-key/tamper rejection, independent empty restore cluster with different system ID, restore refused against source and nonempty target, restore-mode launcher rejection, 17-table comparison and durable field/lifecycle history, disabled/draining gate, generation advance, altered configuration fingerprint rejection. The actual CLI test emitted the success marker at 10:21:09 PST.

## Preservation and release boundary

Verified branch refs before and after development:
- main 9cb83457e830b8d8b5b16d6c0b2ce4cfecc0aabf (unchanged)
- v0.6.3-local-completion 37543461a1a953075ad32c5e2b5c47b4ef4b628e (unchanged)
- rollback-v0.6.3 a2a96cb7c38c84ae6df755fb1b4f3b3c2d5eaee0 (unchanged)
- rollback-v0.6.2 2a17e7770ce5dfe61b9151d31ff2e3b029d30c0c (unchanged)
- rollback-v0.6.4 created at exact tested commit 57cc2f889e9c80c23597cebc82a606e54006cc66.

See LOCAL-SETUP.md for guided commands. This report is documentation-only; tested source unchanged.

## Remaining gates (HOLD)

CI verified Linux PostgreSQL 16 tooling and Chromium, not the actual Mac, its macOS version/architecture, installed software or its hardware. Setup checks for Node 22, PG16 and OpenSSL, but installs nothing; future Mac prerequisite confirmation (including SAN support), user approval, trusted executable paths, disk encryption, sufficient storage and private key handling are needed. Setup creates a dedicated new cluster only, not an installer for global dependencies. The local backup administrator is a superuser only on this dedicated fictional cluster; same-user compromise/admin tampering not addressed. No background service, automatic scheduled backup or cutover; certificate renewal, independent offline backup retention, local hardware recovery rehearsal and independent human security review remain outstanding. Local browser HTTP is not encrypted; verified TLS is used for local DB. No real data, live integrations, shared endpoint or data migration approved. No paid service selected. No actual user hardware RPO/RTO guarantee.

Development acceptance PASS; local device installation and fictional pilot require separate approval. Real-data operational release remains HOLD.
