# V0.6.5 security review and approval register — preparation only

This is an internal engineering review and independent-review package, not an external security certification. Evidence baseline: V0.6.4 run 50867799168, source 57cc2f889e9c80c23597cebc82a606e54006cc66. Linux CI actual initdb, loopback TLS, Chromium launch/restart, AES-GCM file and independent PostgreSQL restoration passed. Core 25/25 in each job; npm audit and counts-only credential scan 0 findings at test time. Not proof of all vulnerabilities or credential absence. This version adds docs/read-only inventory; no application code or workflow changed.

| Risk | Current mitigation/evidence | Remaining owner or reviewer action |
|---|---|---|
| Unsupported OS/runtime | Strict Node 22/PG16 prerequisites; no sudo/install | Actual Mac OS/patch/arch, trusted binary check; Node 22 EOL transition before Apr 2027; patch PG16 |
| Localhost attack/other OS processes | 127.0.0.1 only, exact Host/Origin, CSRF header, session TTL, HttpOnly/SameSite, no iframe | Local HTTP not encrypted; no other untrusted same-host processes, tunnels, reverse proxy or access from another machine; independent human review |
| Database escalation and drift | TLS IP SAN, separate constrained app roles, forced RLS, disabled gate, narrow no-login manager, audit and archive guards | Validate actual Mac role matrix and configuration after setup; review superuser backup role confined to dedicated fictional cluster; do not reuse owner/backup credentials |
| Cluster/source confusion | New-only directory, manifest system ID, config fingerprints, source vs restore mode, empty restore guard | Inspect local directory/port/binary identities; never run against shared databases; do not edit manifest to bypass failure |
| Private secrets | Unique generated access key/passwords; private paths, no printing by launcher; no live API routes | Verify permissions, FileVault, dedicated user, screen/clipboard privacy, separate key storage and backup. Credentials previously shared elsewhere should be treated as exposed and rotated by authorized owner before any future live integration; do not revoke or modify FUB in this task |
| Data loss or backup misuse | Authenticated private file, no overwrite, no plaintext dump, distinct encrypted restore and auth invalidation | Offline copy on separate owned storage, independent key custody, actual Mac restore rehearsal, retention & disposal approval. Loss of key means loss of backup |
| Interrupted shutdown | Ctrl+C drains application and stops dedicated cluster; running-state check | Do not kill unrelated process/delete PID file; preserve and review partial state after abrupt shutdown. User hardware recovery and availability not proven |
| Certificate expiry | Self-signed IP SAN 365-day certificate per cluster | Track expiration at setup; rehearse replacement/correct trust and backup before expiry; do not disable TLS checking or manually weaken manifest |
| Real or shared data | Explicit fictional markers, fixed fictional account and role IDs, no CRM integration | Labels cannot prove identity is fictional. Local only, fictional only. No live imports, actual contacts or original sheet access. Require independent review and separately approved production architecture |
| Supply chain | Locked install ignore-scripts, previous dependency/credential scan | Patch and re-audit exact commit/dependencies before installation; verify trusted distributions and costs; independent review of scripts, privileges, rollback and recovery |

## Approval gates
- [x] V0.6.4 accepted in isolated CI; rollback ref verified.
- [x] Mac inventory protocol, conditional zero-cost path and controlled fictional pilot test plan prepared.
- [ ] Actual Mac inventory received and reviewed (OS/version/native architecture, tools, storage, encryption, nonroot, current patches).
- [ ] Business owner approves separate zero-cost prerequisite installation if needed (explicitly list tools).
- [ ] Owner approves local fictional cluster creation and launch; unused ports and separate storage confirmed.
- [ ] Actual Mac browser acceptance, role/gate verification and independent recovery pass; no external activity.
- [ ] Independent reviewer reviews security and operating controls; documented owner risk acceptance.
- [ ] Separate real-data and production approvals (not requested; HOLD). No FUB credentials, settings, automations, integrations, records or original Google Sheet modifications allowed.

Incident plan: stop app normally if safe; stop dedicated cluster; disconnect only affected device if suspected compromise; do not alter FUB or customer records; preserve encrypted backup and timestamps; do not expose log contents or keys; report counts/impact to owner and reviewer; rotate local credentials/rebuild from known-good isolated backup with approval, verify disabled gate and fresh sessions, then resume only after signoff. No actual device operation authorized in V0.6.5.
