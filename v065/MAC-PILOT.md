# V0.6.5 — Mac compatibility and controlled fictional pilot preparation

Status 2026-12-21: preparation only. No device installation, service creation, package download, application launch, live CRM/sheet access, provisioning or purchases authorized. V0.6.4 is the tested executable baseline. This package adds a read-only inventory and approval documents, not changes to the application, schema or CI.

## 1. Read-only discovery (authorized; no installation)

In Apple menu > About This Mac, note macOS version and Chip/Processor (not serial number, Apple ID, host name or device name). The browser's reported OS string is not reliable evidence of installed macOS or physical architecture. On your Mac, open Terminal and use the reviewed script `/bin/bash v065/mac-check.sh` from an existing reviewed source checkout (do not clone or install yet if a checkout is not already present). Alternatively copy the contents from GitHub into an open Terminal session; review it first; do not pipe arbitrary remote content into a shell. It only queries coarse platform/version/volume/encryption indicators; stdout is suitable for review after redacting any accidental identifying output. Never share keys, password files, environment variables, full system reports or screenshots containing customer data. No admin privileges. If the check says NOT_MAC, it ran in the wrong environment. A missing binary on PATH does not prove it is absent: the user may have a different trusted local binary path. Do not start a package manager to look for it.

| Check | Expected result before installation | Current evidence |
|---|---|---|
| macOS and hardware | Actual maintained OS with current security patches; native x64 or arm64 | Unknown |
| Node | Latest patched 22.x for baseline, supported OS | Unknown; CI uses 22 |
| PostgreSQL | All eight client/server tools version 16.x, patched, same approved distribution | Unknown; CI uses PG16 |
| OpenSSL | Supported, patched trusted binary; req -addext support (IP SAN) | Unknown; CI passed |
| npm, Git | Existing trusted tools; lockfile installation after approval | Unknown |
| FileVault | On, recovery key custody verified; no sharing key | Unknown |
| Storage/RAM | Suggested >=10 GiB free; >=8 GiB RAM planning targets, not benchmarks; review existing use | Unknown |
| Local account | Non-root, trusted device, no public tunnel | Unknown |
| User-device pilot | Separate affirmative authorization; owner approval | HOLD |

Node 22 vendor platform table lists x64 and arm64 macOS >=11; this is not a promise that obsolete OS releases remain patched. The PostgreSQL macOS page lists EDB 16 installer tested on Intel 11.x and arm64 12.x and generally newer macOS. Node 22 is maintenance LTS through April 2027 per published lifecycle; PostgreSQL 16 is supported until 2028-11-09. Keep latest patched releases; plan upgrade to a newer Node LTS and reaccept before Node 22 EOL. As of review, PostgreSQL lists 16.16. Homebrew tiers depend on arch/OS, and current formula pages list Apple Silicon bottles; don't assume Intel/older OS support or silently build from source. If macOS appears to be 10.15, stop; do not bypass checks, use EOL dependencies or buy equipment. Verify actual OS and whether a free supported upgrade is feasible separately. On Apple Silicon use native arm64 binaries throughout, not mixed Rosetta tooling.

Official sources (reviewed 2026-12-21):
- https://github.com/nodejs/node/blob/v22.x/BUILDING.md#platform-list
- https://nodejs.org/en/about/previous-releases
- https://nodejs.org/en/blog/release/v22.11.0
- https://www.postgresql.org/download/macosx/ and https://www.postgresql.org/support/versioning/
- https://www.postgresql.org/about/licence/ (permissive, fee-free use)
- https://docs.brew.sh/Support-Tiers and https://formulae.brew.sh/formula/postgresql%4016 and https://formulae.brew.sh/formula/node%4022 and https://formulae.brew.sh/formula/openssl%403
- https://docs.openssl.org/master/man1/openssl-req/
- https://support.apple.com/guide/security/volume-encryption-with-filevault-sec4c6dc1b6e/web

## 2. Zero-cost conditional installation options (plan only; HOLD)
- Reuse installed compatible tools first. If all present, no added package or hosting fee. No Docker Desktop, cloud account, domain, tunnel or recurring subscription.
- If compatible existing Homebrew is already installed and native supported packages confirmed, after approval only choose missing free formulae node@22, postgresql@16, openssl@3. Keg-only binaries need reviewed temporary PATH additions (use actual local prefix; no shell profile edits). Example paths /opt/homebrew or /usr/local vary. Do not run brew services, launch a default cluster or overwrite any installed tools. No brew invocation now.
- Alternative after approval: official Node 22 matching architecture and PostgreSQL download/source from official project macOS page; choose reviewed standalone server/client binaries or a package with no unintended default server. Do not run EDB or Postgres.app installer/server automatically. Check vendor terms, supported OS/arch, integrity/signatures and requirements. No need to install GUI administration tools. If only incompatible or paid options exist, hold. No permission to buy replacement storage, upgrade hardware, or upgrade system OS.
- Existing hardware, electricity, disk and approved network are assumed; no claim that all external costs are zero. No paid hosting/subscription selected. Free backup storage only if existing owned separate media is available; otherwise hold recovery gate.
- Confirm exact V0.6.4 tested commit 57cc2f889e9c80c23597cebc82a606e54006cc66 (rollback-v0.6.4), review diff/source and lockfile before any setup. Any changed runtime major, dependency set or application source requires isolated reacceptance.

## 3. Controlled pilot (instructions for later approval only)

Preflight: inventory reviewed, OS patched, FileVault confirmed, browser current, non-root private OS account, sufficient free disk, approved separate backup/key locations, no exposed listeners or remote tunnels, trusted PATH, owner and reviewer sign-off. Choose unused ports 55432/55433 and 55434/55435 (do not stop other processes). Ensure source/restore dirs do not exist. Approve prerequisite and dependency installation separately from actual pilot initialization. Do not sign in to FUB; don't load the original sheet.

After explicit setup approval only, follow V0.6.4 [LOCAL-SETUP.md](../v064/LOCAL-SETUP.md):
1. Obtain exact validated source through approved path, perform locked `npm ci --ignore-scripts`, then `node v064/local.js doctor`. Stop on failure. No global packages.
2. Initialize only the new dedicated fictional cluster at selected private directory and port as documented. Generated key and DB passwords remain in protected local directory. Do not paste them in chat.
3. Launch on literal loopback; sign in with local key, browser session in trusted profile. Confirm no external requests, no FUB identity, two initial fictional records, Active/Closed tabs and 64 fields, dates, price, applicable tasks and progress. Add TEST 700 Example Street / TEST Sample Buyer with synthetic values, edit, archive, verify read-only archive, restore. No real addresses/people. Record pass/fail only.
4. Verify restart retains data and new session requires access key. Sign out, Ctrl+C and verify cluster shuts down. Confirm no other services changed.
5. With source stopped, generate backup key to separate existing private storage, create dated authenticated backup, verify; create separate empty restore cluster and restore with different ports and fresh roles using guide. Verify durable fields/lifecycle audit, 17 tables and disabled/draining gate; stale auth and approvals cleared, wrong key and tamper reject (use isolated copied fictional archive, never damage the only backup). Restore remains disconnected; no app launch/cutover. Record times and issues; target not a live source.
6. Stop all pilot processes, retain fictional backup per owner policy; do not delete directories without approval. Mark actual Mac results separately. If any test fails, pause, preserve evidence without secrets and remediate in separate branch; reaccept before resuming. Do not declare working installation based on CI alone.

Acceptance evidence: version/platform summary, exact source commit, date/time, checklist results, count-only record assertions, backup/restore duration, no private paths or secrets. Proposed target RPO 24h and RTO 4h not verified; no real-data migration. Owner may approve fictional local testing only; separate security/operational approvals are needed for customer data, FUB, integrations or team access.
