# V0.7.1 Neon compatibility development — HOLD

Base/rollback: V0.7.0 050010f3d29668eee3ab1c76780e0e8cde8ed896. Only the approved isolated fictional database `deal-tracker-v070-testing`, endpoint ID `ep-polished-forest-bmt7a13f`, database `neondb` and owner login are allowed for this preflight. Owner is only for manual compatibility/migration work; never use it for runtime or publish it as application credentials. No FUB or Google Sheet changes, live OAuth, hosted deployment, additional provisioning, or paid upgrades. No secret values in output, Git, CI, shell history, or chat.

Evidence supplied by operator: Neon Free, AWS US East 1, PostgreSQL 18.7, max_connections 112, sole owner neondb_owner, six-hour restore window, 0 connected Vercel projects. The label "Production" on Neon main is not approval for real data. Keep the resource disconnected. Verify no existing user objects and no additional managed schemas before migration.

## Local Mac read-only acceptance
Clone the isolated development branch in a new directory; use the same Node 22 provided by Homebrew and npm ci --ignore-scripts. Run node --test v071/preflight.test.js first. In Neon Connect copy the DIRECT (pooling OFF) connection URL for main / neondb / neondb_owner. Do not use psql snippet or post the URL. In a normal Mac zsh prompt from the checkout, run:

```zsh
read -rs 'READY?Copy the new direct Neon URL, return here and press Return only: ' &&
printf '\n' &&
/usr/bin/pbpaste | env -i PATH="$PATH" node v071/preflight.js
```

Only the sanitized JSON and final status may be shared. The script accepts the single approved endpoint, uses explicit TLS certificate and hostname verification with Node's trusted roots, requests channel binding, uses two independent direct sessions, sets sessions to read-only, verifies server version, current role, the actual authenticated client TLS sockets and public inventory, checks cross-session advisory lock exclusion and release, then closes both connections. Neon proxy terminates external TLS: backend pg_stat_ssl may report false/null without indicating unencrypted public traffic. Both client sockets must be encrypted, CA-authorized, TLS 1.2/1.3 and pass explicit hostname validation; backend flags are reported separately, not accepted as proof of client TLS. Owner can bypass RLS, so never use it for runtime. Session locks are transient. It never creates a database or role, writes any application table, changes provider settings, or makes FUB calls. No production access or secrets in CI. If output shows HOLD, do not delete any objects. If provider startup/SSL/lock restrictions prevent the test, stop and investigate; do not downgrade TLS or enable pooling.

## Subsequent gates, not yet implemented or passed
- Review PostgreSQL 18 and Neon role ownership constraints against versioned migrations (v04/schema.sql, v042/policies.sql, v043/security.sql, v045/distributed.sql, v045/oauth-state.sql, v046/migration.sql, v047/atomic.sql, v048/reenable.sql, v049/gate.sql, v049/operator.sql, v049/browser.sql, v050/gate.sql). Unlike the temporary local cluster, the Neon owner is not a true superuser. Review role membership, SET ROLE, auditor function ownership transfer, safe schema grants, then explicitly verify no privilege creep. Keep release disabled/draining. No standalone lifecycle migration unless reviewed for this pilot.
- Adapt the strict dark-stage privilege probe to the fixed Neon database identity without loosening restrictions. Establish three independent restricted logins, verify TLS and role/table/column/function/RLS matrix (including PG18 privilege changes), and use only fictional fixtures. Do not use owner for the runtime.
- Exercise persistence, denied access, concurrent revisions, audit trigger and verified backup/restore with an isolated local recovery target (no second hosted resource without approval).
- Validate distributed connection admission; observed 112 total is not 112 usable application sessions. The prior gate/auth/runtime pool maxima total 11 per instance. Do not expose publicly until global admission and reserve are validated.
- Hosted application mounting, authorized test deployment, credential rotation and real FUB/OAuth integration remain separate gates. Preserve Vercel deployment hold. No completion or production claim until actual acceptance evidence.

Official provider references: https://neon.com/docs/connect/connect-securely ; https://neon.com/docs/connect/connection-pooling ; https://neon.com/docs/reference/compatibility .


## Approved rollback-only migration rehearsal

Operator confirmed Better Auth disabled, Data API off; leave existing `neon_auth` schema and provider configuration untouched. Run only against the fixed direct hostname and existing fictional testing database. This is not permanent initialization or approval to deploy. The rehearsal hashes all twelve reviewed SQL files, strips only the two pinned outer transaction wrappers and temporarily grants auditor ownership prerequisites, revoking schema CREATE after trigger installation. It does not alter the original SQL files. All DDL/DML uses a single transaction with an advisory transaction lock and timeouts, never commits, and makes no external service calls other than connecting to the approved database. Five temporary NOLOGIN roles, sixteen tables, release gate disabled/draining, forced RLS, restricted table/column permissions, security-definer trigger ownership, and synthetic cross-account denial/audit behavior are checked. Synthetic keys exercise the 64-field audit invariant, not the application field dictionary. Actual restricted LOGIN credentials, application integration and recovery are separate future gates.

The script accepts an empty public object inventory and no tracker roles, with either no non-system schema or exactly the previously identified `neon_auth` owned by `neon_auth`. It attempts rollback on failure, closes the connection, then makes a fresh verified TLS read-only connection to compare public objects, roles, schema names/owners, public ACL and managed auth relation catalog fingerprint with the initial inventory. A failed test must remain HOLD even if cleanup succeeds. Cleanup verification is catalog-level, not a provider-wide backup/restore or audit of auth user data. Never delete objects to force a pass.

From the Mac V0.7.1 checkout, with Node 22 and locked dependencies already installed:
```zsh
node --test v071/preflight.test.js v071/rehearsal.test.js &&
read -rs 'READY?Copy direct Neon URL privately, then return here and press Return: ' &&
printf '\n' &&
pbpaste | env -i PATH="$PATH" node v071/rehearsal.js
```

When prompted, copy the DIRECT connection string from Neon (pooling OFF), return to Terminal and press Return without pasting. Clear clipboard afterwards by copying harmless text. Share only sanitized JSON. If a credential was exposed previously, rotate it before use. A PASS with explicit rollback and independent cleanup verified is required for review; permanent initialization is not authorized by PASS. Current offline tests exercise the pinned source, inventory rejection and failure/rollback/cleanup logic with mock sessions, not actual PostgreSQL behavior.

### Inventory parser correction

Operator supplied five empty catalog categories following Better Auth disablement and password rotation. Locked pg-types 2.2.0 does not register name[] (OID 1003); catalog names are now explicitly cast to text before array construction. No inventory allowlist or rollback safeguard was relaxed. Baseline query versus validation failures are distinguished and only a five-character SQLSTATE may be reported. The actual driver parser behavior is checked in offline CI. Do not re-use the previously exposed credential.

### Mac clipboard launcher

Run `node v071/mac-rehearsal.js` from the pinned checkout. After the launcher starts, copy the new direct connection string from the Neon Connect modal (pooling OFF), then wait 30 seconds without pasting. The launcher reads the clipboard locally, supplies only stdin to the reviewed rehearsal in a cleared environment, and reports fixed diagnostic categories for source, version, host, role, password and URI option failures. No raw URI is printed. Afterward clear clipboard with harmless text. All endpoint, source and transaction guards remain unchanged.
