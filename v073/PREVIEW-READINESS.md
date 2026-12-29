# V0.7.3 controlled hosted preview preparation

Parent: 2f7cd8a9bf95aa2e13cfbfee6c58ffdef4ea874a, V0.7.2.
Prior Node22 acceptance: https://github.com/rikki-hooker/Deal-Tracker/actions/runs/52463160402.
No deploy command or live DB/FUB/Sheets operation was performed. Automatic Git
deployments remain off. The tracked activation packet is null; the public
handler returns 503 before reading env or accessing providers. Do not populate
the packet yet. A separate explicitly approved preview activation is required.

## Reconcile existing configuration, not recreate it

The earlier V0.3.1 Vercel handler required nine variables. Historical evidence
says nine were saved; actual current names, values, scopes and rotation have
not been verified. Vercel Pro, linked repo, repo root, and protection were
observed in user screenshots; Node22 code is already supported by CI.
Names below are canonical, not instructions to create duplicate values.

| Names | Purpose |
| --- | --- |
| FUB_EMBEDDED_APP_SECRET, FUB_SYSTEM, FUB_SYSTEM_KEY, FUB_ACCOUNT_ID, FUB_PILOT_USER_ID, FUB_PILOT_PERSON_ID, FUB_PILOT_DEAL_ID | Reuse compatible, rotated existing embedded/system and pilot configuration (7 of legacy 9). No widened pilot scope. |
| FUB_API_KEY, FUB_LIVE_READS | Legacy only; not read by V0.7.3. Leave existing production values untouched. |
| FUB_OAUTH_CLIENT_ID, FUB_OAUTH_CLIENT_SECRET | Existing OAuth client if available; not interchangeable with FUB API or embedded key. Verify exact redirect URI; only register if missing and separately approved. |
| TRACKER_ORIGIN, TRACKER_FRAME_ORIGIN | Exact preview HTTPS origin and FUB iframe origin; don't reuse an unrelated prod origin. |
| TRACKER_DB_GATE_URL, TRACKER_AUTH_DATABASE_URL, TRACKER_RUNTIME_DATABASE_URL | Separate direct Neon runtime role URLs; use existing compatible credentials by private provision. Earlier Render names TRACKER_DB_AUTH_URL and TRACKER_DB_RUNTIME_URL not interchangeable unless explicitly mapped. No owner URL. |
| TRACKER_TOKEN_KEY, TRACKER_RATE_KEY, TRACKER_LAUNCH_KEY | Three distinct random 32-byte keys, hex, secret, preview-scoped. Don't reuse one another or OAuth secrets. |

Required count: 17 application variables (7 legacy reusable, 10 additional if
not already present), not counting Vercel-provided environment detection.
No secret values from the conversation, existing env or history are copied.
Current env names/scopes can be reviewed with values hidden. Production and
other preview deployments must remain unaffected. Do not use legacy API-key
fallback or a broad DATABASE_URL. Existing OAuth and registered system are
separate: see https://docs.followupboss.com/docs/getting-started-with-oauth.
Redirect: exact agreed preview origin plus /oauth/callback. Provider
protection must permit authorized users to navigate and complete callback;
no secret bypass in FUB URLs and no blanket protection disablement.

## Neon (existing target only, no schema reinitialization)

V0.7.1 LIVE-READINESS.md documents the operator-supplied schema-only success,
12 migrations, no fixture data, gate disabled/draining. Latest live roles,
compute capacity and backup/recovery evidence not independently observed.
Three runtime logins, with privileges inherited from existing NOLOGIN groups:

| Role | Proposed cap | Grants |
| --- | ---: | --- |
| tracker_staging_gate | 6 | USAGE public, SELECT tracker_release_gate only |
| tracker_staging_auth | 10 | tracker_auth group only |
| tracker_staging_runtime | 6 | tracker_runtime group only |

Caps provide a proposed aggregate runtime budget of 22, plus 8 reserved for
maintenance, recovery and operator logins: minimum 30 available direct slots
after PostgreSQL reserves. Each warm instance retains pool maxima 3/5/3 and
maxUses=1. Global admitted business requests remain at most two. PG role
connection limits are approximate and do not bound attempts, so confirm actual
compute headroom and test protected preview under controlled load before opening
the gate. No provider upgrade proposed. Do not use transaction pooler: session
advisory locks and TLS identity require session-affine direct connections.

Neon console/API-created roles may inherit neon_superuser; provision SQL
least-privilege logins only after approval. Check NO SUPERUSER, NO BYPASSRLS,
NO CREATEDB, NO CREATEROLE, NO REPLICATION, no unauthorized memberships,
no ownership, no schema CREATE. Grant only authorized group membership with
ADMIN FALSE and INHERIT TRUE; do not give runtime release-control privileges.
Use separate existing operator and approver logins if available; otherwise
prepare two restricted credentials separately, never in Vercel. The gate
cannot be enabled by one owner credential or runtime role. A separate
role grant/provision approval is needed, including exact role caps and
independent login probe, and the current schema fingerprint check.
Existing V0.7.1 recovery procedure must have current successful evidence
before first live writes; don't repeat a proven successful restore.

Optional read-only inventory: runtime-inventory.sql, exact existing initialized
database, only coarse metadata/counts, do not paste connection strings or
passwords. This is not a provisioning script. The hosted adapter checks direct
host, PG18, TLS, role identity and caps at checkout, actual available
connection slots, privilege matrices and gate integrity at startup.

## Shortest sequence to a functional controlled preview

1. Reconcile sanitized env name/scope and Neon role/capacity inventory.
   Verify recovery evidence and credential rotation (do not reuse exposed keys).
2. Separate approval for any missing runtime/control roles, preview-scoped
   values, OAuth registration or redirect update, and **one fictional** Deal
   Tracker record/access fixture linked to the existing approved fictional FUB
   deal. No live FUB write needed to the existing fixture. Preserve existing
   system/embedded app until separately approved.
3. Approve a protected Vercel manual preview of the held entry to confirm
   routing, recognized ingress headers, anti-spoofing and approved preview
   origin. No gate activation, no production deployment.
4. Review an explicit immutable activation record, exact scope, preview origin,
   branch, pilot IDs, evidence hashes and <=24h approval window. Code reads
   no env until this record exists. Approval hashes must reference reviewed
   evidence; they do not establish the evidence on their own. The candidate
   is preview-only, denies alternate paths/hosts, and rejects production mode.
5. Verify dark privilege and schema checks, limited fixture/session acceptance,
   then explicitly authorize distinct release approver/operator gate workflow
   using the existing functions. Confirm actual FUB OAuth consent, signed
   embed launch and read-only deal lookup; only fictional tracker edits;
   finish by draining/closing if not approved for continued use.

No activation packet was filled in. Live env, Neon role inventory, provider
routing and OAuth are not validated by mocked tests. Do not treat this
preparation as a working deployed application or permission to activate.
