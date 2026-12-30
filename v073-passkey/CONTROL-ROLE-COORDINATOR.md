# V0.7.3 restricted control-role coordinator

Based on the reviewed passkey preparation head `07706e127b82dc945276885065f8a98957daafb0` and the operator-reported `PASSKEY_MIGRATION_RECOVERY_PASS`. Preserve the existing OAuth rollback, complete prior migrations/archives, original 16 public and 7 empty passkey tables, existing fixture, application privileges, null activation records, closed/draining gate and disabled automatic deployment. No production, deployment, FUB or original Sheet changes.

## Implemented scope

- `control-role-core.cjs`: exact role and membership delta, four SQL statements to create two SQL-created NOLOGIN roles (initially no password) and assign only the approved group, two later LOGIN statements, connection limit one each. Explicit lock 490049, locks exact baseline tables, durable attempt journal, before/inside/after independent catalog verification, no retry or automatic compensation, exact rollback/ambiguous-commit observation, no business or release-control calls. Managed provider creator entries must match the prior reviewed form. Unsupported provider syntax or existing privilege drift is HOLD, not permission to broaden privileges.
- `control-role-recovery.cjs`, `control-role-mac-common.cjs`, `mac-control-role-provision.cjs`: Mac-only pinned checkout and TESTING TLS identity; original authenticated migration receipt and archive; new unique AES-GCM archive with separate key before each commit; complete updated role metadata with no password verifiers; full independent socket-only PG18 reconstruction with the existing migration body, never re-executed against Neon. Original archive is preserved; only the new control-role recovery needs a fresh isolated restoration. Private stage journal prevents accidental retrial of a failed or ambiguous write. Subsequent phases require the prior complete verified stage receipt and matching authenticated recovery archive.
- `control-role-custodian.cjs`: independently observed direct TLS login, role attributes, effective functions/privileges (including existing legacy controls), real rejection of a second simultaneous connection while the first is in a read-only transaction. No control function calls; no business access. Never accepts the owner URL or another role. Verifies a stage-bound challenge and saves only sanitized results. Owner finalization verifies both distinct receipts, exact catalog hash, gate, and previously authenticated restore. Separate human custody requires independent review; programmatic receipts cannot prove that two humans actually held the credentials.
- `control-role-core.test.cjs`, `control-role-recovery.test.cjs`: pure/mocked tests for exact delta, receipt pinning, rollback, ambiguity, recovery metadata, and stale or cross-role receipt rejection. `control-role-pg18-fixture.cjs` generates isolated PG18 fixture SQL from the *same* checks, including role creation/membership under a non-superuser CREATEROLE owner, creator/admin-only edges, actual restricted-session queries and false-negative raw privilege regression. Existing CI includes these checks. Synthetic tests cannot certify the actual Neon endpoint or independent people.

## Execution boundary — do not invoke until the exact commit passes reviewed CI

Use the previously validated clean Mac checkout, Node 22 and PG18. No installs. Operator retains the complete original sanitized migration JSON (including exact 64-character expected and actual expanded fingerprint) in a private 0600 receipt file outside the checkout, and selects its matching existing `passkey-empty-v073-*.tracker` archive basename. Keep all archives and their separate keys private. Do not upload receipts with credentials, keys, or raw catalog data. All commands require the exact reviewed commit SHA. The original migration must not be run again.

**Control identities are not FUB users.** The technical administrator can be the operator and the business owner the independent approver; ordinary FUB access/edit authorization is separate. The owner need not administer the database or write code. Both must nevertheless have individually controlled credentials and independent approval under the existing security contract. If distinct custody (including secure compatible password reset service) is unavailable, HOLD rather than assigning both credentials to the administrator. No production activation or hosted deployment during this phase.

### 1. Optional read-only preflight

The guarded write stage already performs its own exact two-connection recheck; use the standalone command only if independently needed. It authenticates the prior receipt/archive, obtains direct TESTING owner URI through the existing clipboard-only routine (clears clipboard), confirms two independent read-only observations, exact expanded fingerprint, privilege and capacity checks, no unrelated clients, and gate closed. No restore repetition, no writes.

```
node v073-passkey/mac-control-role-preflight.cjs <reviewed-commit> <absolute-private-receipt-json> <archive-basename>
```

### 2. SQL-created NOLOGIN roles, then independent password custody

Only after owner confirms the two distinct authorized custodians and the selected TESTING target. Close the SQL Editor, leave no other client sessions, and run the explicit testing command. The clipboard prompt accepts only the direct TESTING owner URL, never a control credential. A result of `CONTROL_NOLOGIN_STAGE_PASS` confirms the no-login roles, independent exact catalog, new authenticated archive and isolated restore. A HOLD must be reviewed; do not rerun the command or modify grants.

```
node v073-passkey/mac-control-role-provision.cjs roles <reviewed-commit> <absolute-private-receipt-json> <archive-basename> --authorize-testing-roles-with-independent-custody
```

Using the existing provider-approved private password-reset mechanism, set the **two SQL-created roles'** distinct strong passwords under separately authorized custody. Merely two files controlled by one human do not establish independent custody. No Console role creation, owner sharing, password values in SQL/terminal arguments/chat/Vercel, password verifier reads, or existing credential changes. If the provider cannot reset these roles without enabling LOGIN, giving an elevated role, or exposing both secrets to one person, stop. The exact NOLOGIN catalog must stay unchanged across this step.

### 3. Independently reviewed LOGIN enablement and recoverability

Only after separate password resets and custody are confirmed. Same Mac, commit, receipt and archive. `CONTROL_LOGIN_STAGE_PASS` means *catalog and encrypted recovery only*, not final credential acceptance. The owner-only local stage directory `~/.deal-tracker-neon-runtime/staged-control-v073/<expanded-catalog-fingerprint>/` contains the stage receipts and a small `custodian-manifest.json` containing a stage hash, function allowlist and distinct role challenges, no credentials, backup, or record rows. Each custodian gets the manifest through a secure approved channel; do not share the private recovery archives or owner URL. Keep the manifest file at 0600 at destination. If any unexpected independent verification or recovery mismatch occurs, HOLD; gate remains closed.

```
node v073-passkey/mac-control-role-provision.cjs login <reviewed-commit> <absolute-private-receipt-json> <archive-basename> --authorize-testing-login-after-separate-password-resets
```

### 4. Separate custodian verification

Each custodian runs the reviewed checker using only their own credential on their authorized Mac and clean pinned checkout. Choose their one role, not both. Use distinct output files in private 0700 directories. The program clears clipboard, verifies TLS/identity and exact privileges in a read-only transaction, confirms actual connection-limit rejection with SQLSTATE 53300, then produces `CONTROL_CUSTODIAN_LOGIN_PASS` plus a sanitized JSON file. Do not use shared credential custody or owner as either role. If the direct provider uses a different connection-limit error, HOLD for independent review; no retry loops or weaker check. A receipt must come independently from its corresponding human, and the reviewer should establish that provenance privately.

```
node v073-passkey/control-role-custodian.cjs <tracker_staging_operator OR tracker_staging_approver> <reviewed-commit> <absolute-private-manifest-json> <new-absolute-private-receipt-json>
```

### 5. Final acceptance (read-only, no activation)

After genuinely independent receipt review and custody confirmation, owner copies the two 0600 sanitized receipt files into a private directory. Manifest is valid seven days, login receipts 24 hours. No automatic refresh or bypass. Run the final owner recheck, which verifies both stage-bound role receipts, independent catalog hash and closed gate. Final result `CONTROL_ROLE_PROVISION_RECOVERY_PASS`. Report only the sanitized result; do not print credentials, paths, data or catalog. All earlier gates and OAuth rollback remain intact. No passkey enrollment or release activation is authorized by this receipt.

```
node v073-passkey/mac-control-role-provision.cjs finalize <reviewed-commit> <absolute-private-receipt-json> <archive-basename> --independent-custodians-reviewed <operator-receipt> <approver-receipt>
```

No general-purpose write SQL, production connection, Vercel secret changes, deployments, original Sheet writes or FUB modifications are present in the coordinator.
