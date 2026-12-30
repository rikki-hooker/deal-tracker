# V0.7.3 single-administrator release-control coordinator

Revises the reviewed dual-custodian preparation commit `4e972fe401b26c5eb3dad0228b7aac4c714ad48c` by explicit owner-authorized change to single-administrator governance. No prior live control-role provisioning was reported. Based on the original reviewed passkey preparation head `07706e127b82dc945276885065f8a98957daafb0` and the operator-reported `PASSKEY_MIGRATION_RECOVERY_PASS`. Preserve the existing OAuth rollback, complete prior migrations/archives, original 16 public and 7 empty passkey tables, existing fixture, application privileges, null activation records, closed/draining gate and disabled automatic deployment. No production, deployment, FUB or original Sheet changes.

## Implemented scope

- `control-role-core.cjs`: exact role and membership delta, four SQL statements to create two SQL-created NOLOGIN roles (initially no password) and assign only the approved group, two later LOGIN statements, connection limit one each. Explicit lock 490049, locks exact baseline tables, durable attempt journal, before/inside/after independent catalog verification, no retry or automatic compensation, exact rollback/ambiguous-commit observation, no business or release-control calls. Managed provider creator entries must match the prior reviewed form. Unsupported provider syntax or existing privilege drift is HOLD, not permission to broaden privileges.
- `control-role-recovery.cjs`, `control-role-mac-common.cjs`, `mac-control-role-provision.cjs`: Mac-only pinned checkout and TESTING TLS identity; original authenticated migration receipt and archive; new unique AES-GCM archive with separate key before each commit; complete updated role metadata with no password verifiers; full independent socket-only PG18 reconstruction with the existing migration body, never re-executed against Neon. Original archive is preserved; only the new control-role recovery needs a fresh isolated restoration. Private stage journal prevents accidental retrial of a failed or ambiguous write. Subsequent phases require the prior complete verified stage receipt and matching authenticated recovery archive.
- `control-role-admin.cjs` and `control-role-custodian.cjs`: the **same authorized administrator** controls the two separate restricted logins. Final verification uses both credentials sequentially on the same Mac, checks distinct passwords without storing or displaying them, verifies each pinned direct TLS connection and exact least privileges, and verifies real rejection of a second simultaneous connection. No owner URL is accepted for either restricted login. Stage-bound evidence is stored privately, never claimed as two-person approval. No business or release activation calls.
- `control-role-core.test.cjs`, `control-role-recovery.test.cjs`, `control-role-admin.test.cjs`: pure/mocked tests for exact delta, receipt pinning, rollback, ambiguity, recovery metadata, and stale or cross-role receipt rejection, policy binding, same-admin verification, distinct-password enforcement. The exact inherited legacy permissions (SELECT/DELETE on `tracker_disabled_grants` and INSERT on `tracker_reenable_audit`) are required, while all passkey raw access and any other table/column/sequence grant are rejected. These three grants already exist and support the preserved OAuth rollback; this coordinator does not add or broaden them. `control-role-pg18-fixture.cjs` generates isolated PG18 fixture SQL from the *same* checks, including role creation/membership under a non-superuser CREATEROLE owner, creator/admin-only edges, actual restricted-session queries and false-negative raw privilege regression. Existing CI includes these checks. Synthetic tests cannot certify the actual Neon endpoint or live credential possession.

## Execution boundary — do not invoke until the exact commit passes reviewed CI

Use the previously validated clean Mac checkout, Node 22 and PG18. No installs. Operator retains the complete original sanitized migration JSON (including exact 64-character expected and actual expanded fingerprint) in a private 0600 receipt file outside the checkout, and selects its matching existing `passkey-empty-v073-*.tracker` archive basename. Keep all archives and their separate keys private. Do not upload receipts with credentials, keys, or raw catalog data. All commands require the exact reviewed commit SHA. The original migration must not be run again.

**Control identities are not FUB users.** Rikki retains sole technical and release approval authority. The two existing NOLOGIN groups and their two separately authenticated login identities remain mutually exclusive, preserving tested session-user checks and deliberate, audited approval followed by execution; they do not require two humans. Rikki controls both distinct passwords privately on the same Mac; no second-person sign-off, no credential handoff, and no Elysse technical involvement. Ordinary FUB user access/edit authorization remains separate. This deliberately removes human dual control, not the SQL role boundary or security checks. No production activation or hosted deployment during this phase.

### 1. Optional read-only preflight

The guarded write stage already performs its own exact two-connection recheck; use the standalone command only if independently needed. It authenticates the prior receipt/archive, obtains direct TESTING owner URI through the existing clipboard-only routine (clears clipboard), confirms two independent read-only observations, exact expanded fingerprint, privilege and capacity checks, no unrelated clients, and gate closed. No restore repetition, no writes.

```
node v073-passkey/mac-control-role-preflight.cjs <reviewed-commit> <absolute-private-receipt-json> <archive-basename>
```

### 2. SQL-created NOLOGIN roles, then separate private credentials

Only after the sole administrator confirms the selected TESTING target. Close the SQL Editor, leave no other client sessions, and run the explicit testing command. The clipboard prompt accepts only the direct TESTING owner URL, never a control credential. A result of `CONTROL_NOLOGIN_STAGE_PASS` confirms the no-login roles, independent exact catalog, new authenticated archive and isolated restore. A HOLD must be reviewed; do not rerun the command or modify grants.

```
node v073-passkey/mac-control-role-provision.cjs roles <reviewed-commit> <absolute-private-receipt-json> <archive-basename> --authorize-testing-roles-single-admin
```

Using the existing provider-approved private password-reset mechanism, set the **two SQL-created roles'** separate strong passwords. Keep both in your private password manager as distinct entries, not in chat, logs, terminal arguments, code, Vercel, or receipts. No Console role creation, owner credential substitution, password verifier reads, or existing credential changes. If the provider cannot reset these roles without enabling LOGIN or granting elevation, HOLD. The exact NOLOGIN catalog must stay unchanged across this step.

### 3. Explicit LOGIN enablement and recoverability

Only after separate password resets are confirmed. Same Mac, commit, receipt and archive. `CONTROL_LOGIN_STAGE_PASS` means *catalog and encrypted recovery only*, not final credential acceptance. The owner-only local stage directory `~/.deal-tracker-neon-runtime/staged-control-v073/<expanded-catalog-fingerprint>/` contains stage receipts and `role-verification-manifest.json` with the single-administrator policy, stage hash, exact permission allowlist and distinct role challenges. No credentials or record rows. It stays on your Mac; no transfer to another person. If any unexpected independent verification or recovery mismatch occurs, HOLD; gate remains closed.

```
node v073-passkey/mac-control-role-provision.cjs login <reviewed-commit> <absolute-private-receipt-json> <archive-basename> --authorize-testing-login-after-distinct-password-resets
```

### 4. One final read-only verification command

On the same Mac, run the final command. The program prompts for the operator URL, then the approver URL, then the owner URL, **one at a time**, using the clipboard-only routine. It clears the clipboard between prompts. It rejects identical passwords and incorrect roles, validates each restricted direct TLS identity and exact function/table/column/sequence allowlist, verifies the connection cap (SQLSTATE 53300), then independently verifies the complete catalog against the authenticated updated recovery and closed gate. Both restricted receipts are saved privately in the final receipt; no manual transfer or second person. Manifest validity is seven days. No auto-retry of a failed or ambiguous write. Only `CONTROL_ROLE_PROVISION_RECOVERY_PASS` is final acceptance, with `approval_model=single-administrator-v1`, `second_person_approval_required=false` and `distinct_passwords_verified=true`. No false assertion of independent human approval. This receipt does not authorize release activation, passkey enrollment, or deployment.

```
node v073-passkey/mac-control-role-provision.cjs finalize <reviewed-commit> <absolute-private-receipt-json> <archive-basename> --verify-both-testing-logins-single-admin
```

No general-purpose write SQL, production connection, Vercel secret changes, deployments, original Sheet writes or FUB modifications are present in the coordinator.
