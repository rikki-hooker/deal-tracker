# V0.7.3 restricted control identities — preparation only

Operator-confirmed PASSKEY_READONLY_PREFLIGHT_PASS: two independent owner
snapshots, TLSv1.3, original fingerprint
3a29a893b46ee08cd488095e12cb3da5e962655513712ce03db2c0cdd944de43,
provisioned catalog fingerprint
1df992acd1a4b9cf8cba54eeb49ef0fddbbc4f6e1554ad6b590b3481bf879639.
Exactly 16 public tables, one fictional record, one matching access row,
closed gate and three restricted runtime logins with limits 6/10/6.
Zero eligible separate operator or approver login identities. No live
write or release activation attempted, passkey namespace absent.

## Do not execute now

Preserve the verified pre-migration catalog while recovering it and migrating
the empty passkey schema. The existing three application logins must not
receive new memberships in privileged control groups or owner roles.
Do not create control identities before the empty schema migration and
independent expanded backup verification, since doing so changes the pinned
catalog delta. Do not reset or remove the existing login credentials.

Proposed minimum after separate approval: two SQL-created, NOLOGIN,
NO elevation, connection limit 1 roles named tracker_staging_operator and
tracker_staging_approver. Each inherits only the respective existing NOLOGIN
group tracker_release_operator or tracker_release_approver; ADMIN FALSE,
INHERIT TRUE, SET FALSE. No direct data ACL, no raw passkey table access,
no owner membership, no neon_superuser membership, no application login
membership, no other group membership. Use a reviewed staged role creation
coordinator with managed cloud_admin admin-only creator entry, separately
generated Neon passwords, and only then enable LOGIN in an independently
observed transaction. Do not use a Console-created role (which may be
elevated). Do not embed password values in SQL, logs, chat or Vercel. No
Vercel environment variable for these two independently controlled roles.

These existing control groups also have legacy release/drain/re-enable
permissions by design; they cannot be represented as passkey-only groups.
Independent approver and operator must be separately authorized and under
distinct custody. Do not give both credentials to the same operator or use
the combined database owner session as either approver; approval must not be
self-approved. If independent custody cannot be arranged, enrollment and
release stay on HOLD. A private single-user runtime does not remove this
separation requirement.

For each separate stage: verify the prior catalog fingerprint, gate closed,
expected roles and exact privileges, absence of target roles, direct TESTING
TLS, connection limits and idle status. Bound timeouts, acquire advisory
transaction lock 490049, verify exact delta before commit. Use independent
read-only catalog snapshot after commit; stop on any ambiguous commit.
Validate each live restricted login independently; show only sanitized role
check status. Confirm no PUBLIC grants, no raw table/column/sequence access,
no cross-group membership and no SET or inherit to the owner. Verify exact
function matrix including existing legacy controls against the approved
role definitions. The ordinary application role probe remains unchanged.
Any new approved roles must be included in a new separately reviewed recovery
snapshot; no changes to original Google Sheet or FUB.

After explicitly authorized fixture scope insertion, trusted enrollment
requires one-use capability issued through the operator identity, proof
of possession using actual browser and exact protected HTTPS origin,
independent approver fingerprint approval, distinct operator activation.
Do not put capability in logs/chat. Gate activation is a separate approval
and must use existing independent release controls; no direct gate update.
No provider credential values, deployment, FUB or live database changes
were performed during preparation.
