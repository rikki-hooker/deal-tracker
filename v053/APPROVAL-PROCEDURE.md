# V0.5.3 controlled staging approval procedure — HOLD

Only isolated development and fictional data are authorized. This packet is preparation for a future owner decision, not permission to purchase, provision, deploy, register live OAuth credentials, change FUB, or modify the original Google Sheet. It cannot change a database, repository, provider, or application gate.

## Independent review and evidence

The owner and independent reviewer must verify the actual evidence before signing. A digest proves the reviewed bytes match the packet, not that the content is true. Store evidence securely outside the public repository; sanitized summaries only. No live or fictional private keys should be checked into Git. Use a separately approved signing method and externally authenticated trust policy. Four different identities and four different Ed25519 public keys are required: owner, independent security reviewer, DBA, and operator. A single person using different keys is not independent. Revoke compromised signing keys and invalidate outstanding packets; replace policy out of band. This version has no external identity proof or revocation registry.

Seven evidence digests are mandatory:
1. repository-controls — owner-verified repository access, protected release/rollback/main branches, no force/deletion, independent PR review and required context-specific CI checks, restricted bypass, expected Actions source, least privilege, secret scanning review.
2. credential-remediation — issuer/owner acknowledgement, inventory by nonsecret type/fingerprint, revoke/replace exposed or suspected credentials, verify old values rejected, independent stage-only secret controls. No actual revocations performed here.
3. provider-contract — reviewed approved provider/regional data isolation, CA/name-verified direct database connectivity, ingress trust/overwrite proof plan, disabled default host, health probe Host, shutdown and backup terms. Actual hosted tests are future gates, not covered by documentation alone.
4. budget-quote — current provider quote, authorized USD ceiling, named payer/approval, expiry and no automatic deployment. V0.5.1 $75 staging planning envelope remains an estimate, not authorization.
5. database-plan — role/grant ownership, staging-only recovery, encryption/PITR retention, RPO/RTO, no production access, separate credentials, fail closed.
6. incident-plan — monitoring and sanitized alerts, on-call, shutdown/drain, isolation, recovery, escalation, audit evidence and no automatic reenablement.
7. isolated-acceptance — exact commit, completed workflow link and log inspection, dependency and credential scan counts, rollback references, remaining findings and limitations.

## Packet and trusted policy (format, not a signed packet)

Use separate local files. Manifest has exactly these fields:
- schema: 1; repo: rikki-hooker/Deal-Tracker; commit: 40 lowercase hexadecimal SHA.
- configDigest: 64 lowercase hexadecimal SHA-256 of exact reviewed non-secret staging configuration artifact (do not include secrets or secret hashes in public files).
- environment: fictional-staging; mode: dark; provider: render; budgetCents: positive integer USD cents, matching the separately approved policy.
- nonce: 32 lowercase hexadecimal characters from CSPRNG; issuedAt / expiresAt: integer UTC milliseconds, expiry strictly after issue and no more than 24 hours later.
- evidence: object mapping the seven fixed names above to distinct reviewed artifact SHA-256 digests (digest values themselves need not be distinct).
- packet additionally has approvals: array of four {role,reviewer,signature}; each reviewer's approved ID and Ed25519 SPKI PEM public key must be obtained via trusted out-of-band channel. Signature is canonical 64-byte Ed25519 base64url, no padding. Sign the bytes returned by canonical(manifest,role,reviewer), which binds the role and reviewer plus all fields in fixed order.

Trusted policy object has exactly repo, commit, configDigest, provider, budgetCents, evidence and reviewers. Reviewers maps each fixed role to {id,publicKey}. Owner obtains policy independently of untrusted packet; do not accept a policy supplied by the submitter or use self-asserted identities. Verify evidence byte digests independently and match policy before reviewing. Signature review and actual deployment permission are separate.

Run offline with Node: node v053/verify-packet.js packet.json trusted-policy.json. Nonzero exit and hold means do not proceed. Success means signatures, schema, scope, validity window, distinct keys/IDs and trusted policy match. It does NOT mean provider readiness, evidence quality, human independence, protection or revocation verified. Record nonce/commit and owner decision in controlled approval register to prevent repeated use; verifier is stateless and cannot provide replay prevention or trusted time. Packet is only an input to a separately authorized change window. Reissue after any commit, configuration, evidence, budget or trusted reviewer key change. No real packet or trusted keys created during development.

## Repository controls and credentials
Read-only repository metadata confirms the repository is public. Branch metadata and ruleset listing obtained before development: main and V0.5.1/V0.5.2 release and rollback refs unprotected; no repository rulesets returned. Do not modify settings without explicit approval. Owner reviews visibility, collaborators and integration tokens, inherited rules, branch rulesets including release ref creation/deletion, review/merge enforcement, and workflow status names. GitHub advises unique status job names across workflows when configuring checks; select actual workflow/source, not ambiguous legacy names. See https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-protected-branches/about-protected-branches. Keep repository security review open until independent evidence. Previously exposed or suspected service credentials must be replaced/revoked at issuer and verified without exposing values. Scanner results cannot certify prior exposure is resolved. Keep all FUB changes and live OAuth revocation/registration outside authorization.

## Approval sequence
- Independent security reviewer signs reviewed code/evidence and identifies unresolved risks.
- Authorized owner approves repository controls and separately authorizes credential remediation where needed.
- DBA reviews provider-role/CA/backup plans; operator reviews monitoring, containment, rollback and staging procedures.
- Owner explicitly approves provider, refreshed cost ceiling and provisioning scope; no resources yet.
- After separately approved provisioning, verify actual TLS/ingress/account setup and manually request approval for dark deployment tied to exact code. Stay dark if any discrepancy; new code required to mount mock browser routes.
- After hosted dark acceptance and fictional mock browser pilot, obtain separate production/live integration/migration approvals. Never treat packet as permission for FUB records or original Sheet.
