# V0.5.1 hosting decision record — 2026-12-20

**Recommendation: Render persistent Node web service + Render managed PostgreSQL, conditional on provider attestation and owner/security approval.** This is a planning decision, not a purchase, resource request, or deployment. All values are USD monthly planning estimates, not quotes.

| Candidate | Indicative staging calculation | Fit and remaining risks |
|---|---|---|
| Render Pro + paid web/PG | $25 workspace + $7 (0.5 CPU, 512 MB web) + $19 (1 GB PG, published 100 connection limit) + estimated $1.50 for 5 GB storage = **$52.50** | Persistent process, regional private connectivity, predictable instance size and graceful shutdown. Validate direct TLS hostname/CA, managed role creation and exact ingress contract; confirm minimum storage and plan availability. |
| Railway Pro + PostgreSQL | $20 minimum applied to usage; 1.5 GB average RAM × $10 + 0.2 vCPU × $20 + 5 GB × $0.15 + 5 GB egress × $0.05 = $20 illustrative floor. At 3 GB and 0.5 vCPU, same storage/egress, $41. | Persistent process; variable usage; validate database administration, PITR, HA, network isolation and backup billing. Provider-managed features must be explicitly verified. |
| Vercel Pro + Neon Launch | $20 one deploying seat + continuous 0.25 CU × 730h × $0.106 + 5 GB × $0.35 + 1 GB restore history × $0.20 = **$41.30** illustrative base | Lower fixed cost; function duration, instance multiplicity and pool exhaustion complicate request draining and session-affine locks. Direct Neon connections mandatory; transaction pooling is incompatible. Rework and revalidate before selection. |

Render example production independently: $25 workspace + $25 web (1 CPU/2 GB) + $19 PG + $1.50 assumed storage = $70.50. Simultaneous staging + production in one Pro workspace: ~$98; separate Pro workspaces ~$123. Prefer separate workspaces/accounts and database/network/credential boundaries, subject to approval. Planning envelope $75/month for staging only, $150/month both; neither is an enforced cap. Actual compute, minimum storage, taxes, domain, egress, external monitoring, backup retention, HA, additional seats and incident restoration may increase cost. Obtain fresh quotes before any approval. Match resource size against measured capacity, not the estimate.

## Architectural constraints

- One long-lived web process per staging instance; one normally active instance, allow two during rollout. Three independent direct database logins, gated advisory locks remain session-affine. No transaction-mode pooler, shared administrator DSN, weakened TLS or fallback endpoint.
- At maxActive=2, per-process pool maxima gate=3, auth=5, runtime=3 (11). Two overlapping instances=22; reserve at least 4 operational connections (26). Configured cap 40, below published 100 candidate limit. Include migrations, recovery, monitoring and other clients in real budget. Recalculate before any scale/plan change.
- A provider-managed private URL alone is not proof of authenticated TLS. Obtain CA/hostname and test actual certificate verification with direct connection; reject incorrect/missing CA/name. If provider cannot meet this, reject configuration/provider.
- Render ingress must attest which socket peers can connect and how HTTPS/client IP headers are overwritten. Exact IP allowlist, single syntactically valid client IP and HTTPS flag; no user-provided forwarding header or arbitrary CIDR acceptance. Validate alternate hostname and edge bypass rejection. Until then no application routes in entrypoint.
- PITR and logical backups are separate layers. Render paid PITR retention varies by workspace plan (published Pro 7 days/Hobby 3 days); logical export retention published 7 days. Confirm availability, actual retention, recovery costs and encryption, and independent restore ability before approval.
- No third-party account, DNS, secret, payment, database, or deployment has been created or changed.

## Official provider references

Reviewed 2026-12-20; plan/price terms change.
- Render: https://render.com/pricing ; https://render.com/docs/postgresql-backups ; https://render.com/docs/postgresql-creating-connecting ; https://render.com/docs/health-checks ; https://render.com/docs/blueprint-spec ; https://render.com/docs/deploys
- Railway: https://railway.com/pricing ; https://docs.railway.com/reference/pricing ; https://docs.railway.com/guides/postgresql
- Vercel: https://vercel.com/pricing ; https://vercel.com/docs/functions/configuring-functions/duration ; https://vercel.com/docs/headers/request-headers
- Neon: https://neon.com/pricing ; https://neon.com/docs/connect/connection-pooling
