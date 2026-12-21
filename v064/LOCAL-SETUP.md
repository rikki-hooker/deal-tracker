# V0.6.4 local install preparation (fictional only)

This version automates *preparation of a new, dedicated local PostgreSQL cluster*, not software installation. It never uses a shared system database or an existing data directory. No hosting, purchase, service installation, FUB connection or real data entry is authorized. The setup is opt-in and must not be executed on the user's Mac until separately approved.

## Required before setup
- Existing supported macOS or Linux, trusted local OS account, disk encryption, patched OS, adequate free storage, Node 22, PostgreSQL 16 server/client binaries (including initdb and pg_ctl), OpenSSL with SAN support. Do not run as root. Use trusted PATH containing the reviewed binaries. No automatic downloads, Homebrew installation, Docker Desktop, system-wide service or sudo. Install missing free prerequisites only with separate approval. User Mac/architecture and available versions have not been inspected.
- Reviewed exact validated commit and npm ci --ignore-scripts on the approved machine. Verify package lock and source. The application only starts on loopback; TLS is mandatory for DB; local browser HTTP is not encrypted.
- Choose unused nonprivileged ports, e.g. 55432 for DB and 55433 for browser. Use an absolute private path whose parent already exists; spaces/shell metacharacters are deliberately refused. Never choose existing data. All secrets and private files reside outside Git. Neither setup nor launch contacts FUB.

## Guided future installation
From the reviewed repository:
```sh
node v064/local.js doctor
node v064/local.js init "$HOME/DealTrackerFictional" 55432 55433 source --confirm-new-fictional-cluster
node v064/local.js launch "$HOME/DealTrackerFictional"
```
Doctor is read-only. Init creates entirely new directory, generates access key, distinct random database passwords and a locally generated IP-SAN certificate, initializes isolated PostgreSQL 16, applies reviewed migrations, seeds two fictional deals, applies lifecycle schema and checks restricted role matrix. PostgreSQL stops before setup returns. No background service/start-on-login. Failed setup leaves private directory for review; no automatic deletion or overwriting. The certificate expires in 365 days; approved renewal procedure is still needed. Launch refuses an already-running cluster, checks the recorded PostgreSQL system identifier and configuration fingerprints, starts only the dedicated loopback TLS cluster, checks restricted role privileges, then launches the app. Open URL printed; sign in using access-key.txt from private directory (do not paste into chat). Ctrl+C drains app then stops DB. An abrupt machine shutdown can leave a process or partial cluster; verify independently before restarting, never blindly delete data or pid files.

## Manual encrypted backup / recovery rehearsal
Stop app before backup; source may not already be running. Create different private directories for encrypted backup and key, with durable independent storage and separate key custody.
```sh
mkdir -m 700 "$HOME/DealTrackerBackups" "$HOME/DealTrackerBackupKeys"
node v063/backup-cli.js keygen "$HOME/DealTrackerBackupKeys/tracker.key"
node v064/local.js backup "$HOME/DealTrackerFictional" "$HOME/DealTrackerBackups/fictional-2026-12-21.tracker" "$HOME/DealTrackerBackupKeys/tracker.key"
node v063/backup-cli.js verify "$HOME/DealTrackerBackups/fictional-2026-12-21.tracker" "$HOME/DealTrackerBackupKeys/tracker.key"
```
Launch wrapper starts/stops only recognized cluster; authenticates against separate local backup administrator using a private passfile and verified TLS. Backup administrator is a superuser **only within the fictional dedicated cluster**, never used by the application. Actual pg_dump and pg_dumpall export custom archive and password-free roles in AES-GCM encrypted file, no plaintext file or overwrite. Keep an independent offline copy, and separate key. Key loss means backup loss. Source backup refuses additional accounts and enabled gate. Use dated filenames.

To rehearse recovery into a separate cluster and empty database (different unused ports and directory):
```sh
node v064/local.js init "$HOME/DealTrackerRestore" 55434 55435 restore --confirm-new-fictional-cluster
node v064/local.js restore "$HOME/DealTrackerRestore" "$HOME/DealTrackerBackups/fictional-2026-12-21.tracker" "$HOME/DealTrackerBackupKeys/tracker.key"
```
Restore mode creates reviewed roles with fresh passwords, no source credentials, empty tracker_staging_restore and independent cluster ID. No arbitrary backup role SQL executed; pg_restore uses single transaction; recovery disables/drains gate, increments generation, deletes stale auth and approval records. Restore target refuses app launch; no automatic cutover, deployment or source modification. Compare all 17 tables, preserved history, role ownership, RLS, credentials and gate; cutover only after separate approval. Nonempty target, corrupt/wrong-key archive, config drift and source-target confusion refused. Post-restore validation failure means hold, not delete or retry blindly.

## Safety limitations
No multi-user network endpoint; local HTTP visible to compromised host, disk/OS security essential. Private directory assumes trusted machine and PATH and same OS user. Config fingerprint and system ID are cross-target guards not proof against deliberate local admin tampering. No automatic backup scheduling or disaster-recovery SLA; suggested RPO 24h/RTO 4h not guaranteed. At most 100 new fictional deal IDs with TEST labels, no customer data. Mac user device remains untested until explicit approval. V0.6.3 rollback use separate pre-migration snapshot; no destructive downgrade.
