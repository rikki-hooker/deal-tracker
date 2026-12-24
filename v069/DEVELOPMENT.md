# V0.6.9 — Local management and operational security candidate
Acceptance pending. Base V0.6.8 validation 7852a400089a6194549c024d809508ff88beeaf7; executable rollback 1d40bdbbfc3322cdf4faf574174160950105cf2f. No merge or production.

## Operator controls
A foreground process holds an exclusive private cluster operation directory through PostgreSQL start, TLS/identity and role verification, local app startup, graceful drain and database stop. A private Unix-domain socket inside the 0700 cluster root with mode 0600 accepts only bounded status/stop requests. No TCP management endpoint, PID signaling from manager, background daemon, start at login, shared access or network exposure. Ctrl+C still supported; status does not prove continuous health or full DB reachability. Unmanaged/ambiguous/occupied-port operation refuses stop or rotation instead of guessing PIDs; never automatically remove a socket, guard, data or pid file after an interruption. If a guarded startup/stop fails, disconnect, review private logs/identity and obtain a documented recovery plan first. Same trusted OS-user/host boundary, not defense against a hostile local administrator. Do not run older checkout tools against a cluster while new management operations are in progress; only this candidate participates in its cooperative guard.

On Apple Silicon Mac with reviewed prerequisites, initialize **new** V0.6.9 fictional cluster from this candidate with unused ports (example 55442/55443); keep previous versions and recovery folders stopped and separate. Use the existing doctor and init commands, no installs/global services. For explicit commands from candidate repo:
```sh
sh v069/mac.sh start
sh v069/mac.sh status
sh v069/mac.sh copy-key
sh v069/mac.sh stop
```
Start is foreground; run other commands in a second window. Manually type printed loopback browser URL. To test the Finder menu, explicitly make the reviewed file executable once:
```sh
chmod u+x "v069/Manage Deal Tracker.command"
```
Double-click the reviewed file in Finder (no bypassing macOS security warnings); choose 1 start, 2 stop, 3 status, 4 private copy, 5 verified backup, 6 exit. Start stays open; open menu again for stop/status. Copy key only to local login; clipboard is not a secure long-term store; clear with `printf '' | pbcopy` after sign-in. The copy command uses pbcopy stdin, not output or argument. No secrets in screenshots or Git.

## Stopped-only rotation
In the new isolated cluster, first stop and confirm status. Explicit revocation:
```sh
sh v069/mac.sh rotate-key "$HOME/DealTrackerV069Fictional" --confirm-revoke-current-key
```
Fresh random 256-bit access key; no change to database role passwords, release gates, or other credentials. Canonical private secrets file and private client copy each published with fsynced atomic rename under guard; multi-file transaction is not intrinsically atomic, so durable pending marker and strict key consistency make candidate launch fail closed until both are consistent. If interrupted, do not delete marker/guard or recover old key; after verifying no operation, use explicit fresh-key recovery:
```sh
sh v069/mac.sh recover-key "$HOME/DealTrackerV069Fictional" --confirm-recover-and-revoke
```
Stops revoke in-memory sessions. Old key must fail sign-in after restart. Stale guards require separate reviewed recovery, not casual deletion. For earlier exposed fictional key, only after V0.6.9 acceptance and explicit operator decision, verify old cluster stopped and use explicit absolute root to rotate using this candidate; never launch older code during publication. No FUB or OAuth key rotation authorized.

## Backup/status
Prepare new private backup/key folders, generate key with existing reviewed CLI (separate custody), stop source, run `sh v069/mac.sh backup` or menu 5. One-shot unique encrypted archive with integrity verification; records timestamp and filename only in private cluster folder after confirmed success. Status reports last recorded verification and 24h advisory; it does not check archive availability or off-device copy, and is not automated monitoring/scheduling. Restore using reviewed independent target commands and compare 17 tables; no cutover.

## Gates
Require full security and browser/regression CI including real manager, IPC denial, concurrent/stale guard, rotation/repair, old key/session revocation and managed backup/restore, plus operator Mac menu and clipboard verification. No public hosting, paid service, live OAuth, FUB changes, original spreadsheet changes, real customer data or company access changes. Fictional-only. No credentials/logs/local data files in public repository. 
