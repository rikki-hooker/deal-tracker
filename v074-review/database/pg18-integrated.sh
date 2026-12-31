#!/usr/bin/env bash
# Run only in the network-disabled, disposable PostgreSQL CI container.
set -euo pipefail
umask 077
export LC_ALL=C
test "$(id -un)" = postgres
test -z "${PGHOST:-}${PGPORT:-}${PGDATABASE:-}${PGUSER:-}${PGPASSWORD:-}${PGSERVICE:-}${PGSERVICEFILE:-}${DATABASE_URL:-}"
test -x /node
lab=$(mktemp -d /tmp/tracker-v074-integrated.XXXXXX)
mkdir "$lab/socket"
cleanup(){ if [ -f "$lab/data/postmaster.pid" ]; then pg_ctl -D "$lab/data" -m fast -w stop >/dev/null; fi; rm -rf "$lab"; }
trap cleanup EXIT
initdb -D "$lab/data" --auth-local=trust --auth-host=reject --no-locale >/dev/null
pg_ctl -D "$lab/data" -l "$lab/server.log" -o "-c listen_addresses='' -c unix_socket_directories=$lab/socket -c unix_socket_permissions=0700" -w start >/dev/null
# Reuse the exact already-validated schema setup from the independent PG rehearsal.
# Only the baseline DDL before its explicitly labeled synthetic fixture is included.
awk '/^psql_local postgres <<.SQL.$/{inside=1;next} inside && /^-- No runtime or approver function grants/{found=1;exit} inside {print} END{if(!found)exit 1}' /repo/v074-review/database/pg18-rehearsal.sh > "$lab/base.sql"
test -s "$lab/base.sql"
grep -Fq 'CREATE FUNCTION review074.issue(' "$lab/base.sql"
grep -Fq 'CREATE FUNCTION review074.lookup(' "$lab/base.sql"
! grep -Fq 'INSERT INTO review074.principal VALUES(11' "$lab/base.sql"
psql -X -qAt -v ON_ERROR_STOP=1 -h "$lab/socket" -U postgres -d postgres -f "$lab/base.sql"
psql -X -qAt -v ON_ERROR_STOP=1 -h "$lab/socket" -U postgres -d postgres -f /repo/v074-review/database/pg18-integrated-schema.sql
psql -X -qAt -v ON_ERROR_STOP=1 -h "$lab/socket" -U postgres -d postgres <<'SQL'
CREATE ROLE review074_auth_login LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS INHERIT;
GRANT review074_auth TO review074_auth_login;
CREATE ROLE review074_runtime_login LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS INHERIT;
GRANT review074_runtime TO review074_runtime_login;
SQL
# Reuse exact initialized transaction DDL pinned in V0.7.1 rehearsal.
(cd /repo && sha256sum -c <<'HASHES'
8b4263196d8a3fe4a44441d9d1211da1f3860df0e39cec13608e14d4b042b104  v04/schema.sql
cbc443e25177f13da2de06526ebde61b218a9aab648dce99d023b71523422a49  v042/policies.sql
d4bd1278a8bcc6820cfb770e5a3acc46eeaac7c00956ce86ace28458d42b4a26  v043/security.sql
e0af02326d83fe940723e0770d273f56f50b8a29db1cf4ebce26cad182b54d28  v045/distributed.sql
8c2d68ffcda649e5eb7b08d03ff118e33a906ba590cd0fe9bcf70c341faad454  v049/gate.sql
5fa1391fd89d9d0f89d12b56b9e3a8fcc7afefb26f10ae4455bd10d754215ec1  v049/operator.sql
560f16ac38bbfbe774f4c51cdfdbf8cf893879314ebfb347ef61eea714b38390  v050/gate.sql
HASHES
)
psql -X -qAt -v ON_ERROR_STOP=1 -h "$lab/socket" -U postgres -d postgres -c 'CREATE ROLE tracker_runtime NOLOGIN NOSUPERUSER NOBYPASSRLS'
for migration in v04/schema.sql v042/policies.sql v043/security.sql; do
 psql -X -qAt -v ON_ERROR_STOP=1 -h "$lab/socket" -U postgres -d postgres -f "/repo/$migration"
done
psql -X -qAt -v ON_ERROR_STOP=1 -h "$lab/socket" -U postgres -d postgres -c 'GRANT tracker_runtime TO review074_runtime_login'
# Exact existing distributed rate limiter and two-party gate protocol, lab only.
psql -X -qAt -v ON_ERROR_STOP=1 -h "$lab/socket" -U postgres -d postgres <<'SQL'
CREATE ROLE tracker_release_operator NOLOGIN NOSUPERUSER NOBYPASSRLS;
CREATE ROLE review074_gate_login LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
CREATE ROLE review074_operator_login LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
CREATE ROLE review074_approver_login LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
GRANT tracker_auth TO review074_auth_login;
GRANT tracker_release_operator TO review074_operator_login;
SQL
for migration in v045/distributed.sql v049/gate.sql v049/operator.sql v050/gate.sql; do
 psql -X -qAt -v ON_ERROR_STOP=1 -h "$lab/socket" -U postgres -d postgres -f "/repo/$migration"
done
psql -X -qAt -v ON_ERROR_STOP=1 -h "$lab/socket" -U postgres -d postgres <<'SQL'
GRANT SELECT ON public.tracker_release_gate TO review074_gate_login;
GRANT tracker_release_approver TO review074_approver_login;
SQL
psql -X -qAt -v ON_ERROR_STOP=1 -h "$lab/socket" -U postgres -d postgres -f /repo/v074-review/database/pg18-enrollment-schema.sql
psql -X -qAt -v ON_ERROR_STOP=1 -h "$lab/socket" -U postgres -d postgres <<'SQL'
GRANT review074_enrollment_operator TO review074_operator_login;
GRANT review074_enrollment_approver TO review074_approver_login;
SQL
V074_LAB_SOCKET="$lab/socket" /node --test /repo/v074-review/tests/v074-pg-passkey.test.js
# Validate an authenticated encrypted archive of the FINAL revoked state.
# The archive is fictional, in a disposable restrictive temp directory, and the key is ephemeral.
pg_dump -h "$lab/socket" -U postgres -d postgres -Fc -f "$lab/recovery-plain.dump"
/node /repo/v074-review/database/pg18-encrypted-restore.cjs "$lab"
createdb -h "$lab/socket" -U postgres review074_revoked_restore
pg_restore -h "$lab/socket" -U postgres -d review074_revoked_restore --exit-on-error "$lab/recovery-restore.dump"
rm -f "$lab/recovery-restore.dump" "$lab/recovery-authenticated.bin"
psql -X -qAt -v ON_ERROR_STOP=1 -h "$lab/socket" -U postgres -d review074_revoked_restore <<'SQL'
DO $$ BEGIN
 IF (SELECT count(*) FROM review074.principal WHERE NOT enabled)<>1 OR (SELECT count(*) FROM review074.contact_grant)<>2 OR EXISTS(SELECT FROM review074.credential) OR EXISTS(SELECT FROM review074.enrollment) OR EXISTS(SELECT FROM review074.session) OR EXISTS(SELECT FROM review074.challenge) OR EXISTS(SELECT FROM review074.proof) THEN RAISE EXCEPTION 'revoked state restore mismatch'; END IF;
 IF NOT EXISTS(SELECT FROM public.tracker_release_gate WHERE id=1 AND NOT enabled AND NOT draining) THEN RAISE EXCEPTION 'restored gate mismatch'; END IF;
 IF has_table_privilege('review074_auth_login','review074.enrollment','SELECT') OR has_table_privilege('review074_operator_login','review074.credential','SELECT') OR has_table_privilege('review074_gate_login','public.tracker_release_gate','UPDATE') OR has_function_privilege('review074_operator_login','review074.enrollment_review(bigint,bigint,bigint,bigint,bigint,text,text)','EXECUTE') OR has_function_privilege('review074_approver_login','review074.enrollment_activate(bigint,bigint,bigint,bigint,bigint,text,text)','EXECUTE') THEN RAISE EXCEPTION 'restored privileges drift'; END IF;
 IF NOT has_function_privilege('review074_approver_login','review074.enrollment_review(bigint,bigint,bigint,bigint,bigint,text,text)','EXECUTE') OR NOT has_function_privilege('review074_operator_login','review074.enrollment_activate(bigint,bigint,bigint,bigint,bigint,text,text)','EXECUTE') THEN RAISE EXCEPTION 'restored approval roles missing'; END IF;
END $$;
SELECT 'V074_FICTIONAL_REVOKED_ENROLLMENT_RESTORE_PASS';
SQL
