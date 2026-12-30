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
V074_LAB_SOCKET="$lab/socket" /node --test /repo/v074-review/tests/v074-pg-passkey.test.js
