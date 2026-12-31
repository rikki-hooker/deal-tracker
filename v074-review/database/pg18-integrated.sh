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
HASHES
)
psql -X -qAt -v ON_ERROR_STOP=1 -h "$lab/socket" -U postgres -d postgres -c 'CREATE ROLE tracker_runtime NOLOGIN NOSUPERUSER NOBYPASSRLS'
for migration in v04/schema.sql v042/policies.sql v043/security.sql; do
 psql -X -qAt -v ON_ERROR_STOP=1 -h "$lab/socket" -U postgres -d postgres -f "/repo/$migration"
done
psql -X -qAt -v ON_ERROR_STOP=1 -h "$lab/socket" -U postgres -d postgres -c 'GRANT tracker_runtime TO review074_runtime_login'
V074_LAB_SOCKET="$lab/socket" /node --test /repo/v074-review/tests/v074-pg-passkey.test.js
