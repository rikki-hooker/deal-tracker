#!/usr/bin/env bash
# Disposable network-disabled CI PostgreSQL 18 cluster only; SQL from fixture generator.
set -euo pipefail
umask 077
export LC_ALL=C
test "$(id -un)" = postgres
lab=$(mktemp -d /tmp/tracker-control.XXXXXX)
mkdir "$lab/socket"
cleanup(){ if [ -f "$lab/data/postmaster.pid" ]; then pg_ctl -D "$lab/data" -m fast -w stop >/dev/null; fi; rm -rf "$lab"; }
trap cleanup EXIT
cat > "$lab/fixture.sql"
initdb -D "$lab/data" -U cloud_admin --auth-local=trust --auth-host=reject --no-locale >/dev/null
pg_ctl -D "$lab/data" -l "$lab/server.log" -o "-c listen_addresses='' -c unix_socket_directories=$lab/socket -c unix_socket_permissions=0700" -w start >/dev/null
psql -X -qAt -v ON_ERROR_STOP=1 -h "$lab/socket" -U cloud_admin -d postgres -f "$lab/fixture.sql"
