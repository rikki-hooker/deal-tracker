#!/usr/bin/env bash
# CI only; no TCP, remote host or user data. Explicitly destroy local cluster on exit.
set -euo pipefail
umask 077
test "$(id -un)" = postgres
test -z "${PGHOST:-}${PGPORT:-}${PGDATABASE:-}${PGUSER:-}${PGPASSWORD:-}${PGSERVICE:-}${PGSERVICEFILE:-}${DATABASE_URL:-}"
lab=$(mktemp -d /tmp/tracker-v074-schema.XXXXXX)
mkdir "$lab/socket"
cleanup(){ if [ -f "$lab/data/postmaster.pid" ]; then pg_ctl -D "$lab/data" -m fast -w stop >/dev/null; fi; rm -rf "$lab"; }
trap cleanup EXIT
initdb -D "$lab/data" --auth-local=trust --auth-host=reject --no-locale >/dev/null
pg_ctl -D "$lab/data" -l "$lab/log" -o "-c listen_addresses='' -c unix_socket_directories=$lab/socket -c unix_socket_permissions=0700 -c tracker.fixture_token=v074-disposable-no-network" -w start >/dev/null
admin(){ psql -X -qAt -v ON_ERROR_STOP=1 -h "$lab/socket" -U postgres -d "$1"; }
admin postgres <<'SQL'
CREATE ROLE neondb_owner LOGIN NOSUPERUSER CREATEROLE CREATEDB BYPASSRLS;
CREATE DATABASE tracker_v074_schema_fixture OWNER neondb_owner;
SQL
psql -X -qAt -v ON_ERROR_STOP=1 -h "$lab/socket" -U neondb_owner -d tracker_v074_schema_fixture -f /candidate.sql
# Separately connected observer proves rollback left no application artifacts.
admin tracker_v074_schema_fixture <<'SQL'
DO $$ BEGIN
 IF EXISTS(SELECT FROM pg_class WHERE relnamespace='public'::regnamespace)
 OR EXISTS(SELECT FROM pg_proc WHERE pronamespace='public'::regnamespace)
 OR EXISTS(SELECT FROM pg_type WHERE typnamespace='public'::regnamespace)
 OR EXISTS(SELECT FROM pg_namespace WHERE nspname='review074')
 OR EXISTS(SELECT FROM pg_roles WHERE left(rolname,8)='tracker_' OR left(rolname,10)='review074_')
 THEN RAISE EXCEPTION 'rollback left objects'; END IF;
END $$;
SELECT 'V074_EMPTY_SCHEMA_INDEPENDENT_ROLLBACK_PASS';
SQL
