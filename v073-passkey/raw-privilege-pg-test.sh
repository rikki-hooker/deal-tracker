#!/usr/bin/env bash
# Invoked in a disposable, network-disabled PostgreSQL 18 CI container only.
set -euo pipefail
umask 077
export LC_ALL=C
test "$(id -un)" = postgres
test -n "$RAW_PRIVILEGE_SQL"
lab=$(mktemp -d /tmp/tracker-raw.XXXXXX)
mkdir "$lab/socket"
cleanup(){ if [ -f "$lab/data/postmaster.pid" ]; then pg_ctl -D "$lab/data" -m fast -w stop >/dev/null; fi; rm -rf "$lab"; }
trap cleanup EXIT
initdb -D "$lab/data" --auth-local=trust --auth-host=reject --no-locale >/dev/null
pg_ctl -D "$lab/data" -l "$lab/server.log" -o "-c listen_addresses='' -c unix_socket_directories=$lab/socket -c unix_socket_permissions=0700" -w start >/dev/null
psql -X -qAt -v ON_ERROR_STOP=1 -h "$lab/socket" -U postgres -d postgres <<SQL
DO \$\$ BEGIN IF current_setting('listen_addresses')<>'' OR inet_client_addr() IS NOT NULL OR current_setting('server_version_num')::int NOT BETWEEN 180000 AND 189999 THEN RAISE EXCEPTION 'wrong isolated cluster'; END IF; END \$\$;
CREATE ROLE tracker_auth NOLOGIN;
CREATE ROLE tracker_runtime NOLOGIN;
CREATE ROLE tracker_auditor NOLOGIN;
CREATE ROLE tracker_release_operator NOLOGIN;
CREATE ROLE tracker_release_approver NOLOGIN;
CREATE ROLE tracker_staging_gate NOLOGIN;
CREATE ROLE tracker_staging_auth NOLOGIN;
CREATE ROLE tracker_staging_runtime NOLOGIN;
CREATE SCHEMA tracker_passkey;
CREATE TABLE tracker_passkey.fixture(id bigint PRIMARY KEY);
CREATE INDEX fixture_extra ON tracker_passkey.fixture(id);
CREATE SEQUENCE tracker_passkey.fixture_seq;
CREATE TEMP TABLE raw_result AS $RAW_PRIVILEGE_SQL;
DO \$\$ BEGIN IF (SELECT count(*) FROM raw_result)<>8 OR EXISTS(SELECT FROM raw_result WHERE table_access OR sequence_access) THEN RAISE EXCEPTION 'unexpected initial access'; END IF; END \$\$;
GRANT SELECT ON tracker_passkey.fixture TO tracker_staging_auth;
GRANT USAGE ON SEQUENCE tracker_passkey.fixture_seq TO tracker_release_operator;
TRUNCATE raw_result;
INSERT INTO raw_result $RAW_PRIVILEGE_SQL;
DO \$\$ BEGIN IF (SELECT count(*) FROM raw_result)<>8 OR EXISTS(SELECT FROM raw_result WHERE table_access<>(role='tracker_staging_auth') OR sequence_access<>(role='tracker_release_operator')) THEN RAISE EXCEPTION 'failed to detect prohibited grant'; END IF; END \$\$;
SELECT 'PG18_RAW_PRIVILEGE_QUERY_PASS';
SQL
