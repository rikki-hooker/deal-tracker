#!/usr/bin/env bash
# Synthetic relational authorization and restore rehearsal only.
# Run exclusively in a disposable postgres:18.7 container with --network none.
# No real DB endpoints, credentials, data, migration or WebAuthn implementation.
set -euo pipefail
umask 077
export LC_ALL=C
test "$(id -un)" = postgres
test -z "${PGHOST:-}${PGPORT:-}${PGDATABASE:-}${PGUSER:-}${PGPASSWORD:-}${PGSERVICE:-}${PGSERVICEFILE:-}${DATABASE_URL:-}"
lab=$(mktemp -d /tmp/tracker-v074-fixture.XXXXXX)
mkdir "$lab/socket"
cleanup(){ if [ -f "$lab/data/postmaster.pid" ]; then pg_ctl -D "$lab/data" -m fast -w stop >/dev/null; fi; rm -rf "$lab"; }
trap cleanup EXIT
initdb -D "$lab/data" --auth-local=trust --auth-host=reject --no-locale >/dev/null
pg_ctl -D "$lab/data" -l "$lab/server.log" -o "-c listen_addresses='' -c unix_socket_directories=$lab/socket -c unix_socket_permissions=0700" -w start >/dev/null
psql_local(){ psql -X -qAt -v ON_ERROR_STOP=1 -h "$lab/socket" -U postgres -d "$1"; }
psql_local postgres <<'SQL'
DO $$ BEGIN
 IF current_setting('listen_addresses')<>'' OR inet_client_addr() IS NOT NULL OR current_setting('server_version_num')::int NOT BETWEEN 180000 AND 189999 THEN RAISE EXCEPTION 'wrong isolated cluster'; END IF;
END $$;
CREATE ROLE review074_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
CREATE ROLE review074_auth NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
CREATE ROLE review074_runtime NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
CREATE ROLE review074_control NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
CREATE SCHEMA review074 AUTHORIZATION review074_owner;
REVOKE ALL ON SCHEMA review074 FROM PUBLIC;
SET ROLE review074_owner;
CREATE TABLE review074.principal(account_id bigint NOT NULL CHECK(account_id>0),user_id bigint NOT NULL CHECK(user_id>0),policy_digest text NOT NULL CHECK(policy_digest~'^[a-f0-9]{64}$'),expires_at timestamptz NOT NULL,enabled boolean NOT NULL,PRIMARY KEY(account_id,user_id,policy_digest));
CREATE TABLE review074.contact_grant(account_id bigint NOT NULL,user_id bigint NOT NULL,person_id bigint NOT NULL CHECK(person_id>0),deal_id bigint NOT NULL CHECK(deal_id>0),generation bigint NOT NULL CHECK(generation>0),policy_digest text NOT NULL,enabled boolean NOT NULL,can_edit boolean NOT NULL CHECK(NOT can_edit),PRIMARY KEY(account_id,user_id,person_id,deal_id,generation,policy_digest),UNIQUE(account_id,user_id,person_id),UNIQUE(account_id,user_id,deal_id),FOREIGN KEY(account_id,user_id,policy_digest) REFERENCES review074.principal);
-- This table is a synthetic stand-in for an independently verified, consumed WebAuthn assertion.
-- No proof creation function is exposed to the auth or runtime login.
CREATE TABLE review074.proof(digest text PRIMARY KEY CHECK(digest~'^[a-f0-9]{64}$'),account_id bigint NOT NULL,user_id bigint NOT NULL,person_id bigint NOT NULL,deal_id bigint NOT NULL,generation bigint NOT NULL,policy_digest text NOT NULL,context_digest text NOT NULL CHECK(context_digest~'^[a-f0-9]{64}$'),expires_at timestamptz NOT NULL,FOREIGN KEY(account_id,user_id,person_id,deal_id,generation,policy_digest) REFERENCES review074.contact_grant);
CREATE TABLE review074.session(digest text PRIMARY KEY CHECK(digest~'^[a-f0-9]{64}$'),account_id bigint NOT NULL,user_id bigint NOT NULL,person_id bigint NOT NULL,deal_id bigint NOT NULL,generation bigint NOT NULL,policy_digest text NOT NULL,issued_at timestamptz NOT NULL,expires_at timestamptz NOT NULL,CHECK(expires_at>issued_at AND expires_at<=issued_at+interval '15 minutes'),FOREIGN KEY(account_id,user_id,person_id,deal_id,generation,policy_digest) REFERENCES review074.contact_grant);
CREATE FUNCTION review074.issue(p_proof text,p_context text,p_session text,p_account bigint,p_user bigint,p_person bigint,p_deal bigint,p_generation bigint,p_policy text,p_expires timestamptz) RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET lock_timeout='2s' AS $$
DECLARE n timestamptz:=clock_timestamp(); row_proof review074.proof%ROWTYPE; policy_expiry timestamptz;
BEGIN
 IF p_session IS NULL OR p_session !~ '^[a-f0-9]{64}$' OR p_expires IS NULL OR p_expires<=n OR p_expires>n+interval '15 minutes' THEN RETURN false; END IF;
 SELECT p.expires_at INTO policy_expiry FROM review074.contact_grant g JOIN review074.principal p USING(account_id,user_id,policy_digest)
 WHERE (g.account_id,g.user_id,g.person_id,g.deal_id,g.generation,g.policy_digest)=(p_account,p_user,p_person,p_deal,p_generation,p_policy) AND g.enabled AND NOT g.can_edit AND p.enabled AND p.expires_at>n FOR SHARE OF g,p;
 IF NOT FOUND OR p_expires>policy_expiry THEN RETURN false; END IF;
 DELETE FROM review074.proof WHERE digest=p_proof AND context_digest=p_context AND (account_id,user_id,person_id,deal_id,generation,policy_digest)=(p_account,p_user,p_person,p_deal,p_generation,p_policy) AND expires_at>n RETURNING * INTO row_proof;
 IF NOT FOUND THEN RETURN false; END IF;
 INSERT INTO review074.session VALUES(p_session,row_proof.account_id,row_proof.user_id,row_proof.person_id,row_proof.deal_id,row_proof.generation,row_proof.policy_digest,n,p_expires);
 RETURN true;
END $$;
CREATE FUNCTION review074.lookup(p_session text) RETURNS jsonb LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT jsonb_build_object('kind','passkey','accountId',s.account_id,'userId',s.user_id,'personId',s.person_id,'dealId',s.deal_id,'generation',s.generation,'policyDigest',s.policy_digest,'issuedAt',floor(extract(epoch FROM s.issued_at)*1000)::bigint,'expiresAt',floor(extract(epoch FROM s.expires_at)*1000)::bigint)
 FROM review074.session s JOIN review074.contact_grant g USING(account_id,user_id,person_id,deal_id,generation,policy_digest)
 JOIN review074.principal p USING(account_id,user_id,policy_digest)
 WHERE s.digest=p_session AND s.expires_at>clock_timestamp() AND p.expires_at>clock_timestamp() AND g.enabled AND NOT g.can_edit AND p.enabled
$$;
REVOKE ALL ON ALL TABLES IN SCHEMA review074 FROM PUBLIC,review074_auth,review074_runtime,review074_control;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA review074 FROM PUBLIC;
GRANT USAGE ON SCHEMA review074 TO review074_auth,review074_runtime,review074_control;
GRANT EXECUTE ON FUNCTION review074.issue(text,text,text,bigint,bigint,bigint,bigint,bigint,text,timestamptz),review074.lookup(text) TO review074_auth;
-- No runtime or approver function grants in the rehearsal.
INSERT INTO review074.principal VALUES(11,22,repeat('a',64),clock_timestamp()+interval '1 hour',true);
INSERT INTO review074.contact_grant VALUES(11,22,33,44,1,repeat('a',64),true,false),(11,22,34,45,2,repeat('a',64),true,false);
INSERT INTO review074.proof VALUES(repeat('b',64),11,22,33,44,1,repeat('a',64),repeat('c',64),clock_timestamp()+interval '5 minutes'),(repeat('d',64),11,22,34,45,2,repeat('a',64),repeat('e',64),clock_timestamp()+interval '5 minutes');
RESET ROLE;
SET ROLE review074_auth;
DO $$ BEGIN
 BEGIN PERFORM count(*) FROM review074.session; RAISE EXCEPTION 'raw session read permitted'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
 BEGIN DELETE FROM review074.proof; RAISE EXCEPTION 'raw proof write permitted'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
 IF review074.issue(repeat('b',64),repeat('c',64),repeat('f',64),11,22,34,45,2,repeat('a',64),clock_timestamp()+interval '10 minutes') THEN RAISE EXCEPTION 'cross-contact proof accepted'; END IF;
 IF review074.issue(repeat('b',64),repeat('e',64),repeat('f',64),11,22,33,44,1,repeat('a',64),clock_timestamp()+interval '10 minutes') THEN RAISE EXCEPTION 'wrong context accepted'; END IF;
 IF review074.issue(repeat('b',64),repeat('c',64),repeat('f',64),11,22,33,44,1,repeat('a',64),clock_timestamp()+interval '16 minutes') THEN RAISE EXCEPTION 'oversized session accepted'; END IF;
 IF NOT review074.issue(repeat('b',64),repeat('c',64),repeat('f',64),11,22,33,44,1,repeat('a',64),clock_timestamp()+interval '10 minutes') THEN RAISE EXCEPTION 'valid proof denied'; END IF;
 IF review074.issue(repeat('b',64),repeat('c',64),repeat('1',64),11,22,33,44,1,repeat('a',64),clock_timestamp()+interval '10 minutes') THEN RAISE EXCEPTION 'proof replay accepted'; END IF;
 IF review074.lookup(repeat('f',64))->>'personId' IS DISTINCT FROM '33' OR review074.lookup(repeat('f',64))->>'dealId' IS DISTINCT FROM '44' THEN RAISE EXCEPTION 'session claims mismatch'; END IF;
END $$;
BEGIN;
DO $$ BEGIN IF NOT review074.issue(repeat('d',64),repeat('e',64),repeat('1',64),11,22,34,45,2,repeat('a',64),clock_timestamp()+interval '10 minutes') THEN RAISE EXCEPTION 'valid second proof denied'; END IF; END $$;
ROLLBACK;
DO $$ BEGIN IF review074.lookup(repeat('1',64)) IS NOT NULL THEN RAISE EXCEPTION 'rollback retained session'; END IF; END $$;
DO $$ BEGIN IF NOT review074.issue(repeat('d',64),repeat('e',64),repeat('1',64),11,22,34,45,2,repeat('a',64),clock_timestamp()+interval '10 minutes') OR review074.lookup(repeat('1',64))->>'dealId' IS DISTINCT FROM '45' THEN RAISE EXCEPTION 'rollback lost proof or claims'; END IF; END $$;
RESET ROLE;
SET ROLE review074_runtime;
DO $$ BEGIN
 BEGIN PERFORM review074.lookup(repeat('f',64)); RAISE EXCEPTION 'runtime auth lookup permitted'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
 BEGIN PERFORM count(*) FROM review074.contact_grant; RAISE EXCEPTION 'runtime raw read permitted'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
END $$;
RESET ROLE;
SET ROLE review074_control;
DO $$ BEGIN
 BEGIN UPDATE review074.contact_grant SET can_edit=true; RAISE EXCEPTION 'control edit grant permitted'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
END $$;
RESET ROLE;
SET ROLE review074_owner;
UPDATE review074.contact_grant SET enabled=false WHERE person_id=33;
RESET ROLE;
SET ROLE review074_auth;
DO $$ BEGIN IF review074.lookup(repeat('f',64)) IS NOT NULL OR review074.lookup(repeat('1',64))->>'personId' IS DISTINCT FROM '34' THEN RAISE EXCEPTION 'revocation did not isolate exact contact'; END IF; END $$;
RESET ROLE;
SELECT 'V074_PG18_FICTIONAL_AUTHORIZATION_REHEARSAL_PASS';
SQL
# Verify a logical dump and restore into a distinct disposable database. This is
# not evidence of encrypted backup, restore, or provider recovery for real data.
pg_dump -h "$lab/socket" -U postgres -d postgres -Fc -n review074 -f "$lab/synthetic.dump"
createdb -h "$lab/socket" -U postgres review074_restore
pg_restore -h "$lab/socket" -U postgres -d review074_restore --exit-on-error "$lab/synthetic.dump"
psql_local review074_restore <<'SQL'
DO $$ BEGIN
 IF (SELECT count(*) FROM review074.contact_grant)<>2 OR (SELECT count(*) FROM review074.session)<>2 OR (SELECT count(*) FROM review074.proof)<>0 THEN RAISE EXCEPTION 'restore counts mismatch'; END IF;
 IF has_table_privilege('review074_auth','review074.session','SELECT') OR has_table_privilege('review074_runtime','review074.contact_grant','SELECT') OR has_function_privilege('review074_runtime','review074.lookup(text)','EXECUTE') THEN RAISE EXCEPTION 'restore privilege drift'; END IF;
END $$;
SET ROLE review074_auth;
DO $$ BEGIN IF review074.lookup(repeat('f',64)) IS NOT NULL OR review074.lookup(repeat('1',64))->>'dealId' IS DISTINCT FROM '45' THEN RAISE EXCEPTION 'restore scope mismatch'; END IF; END $$;
RESET ROLE;
SELECT 'V074_PG18_FICTIONAL_LOGICAL_RESTORE_PASS';
SQL
