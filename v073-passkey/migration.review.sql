-- REVIEW ONLY: ends in ROLLBACK. Do not run against Neon. No scope inserted.
-- A separately reviewed isolated migration test is required first.
\set ON_ERROR_STOP on
BEGIN;
SET LOCAL lock_timeout='2s';
SET LOCAL statement_timeout='10s';
SELECT pg_advisory_xact_lock(490049);
DO $$ BEGIN
 IF NOT EXISTS(SELECT 1 FROM public.tracker_release_gate WHERE id=1 AND NOT enabled AND draining) OR (SELECT count(*) FROM pg_tables WHERE schemaname='public')<>16 OR EXISTS(SELECT 1 FROM pg_roles WHERE rolname='tracker_passkey_owner') OR EXISTS(SELECT 1 FROM pg_namespace WHERE nspname='tracker_passkey') THEN RAISE EXCEPTION 'Precondition failed'; END IF;
END $$;
CREATE ROLE tracker_passkey_owner NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION NOINHERIT;
-- Exact temporary owner-assumption grant requires Neon-specific isolated review.
GRANT tracker_passkey_owner TO CURRENT_USER WITH SET TRUE, INHERIT FALSE;
CREATE SCHEMA tracker_passkey AUTHORIZATION tracker_passkey_owner;
REVOKE ALL ON SCHEMA tracker_passkey FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO tracker_passkey_owner;
GRANT SELECT,INSERT,DELETE ON public.tracker_sessions TO tracker_passkey_owner;
GRANT REFERENCES(digest) ON public.tracker_sessions TO tracker_passkey_owner;
GRANT SELECT,INSERT ON public.tracker_replays,public.tracker_disabled_grants TO tracker_passkey_owner;
GRANT INSERT ON public.tracker_bootstrap_proofs TO tracker_passkey_owner;
SET LOCAL ROLE tracker_passkey_owner;
GRANT USAGE ON SCHEMA tracker_passkey TO tracker_auth,tracker_release_operator,tracker_release_approver;
CREATE TABLE tracker_passkey.scope(singleton boolean NOT NULL UNIQUE CHECK(singleton), k text PRIMARY KEY, account_id bigint NOT NULL CHECK(account_id>0), user_id bigint NOT NULL CHECK(user_id>0), person_id bigint NOT NULL CHECK(person_id>0), deal_id bigint NOT NULL CHECK(deal_id>0), generation bigint NOT NULL CHECK(generation>0), enabled boolean NOT NULL, CHECK(k=account_id::text||':'||user_id::text));
-- Deliberately no insert, no enrollment, no enabled scope in this rollback-only review.
CREATE FUNCTION tracker_passkey.scope_key() RETURNS text LANGUAGE sql SET search_path=pg_catalog,pg_temp AS $$ SELECT k FROM tracker_passkey.scope WHERE singleton $$;
CREATE FUNCTION tracker_passkey.scope_claims() RETURNS jsonb LANGUAGE sql SET search_path=pg_catalog,pg_temp AS $$ SELECT jsonb_build_object('accountId',account_id,'userId',user_id,'personId',person_id) FROM tracker_passkey.scope WHERE singleton $$;
CREATE TABLE tracker_passkey.enrollment(k text PRIMARY KEY REFERENCES tracker_passkey.scope, generation bigint NOT NULL, cap text UNIQUE NOT NULL CHECK(cap ~ '^[0-9a-f]{64}$'), expires timestamptz NOT NULL, handle text NOT NULL CHECK(handle ~ '^[A-Za-z0-9_-]{43}$'), stage text NOT NULL CHECK(stage IN('approved','registering','possession','verified','reviewed')), credential_id text, public_key bytea, counter bigint CHECK(counter BETWEEN 0 AND 4294967295), backup_eligible boolean, fingerprint text, nonce text CHECK(nonce ~ '^[0-9a-f]{64}$'), context_digest text CHECK(context_digest ~ '^[0-9a-f]{64}$'));
CREATE TABLE tracker_passkey.credential(k text PRIMARY KEY REFERENCES tracker_passkey.scope, generation bigint NOT NULL, credential_id text UNIQUE NOT NULL, public_key bytea NOT NULL, handle text NOT NULL, counter bigint NOT NULL CHECK(counter BETWEEN 0 AND 4294967295), backup_eligible boolean NOT NULL);
CREATE TABLE tracker_passkey.challenge(binding text PRIMARY KEY CHECK(binding ~ '^[0-9a-f]{64}$'), k text NOT NULL REFERENCES tracker_passkey.scope, generation bigint NOT NULL, nonce text NOT NULL UNIQUE CHECK(nonce ~ '^[0-9a-f]{64}$'), replay text NOT NULL CHECK(replay ~ '^[0-9a-f]{64}$'), ciphertext text NOT NULL CHECK(length(ciphertext) BETWEEN 1 AND 50000), credential_id text NOT NULL, counter bigint NOT NULL, expires timestamptz NOT NULL);
CREATE TABLE tracker_passkey.proof(digest text PRIMARY KEY CHECK(digest ~ '^[0-9a-f]{64}$'), k text NOT NULL REFERENCES tracker_passkey.scope, generation bigint NOT NULL, replay text NOT NULL, expires timestamptz NOT NULL);
CREATE TABLE tracker_passkey.session_binding(digest text PRIMARY KEY REFERENCES public.tracker_sessions(digest) ON DELETE CASCADE, k text NOT NULL REFERENCES tracker_passkey.scope, generation bigint NOT NULL);
CREATE TABLE tracker_passkey.event(id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, kind text NOT NULL, generation bigint NOT NULL, actor name NOT NULL DEFAULT session_user, at timestamptz NOT NULL DEFAULT clock_timestamp());
REVOKE ALL ON ALL TABLES IN SCHEMA tracker_passkey FROM PUBLIC,tracker_auth,tracker_release_operator,tracker_release_approver,tracker_runtime;
-- Functions run under lab owner; no raw writes granted. Fixed scope and fixed search path.
CREATE FUNCTION tracker_passkey.lock_scope() RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET lock_timeout='2s' AS $$ DECLARE g bigint; BEGIN
 IF tracker_passkey.scope_key() IS NULL THEN RAISE EXCEPTION 'Denied'; END IF; PERFORM pg_advisory_xact_lock(hashtextextended(tracker_passkey.scope_key(),0));
 SELECT generation INTO g FROM tracker_passkey.scope WHERE k=tracker_passkey.scope_key() AND enabled FOR UPDATE;
 IF NOT FOUND OR EXISTS(SELECT 1 FROM public.tracker_disabled_grants WHERE scope=tracker_passkey.scope_key()) THEN RAISE EXCEPTION 'Denied'; END IF; RETURN g;
END $$;
CREATE FUNCTION tracker_passkey.begin_enrollment(cap text, handle text) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$ DECLARE g bigint; BEGIN
 IF NOT pg_has_role(session_user,'tracker_release_operator','MEMBER') OR pg_has_role(session_user,'tracker_release_approver','MEMBER') THEN RAISE EXCEPTION 'Denied'; END IF;
 g:=tracker_passkey.lock_scope(); IF EXISTS(SELECT 1 FROM tracker_passkey.credential) THEN RAISE EXCEPTION 'Denied'; END IF;
 INSERT INTO tracker_passkey.enrollment(k,generation,cap,handle,expires,stage) VALUES(tracker_passkey.scope_key(),g,cap,handle,clock_timestamp()+interval '3 minutes','approved');
 INSERT INTO tracker_passkey.event(kind,generation) VALUES('enrollment_started',g);
END $$;
-- Only trusted backend may call these after verifying the real WebAuthn response.
CREATE FUNCTION tracker_passkey.begin_registration(p_cap text,p_nonce text,p_context text) RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$ DECLARE g bigint; h text; BEGIN
 g:=tracker_passkey.lock_scope(); IF p_nonce IS NULL OR p_context IS NULL THEN RAISE EXCEPTION 'Denied'; END IF;
 UPDATE tracker_passkey.enrollment SET stage='registering',nonce=p_nonce,context_digest=p_context WHERE k=tracker_passkey.scope_key() AND generation=g AND cap=p_cap AND stage='approved' AND expires>clock_timestamp() RETURNING handle INTO h;
 IF NOT FOUND THEN RAISE EXCEPTION 'Denied'; END IF; RETURN h;
END $$;
CREATE FUNCTION tracker_passkey.stage_registration(p_cap text,p_nonce text,p_handle text,p_id text,p_key bytea,p_counter bigint,p_backup boolean,p_next_nonce text) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$ DECLARE g bigint; BEGIN
 g:=tracker_passkey.lock_scope();
 IF p_id IS NULL OR p_id !~ '^[A-Za-z0-9_-]{22,128}$' OR p_key IS NULL OR octet_length(p_key) NOT BETWEEN 24 AND 1536 OR p_counter IS NULL OR p_backup IS NULL OR p_next_nonce IS NULL OR p_next_nonce=p_nonce THEN RAISE EXCEPTION 'Denied'; END IF;
 UPDATE tracker_passkey.enrollment SET stage='possession',credential_id=p_id,public_key=p_key,counter=p_counter,backup_eligible=p_backup,nonce=p_next_nonce WHERE k=tracker_passkey.scope_key() AND generation=g AND cap=p_cap AND nonce=p_nonce AND handle=p_handle AND stage='registering' AND expires>clock_timestamp();
 IF NOT FOUND THEN RAISE EXCEPTION 'Denied'; END IF;
END $$;
CREATE FUNCTION tracker_passkey.confirm_possession(p_cap text,p_nonce text,p_id text,p_prior bigint,p_next bigint,p_backup boolean) RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$ DECLARE g bigint; f text; BEGIN
 g:=tracker_passkey.lock_scope();
 IF p_prior IS NULL OR p_next IS NULL OR p_next NOT BETWEEN 0 AND 4294967295 OR NOT ((p_prior=0 AND p_next=0) OR p_next>p_prior) THEN RAISE EXCEPTION 'Denied'; END IF;
 UPDATE tracker_passkey.enrollment SET stage='verified',counter=p_next,nonce=NULL,fingerprint=encode(sha256(convert_to(jsonb_build_array(credential_id,encode(public_key,'hex'),handle,backup_eligible,p_next)::text,'UTF8')),'hex') WHERE k=tracker_passkey.scope_key() AND generation=g AND cap=p_cap AND nonce=p_nonce AND credential_id=p_id AND counter=p_prior AND backup_eligible=p_backup AND stage='possession' AND expires>clock_timestamp() RETURNING fingerprint INTO f;
 IF NOT FOUND THEN RAISE EXCEPTION 'Denied'; END IF; RETURN f;
END $$;
CREATE FUNCTION tracker_passkey.approve(p_fingerprint text) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$ DECLARE g bigint; BEGIN
 IF NOT pg_has_role(session_user,'tracker_release_approver','MEMBER') OR pg_has_role(session_user,'tracker_release_operator','MEMBER') THEN RAISE EXCEPTION 'Denied'; END IF;
 g:=tracker_passkey.lock_scope(); UPDATE tracker_passkey.enrollment SET stage='reviewed' WHERE k=tracker_passkey.scope_key() AND generation=g AND stage='verified' AND fingerprint=p_fingerprint AND expires>clock_timestamp(); IF NOT FOUND THEN RAISE EXCEPTION 'Denied'; END IF;
 INSERT INTO tracker_passkey.event(kind,generation) VALUES('credential_reviewed',g);
END $$;
CREATE FUNCTION tracker_passkey.activate(p_fingerprint text) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$ DECLARE g bigint; BEGIN
 IF NOT pg_has_role(session_user,'tracker_release_operator','MEMBER') OR pg_has_role(session_user,'tracker_release_approver','MEMBER') THEN RAISE EXCEPTION 'Denied'; END IF;
 g:=tracker_passkey.lock_scope(); INSERT INTO tracker_passkey.credential SELECT k,generation,credential_id,public_key,handle,counter,backup_eligible FROM tracker_passkey.enrollment WHERE k=tracker_passkey.scope_key() AND generation=g AND stage='reviewed' AND fingerprint=p_fingerprint AND expires>clock_timestamp(); IF NOT FOUND THEN RAISE EXCEPTION 'Denied'; END IF;
 DELETE FROM tracker_passkey.enrollment WHERE k=tracker_passkey.scope_key(); INSERT INTO tracker_passkey.event(kind,generation) VALUES('credential_activated',g);
END $$;
CREATE FUNCTION tracker_passkey.begin_assertion(p_binding text,p_nonce text,p_replay text,p_ciphertext text) RETURNS TABLE(credential_id text, public_key bytea, handle text,counter bigint,backup_eligible boolean) LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$ DECLARE g bigint; BEGIN
 g:=tracker_passkey.lock_scope(); DELETE FROM tracker_passkey.challenge WHERE expires<=clock_timestamp(); DELETE FROM tracker_passkey.proof WHERE expires<=clock_timestamp(); IF (SELECT count(*) FROM tracker_passkey.challenge)>=12 OR (SELECT count(*) FROM tracker_passkey.proof)>=12 OR EXISTS(SELECT 1 FROM public.tracker_replays WHERE digest=p_replay) THEN RAISE EXCEPTION 'Denied'; END IF; INSERT INTO tracker_passkey.challenge SELECT p_binding,k,g,p_nonce,p_replay,p_ciphertext,c.credential_id,c.counter,clock_timestamp()+interval '2 minutes' FROM tracker_passkey.credential c WHERE c.k=tracker_passkey.scope_key() AND c.generation=g;
 IF NOT FOUND THEN RAISE EXCEPTION 'Denied'; END IF;
 RETURN QUERY SELECT c.credential_id,c.public_key,c.handle,c.counter,c.backup_eligible FROM tracker_passkey.credential c WHERE c.k=tracker_passkey.scope_key() AND c.generation=g;
END $$;
CREATE FUNCTION tracker_passkey.consume_assertion(p_binding text,p_nonce text,p_id text,p_prior bigint,p_next bigint,p_backup boolean,p_proof text) RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$ DECLARE g bigint; r tracker_passkey.challenge%ROWTYPE; BEGIN
 g:=tracker_passkey.lock_scope();
 IF p_prior IS NULL OR p_next IS NULL OR p_next NOT BETWEEN 0 AND 4294967295 OR NOT ((p_prior=0 AND p_next=0) OR p_next>p_prior) THEN RAISE EXCEPTION 'Denied'; END IF;
 DELETE FROM tracker_passkey.challenge WHERE binding=p_binding AND k=tracker_passkey.scope_key() AND generation=g AND nonce=p_nonce AND credential_id=p_id AND counter=p_prior AND expires>clock_timestamp() RETURNING * INTO r;
 IF NOT FOUND THEN RAISE EXCEPTION 'Denied'; END IF;
 UPDATE tracker_passkey.credential SET counter=p_next WHERE k=tracker_passkey.scope_key() AND generation=g AND credential_id=p_id AND counter=p_prior AND backup_eligible=p_backup; IF NOT FOUND THEN RAISE EXCEPTION 'Denied'; END IF;
 INSERT INTO tracker_passkey.proof VALUES(p_proof,tracker_passkey.scope_key(),g,r.replay,least(r.expires,clock_timestamp()+interval '60 seconds'));
 RETURN r.ciphertext;
END $$;
CREATE FUNCTION tracker_passkey.issue(p_proof text,p_replay text,p_session text,p_claims jsonb,p_expires bigint) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$ DECLARE g bigint; ms bigint; BEGIN
 g:=tracker_passkey.lock_scope(); ms:=floor(extract(epoch FROM clock_timestamp())*1000)::bigint;
 IF p_claims IS DISTINCT FROM tracker_passkey.scope_claims() OR p_session IS NULL OR p_session !~ '^[0-9a-f]{64}$' OR p_expires IS NULL OR p_expires<=ms OR p_expires>ms+900000 THEN RAISE EXCEPTION 'Denied'; END IF;
 DELETE FROM tracker_passkey.proof WHERE digest=p_proof AND k=tracker_passkey.scope_key() AND generation=g AND replay=p_replay AND expires>clock_timestamp(); IF NOT FOUND THEN RAISE EXCEPTION 'Denied'; END IF;
 INSERT INTO public.tracker_bootstrap_proofs VALUES(p_proof); INSERT INTO public.tracker_replays VALUES(p_replay); INSERT INTO public.tracker_sessions VALUES(p_session,p_claims,p_expires); INSERT INTO tracker_passkey.session_binding VALUES(p_session,tracker_passkey.scope_key(),g);
END $$;
CREATE FUNCTION tracker_passkey.lookup(p_session text) RETURNS jsonb LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$ SELECT s.claims FROM public.tracker_sessions s JOIN tracker_passkey.session_binding b USING(digest) JOIN tracker_passkey.scope k ON k.k=b.k AND k.generation=b.generation AND k.enabled WHERE s.digest=p_session AND s.expires>floor(extract(epoch FROM clock_timestamp())*1000)::bigint AND NOT EXISTS(SELECT 1 FROM public.tracker_disabled_grants d WHERE d.scope=k.k) $$;
CREATE FUNCTION tracker_passkey.revoke_scope() RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$ DECLARE g bigint; BEGIN
 IF NOT pg_has_role(session_user,'tracker_release_operator','MEMBER') OR pg_has_role(session_user,'tracker_release_approver','MEMBER') THEN RAISE EXCEPTION 'Denied'; END IF;
 IF tracker_passkey.scope_key() IS NULL THEN RAISE EXCEPTION 'Denied'; END IF; PERFORM pg_advisory_xact_lock(hashtextextended(tracker_passkey.scope_key(),0)); UPDATE tracker_passkey.scope SET enabled=false,generation=generation+1 WHERE k=tracker_passkey.scope_key() AND enabled RETURNING generation INTO g; IF NOT FOUND THEN RAISE EXCEPTION 'Denied'; END IF;
 INSERT INTO public.tracker_disabled_grants VALUES(tracker_passkey.scope_key()) ON CONFLICT DO NOTHING;
 DELETE FROM public.tracker_sessions WHERE digest IN (SELECT digest FROM tracker_passkey.session_binding WHERE k=tracker_passkey.scope_key());
 DELETE FROM tracker_passkey.challenge; DELETE FROM tracker_passkey.proof; DELETE FROM tracker_passkey.enrollment; DELETE FROM tracker_passkey.credential; INSERT INTO tracker_passkey.event(kind,generation) VALUES('scope_revoked',g);
END $$;

CREATE FUNCTION tracker_passkey.get_enrollment(p_cap text,p_nonce text,p_stage text,p_context text) RETURNS TABLE(credential_id text,public_key bytea,handle text,counter bigint,backup_eligible boolean) LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$ DECLARE g bigint; BEGIN
 g:=tracker_passkey.lock_scope();
 RETURN QUERY SELECT e.credential_id,e.public_key,e.handle,e.counter,e.backup_eligible FROM tracker_passkey.enrollment e WHERE e.k=tracker_passkey.scope_key() AND e.generation=g AND e.cap=p_cap AND e.context_digest=p_context AND e.nonce=p_nonce AND e.stage=p_stage AND e.expires>clock_timestamp() AND p_stage IN('registering','possession');
END $$;
CREATE FUNCTION tracker_passkey.get_assertion(p_binding text,p_nonce text) RETURNS TABLE(credential_id text,public_key bytea,handle text,counter bigint,backup_eligible boolean) LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$ DECLARE g bigint; BEGIN
 g:=tracker_passkey.lock_scope();
 RETURN QUERY SELECT c.credential_id,c.public_key,c.handle,c.counter,c.backup_eligible FROM tracker_passkey.challenge h JOIN tracker_passkey.credential c ON c.k=h.k AND c.generation=h.generation AND c.credential_id=h.credential_id AND c.counter=h.counter WHERE h.binding=p_binding AND h.nonce=p_nonce AND h.generation=g AND h.expires>clock_timestamp() AND h.k=tracker_passkey.scope_key();
END $$;
CREATE FUNCTION tracker_passkey.revoke_session(p_digest text) RETURNS void LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$ DELETE FROM public.tracker_sessions WHERE digest=p_digest AND EXISTS(SELECT 1 FROM tracker_passkey.session_binding b WHERE b.digest=p_digest AND b.k=tracker_passkey.scope_key()) $$;
CREATE FUNCTION tracker_passkey.sweep() RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$ BEGIN
 PERFORM tracker_passkey.lock_scope();
 DELETE FROM tracker_passkey.challenge WHERE expires<=clock_timestamp();
 DELETE FROM tracker_passkey.proof WHERE expires<=clock_timestamp();
 DELETE FROM tracker_passkey.enrollment WHERE expires<=clock_timestamp();
 DELETE FROM public.tracker_sessions WHERE digest IN(SELECT b.digest FROM tracker_passkey.session_binding b WHERE b.k=tracker_passkey.scope_key()) AND expires<=floor(extract(epoch FROM clock_timestamp())*1000)::bigint;
END $$;

REVOKE ALL ON ALL FUNCTIONS IN SCHEMA tracker_passkey FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tracker_passkey.begin_enrollment(text,text),tracker_passkey.activate(text),tracker_passkey.revoke_scope() TO tracker_release_operator;
GRANT EXECUTE ON FUNCTION tracker_passkey.approve(text) TO tracker_release_approver;
GRANT EXECUTE ON FUNCTION tracker_passkey.begin_registration(text,text,text),tracker_passkey.stage_registration(text,text,text,text,bytea,bigint,boolean,text),tracker_passkey.confirm_possession(text,text,text,bigint,bigint,boolean),tracker_passkey.begin_assertion(text,text,text,text),tracker_passkey.consume_assertion(text,text,text,bigint,bigint,boolean,text),tracker_passkey.issue(text,text,text,jsonb,bigint),tracker_passkey.lookup(text) TO tracker_auth;

GRANT EXECUTE ON FUNCTION tracker_passkey.get_enrollment(text,text,text,text),tracker_passkey.get_assertion(text,text),tracker_passkey.revoke_session(text),tracker_passkey.sweep() TO tracker_auth;
RESET ROLE;
REVOKE REFERENCES(digest) ON public.tracker_sessions FROM tracker_passkey_owner;
-- The permanent migration must remove the temporary role membership and verify
-- exact owner privileges, function definitions and ACLs; no app membership.
REVOKE tracker_passkey_owner FROM CURRENT_USER;
ROLLBACK;
