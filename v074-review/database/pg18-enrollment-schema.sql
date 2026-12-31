-- Isolated fictional enrollment/recovery rehearsal only, NOT a production migration.
-- All functions use pinned principal/contact policy and independent login roles.
CREATE ROLE review074_enrollment_operator NOLOGIN NOSUPERUSER NOBYPASSRLS;
CREATE ROLE review074_enrollment_approver NOLOGIN NOSUPERUSER NOBYPASSRLS;
GRANT USAGE ON SCHEMA review074 TO review074_enrollment_operator,review074_enrollment_approver;
GRANT SELECT ON public.tracker_release_gate TO review074_owner;
SET ROLE review074_owner;
CREATE TABLE review074.enrollment(
 account_id bigint NOT NULL,user_id bigint NOT NULL,person_id bigint NOT NULL,deal_id bigint NOT NULL,generation bigint NOT NULL,policy_digest text NOT NULL,
 cap text NOT NULL UNIQUE CHECK(cap~'^[0-9a-f]{64}$'),handle text NOT NULL CHECK(handle~'^[A-Za-z0-9_-]{43}$'),
 expires_at timestamptz NOT NULL,operator_name name NOT NULL,approver_name name,
 stage text NOT NULL CHECK(stage IN('approved','registering','possession','verified','reviewed')),
 context_digest text CHECK(context_digest~'^[0-9a-f]{64}$'),nonce_digest text CHECK(nonce_digest~'^[0-9a-f]{64}$'),
 credential_id text CHECK(credential_id~'^[A-Za-z0-9_-]{1,128}$'),public_key bytea CHECK(octet_length(public_key) BETWEEN 24 AND 1536),
 sign_count bigint CHECK(sign_count BETWEEN 0 AND 4294967295),backup boolean,fingerprint text CHECK(fingerprint~'^[0-9a-f]{64}$'),
 PRIMARY KEY(account_id,user_id,policy_digest),
 FOREIGN KEY(account_id,user_id,person_id,deal_id,generation,policy_digest) REFERENCES review074.contact_grant,
 CHECK(approver_name IS NULL OR operator_name<>approver_name)
);
CREATE FUNCTION review074.enrollment_gate_closed() RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET lock_timeout='2s' AS $$
BEGIN
 PERFORM pg_advisory_xact_lock_shared(490049);
 RETURN EXISTS(SELECT 1 FROM public.tracker_release_gate WHERE id=1 AND NOT enabled AND NOT draining);
END $$;
CREATE FUNCTION review074.enrollment_role(kind text) RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT CASE kind
 WHEN 'operator' THEN pg_has_role(session_user,'review074_enrollment_operator','MEMBER') AND NOT pg_has_role(session_user,'review074_enrollment_approver','MEMBER') AND NOT pg_has_role(session_user,'review074_auth','MEMBER')
 WHEN 'approver' THEN pg_has_role(session_user,'review074_enrollment_approver','MEMBER') AND NOT pg_has_role(session_user,'review074_enrollment_operator','MEMBER') AND NOT pg_has_role(session_user,'review074_auth','MEMBER')
 WHEN 'auth' THEN pg_has_role(session_user,'review074_auth','MEMBER') AND NOT pg_has_role(session_user,'review074_enrollment_operator','MEMBER') AND NOT pg_has_role(session_user,'review074_enrollment_approver','MEMBER') ELSE false END
$$;
-- Helper locks the exact present principal/contact and ensures current grant.
CREATE FUNCTION review074.enrollment_grant(a bigint,u bigint,p bigint,d bigint,g bigint,k text) RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET lock_timeout='2s' AS $$
BEGIN
 PERFORM pg_advisory_xact_lock(hashtextextended(a::text||':'||u::text,0));
 PERFORM 1 FROM review074.contact_grant gr JOIN review074.principal pr USING(account_id,user_id,policy_digest)
 WHERE (gr.account_id,gr.user_id,gr.person_id,gr.deal_id,gr.generation,gr.policy_digest)=(a,u,p,d,g,k) AND gr.enabled AND NOT gr.can_edit AND pr.enabled AND pr.expires_at>clock_timestamp() FOR SHARE OF pr,gr;
 RETURN FOUND;
END $$;
CREATE FUNCTION review074.enrollment_approve_start(a bigint,u bigint,p bigint,d bigint,g bigint,k text,c text,h text) RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET lock_timeout='2s' AS $$
DECLARE expiry timestamptz;
BEGIN
 IF NOT review074.enrollment_role('operator') OR NOT review074.enrollment_gate_closed() OR NOT review074.enrollment_grant(a,u,p,d,g,k) OR c IS NULL OR c!~'^[0-9a-f]{64}$' OR h IS NULL OR h!~'^[A-Za-z0-9_-]{43}$' THEN RETURN false; END IF;
 IF EXISTS(SELECT FROM review074.credential cr WHERE (cr.account_id,cr.user_id,cr.policy_digest)=(a,u,k)) THEN RETURN false; END IF;
 DELETE FROM review074.enrollment e WHERE (e.account_id,e.user_id,e.policy_digest)=(a,u,k) AND e.expires_at<=clock_timestamp();
 IF EXISTS(SELECT FROM review074.enrollment e WHERE (e.account_id,e.user_id,e.policy_digest)=(a,u,k)) THEN RETURN false; END IF;
 SELECT pr.expires_at INTO expiry FROM review074.principal pr WHERE (pr.account_id,pr.user_id,pr.policy_digest)=(a,u,k);
 INSERT INTO review074.enrollment(account_id,user_id,person_id,deal_id,generation,policy_digest,cap,handle,expires_at,operator_name,stage)
 VALUES(a,u,p,d,g,k,c,h,least(expiry,clock_timestamp()+interval '3 minutes'),session_user,'approved');
 RETURN true;
END $$;
CREATE FUNCTION review074.enrollment_begin(c text,n text,x text,a bigint,u bigint,p bigint,d bigint,g bigint,k text) RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET lock_timeout='2s' AS $$
DECLARE h text;
BEGIN
 IF NOT review074.enrollment_role('auth') OR NOT review074.enrollment_gate_closed() OR NOT review074.enrollment_grant(a,u,p,d,g,k) OR n IS NULL OR n!~'^[0-9a-f]{64}$' OR x IS NULL OR x!~'^[0-9a-f]{64}$' THEN RETURN NULL; END IF;
 UPDATE review074.enrollment e SET stage='registering',nonce_digest=n,context_digest=x WHERE (e.account_id,e.user_id,e.person_id,e.deal_id,e.generation,e.policy_digest)=(a,u,p,d,g,k) AND e.cap=c AND e.stage='approved' AND e.expires_at>clock_timestamp() RETURNING e.handle INTO h;
 RETURN h;
END $$;
CREATE FUNCTION review074.enrollment_get(c text,n text,x text,wanted text,a bigint,u bigint,p bigint,d bigint,g bigint,k text)
 RETURNS TABLE(handle text,id text,key bytea,counter bigint,backup boolean)
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET lock_timeout='2s' AS $$
BEGIN
 IF NOT review074.enrollment_role('auth') OR NOT review074.enrollment_gate_closed() OR NOT review074.enrollment_grant(a,u,p,d,g,k) OR wanted NOT IN('registering','possession') THEN RETURN; END IF;
 RETURN QUERY SELECT e.handle,e.credential_id,e.public_key,e.sign_count,e.backup FROM review074.enrollment e WHERE (e.account_id,e.user_id,e.person_id,e.deal_id,e.generation,e.policy_digest)=(a,u,p,d,g,k) AND e.cap=c AND e.nonce_digest=n AND e.context_digest=x AND e.stage=wanted AND e.expires_at>clock_timestamp();
END $$;
CREATE FUNCTION review074.enrollment_stage(c text,n text,x text,a bigint,u bigint,p bigint,d bigint,g bigint,k text,h text,cid text,pub bytea,cnt bigint,be boolean,next_nonce text) RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET lock_timeout='2s' AS $$
BEGIN
 IF NOT review074.enrollment_role('auth') OR NOT review074.enrollment_gate_closed() OR NOT review074.enrollment_grant(a,u,p,d,g,k) OR cid IS NULL OR cid!~'^[A-Za-z0-9_-]{1,128}$' OR pub IS NULL OR octet_length(pub) NOT BETWEEN 24 AND 1536 OR cnt IS NULL OR cnt NOT BETWEEN 0 AND 4294967295 OR be IS NULL OR next_nonce IS NULL OR next_nonce!~'^[0-9a-f]{64}$' OR next_nonce=n THEN RETURN false; END IF;
 IF EXISTS(SELECT FROM review074.credential cr WHERE cr.credential_id=cid) THEN RETURN false; END IF;
 UPDATE review074.enrollment e SET stage='possession',credential_id=cid,public_key=pub,sign_count=cnt,backup=be,nonce_digest=next_nonce WHERE (e.account_id,e.user_id,e.person_id,e.deal_id,e.generation,e.policy_digest)=(a,u,p,d,g,k) AND e.cap=c AND e.nonce_digest=n AND e.context_digest=x AND e.handle=h AND e.stage='registering' AND e.expires_at>clock_timestamp();
 RETURN FOUND;
END $$;
CREATE FUNCTION review074.enrollment_possess(c text,n text,x text,a bigint,u bigint,p bigint,d bigint,g bigint,k text,cid text,prior bigint,next_count bigint,be boolean) RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET lock_timeout='2s' AS $$
DECLARE f text;
BEGIN
 IF NOT review074.enrollment_role('auth') OR NOT review074.enrollment_gate_closed() OR NOT review074.enrollment_grant(a,u,p,d,g,k) OR prior IS NULL OR next_count IS NULL OR prior<0 OR next_count>4294967295 OR NOT ((prior=0 AND next_count=0) OR next_count>prior) THEN RETURN NULL; END IF;
 UPDATE review074.enrollment e SET stage='verified',sign_count=next_count,nonce_digest=NULL,fingerprint=encode(sha256(convert_to(jsonb_build_array(a,u,p,d,g,k,e.credential_id,encode(e.public_key,'hex'),e.handle,e.backup,next_count)::text,'UTF8')),'hex') WHERE (e.account_id,e.user_id,e.person_id,e.deal_id,e.generation,e.policy_digest)=(a,u,p,d,g,k) AND e.cap=c AND e.nonce_digest=n AND e.context_digest=x AND e.credential_id=cid AND e.sign_count=prior AND e.backup=be AND e.stage='possession' AND e.expires_at>clock_timestamp() RETURNING e.fingerprint INTO f;
 RETURN f;
END $$;
CREATE FUNCTION review074.enrollment_review(a bigint,u bigint,p bigint,d bigint,g bigint,k text,f text) RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET lock_timeout='2s' AS $$
BEGIN
 IF NOT review074.enrollment_role('approver') OR NOT review074.enrollment_gate_closed() OR NOT review074.enrollment_grant(a,u,p,d,g,k) THEN RETURN false; END IF;
 UPDATE review074.enrollment e SET stage='reviewed',approver_name=session_user WHERE (e.account_id,e.user_id,e.person_id,e.deal_id,e.generation,e.policy_digest)=(a,u,p,d,g,k) AND e.stage='verified' AND e.fingerprint=f AND e.operator_name<>session_user AND e.expires_at>clock_timestamp();
 RETURN FOUND;
END $$;
CREATE FUNCTION review074.enrollment_activate(a bigint,u bigint,p bigint,d bigint,g bigint,k text,f text) RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET lock_timeout='2s' AS $$
DECLARE e review074.enrollment%ROWTYPE;
BEGIN
 IF NOT review074.enrollment_role('operator') OR NOT review074.enrollment_gate_closed() OR NOT review074.enrollment_grant(a,u,p,d,g,k) THEN RETURN false; END IF;
 IF EXISTS(SELECT FROM review074.credential cr WHERE (cr.account_id,cr.user_id,cr.policy_digest)=(a,u,k)) THEN RETURN false; END IF;
 DELETE FROM review074.enrollment row_e WHERE (row_e.account_id,row_e.user_id,row_e.person_id,row_e.deal_id,row_e.generation,row_e.policy_digest)=(a,u,p,d,g,k) AND row_e.stage='reviewed' AND row_e.fingerprint=f AND row_e.operator_name=session_user AND row_e.approver_name<>session_user AND row_e.expires_at>clock_timestamp() RETURNING * INTO e;
 IF NOT FOUND THEN RETURN false; END IF;
 INSERT INTO review074.credential VALUES(a,u,k,e.credential_id,e.public_key,e.handle,e.sign_count,e.backup);
 RETURN true;
END $$;
-- Emergency revoke is deliberately one-way and fail-closed. No secret recovery or re-enable.
-- First close/drain gate through existing independent protocol; then remove all principal credentials and sessions.
CREATE FUNCTION review074.enrollment_revoke(a bigint,u bigint,k text) RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET lock_timeout='2s' AS $$
BEGIN
 IF NOT review074.enrollment_role('operator') OR NOT review074.enrollment_gate_closed() THEN RETURN false; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(a::text||':'||u::text,0));
 UPDATE review074.principal pr SET enabled=false WHERE (pr.account_id,pr.user_id,pr.policy_digest)=(a,u,k) AND pr.enabled;
 IF NOT FOUND THEN RETURN false; END IF;
 DELETE FROM review074.session s WHERE (s.account_id,s.user_id,s.policy_digest)=(a,u,k);
 DELETE FROM review074.proof s WHERE (s.account_id,s.user_id,s.policy_digest)=(a,u,k);
 DELETE FROM review074.challenge s WHERE (s.account_id,s.user_id,s.policy_digest)=(a,u,k);
 DELETE FROM review074.enrollment s WHERE (s.account_id,s.user_id,s.policy_digest)=(a,u,k);
 DELETE FROM review074.credential s WHERE (s.account_id,s.user_id,s.policy_digest)=(a,u,k);
 RETURN true;
END $$;
REVOKE ALL ON review074.enrollment FROM PUBLIC,review074_auth,review074_runtime,review074_control,review074_enrollment_operator,review074_enrollment_approver;
REVOKE ALL ON FUNCTION review074.enrollment_gate_closed(),review074.enrollment_role(text),review074.enrollment_grant(bigint,bigint,bigint,bigint,bigint,text),
 review074.enrollment_approve_start(bigint,bigint,bigint,bigint,bigint,text,text,text),review074.enrollment_begin(text,text,text,bigint,bigint,bigint,bigint,bigint,text),
 review074.enrollment_get(text,text,text,text,bigint,bigint,bigint,bigint,bigint,text),review074.enrollment_stage(text,text,text,bigint,bigint,bigint,bigint,bigint,text,text,text,bytea,bigint,boolean,text),
 review074.enrollment_possess(text,text,text,bigint,bigint,bigint,bigint,bigint,text,text,bigint,bigint,boolean),review074.enrollment_review(bigint,bigint,bigint,bigint,bigint,text,text),
 review074.enrollment_activate(bigint,bigint,bigint,bigint,bigint,text,text),review074.enrollment_revoke(bigint,bigint,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION review074.enrollment_approve_start(bigint,bigint,bigint,bigint,bigint,text,text,text),review074.enrollment_activate(bigint,bigint,bigint,bigint,bigint,text,text),review074.enrollment_revoke(bigint,bigint,text) TO review074_enrollment_operator;
GRANT EXECUTE ON FUNCTION review074.enrollment_review(bigint,bigint,bigint,bigint,bigint,text,text) TO review074_enrollment_approver;
GRANT EXECUTE ON FUNCTION review074.enrollment_begin(text,text,text,bigint,bigint,bigint,bigint,bigint,text),review074.enrollment_get(text,text,text,text,bigint,bigint,bigint,bigint,bigint,text),review074.enrollment_stage(text,text,text,bigint,bigint,bigint,bigint,bigint,text,text,text,bytea,bigint,boolean,text),review074.enrollment_possess(text,text,text,bigint,bigint,bigint,bigint,bigint,text,text,bigint,bigint,boolean) TO review074_auth;
RESET ROLE;
