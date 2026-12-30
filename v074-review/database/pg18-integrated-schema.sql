-- Adds only synthetic integration objects to the already rehearsed review074 schema.
-- Not a production migration. The lab runner uses a network-disabled disposable cluster.
SET ROLE review074_owner;
CREATE TABLE review074.credential(
 account_id bigint NOT NULL,user_id bigint NOT NULL,policy_digest text NOT NULL,
 credential_id text NOT NULL UNIQUE CHECK(credential_id~'^[A-Za-z0-9_-]{1,128}$'),
 public_key bytea NOT NULL CHECK(octet_length(public_key) BETWEEN 24 AND 1536),
 handle text NOT NULL CHECK(handle~'^[A-Za-z0-9_-]{43}$'),
 sign_count bigint NOT NULL CHECK(sign_count BETWEEN 0 AND 4294967295),
 backup boolean NOT NULL,PRIMARY KEY(account_id,user_id,policy_digest),
 FOREIGN KEY(account_id,user_id,policy_digest) REFERENCES review074.principal);
CREATE TABLE review074.challenge(
 binding_digest text PRIMARY KEY CHECK(binding_digest~'^[a-f0-9]{64}$'),
 nonce_digest text NOT NULL UNIQUE CHECK(nonce_digest~'^[a-f0-9]{64}$'),
 context_digest text NOT NULL CHECK(context_digest~'^[a-f0-9]{64}$'),
 account_id bigint NOT NULL,user_id bigint NOT NULL,person_id bigint NOT NULL,deal_id bigint NOT NULL,
 generation bigint NOT NULL,policy_digest text NOT NULL,
 credential_id text NOT NULL REFERENCES review074.credential(credential_id),
 prior_counter bigint NOT NULL,backup boolean NOT NULL,expires_at timestamptz NOT NULL,
 FOREIGN KEY(account_id,user_id,person_id,deal_id,generation,policy_digest) REFERENCES review074.contact_grant);
CREATE FUNCTION review074.begin_assertion(b text,n text,x text,a bigint,u bigint,p bigint,d bigint,g bigint,k text,e timestamptz)
 RETURNS TABLE(id text,key bytea,handle text,counter bigint,backup boolean)
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET lock_timeout='2s' AS $$
DECLARE now_at timestamptz:=clock_timestamp(); c review074.credential%ROWTYPE; expiry timestamptz;
BEGIN
 IF e IS NULL OR e<=now_at OR e>now_at+interval '60 seconds' THEN RETURN; END IF;
 -- Serialize admission and cap outstanding challenges for the exact principal.
 PERFORM pg_advisory_xact_lock(hashtextextended(a::text||':'||u::text,0));
 SELECT pr.expires_at INTO expiry FROM review074.contact_grant gr JOIN review074.principal pr USING(account_id,user_id,policy_digest)
 WHERE (gr.account_id,gr.user_id,gr.person_id,gr.deal_id,gr.generation,gr.policy_digest)=(a,u,p,d,g,k) AND gr.enabled AND NOT gr.can_edit AND pr.enabled AND pr.expires_at>now_at FOR SHARE OF gr,pr;
 IF NOT FOUND OR e>expiry THEN RETURN; END IF;
 SELECT cr.* INTO c FROM review074.credential cr WHERE (cr.account_id,cr.user_id,cr.policy_digest)=(a,u,k) FOR SHARE;
 IF NOT FOUND THEN RETURN; END IF;
 DELETE FROM review074.challenge h WHERE h.account_id=a AND h.user_id=u AND h.expires_at<=now_at;
 IF (SELECT count(*) FROM review074.challenge h WHERE h.account_id=a AND h.user_id=u)>=15 THEN RETURN; END IF;
 INSERT INTO review074.challenge VALUES(b,n,x,a,u,p,d,g,k,c.credential_id,c.sign_count,c.backup,e);
 RETURN QUERY SELECT c.credential_id,c.public_key,c.handle,c.sign_count,c.backup;
END $$;
CREATE FUNCTION review074.get_assertion(b text,n text)
 RETURNS TABLE(account_id bigint,user_id bigint,person_id bigint,deal_id bigint,generation bigint,policy_digest text,context_digest text,expires_ms bigint,id text,key bytea,handle text,counter bigint,backup boolean)
 LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT h.account_id,h.user_id,h.person_id,h.deal_id,h.generation,h.policy_digest,h.context_digest,floor(extract(epoch FROM h.expires_at)*1000)::bigint,c.credential_id,c.public_key,c.handle,c.sign_count,c.backup
 FROM review074.challenge h JOIN review074.credential c ON (c.account_id,c.user_id,c.policy_digest,c.credential_id,c.sign_count,c.backup)=(h.account_id,h.user_id,h.policy_digest,h.credential_id,h.prior_counter,h.backup)
 JOIN review074.contact_grant gr ON (gr.account_id,gr.user_id,gr.person_id,gr.deal_id,gr.generation,gr.policy_digest)=(h.account_id,h.user_id,h.person_id,h.deal_id,h.generation,h.policy_digest)
 JOIN review074.principal pr ON (pr.account_id,pr.user_id,pr.policy_digest)=(h.account_id,h.user_id,h.policy_digest)
 WHERE h.binding_digest=b AND h.nonce_digest=n AND h.expires_at>clock_timestamp() AND gr.enabled AND NOT gr.can_edit AND pr.enabled AND pr.expires_at>clock_timestamp()
$$;
CREATE FUNCTION review074.consume_assertion(b text,n text,x text,a bigint,u bigint,p bigint,d bigint,g bigint,k text,cid text,prior bigint,next_count bigint,be boolean,proof text,e timestamptz)
 RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET lock_timeout='2s' AS $$
DECLARE now_at timestamptz:=clock_timestamp(); h review074.challenge%ROWTYPE; c review074.credential%ROWTYPE;
BEGIN
 IF prior IS NULL OR next_count IS NULL OR prior<0 OR next_count>4294967295 OR NOT ((prior=0 AND next_count=0) OR next_count>prior) OR e IS NULL OR e<=now_at OR e>now_at+interval '50 seconds' THEN RETURN false; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(a::text||':'||u::text,0));
 PERFORM 1 FROM review074.contact_grant gr JOIN review074.principal pr USING(account_id,user_id,policy_digest) WHERE (gr.account_id,gr.user_id,gr.person_id,gr.deal_id,gr.generation,gr.policy_digest)=(a,u,p,d,g,k) AND gr.enabled AND NOT gr.can_edit AND pr.enabled AND pr.expires_at>now_at FOR SHARE OF gr,pr;
 IF NOT FOUND THEN RETURN false; END IF;
 SELECT cr.* INTO c FROM review074.credential cr WHERE (cr.account_id,cr.user_id,cr.policy_digest,cr.credential_id,cr.sign_count,cr.backup)=(a,u,k,cid,prior,be) FOR UPDATE;
 IF NOT FOUND THEN RETURN false; END IF;
 DELETE FROM review074.challenge ch WHERE (ch.binding_digest,ch.nonce_digest,ch.context_digest,ch.account_id,ch.user_id,ch.person_id,ch.deal_id,ch.generation,ch.policy_digest,ch.credential_id,ch.prior_counter,ch.backup)=(b,n,x,a,u,p,d,g,k,cid,prior,be) AND ch.expires_at>now_at AND e<=ch.expires_at RETURNING * INTO h;
 IF NOT FOUND THEN RETURN false; END IF;
 UPDATE review074.credential cr SET sign_count=next_count WHERE (cr.account_id,cr.user_id,cr.policy_digest,cr.credential_id,cr.sign_count)=(a,u,k,cid,prior);
 IF NOT FOUND THEN RAISE EXCEPTION 'atomic counter mismatch'; END IF;
 INSERT INTO review074.proof VALUES(proof,a,u,p,d,g,k,x,e);
 RETURN true;
END $$;
CREATE FUNCTION review074.current_grant(a bigint,u bigint,p bigint,d bigint) RETURNS jsonb LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT jsonb_build_object('accountId',gr.account_id,'userId',gr.user_id,'personId',gr.person_id,'dealId',gr.deal_id,'generation',gr.generation,'enabled',gr.enabled AND pr.enabled AND pr.expires_at>clock_timestamp(),'canEdit',gr.can_edit)
 FROM review074.contact_grant gr JOIN review074.principal pr USING(account_id,user_id,policy_digest)
 WHERE (gr.account_id,gr.user_id,gr.person_id,gr.deal_id)=(a,u,p,d)
$$;
CREATE FUNCTION review074.revoke_session(s text) RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 WITH removed AS (DELETE FROM review074.session WHERE digest=s RETURNING 1) SELECT EXISTS(SELECT FROM removed)
$$;
REVOKE ALL ON ALL TABLES IN SCHEMA review074 FROM PUBLIC,review074_auth,review074_runtime,review074_control;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA review074 FROM PUBLIC;
GRANT EXECUTE ON FUNCTION review074.begin_assertion(text,text,text,bigint,bigint,bigint,bigint,bigint,text,timestamptz), review074.get_assertion(text,text),review074.consume_assertion(text,text,text,bigint,bigint,bigint,bigint,bigint,text,text,bigint,bigint,boolean,text,timestamptz),review074.current_grant(bigint,bigint,bigint,bigint),review074.revoke_session(text) TO review074_auth;
RESET ROLE;
