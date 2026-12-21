-- Apply only to the independently verified isolated fictional database, after V0.6.2 seed.
BEGIN;
DO $$ BEGIN
 IF current_database()<>'tracker_staging' OR NOT EXISTS(SELECT 1 FROM tracker_release_gate WHERE id=1 AND NOT enabled AND draining)
 OR EXISTS(SELECT 1 FROM transaction_records WHERE account_id<>621)
 THEN RAISE EXCEPTION 'Wrong isolated fixture'; END IF;
END $$;
CREATE ROLE tracker_local_manager NOLOGIN NOSUPERUSER NOBYPASSRLS;
CREATE TABLE tracker_local_events (
 account_id bigint NOT NULL CHECK(account_id=621), deal_id bigint NOT NULL CHECK(deal_id IN (624,625) OR deal_id BETWEEN 630 AND 729),
 serial_no integer NOT NULL CHECK(serial_no>0), action text NOT NULL CHECK(action IN ('created','archived','restored')),
 actor_id bigint NOT NULL CHECK(actor_id=622), changed_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(account_id,deal_id,serial_no), FOREIGN KEY(account_id,deal_id) REFERENCES transaction_records(account_id,deal_id)
);
ALTER TABLE tracker_local_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE tracker_local_events FORCE ROW LEVEL SECURITY;
REVOKE ALL ON tracker_local_events FROM PUBLIC;
GRANT SELECT ON tracker_local_events TO tracker_runtime,tracker_local_manager;
GRANT INSERT ON tracker_local_events TO tracker_local_manager;
GRANT SELECT,INSERT ON transaction_records,transaction_access TO tracker_local_manager;
GRANT SELECT ON tracker_release_gate TO tracker_local_manager;
CREATE POLICY local_events_read ON tracker_local_events FOR SELECT USING (current_user='tracker_local_manager' OR account_id::text=current_setting('tracker.account',true) AND current_setting('tracker.user',true)='622' AND current_setting('tracker.person',true)='623');
CREATE POLICY local_events_insert ON tracker_local_events FOR INSERT TO tracker_local_manager WITH CHECK (account_id=621 AND actor_id=622);
CREATE POLICY local_records_read ON transaction_records FOR SELECT TO tracker_local_manager USING (account_id=621);
CREATE POLICY local_records_insert ON transaction_records FOR INSERT TO tracker_local_manager WITH CHECK (account_id=621 AND deal_id BETWEEN 630 AND 729);
CREATE POLICY local_access_insert ON transaction_access FOR INSERT TO tracker_local_manager WITH CHECK (account_id=621 AND user_id=622 AND person_id=623 AND deal_id BETWEEN 630 AND 729 AND can_edit);
CREATE FUNCTION tracker_local_create(address text, client text, side text) RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$
DECLARE ident bigint; vals jsonb;
BEGIN
 IF session_user<>'tracker_staging_runtime' OR current_setting('tracker.account',true) IS DISTINCT FROM '621' OR current_setting('tracker.user',true) IS DISTINCT FROM '622' OR current_setting('tracker.person',true) IS DISTINCT FROM '623' THEN RAISE EXCEPTION 'Denied'; END IF;
 IF NOT EXISTS(SELECT 1 FROM tracker_release_gate WHERE id=1 AND NOT enabled AND draining) THEN RAISE EXCEPTION 'Denied'; END IF;
 IF address IS NULL OR client IS NULL OR side IS NULL OR address !~ '^TEST [A-Za-z0-9 .#-]{1,100}$' OR client !~ '^TEST [A-Za-z0-9 .#-]{1,100}$' OR side NOT IN ('Buyer','Seller') THEN RAISE EXCEPTION 'Invalid edit'; END IF;
 PERFORM pg_advisory_xact_lock(630063);
 SELECT min(a) INTO ident FROM generate_series(630,729) a WHERE NOT EXISTS(SELECT 1 FROM transaction_records r WHERE r.account_id=621 AND r.deal_id=a);
 IF ident IS NULL THEN RAISE EXCEPTION 'Conflict'; END IF;
 SELECT jsonb_object_agg(k,'null'::jsonb) INTO vals FROM unnest(ARRAY['f01','f02','f03','f04','f05','purchase_price','f07','f08','f09','f10','f11','f12','f13','f14','f15','f16','f17','f18','f19','f20','f21','f22','f23','f24','f25','f26','f27','f28','f29','f30','f31','f32','f33','f34','f35','f36','f37','f38','f39','f40','f41','f42','f43','f44','f45','f46','f47','f48','f49','f50','f51','f52','f53','f54','f55','f56','f57','f58','f59','f60','f61','f62','f63','postcard_mailed']) k;
 vals := vals || jsonb_build_object('f01',address,'f02',client,'f03','Active','f04',side);
 INSERT INTO transaction_records(account_id,deal_id,field_values) VALUES (621,ident,vals);
 INSERT INTO transaction_access VALUES(621,ident,622,623,true);
 INSERT INTO tracker_local_events(account_id,deal_id,serial_no,action,actor_id) VALUES(621,ident,1,'created',622);
 RETURN ident;
END $$;
CREATE FUNCTION tracker_local_archive(ident bigint, expected_revision bigint, expected_serial integer, archive boolean) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$
DECLARE rev bigint; previous text; seq integer;
BEGIN
 IF session_user<>'tracker_staging_runtime' OR current_setting('tracker.account',true) IS DISTINCT FROM '621' OR current_setting('tracker.user',true) IS DISTINCT FROM '622' OR current_setting('tracker.person',true) IS DISTINCT FROM '623' THEN RAISE EXCEPTION 'Denied'; END IF;
 IF NOT EXISTS(SELECT 1 FROM tracker_release_gate WHERE id=1 AND NOT enabled AND draining) THEN RAISE EXCEPTION 'Denied'; END IF;
 IF ident IS NULL OR archive IS NULL OR expected_revision IS NULL OR expected_serial IS NULL OR NOT (ident IN (624,625) OR ident BETWEEN 630 AND 729) THEN RAISE EXCEPTION 'Invalid edit'; END IF;
 PERFORM pg_advisory_xact_lock(630063);
 SELECT revision INTO rev FROM transaction_records WHERE account_id=621 AND deal_id=ident;
 IF NOT FOUND THEN RAISE EXCEPTION 'Denied'; END IF;
 SELECT serial_no,action INTO seq,previous FROM tracker_local_events WHERE account_id=621 AND deal_id=ident ORDER BY serial_no DESC LIMIT 1;
 IF rev<>expected_revision OR coalesce(seq,0)<>expected_serial OR (coalesce(previous,'')='archived')=archive THEN RAISE EXCEPTION 'Conflict'; END IF;
 INSERT INTO tracker_local_events(account_id,deal_id,serial_no,action,actor_id) VALUES(621,ident,coalesce(seq,0)+1,CASE WHEN archive THEN 'archived' ELSE 'restored' END,622);
END $$;
CREATE FUNCTION tracker_local_edit_guard() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$
BEGIN
 IF OLD.account_id=621 THEN
  PERFORM pg_advisory_xact_lock(630063);
  IF (SELECT action FROM tracker_local_events WHERE account_id=621 AND deal_id=OLD.deal_id ORDER BY serial_no DESC LIMIT 1)='archived' THEN RAISE EXCEPTION 'Conflict'; END IF;
 END IF;
 RETURN NEW;
END $$;
ALTER FUNCTION tracker_local_create(text,text,text) OWNER TO tracker_local_manager;
ALTER FUNCTION tracker_local_archive(bigint,bigint,integer,boolean) OWNER TO tracker_local_manager;
ALTER FUNCTION tracker_local_edit_guard() OWNER TO tracker_local_manager;
REVOKE ALL ON FUNCTION tracker_local_create(text,text,text),tracker_local_archive(bigint,bigint,integer,boolean),tracker_local_edit_guard() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tracker_local_create(text,text,text),tracker_local_archive(bigint,bigint,integer,boolean) TO tracker_staging_runtime;
CREATE TRIGGER tracker_local_edit_guard BEFORE UPDATE ON transaction_records FOR EACH ROW EXECUTE FUNCTION tracker_local_edit_guard();
COMMIT;
