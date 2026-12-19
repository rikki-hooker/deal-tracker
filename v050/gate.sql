-- Apply only to a stopped, drained isolated V0.4.9 database; production requires separate approval.
BEGIN;
SET LOCAL lock_timeout='2s';
SELECT pg_advisory_xact_lock(490049);
LOCK TABLE public.tracker_release_gate IN ACCESS EXCLUSIVE MODE;
DO $$ BEGIN IF EXISTS(SELECT 1 FROM public.tracker_release_gate WHERE enabled) THEN RAISE EXCEPTION 'Release must be disabled'; END IF; END $$;
ALTER TABLE public.tracker_release_gate ADD COLUMN draining boolean NOT NULL DEFAULT true;
ALTER TABLE public.tracker_release_gate ADD CONSTRAINT tracker_gate_draining_disabled CHECK (NOT (draining AND enabled));
UPDATE public.tracker_release_gate SET generation=generation+1;
DROP FUNCTION public.tracker_stop_release();
CREATE FUNCTION public.tracker_begin_drain() RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public SET lock_timeout='2s' AS $$
DECLARE g bigint;
BEGIN
 IF NOT pg_has_role(session_user,'tracker_release_operator','MEMBER') OR pg_has_role(session_user,'tracker_release_approver','MEMBER') THEN RAISE EXCEPTION 'Denied'; END IF;
 UPDATE public.tracker_release_gate SET enabled=false,draining=true,generation=generation+1 WHERE id=1 RETURNING generation INTO g;
 RETURN g;
END $$;
CREATE FUNCTION public.tracker_finish_drain(g bigint) RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public SET lock_timeout='2s' AS $$
BEGIN
 IF NOT pg_has_role(session_user,'tracker_release_operator','MEMBER') OR pg_has_role(session_user,'tracker_release_approver','MEMBER') THEN RAISE EXCEPTION 'Denied'; END IF;
 PERFORM pg_advisory_xact_lock(490049);
 UPDATE public.tracker_release_gate SET draining=false WHERE id=1 AND NOT enabled AND draining AND generation=g;
 RETURN FOUND;
END $$;
CREATE OR REPLACE FUNCTION public.tracker_approve_release(t text) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public SET lock_timeout='2s' AS $$
BEGIN
 IF NOT pg_has_role(session_user,'tracker_release_approver','MEMBER') OR pg_has_role(session_user,'tracker_release_operator','MEMBER') OR t IS NULL OR length(t) NOT BETWEEN 8 AND 100 THEN RAISE EXCEPTION 'Denied'; END IF;
 PERFORM 1 FROM public.tracker_release_gate WHERE id=1 AND NOT enabled AND NOT draining FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'Denied'; END IF;
 INSERT INTO public.tracker_release_approvals SELECT t,session_user,clock_timestamp()+interval '5 minutes',false,generation FROM public.tracker_release_gate WHERE id=1;
END $$;
CREATE OR REPLACE FUNCTION public.tracker_enable_release(t text) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public SET lock_timeout='2s' AS $$
DECLARE a name;
BEGIN
 IF NOT pg_has_role(session_user,'tracker_release_operator','MEMBER') OR pg_has_role(session_user,'tracker_release_approver','MEMBER') THEN RAISE EXCEPTION 'Denied'; END IF;
 PERFORM pg_advisory_xact_lock(490049);
 PERFORM 1 FROM public.tracker_release_gate WHERE id=1 AND NOT enabled AND NOT draining FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'Denied'; END IF;
 UPDATE public.tracker_release_approvals SET used=true WHERE ticket=t AND NOT used AND expires>clock_timestamp() AND approver<>session_user AND generation=(SELECT generation FROM public.tracker_release_gate WHERE id=1) RETURNING approver INTO a;
 IF NOT FOUND THEN RAISE EXCEPTION 'Denied'; END IF;
 INSERT INTO public.tracker_release_events(ticket,approver,operator) VALUES(t,a,session_user);
 UPDATE public.tracker_release_gate SET enabled=true WHERE id=1;
END $$;
REVOKE ALL ON FUNCTION public.tracker_begin_drain(),public.tracker_finish_drain(bigint),public.tracker_approve_release(text),public.tracker_enable_release(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.tracker_begin_drain(),public.tracker_finish_drain(bigint),public.tracker_enable_release(text) TO tracker_release_operator;
GRANT EXECUTE ON FUNCTION public.tracker_approve_release(text) TO tracker_release_approver;
COMMIT;
