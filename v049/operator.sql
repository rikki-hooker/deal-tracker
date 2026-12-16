-- Separate approver and operator logins; no application HTTP access.
CREATE ROLE tracker_release_approver NOLOGIN;
ALTER TABLE tracker_release_gate ADD COLUMN generation bigint NOT NULL DEFAULT 0;
CREATE OR REPLACE FUNCTION tracker_stop_release() RETURNS void LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,public AS $stop$ UPDATE public.tracker_release_gate SET enabled=false,generation=generation+1 WHERE id=1 $stop$;
CREATE TABLE tracker_release_approvals(ticket text PRIMARY KEY,approver name NOT NULL,expires timestamptz NOT NULL,used boolean NOT NULL DEFAULT false,generation bigint NOT NULL);
CREATE TABLE tracker_release_events(ticket text PRIMARY KEY,approver name NOT NULL,operator name NOT NULL,changed_at timestamptz NOT NULL DEFAULT now());
REVOKE ALL ON tracker_release_approvals,tracker_release_events FROM PUBLIC;
CREATE FUNCTION tracker_approve_release(t text) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$ BEGIN
IF NOT pg_has_role(session_user,'tracker_release_approver','MEMBER') OR pg_has_role(session_user,'tracker_release_operator','MEMBER') OR length(t) NOT BETWEEN 8 AND 100 THEN RAISE EXCEPTION 'Denied'; END IF;
INSERT INTO public.tracker_release_approvals SELECT t,session_user,clock_timestamp()+interval '5 minutes',false,generation FROM public.tracker_release_gate WHERE id=1 AND NOT enabled;
IF NOT FOUND THEN RAISE EXCEPTION 'Denied'; END IF;
END $$;
CREATE FUNCTION tracker_enable_release(t text) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$ DECLARE a name; BEGIN
IF NOT pg_has_role(session_user,'tracker_release_operator','MEMBER') OR pg_has_role(session_user,'tracker_release_approver','MEMBER') THEN RAISE EXCEPTION 'Denied'; END IF;
PERFORM pg_advisory_xact_lock(490049);
PERFORM 1 FROM public.tracker_release_gate WHERE id=1 FOR UPDATE;
IF (SELECT enabled FROM public.tracker_release_gate WHERE id=1) THEN RAISE EXCEPTION 'Already enabled'; END IF;
UPDATE public.tracker_release_approvals SET used=true WHERE ticket=t AND NOT used AND expires>clock_timestamp() AND approver<>session_user AND generation=(SELECT generation FROM public.tracker_release_gate WHERE id=1) RETURNING approver INTO a;
IF NOT FOUND THEN RAISE EXCEPTION 'Denied'; END IF;
INSERT INTO public.tracker_release_events(ticket,approver,operator) VALUES(t,a,session_user);
UPDATE public.tracker_release_gate SET enabled=true WHERE id=1;
END $$;
REVOKE ALL ON FUNCTION tracker_approve_release(text),tracker_enable_release(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tracker_approve_release(text) TO tracker_release_approver;
GRANT EXECUTE ON FUNCTION tracker_enable_release(text) TO tracker_release_operator;
