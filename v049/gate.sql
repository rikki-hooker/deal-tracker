CREATE TABLE tracker_release_gate(id integer PRIMARY KEY CHECK(id=1),enabled boolean NOT NULL DEFAULT false);
INSERT INTO tracker_release_gate VALUES(1,false);
REVOKE ALL ON tracker_release_gate FROM PUBLIC;
GRANT SELECT ON tracker_release_gate TO tracker_runtime,tracker_auth;
CREATE FUNCTION tracker_stop_release() RETURNS void LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,public AS $$ UPDATE public.tracker_release_gate SET enabled=false WHERE id=1 $$;
REVOKE ALL ON FUNCTION tracker_stop_release() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tracker_stop_release() TO tracker_release_operator;
-- No enable function or runtime write grant: fail closed pending independently reviewed operator workflow.
