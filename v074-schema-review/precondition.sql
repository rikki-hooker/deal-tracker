-- Only disposable CI. This precondition is deliberately incompatible with real Neon.
SET LOCAL statement_timeout='10s';
SET LOCAL lock_timeout='2s';
SET LOCAL search_path=public,pg_catalog;
DO $$ BEGIN
 IF current_database()<>'tracker_v074_schema_fixture' OR current_user<>'neondb_owner' OR session_user<>current_user
 OR inet_client_addr() IS NOT NULL OR current_setting('listen_addresses')<>''
 OR current_setting('server_version_num')::int<>180007
 OR current_setting('tracker.fixture_token',true) IS DISTINCT FROM 'v074-disposable-no-network'
 THEN RAISE EXCEPTION 'wrong disposable target'; END IF;
 IF EXISTS(SELECT FROM pg_class WHERE relnamespace='public'::regnamespace)
 OR EXISTS(SELECT FROM pg_proc WHERE pronamespace='public'::regnamespace)
 OR EXISTS(SELECT FROM pg_type WHERE typnamespace='public'::regnamespace)
 OR EXISTS(SELECT FROM pg_roles WHERE rolname LIKE 'tracker\_%' ESCAPE '\' OR rolname LIKE 'review074\_%' ESCAPE '\')
 OR EXISTS(SELECT FROM pg_namespace WHERE nspname='review074')
 THEN RAISE EXCEPTION 'nonempty target'; END IF;
 IF NOT pg_try_advisory_xact_lock(490049) THEN RAISE EXCEPTION 'lock unavailable'; END IF;
END $$;
