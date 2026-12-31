SET LOCAL search_path=pg_catalog,public;
DO $$
DECLARE t text; r text; occupied boolean;
BEGIN
 IF (SELECT count(*) FROM public.tracker_release_gate)<>1 OR NOT EXISTS(SELECT FROM public.tracker_release_gate WHERE id=1 AND NOT enabled AND draining) THEN RAISE EXCEPTION 'gate drift'; END IF;
 FOREACH t IN ARRAY ARRAY['transaction_records','transaction_access','transaction_audit','tracker_bootstrap_proofs','tracker_browser_handoffs','tracker_challenges','tracker_disabled_grants','tracker_oauth_states','tracker_oauth_tokens','tracker_rate_windows','tracker_reenable_audit','tracker_release_approvals','tracker_release_events','tracker_replays','tracker_sessions'] LOOP
  EXECUTE format('SELECT EXISTS(SELECT FROM public.%I)',t) INTO STRICT occupied;
  IF occupied THEN RAISE EXCEPTION 'unexpected fixture'; END IF;
 END LOOP;
 FOREACH t IN ARRAY ARRAY['principal','contact_grant','proof','session','credential','challenge','enrollment'] LOOP
  EXECUTE format('SELECT EXISTS(SELECT FROM review074.%I)',t) INTO STRICT occupied;
  IF occupied THEN RAISE EXCEPTION 'unexpected review fixture'; END IF;
 END LOOP;
 IF (SELECT count(*) FROM pg_class WHERE relnamespace='public'::regnamespace AND relkind='r')<>16 OR (SELECT count(*) FROM pg_class WHERE relnamespace='review074'::regnamespace AND relkind='r')<>7 THEN RAISE EXCEPTION 'catalog table drift'; END IF;
 IF EXISTS(SELECT FROM pg_class WHERE relnamespace='public'::regnamespace AND relname LIKE 'transaction_%' AND relkind='r' AND NOT (relrowsecurity AND relforcerowsecurity)) THEN RAISE EXCEPTION 'RLS drift'; END IF;
 IF EXISTS(SELECT FROM pg_roles WHERE (rolname LIKE 'tracker\_%' ESCAPE '\' OR rolname LIKE 'review074\_%' ESCAPE '\') AND (rolcanlogin OR rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolreplication)) THEN RAISE EXCEPTION 'role escalation'; END IF;
 IF EXISTS(SELECT FROM pg_namespace n CROSS JOIN LATERAL aclexplode(coalesce(n.nspacl,acldefault('n',n.nspowner))) a WHERE n.nspname IN('public','review074') AND a.grantee=0 AND a.privilege_type='CREATE') THEN RAISE EXCEPTION 'public create'; END IF;
 IF EXISTS(SELECT FROM pg_proc p CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE p.pronamespace IN('public'::regnamespace,'review074'::regnamespace) AND a.grantee=0 AND a.privilege_type='EXECUTE') THEN RAISE EXCEPTION 'public execute'; END IF;
 IF has_any_column_privilege('tracker_runtime','public.transaction_records','UPDATE') OR has_table_privilege('tracker_runtime','public.transaction_audit','INSERT') OR has_table_privilege('tracker_runtime','public.transaction_access','INSERT') THEN RAISE EXCEPTION 'business write'; END IF;
 FOREACH r IN ARRAY ARRAY['review074_auth','review074_runtime','review074_control','review074_enrollment_operator','review074_enrollment_approver'] LOOP
  FOREACH t IN ARRAY ARRAY['principal','contact_grant','proof','session','credential','challenge','enrollment'] LOOP
   IF has_table_privilege(r,'review074.'||t,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN') THEN RAISE EXCEPTION 'raw review table privilege'; END IF;
  END LOOP;
 END LOOP;
 IF has_function_privilege('review074_enrollment_operator','review074.enrollment_review(bigint,bigint,bigint,bigint,bigint,text,text)','EXECUTE') OR has_function_privilege('review074_enrollment_approver','review074.enrollment_activate(bigint,bigint,bigint,bigint,bigint,text,text)','EXECUTE') THEN RAISE EXCEPTION 'dual control drift'; END IF;
 IF NOT has_function_privilege('review074_enrollment_approver','review074.enrollment_review(bigint,bigint,bigint,bigint,bigint,text,text)','EXECUTE') OR NOT has_function_privilege('review074_enrollment_operator','review074.enrollment_activate(bigint,bigint,bigint,bigint,bigint,text,text)','EXECUTE') THEN RAISE EXCEPTION 'dual control missing'; END IF;
END $$;
SELECT 'V074_EMPTY_SCHEMA_REHEARSAL_PRE_ROLLBACK_PASS';
