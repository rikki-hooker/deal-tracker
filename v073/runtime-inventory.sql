-- Optional operator read-only metadata inventory. Select the already initialized
-- Deal Tracker Neon project/branch and neondb first. No secrets, row contents,
-- roles, grants, migrations, inserts, updates, deletes, or service changes.
BEGIN READ ONLY;
SELECT current_database() AS database,
       current_setting('server_version_num')::int AS server_version_num,
       current_setting('max_connections')::int AS max_connections,
       current_setting('superuser_reserved_connections')::int AS super_reserved,
       current_setting('reserved_connections')::int AS reserved;
SELECT rolname,rolcanlogin,rolconnlimit,rolsuper,rolbypassrls,rolcreaterole,
       rolcreatedb,rolreplication,rolinherit,
       pg_has_role(oid,'neon_superuser','MEMBER') AS neon_superuser_member
FROM pg_roles
WHERE rolname IN ('tracker_staging_gate','tracker_staging_auth','tracker_staging_runtime',
                  'tracker_auth','tracker_runtime','tracker_release_operator','tracker_release_approver','tracker_staging_approver','tracker_staging_operator')
ORDER BY rolname;
SELECT r.rolname AS login,m.rolname AS member_of,a.admin_option,a.inherit_option,a.set_option
FROM pg_auth_members a JOIN pg_roles r ON r.oid=a.member JOIN pg_roles m ON m.oid=a.roleid
WHERE r.rolname IN ('tracker_staging_gate','tracker_staging_auth','tracker_staging_runtime','tracker_staging_approver','tracker_staging_operator')
ORDER BY r.rolname,m.rolname;
SELECT enabled,draining FROM public.tracker_release_gate WHERE id=1;
SELECT (SELECT count(*) FROM public.transaction_records) AS records,
       (SELECT count(*) FROM public.transaction_access) AS access_rows;
ROLLBACK;
