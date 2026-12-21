// Dark-stage readiness: reject broad privileges, wrong identities, plaintext connections,
// and disabled-gate violations. Read-only SQL; never mutate or elevate privileges.
const expected={gate:[],auth:['tracker_auth'],runtime:['tracker_runtime']};
const tables=['transaction_records','transaction_access','transaction_audit','tracker_replays','tracker_bootstrap_proofs','tracker_rate_windows','tracker_oauth_states','tracker_oauth_tokens','tracker_sessions','tracker_challenges','tracker_disabled_grants','tracker_reenable_audit','tracker_release_gate','tracker_release_approvals','tracker_release_events','tracker_browser_handoffs','tracker_local_events'];
const allowed={
 gate:{tracker_release_gate:['SELECT']},
 runtime:{tracker_local_events:['SELECT'],transaction_records:['SELECT'],transaction_access:['SELECT'],transaction_audit:['SELECT'],tracker_release_gate:['SELECT']},
 auth:{tracker_replays:['INSERT'],tracker_bootstrap_proofs:['INSERT'],tracker_rate_windows:['SELECT','INSERT','UPDATE','DELETE'],tracker_oauth_states:['SELECT','INSERT','DELETE'],tracker_oauth_tokens:['SELECT','INSERT','UPDATE','DELETE'],tracker_sessions:['SELECT','INSERT','DELETE'],tracker_challenges:['SELECT','INSERT','DELETE'],tracker_disabled_grants:['SELECT','INSERT'],tracker_browser_handoffs:['SELECT','INSERT','UPDATE','DELETE'],tracker_release_gate:['SELECT']}
};
async function roleProbe(pool,role){
 if(!expected[role])return false;
 let c;try{
 c=await pool.connect();
 const x=(await c.query(`SELECT current_user AS login,session_user AS session,current_database() AS db,
 rolsuper,rolbypassrls,rolcreaterole,rolcreatedb,rolreplication,rolinherit,rolcanlogin,
 has_schema_privilege(current_user,'public','CREATE') AS schema_create,
 (SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()) AS tls,
 (SELECT version FROM pg_stat_ssl WHERE pid=pg_backend_pid()) AS tls_version
 FROM pg_roles WHERE rolname=current_user`)).rows[0];
 if(!x||x.login!=='tracker_staging_'+role||x.session!==x.login||x.db!=='tracker_staging'||!x.tls||!['TLSv1.2','TLSv1.3'].includes(x.tls_version)||!x.rolinherit||!x.rolcanlogin||x.rolsuper||x.rolbypassrls||x.rolcreaterole||x.rolcreatedb||x.rolreplication||x.schema_create)return false;
 const members=(await c.query("SELECT rolname FROM pg_roles WHERE rolname<>current_user AND pg_has_role(current_user,oid,'MEMBER') ORDER BY rolname")).rows.map(r=>r.rolname);
 if(JSON.stringify(members)!==JSON.stringify(expected[role]))return false;
 const matrix=(await c.query(`SELECT t,p,has_table_privilege(current_user,'public.'||t,p) AS granted
 FROM unnest($1::text[]) t CROSS JOIN unnest(ARRAY['SELECT','INSERT','UPDATE','DELETE','TRUNCATE','REFERENCES','TRIGGER']) p`,[tables])).rows;
 if(matrix.length!==tables.length*7||matrix.some(r=>r.granted!==Boolean(allowed[role][r.t]?.includes(r.p))))return false;
 const inventory=(await c.query(`SELECT c.relname AS name,c.relkind AS kind,c.relrowsecurity AS rls,c.relforcerowsecurity AS forced,
 pg_has_role(current_user,c.relowner,'MEMBER') AS owns
 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname='public' AND c.relkind IN ('r','p','v','m','S','f') ORDER BY c.relname`)).rows;
 const rlsTables=['transaction_records','transaction_access','transaction_audit','tracker_local_events'];
 if(JSON.stringify(inventory.map(x=>x.name))!==JSON.stringify([...tables].sort())||inventory.some(x=>x.kind!=='r'||x.owns||rlsTables.includes(x.name)&&(!x.rls||!x.forced)))return false;
 const cols=(await c.query(`SELECT c.relname AS t,a.attname AS col,p,
 has_column_privilege(current_user,c.oid,a.attnum,p) AS granted
 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace JOIN pg_attribute a ON a.attrelid=c.oid
 CROSS JOIN unnest(ARRAY['SELECT','INSERT','UPDATE','REFERENCES']) p
 WHERE n.nspname='public' AND c.relkind='r' AND a.attnum>0 AND NOT a.attisdropped`)).rows;
 if(!cols.length||cols.some(r=>r.granted!==Boolean(allowed[role][r.t]?.includes(r.p)||(role==='runtime'&&r.t==='transaction_records'&&r.p==='UPDATE'&&['field_values','revision','updated_at'].includes(r.col)))))return false;
 const policies=(await c.query("SELECT tablename,policyname,cmd,permissive,roles::text[] AS roles FROM pg_policies WHERE schemaname='public' ORDER BY tablename,policyname")).rows;
 const policyKeys=policies.map(x=>[x.tablename,x.policyname,x.cmd,x.permissive,x.roles.join(',')].join(':'));
 if(JSON.stringify(policyKeys)!==JSON.stringify(['tracker_local_events:local_events_insert:INSERT:PERMISSIVE:tracker_local_manager','tracker_local_events:local_events_read:SELECT:PERMISSIVE:public','transaction_access:access_self:SELECT:PERMISSIVE:public','transaction_access:local_access_insert:INSERT:PERMISSIVE:tracker_local_manager','transaction_audit:audit_read:SELECT:PERMISSIVE:public','transaction_audit:audit_trigger_insert:INSERT:PERMISSIVE:tracker_auditor','transaction_records:local_records_insert:INSERT:PERMISSIVE:tracker_local_manager','transaction_records:local_records_read:SELECT:PERMISSIVE:tracker_local_manager','transaction_records:record_edit:UPDATE:PERMISSIVE:public','transaction_records:record_read:SELECT:PERMISSIVE:public']))return false;
 const funcs=(await c.query(`SELECT p.proname AS name,pg_get_function_identity_arguments(p.oid) AS args,
 p.prosecdef AS definer,p.proconfig AS settings,has_function_privilege(current_user,p.oid,'EXECUTE') AS executable,
 pg_has_role(current_user,p.proowner,'MEMBER') AS owns
 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='public' ORDER BY p.proname`)).rows;
 if(JSON.stringify(funcs.map(x=>x.name))!==JSON.stringify(['tracker_approve_release','tracker_audit_change','tracker_begin_drain','tracker_enable_release','tracker_finish_drain','tracker_local_archive','tracker_local_create','tracker_local_edit_guard'])||funcs.some(x=>!x.definer||x.executable!==(role==='runtime'&&['tracker_local_archive','tracker_local_create'].includes(x.name))||x.owns||!x.settings?.some(s=>s.replace(/\s/g,'')==='search_path=pg_catalog,public')))return false;
 const triggers=(await c.query(`SELECT t.tgname AS name,t.tgenabled AS enabled,p.proname AS fn
 FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid JOIN pg_namespace n ON n.oid=c.relnamespace JOIN pg_proc p ON p.oid=t.tgfoid
 WHERE n.nspname='public' AND NOT t.tgisinternal`)).rows;
 if(triggers.length!==2||!triggers.some(t=>t.name==='tracker_audit'&&t.enabled==='O'&&t.fn==='tracker_audit_change')||!triggers.some(t=>t.name==='tracker_local_edit_guard'&&t.enabled==='O'&&t.fn==='tracker_local_edit_guard'))return false;
 const g=await c.query('SELECT enabled,draining FROM public.tracker_release_gate WHERE id=1');
 return g.rowCount===1&&g.rows[0].enabled===false&&g.rows[0].draining===true;
 }catch{return false}finally{if(c)c.release()}
}
async function probe(pools){return (await Promise.all(Object.keys(expected).map(r=>roleProbe(pools[r],r)))).every(Boolean)}
module.exports={roleProbe,probe};
