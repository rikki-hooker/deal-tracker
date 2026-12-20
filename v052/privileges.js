// Dark-stage readiness: reject broad privileges, wrong identities, plaintext connections,
// and disabled-gate violations. Read-only SQL; never mutate or elevate privileges.
const expected={gate:[],auth:['tracker_auth'],runtime:['tracker_runtime']};
const tables=['transaction_records','transaction_access','transaction_audit','tracker_replays','tracker_bootstrap_proofs','tracker_rate_windows','tracker_oauth_states','tracker_oauth_tokens','tracker_sessions','tracker_challenges','tracker_disabled_grants','tracker_reenable_audit','tracker_release_gate','tracker_release_approvals','tracker_release_events','tracker_browser_handoffs'];
const allowed={
 gate:{tracker_release_gate:['SELECT']},
 runtime:{transaction_records:['SELECT'],transaction_access:['SELECT'],transaction_audit:['SELECT'],tracker_release_gate:['SELECT']},
 auth:{tracker_replays:['INSERT'],tracker_bootstrap_proofs:['INSERT'],tracker_rate_windows:['SELECT','INSERT','UPDATE','DELETE'],tracker_oauth_states:['SELECT','INSERT','DELETE'],tracker_oauth_tokens:['SELECT','INSERT','UPDATE','DELETE'],tracker_sessions:['SELECT','INSERT','DELETE'],tracker_challenges:['SELECT','INSERT','DELETE'],tracker_disabled_grants:['SELECT','INSERT'],tracker_browser_handoffs:['SELECT','INSERT','UPDATE','DELETE'],tracker_release_gate:['SELECT']}
};
async function roleProbe(pool,role){
 if(!expected[role])return false;
 let c;try{
 c=await pool.connect();
 const x=(await c.query(`SELECT current_user AS login,session_user AS session,current_database() AS db,
 rolsuper,rolbypassrls,rolcreaterole,rolcreatedb,rolreplication,rolinherit,rolcanlogin,
 has_schema_privilege(current_user,'public','CREATE') AS schema_create,
 (SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()) AS tls
 FROM pg_roles WHERE rolname=current_user`)).rows[0];
 if(!x||x.login!=='tracker_staging_'+role||x.session!==x.login||x.db!=='tracker_staging'||!x.tls||!x.rolinherit||!x.rolcanlogin||x.rolsuper||x.rolbypassrls||x.rolcreaterole||x.rolcreatedb||x.rolreplication||x.schema_create)return false;
 const members=(await c.query("SELECT rolname FROM pg_roles WHERE rolname<>current_user AND pg_has_role(current_user,oid,'MEMBER') ORDER BY rolname")).rows.map(r=>r.rolname);
 if(JSON.stringify(members)!==JSON.stringify(expected[role]))return false;
 const matrix=(await c.query(`SELECT t,p,has_table_privilege(current_user,'public.'||t,p) AS granted
 FROM unnest($1::text[]) t CROSS JOIN unnest(ARRAY['SELECT','INSERT','UPDATE','DELETE','TRUNCATE','REFERENCES','TRIGGER']) p`,[tables])).rows;
 if(matrix.length!==tables.length*7||matrix.some(r=>r.granted!==Boolean(allowed[role][r.t]?.includes(r.p))))return false;
 const cols=(await c.query(`SELECT a.attname AS col,has_column_privilege(current_user,c.oid,a.attnum,'UPDATE') AS can_update
 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace JOIN pg_attribute a ON a.attrelid=c.oid
 WHERE n.nspname='public' AND c.relname='transaction_records' AND a.attnum>0 AND NOT a.attisdropped`)).rows;
 if(!cols.length||cols.some(r=>r.can_update!==(role==='runtime'&&['field_values','revision','updated_at'].includes(r.col))))return false;
 const f=(await c.query(`SELECT has_function_privilege(current_user,'public.'||f,'EXECUTE') AS allowed
 FROM unnest(ARRAY['tracker_begin_drain()','tracker_finish_drain(bigint)','tracker_approve_release(text)','tracker_enable_release(text)']) f`)).rows;
 if(f.length!==4||f.some(r=>r.allowed))return false;
 const g=await c.query('SELECT enabled,draining FROM public.tracker_release_gate WHERE id=1');
 return g.rowCount===1&&g.rows[0].enabled===false;
 }catch{return false}finally{if(c)c.release()}
}
async function probe(pools){return (await Promise.all(Object.keys(expected).map(r=>roleProbe(pools[r],r)))).every(Boolean)}
module.exports={roleProbe,probe};
