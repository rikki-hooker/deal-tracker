// Neon PG18 dark-stage probe; the legacy PostgreSQL 16 probe remains unchanged.
// Reject broad privileges, wrong identities, plaintext connections,
// and disabled-gate violations. Read-only SQL; never mutate or elevate privileges.
const {checkIdentity}=require('./neon-runtime');
const {checkClientTLS}=require('../v071/preflight');
const {TARGET}=require('../v071/neon-approval');
const expected={gate:[],auth:['tracker_auth'],runtime:['tracker_runtime']};
const tables=['transaction_records','transaction_access','transaction_audit','tracker_replays','tracker_bootstrap_proofs','tracker_rate_windows','tracker_oauth_states','tracker_oauth_tokens','tracker_sessions','tracker_challenges','tracker_disabled_grants','tracker_reenable_audit','tracker_release_gate','tracker_release_approvals','tracker_release_events','tracker_browser_handoffs'];
const allowed={
 gate:{tracker_release_gate:['SELECT']},
 runtime:{transaction_records:['SELECT'],transaction_access:['SELECT'],transaction_audit:['SELECT'],tracker_release_gate:['SELECT']},
 auth:{tracker_replays:['INSERT'],tracker_bootstrap_proofs:['INSERT'],tracker_rate_windows:['SELECT','INSERT','UPDATE','DELETE'],tracker_oauth_states:['SELECT','INSERT','DELETE'],tracker_oauth_tokens:['SELECT','INSERT','UPDATE','DELETE'],tracker_sessions:['SELECT','INSERT','DELETE'],tracker_challenges:['SELECT','INSERT','DELETE'],tracker_disabled_grants:['SELECT','INSERT'],tracker_browser_handoffs:['SELECT','INSERT','UPDATE','DELETE'],tracker_release_gate:['SELECT']}
};
async function roleProbe(pool,role,{state='dark',connectionLimits,connectionBudget,onHold}={}){
 if(!Object.hasOwn(expected,role)||!['dark','ready'].includes(state))return false;
 let c,stage='CONNECT';const fail=()=>{try{onHold?.(role,stage)}catch{}return false};try{
 c=await pool.connect();
 // Client-to-Neon TLS is checked on checkout, not by backend pg_stat_ssl.
 stage='TLS';checkClientTLS(c,TARGET.host);
 stage='IDENTITY';const {identitySQL}=require('./neon-runtime');
 checkIdentity((await c.query(identitySQL)).rows[0],role,connectionLimits?.[role]);
 if(connectionBudget!==undefined){
  stage='BUDGET';const b=(await c.query("SELECT current_setting('max_connections')::int AS max, current_setting('superuser_reserved_connections')::int AS super_reserved, current_setting('reserved_connections')::int AS reserved")).rows[0];
  if(!b||![b.max,b.super_reserved,b.reserved,connectionBudget].every(Number.isSafeInteger)||b.max-b.super_reserved-b.reserved<connectionBudget)return fail();
 }
 stage='MEMBERSHIP';const members=(await c.query("SELECT rolname FROM pg_roles WHERE rolname<>current_user AND pg_has_role(current_user,oid,'MEMBER') ORDER BY rolname")).rows.map(r=>r.rolname);
 if(JSON.stringify(members)!==JSON.stringify(expected[role]))return fail();
 stage='TABLE_ACL';const matrix=(await c.query(`SELECT t,p,has_table_privilege(current_user,'public.'||t,p) AS granted
 FROM unnest($1::text[]) t CROSS JOIN unnest(ARRAY['SELECT','INSERT','UPDATE','DELETE','TRUNCATE','REFERENCES','TRIGGER','MAINTAIN']) p`,[tables])).rows;
 if(matrix.length!==tables.length*8||matrix.some(r=>r.granted!==Boolean(allowed[role][r.t]?.includes(r.p))))return fail();
 stage='INVENTORY';const inventory=(await c.query(`SELECT c.relname AS name,c.relkind AS kind,c.relrowsecurity AS rls,c.relforcerowsecurity AS forced,
 pg_has_role(current_user,c.relowner,'MEMBER') AS owns
 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname='public' AND c.relkind IN ('r','p','v','m','S','f') ORDER BY c.relname`)).rows;
 const rlsTables=['transaction_records','transaction_access','transaction_audit'];
 if(JSON.stringify(inventory.map(x=>x.name))!==JSON.stringify([...tables].sort())||inventory.some(x=>x.kind!=='r'||x.owns||rlsTables.includes(x.name)&&(!x.rls||!x.forced)))return fail();
 stage='COLUMN_ACL';const cols=(await c.query(`SELECT c.relname AS t,a.attname AS col,p,
 has_column_privilege(current_user,c.oid,a.attnum,p) AS granted
 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace JOIN pg_attribute a ON a.attrelid=c.oid
 CROSS JOIN unnest(ARRAY['SELECT','INSERT','UPDATE','REFERENCES']) p
 WHERE n.nspname='public' AND c.relkind='r' AND a.attnum>0 AND NOT a.attisdropped`)).rows;
 if(!cols.length||cols.some(r=>r.granted!==Boolean(allowed[role][r.t]?.includes(r.p)||(role==='runtime'&&r.t==='transaction_records'&&r.p==='UPDATE'&&['field_values','revision','updated_at'].includes(r.col)))))return fail();
 stage='POLICIES';const policies=(await c.query("SELECT tablename,policyname,cmd,permissive,roles::text[] AS roles FROM pg_policies WHERE schemaname='public' ORDER BY tablename,policyname")).rows;
 const policyKeys=policies.map(x=>[x.tablename,x.policyname,x.cmd,x.permissive,x.roles.join(',')].join(':'));
 if(JSON.stringify(policyKeys)!==JSON.stringify(['transaction_access:access_self:SELECT:PERMISSIVE:public','transaction_audit:audit_read:SELECT:PERMISSIVE:public','transaction_audit:audit_trigger_insert:INSERT:PERMISSIVE:tracker_auditor','transaction_records:record_edit:UPDATE:PERMISSIVE:public','transaction_records:record_read:SELECT:PERMISSIVE:public']))return fail();
 stage='FUNCTIONS';const funcs=(await c.query(`SELECT p.proname AS name,pg_get_function_identity_arguments(p.oid) AS args,
 p.prosecdef AS definer,p.proconfig AS settings,has_function_privilege(current_user,p.oid,'EXECUTE') AS executable,
 pg_has_role(current_user,p.proowner,'MEMBER') AS owns
 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='public' ORDER BY p.proname`)).rows;
 if(JSON.stringify(funcs.map(x=>x.name))!==JSON.stringify(['tracker_approve_release','tracker_audit_change','tracker_begin_drain','tracker_enable_release','tracker_finish_drain'])||funcs.some(x=>!x.definer||x.executable||x.owns||!x.settings?.some(s=>s.replace(/\s/g,'')==='search_path=pg_catalog,public')))return fail();
 stage='TRIGGERS';const triggers=(await c.query(`SELECT t.tgname AS name,t.tgenabled AS enabled,p.proname AS fn
 FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid JOIN pg_namespace n ON n.oid=c.relnamespace JOIN pg_proc p ON p.oid=t.tgfoid
 WHERE n.nspname='public' AND NOT t.tgisinternal`)).rows;
 if(triggers.length!==1||triggers[0].name!=='tracker_audit'||triggers[0].enabled!=='O'||triggers[0].fn!=='tracker_audit_change')return fail();
 stage='GATE';const g=await c.query('SELECT enabled,draining FROM public.tracker_release_gate WHERE id=1');
 if(g.rowCount!==1)return fail();
 const row=g.rows[0];
 // Dark is the existing pre-activation check. Ready permits a cold start
 // in any valid gate state; per-request shared admission still denies OFF.
 return (state==='dark'?row.enabled===false&&row.draining===true:
 typeof row.enabled==='boolean'&&typeof row.draining==='boolean'&&!(row.enabled&&row.draining)) || fail();
 }catch{return fail()}finally{if(c)c.release()}
}
async function probe(pools,options){return (await Promise.all(Object.keys(expected).map(r=>roleProbe(pools[r],r,options)))).every(Boolean)}
module.exports={roleProbe,probe};
