'use strict';
// Approved fictional-data database only. No COMMIT path, no persistent initialization.
const assert=require('node:assert/strict');
const {createHash}=require('node:crypto');
const {readFileSync}=require('node:fs');
const {join}=require('node:path');
const {connectionOptions,checkIdentity,checkClientTLS}=require('./preflight');
const HOST='ep-polished-forest-bmt7a13f.c-18.us-east-1.aws.neon.tech';
const manifest=[
 ['v04/schema.sql','8b4263196d8a3fe4a44441d9d1211da1f3860df0e39cec13608e14d4b042b104'],
 ['v042/policies.sql','cbc443e25177f13da2de06526ebde61b218a9aab648dce99d023b71523422a49'],
 ['v043/security.sql','d4bd1278a8bcc6820cfb770e5a3acc46eeaac7c00956ce86ace28458d42b4a26'],
 ['v045/distributed.sql','e0af02326d83fe940723e0770d273f56f50b8a29db1cf4ebce26cad182b54d28'],
 ['v045/oauth-state.sql','62568cd221b3857920a07d8d3af1408538256fa74c4006c4999a9f472772c8b4'],
 ['v046/migration.sql','0a0cc7d43c7a60bdb182191ce9acb89cb05ad7e1d0f4c6d03ff93c986b0c203c'],
 ['v047/atomic.sql','9cd470ededfdad6b87f82decd60c6b7bb6bc2162f3bf64b77e8aa80ea938f788'],
 ['v048/reenable.sql','337863091c73efc0d08b1386e808839be0b1aa4ac53ea258bd0ab54a57af9bdd'],
 ['v049/gate.sql','8c2d68ffcda649e5eb7b08d03ff118e33a906ba590cd0fe9bcf70c341faad454'],
 ['v049/operator.sql','5fa1391fd89d9d0f89d12b56b9e3a8fcc7afefb26f10ae4455bd10d754215ec1'],
 ['v049/browser.sql','651e4edd01cfb0ea47c09034a47ec5b3b42b959353ed58a624f30b9876286e86'],
 ['v050/gate.sql','560f16ac38bbfbe774f4c51cdfdbf8cf893879314ebfb347ef61eea714b38390']
];
function prepare(read=path=>readFileSync(join(__dirname,'..',path),'utf8')){
 return manifest.map(([path,hash])=>{
  let sql=read(path);
  assert.equal(createHash('sha256').update(sql).digest('hex'),hash,'Migration hash mismatch');
  if(['v046/migration.sql','v050/gate.sql'].includes(path)){
   assert.equal((sql.match(/^BEGIN;$/gm)||[]).length,1);
   assert.equal((sql.match(/^COMMIT;$/gm)||[]).length,1);
   sql=sql.replace(/^BEGIN;$/m,'').replace(/^COMMIT;$/m,'');
  }
  if(path==='v043/security.sql'){
   const marker='ALTER FUNCTION public.tracker_audit_change() OWNER TO tracker_auditor;';
   assert.equal(sql.split(marker).length,2);
   sql=sql.replace(marker,
    'GRANT tracker_auditor TO neondb_owner WITH SET TRUE, INHERIT TRUE;\n'+
    'GRANT USAGE, CREATE ON SCHEMA public TO tracker_auditor;\n'+marker);
   sql+='\nREVOKE CREATE ON SCHEMA public FROM tracker_auditor;\n';
  }
  // Exact pinned content plus fixed transformations: procedural BEGIN/END inside
  // function bodies are not transaction statements.
  assert.equal(/^(?:COMMIT|ROLLBACK|END|ABORT|PREPARE TRANSACTION|START TRANSACTION|BEGIN)\s*;/im.test(sql),false);
  return {path,sql};
 });
}
const roleNames=['tracker_auditor','tracker_auth','tracker_release_approver','tracker_release_operator','tracker_runtime'];
const tableNames=['tracker_bootstrap_proofs','tracker_browser_handoffs','tracker_challenges','tracker_disabled_grants','tracker_oauth_states','tracker_oauth_tokens','tracker_rate_windows','tracker_reenable_audit','tracker_release_approvals','tracker_release_events','tracker_release_gate','tracker_replays','tracker_sessions','transaction_access','transaction_audit','transaction_records'];
const identitySQL=`SELECT current_database() AS db,current_user AS login,session_user AS session,
 current_setting('server_version_num')::int AS version_num,r.rolsuper,r.rolcreaterole,r.rolbypassrls,
 has_schema_privilege(current_user,'public','CREATE') AS public_create,
 pg_has_role(current_user,'neon_superuser','MEMBER') AS neon_superuser
 FROM pg_roles r WHERE r.rolname=current_user`;
// pg-types 2.2.0 does not register name[] (OID 1003). Cast catalog names to text before ARRAY.
const inventorySQL=`SELECT
 ARRAY(SELECT c.relname::text FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' ORDER BY c.relname) AS relations,
 ARRAY(SELECT p.oid::regprocedure::text FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='public' ORDER BY p.oid::regprocedure::text) AS functions,
 ARRAY(SELECT t.typname::text FROM pg_type t JOIN pg_namespace n ON n.oid=t.typnamespace WHERE n.nspname='public' ORDER BY t.typname) AS types,
 ARRAY(SELECT rolname::text FROM pg_roles WHERE left(rolname,8)='tracker_' ORDER BY rolname) AS roles,
 ARRAY(SELECT nspname||':'||pg_get_userbyid(nspowner) FROM pg_namespace WHERE left(nspname,3)<>'pg_' AND nspname NOT IN ('public','information_schema') ORDER BY nspname) AS schemas,
 (SELECT nspacl::text FROM pg_namespace WHERE nspname='public') AS public_acl,
 (SELECT md5(COALESCE(string_agg(c.relname||':'||c.relkind::text||':'||pg_get_userbyid(c.relowner),',' ORDER BY c.relname),'')) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='neon_auth') AS auth_catalog`;
async function inventory(c){return (await c.query(inventorySQL)).rows[0]}
function pristine(i){
 assert.ok(i);
 for(const k of ['relations','functions','types','roles'])assert.deepEqual(i[k],[]);
 assert.ok(JSON.stringify(i.schemas)==='[]'||JSON.stringify(i.schemas)==='["neon_auth:neon_auth"]');
}
async function open(Client,opts){
 const c=new Client(opts);c.on?.('error',()=>{});
 try{await c.connect();checkClientTLS(c,HOST);
  const i=(await c.query(identitySQL)).rows[0];checkIdentity(i);
  assert.equal(i.neon_superuser,true);assert.equal(i.rolbypassrls,true);
  return c;
 }catch(e){await c.end().catch(()=>{});throw e}
}
async function verifyRoles(c){
 const roles=(await c.query(`SELECT rolname,rolcanlogin,rolsuper,rolbypassrls,rolcreaterole,rolcreatedb,rolreplication,
 pg_has_role(oid,'neon_superuser','MEMBER') AS elevated,
 has_schema_privilege(oid,'public','CREATE') AS schema_create,
 has_schema_privilege(oid,'public','USAGE') AS schema_usage
 FROM pg_roles WHERE left(rolname,8)='tracker_' ORDER BY rolname`)).rows;
 assert.deepEqual(roles.map(r=>r.rolname),roleNames);
 for(const r of roles){for(const k of ['rolcanlogin','rolsuper','rolbypassrls','rolcreaterole','rolcreatedb','rolreplication','elevated','schema_create'])assert.equal(r[k],false);assert.equal(r.schema_usage,true)}
 const m=(await c.query(`SELECT a.rolname AS member,b.rolname AS granted FROM pg_auth_members m JOIN pg_roles a ON a.oid=m.member JOIN pg_roles b ON b.oid=m.roleid WHERE left(a.rolname,8)='tracker_'`)).rows;
 assert.deepEqual(m,[]);
 const tab=(await c.query(`SELECT c.relname AS name,c.relrowsecurity AS rls,c.relforcerowsecurity AS forced,
 pg_get_userbyid(c.relowner) AS owner FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND c.relkind='r' ORDER BY c.relname`)).rows;
 assert.deepEqual(tab.map(t=>t.name),tableNames);
 for(const t of tab){assert.equal(t.owner,'neondb_owner');if(t.name.startsWith('transaction_')){assert.equal(t.rls,true);assert.equal(t.forced,true)}}
 const f=(await c.query(`SELECT proname AS name,pg_get_userbyid(proowner) AS owner,prosecdef AS definer,
 proconfig AS settings,has_function_privilege('tracker_runtime',oid,'EXECUTE') AS runtime,
 has_function_privilege('tracker_auth',oid,'EXECUTE') AS auth,
 EXISTS(SELECT 1 FROM aclexplode(COALESCE(proacl,acldefault('f',proowner))) a WHERE a.grantee=0 AND a.privilege_type='EXECUTE') AS public_execute
 FROM pg_proc WHERE pronamespace='public'::regnamespace ORDER BY proname`)).rows;
 assert.deepEqual(f.map(x=>x.name),['tracker_approve_release','tracker_audit_change','tracker_begin_drain','tracker_enable_release','tracker_finish_drain']);
 for(const x of f){assert.equal(x.owner,x.name==='tracker_audit_change'?'tracker_auditor':'neondb_owner');assert.equal(x.definer,true);assert.ok(x.settings.some(s=>s.replace(/\s/g,'')==='search_path=pg_catalog,public'));assert.equal(x.runtime,false);assert.equal(x.auth,false);assert.equal(x.public_execute,false)}
 const trigger=(await c.query(`SELECT t.tgname AS name,t.tgenabled AS enabled,p.proname AS fn
 FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid JOIN pg_namespace n ON n.oid=c.relnamespace
 JOIN pg_proc p ON p.oid=t.tgfoid WHERE n.nspname='public' AND NOT t.tgisinternal`)).rows;
 assert.deepEqual(trigger,[{name:'tracker_audit',enabled:'O',fn:'tracker_audit_change'}]);
 const gate=(await c.query('SELECT enabled,draining FROM public.tracker_release_gate')).rows;
 assert.deepEqual(gate,[{enabled:false,draining:true}]);
 const allowed={tracker_auditor:{transaction_access:['SELECT'],transaction_audit:['INSERT']},tracker_release_approver:{},tracker_release_operator:{tracker_disabled_grants:['SELECT','DELETE'],tracker_reenable_audit:['INSERT']},tracker_runtime:{transaction_records:['SELECT'],transaction_access:['SELECT'],transaction_audit:['SELECT'],tracker_release_gate:['SELECT']},tracker_auth:{tracker_replays:['INSERT'],tracker_bootstrap_proofs:['INSERT'],tracker_rate_windows:['SELECT','INSERT','UPDATE','DELETE'],tracker_oauth_states:['SELECT','INSERT','DELETE'],tracker_oauth_tokens:['SELECT','INSERT','UPDATE','DELETE'],tracker_sessions:['SELECT','INSERT','DELETE'],tracker_challenges:['SELECT','INSERT','DELETE'],tracker_disabled_grants:['SELECT','INSERT'],tracker_browser_handoffs:['SELECT','INSERT','UPDATE','DELETE'],tracker_release_gate:['SELECT']}};
 const matrix=(await c.query(`SELECT r,t,p,has_table_privilege(r,'public.'||t,p) AS yes FROM unnest($1::text[]) r CROSS JOIN unnest($2::text[]) t CROSS JOIN unnest(ARRAY['SELECT','INSERT','UPDATE','DELETE','TRUNCATE','REFERENCES','TRIGGER','MAINTAIN']) p`,[Object.keys(allowed),tableNames])).rows;
 assert.equal(matrix.length,5*16*8);
 for(const x of matrix)assert.equal(x.yes,Boolean(allowed[x.r][x.t]?.includes(x.p)));
 const cols=(await c.query(`SELECT r,c.relname AS t,a.attname AS col,p,has_column_privilege(r,c.oid,a.attnum,p) AS yes FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace JOIN pg_attribute a ON a.attrelid=c.oid CROSS JOIN unnest($1::text[]) r CROSS JOIN unnest(ARRAY['SELECT','INSERT','UPDATE','REFERENCES']) p WHERE n.nspname='public' AND c.relkind='r' AND a.attnum>0 AND NOT a.attisdropped`,[Object.keys(allowed)])).rows;
 assert.ok(cols.length>0);
 for(const x of cols)assert.equal(x.yes,Boolean(allowed[x.r][x.t]?.includes(x.p)||(x.r==='tracker_runtime'&&x.t==='transaction_records'&&x.p==='UPDATE'&&['field_values','revision','updated_at'].includes(x.col))));
}
async function fictional(c){
 const fields=Object.fromEntries(Array.from({length:64},(_,i)=>['fictional_'+i,false]));
 await c.query('INSERT INTO public.transaction_records(account_id,deal_id,field_values) VALUES(910001,920001,$1),(910002,920002,$1)',[JSON.stringify(fields)]);
 await c.query('INSERT INTO public.transaction_access(account_id,deal_id,user_id,person_id,can_edit) VALUES(910001,920001,930001,940001,true)');
 await c.query('GRANT tracker_runtime TO neondb_owner WITH SET TRUE, INHERIT FALSE');
 await c.query('SET LOCAL ROLE tracker_runtime');
 await c.query("SELECT set_config('tracker.account','910001',true),set_config('tracker.user','930001',true),set_config('tracker.person','940001',true)");
 assert.deepEqual((await c.query('SELECT deal_id::text FROM public.transaction_records')).rows,[{deal_id:'920001'}]);
 assert.equal((await c.query("UPDATE public.transaction_records SET field_values=jsonb_set(field_values,'{fictional_0}','true'),revision=revision+1 WHERE deal_id=920002")).rowCount,0);
 assert.equal((await c.query("UPDATE public.transaction_records SET field_values=jsonb_set(field_values,'{fictional_0}','true'),revision=revision+1 WHERE deal_id=920001")).rowCount,1);
 assert.deepEqual((await c.query('SELECT field_id,revision::text,old_value,new_value FROM public.transaction_audit')).rows,[{field_id:'fictional_0',revision:'1',old_value:false,new_value:true}]);
 await c.query("SELECT set_config('tracker.user','930099',true)");
 assert.equal((await c.query('SELECT * FROM public.transaction_records')).rowCount,0);
 assert.equal((await c.query('SELECT * FROM public.transaction_audit')).rowCount,0);
 await c.query('RESET ROLE');
}
async function rehearsal(Client,opts){
 const run=prepare();
 assert.equal(opts.host,HOST);assert.equal(opts.database,'neondb');assert.equal(opts.user,'neondb_owner');
 let c,baseline,stage='connect',failed=null,sqlstate=null,rolledBack=false,attempted=false,cleanup=false;
 try{
  c=await open(Client,opts);
  stage='baseline query';baseline=await inventory(c);stage='baseline inventory';pristine(baseline);
  stage='transaction';await c.query('BEGIN');attempted=true;
  await c.query("SET LOCAL idle_in_transaction_session_timeout='30s'; SET LOCAL lock_timeout='2s'; SET LOCAL search_path=public,pg_catalog");
  assert.equal((await c.query('SELECT pg_try_advisory_xact_lock(490049) AS locked')).rows[0].locked,true);
  assert.deepEqual(await inventory(c),baseline);
  const txid=(await c.query('SELECT pg_current_xact_id()::text AS id')).rows[0].id;
  stage='restricted runtime role';
  await c.query('REVOKE CREATE ON SCHEMA public FROM PUBLIC; CREATE ROLE tracker_runtime NOLOGIN NOSUPERUSER NOBYPASSRLS');
  for(const {path,sql} of run){stage=path;await c.query(sql);assert.equal((await c.query('SELECT pg_current_xact_id()::text AS id')).rows[0].id,txid)}
  stage='restricted schema usage';
  await c.query('GRANT USAGE ON SCHEMA public TO tracker_runtime,tracker_auth,tracker_release_operator,tracker_release_approver');
  stage='role, gate and privilege checks';await verifyRoles(c);
  stage='fictional RLS and audit checks';await fictional(c);
  assert.equal((await c.query('SELECT pg_current_xact_id()::text AS id')).rows[0].id,txid);
 }catch(e){failed=stage;sqlstate=typeof e?.code==='string'&&/^[0-9A-Z]{5}$/.test(e.code)?e.code:null}
 finally{
  if(c){if(attempted)try{await c.query('ROLLBACK');rolledBack=true}catch{};await c.end().catch(()=>{})}
 }
 if(attempted){
  let observer;
  try{observer=await open(Client,opts);await observer.query('SET default_transaction_read_only=on');assert.deepEqual(await inventory(observer),baseline);pristine(baseline);cleanup=true}
  catch{}finally{if(observer)await observer.end().catch(()=>{})}
 }
 return {result:!failed&&rolledBack&&cleanup?'PASS':'HOLD',failed_stage:failed,sqlstate,transaction_attempted:attempted,explicit_rollback:rolledBack,independent_cleanup_verified:cleanup,migrations_rehearsed:!failed?run.length:null,permanent_initialization_authorized:false};
}
// Return only fixed labels; never log the URI, option names/values, or thrown error.
function inputProblem(raw){
 if(typeof raw!=='string'||raw.length>4096)return 'clipboard size';
 const value=raw.trim();
 if(!/^postgres(?:ql)?:\/\//.test(value))return 'clipboard is not a bare PostgreSQL connection string';
 let u;try{u=new URL(value)}catch{return 'connection string syntax'}
 if(u.hostname!==HOST)return 'direct endpoint mismatch (check pooling and project)';
 if(u.username!=='neondb_owner'||u.pathname!=='/neondb')return 'database or role mismatch';
 if(!u.password||/^\*+$/.test(u.password))return 'missing or masked password';
 if(u.hash||(u.port&&u.port!=='5432'))return 'unexpected connection fragment or port';
 let decoded;try{decoded=decodeURIComponent(u.password)}catch{return 'password encoding'};
 if(!decoded)return 'missing password';
 try{connectionOptions(value)}catch{return 'unsupported or duplicate connection options'};
 return null;
}
function stopped(stage){
 console.log(JSON.stringify({result:'HOLD',failed_stage:stage,transaction_attempted:false,permanent_initialization_authorized:false},null,2));
 process.exitCode=1;
}
async function main(){
 if(process.stdin.isTTY||process.argv.length!==2)return stopped('private stdin required');
 if(Number(process.versions.node.split('.')[0])!==22)return stopped('Node 22 required');
 try{prepare()}catch{return stopped('reviewed migration source hash mismatch')}
 let raw='';try{for await(const part of process.stdin){raw+=part;if(raw.length>4096)return stopped('clipboard size')}}catch{return stopped('clipboard read')}
 const problem=inputProblem(raw);if(problem)return stopped(problem);
 const opts=connectionOptions(raw);raw='';
 let Client;try{Client=require('pg').Client}catch{return stopped('locked pg dependency missing')}
 const result=await rehearsal(Client,opts);console.log(JSON.stringify(result,null,2));if(result.result!=='PASS')process.exitCode=2;
}
if(require.main===module)main().catch(()=>stopped('unexpected local error'));
module.exports={prepare,pristine,rehearsal,inputProblem};
