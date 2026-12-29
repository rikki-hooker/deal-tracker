'use strict';
// V0.7.1: isolated acceptance; live execution requires a separate bound release on macOS.
const assert=require('node:assert/strict');
const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto');
const {prepare}=require('./rehearsal');
const approval=require('./neon-approval');
const LIVE_EXECUTION_ENABLED=approval.RELEASE!==null&&process.platform==='darwin'&&process.env.GITHUB_ACTIONS===undefined;
const {checkIdentity,checkClientTLS}=require('./preflight');
const OWNER='neondb_owner',DB='tracker_init_fixture';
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

const scenarios=new Set(['normal','precommit-failure','rollback-response-lost','commit-response-lost','postcommit-verification-failure']);
const hold=(stage)=>({result:'HOLD',failed_stage:stage,transaction_attempted:false,commit_attempted:false,commit_acknowledged:false,explicit_rollback:false,independent_baseline_verified:false,independent_schema_verified:false,observed_state:'not_checked',permanent_initialization_authorized:false});
function digest(run=prepare()){
 return crypto.createHash('sha256').update(JSON.stringify(run)).digest('hex');
}
// No TCP client path. Even explicit approval here is for ephemeral CI only.
function validateInput(input,run){
 assert.equal(LIVE_EXECUTION_ENABLED,false);
 assert.equal(process.env.GITHUB_ACTIONS,'true');
 assert.equal(process.env.RUNNER_OS,'Linux');
 assert.equal(Number(process.versions.node.split('.')[0]),22);
 assert.equal(Object.keys(process.env).some(k=>/^PG[A-Z_]/.test(k)),false);
 assert.ok(input&&typeof input==='object');
 const {socketDir,token,approval,scenario='normal'}=input;
 assert.match(token,/^[a-f0-9]{64}$/);
 assert.deepEqual(approval,{scope:'isolated-ci-schema-only',token,digest:digest(run),approved:true});
 assert.ok(scenarios.has(scenario));
 assert.match(socketDir,/^\/tmp\/tracker-init-[a-zA-Z0-9]+\/sock$/);
 assert.equal(fs.realpathSync(socketDir),socketDir);
 const root=fs.statSync(path.dirname(socketDir));
 assert.equal(root.uid,process.getuid());assert.equal(root.mode&0o777,0o700);
 assert.equal(fs.lstatSync(path.join(socketDir,'.s.PGSQL.5432')).isSocket(),true);
 return {socketDir,token,scenario};
}
async function identity(client,token){
 const x=(await client.query(identitySQL)).rows[0];
 assert.ok(x);assert.equal(x.db,DB);assert.equal(x.login,OWNER);assert.equal(x.session,OWNER);
 assert.ok(x.version_num>=180000&&x.version_num<190000);
 assert.equal(x.rolsuper,false);assert.equal(x.rolcreaterole,true);
 assert.equal(x.rolbypassrls,true);assert.equal(x.public_create,true);assert.equal(x.neon_superuser,true);
 const y=(await client.query("SELECT inet_client_addr() IS NULL AS socket_only, current_setting('tracker.fixture_token',true) AS token,pg_backend_pid() AS pid")).rows[0];
 assert.equal(y.socket_only,true);assert.equal(y.token,token);
 return y.pid;
}
async function connect(config,observer=false){
 const {Client}=require('pg');
 const live=config.mode==='neon';
 const c=new Client(live?{...config.opts,application_name:'tracker-v071-neon-'+(observer?'readiness':'initializer')}:{host:config.socketDir,port:5432,database:DB,user:OWNER,ssl:false,
  connectionTimeoutMillis:5000,query_timeout:12000,statement_timeout:10000,application_name:'tracker-isolated-initialization-candidate'});
 c.on('error',()=>{});
 try{await c.connect();const tls=live?checkClientTLS(c,approval.TARGET.host):null;
  if(observer)await c.query('SET default_transaction_read_only=on');
  await c.query('SET search_path=pg_catalog,public');
  if(live){const x=(await c.query(identitySQL)).rows[0];checkIdentity(x);assert.equal(x.rolbypassrls,true);assert.equal(x.neon_superuser,true);const pid=(await c.query('SELECT pg_backend_pid() AS pid')).rows[0].pid;return {c,pid,tls}}
  const pid=await identity(c,config.token);return {c,pid};
 }catch(e){await c.end().catch(()=>{});throw e}
}
async function baseline(c,stage=()=>{}){
 stage('public objects and schemas inventory');const i=await inventory(c);
 stage('default privileges inventory');i.defaults=(await c.query(`SELECT d.defaclobjtype AS object_type,CASE WHEN d.defaclnamespace=0 THEN 'global' ELSE 'public' END AS scope,
 pg_get_userbyid(d.defaclrole) AS owner,r.rolsuper AS owner_superuser,d.defaclacl::text AS raw_acl,
 COALESCE((SELECT jsonb_agg(jsonb_build_object('grantor',pg_get_userbyid(x.grantor),'grantee',CASE WHEN x.grantee=0 THEN 'PUBLIC' ELSE pg_get_userbyid(x.grantee) END,'privilege_type',x.privilege_type,'is_grantable',x.is_grantable) ORDER BY x.privilege_type,x.grantee,x.grantor) FROM aclexplode(d.defaclacl) x),'[]'::jsonb) AS entries
 FROM pg_default_acl d JOIN pg_roles r ON r.oid=d.defaclrole WHERE d.defaclnamespace IN (0,'public'::regnamespace) ORDER BY d.defaclrole,d.defaclnamespace,d.defaclobjtype`)).rows;
 stage('owner memberships inventory');i.owner_memberships=(await c.query("SELECT r.rolname::text AS role,g.rolname::text AS grantor,am.admin_option,am.inherit_option,am.set_option FROM pg_auth_members am JOIN pg_roles r ON r.oid=am.roleid JOIN pg_roles g ON g.oid=am.grantor WHERE am.member=(SELECT oid FROM pg_roles WHERE rolname=current_user) ORDER BY role,grantor")).rows;
 stage('public schema owner inventory');i.schema_owner=(await c.query("SELECT pg_get_userbyid(nspowner) AS owner FROM pg_namespace WHERE nspname='public'")).rows[0].owner;
 return i;
}
// Only the two exact observed managed DEFAULT ACLs, not arbitrary provider grants.
// PostgreSQL applies default grants to objects created by the current role, not
// roles it belongs to. Application objects are never created as cloud_admin.
const managedDefaults=Object.freeze({S:['SELECT','UPDATE','USAGE'],r:['DELETE','INSERT','MAINTAIN','SELECT','TRUNCATE','UPDATE']});
function defaultPrivilegesAllowed(rows){
 if(!Array.isArray(rows))return false;
 if(rows.length===0)return true;
 if(rows.length!==2)return false;
 const seen=new Set();
 for(const row of rows){
  const types=managedDefaults[row.object_type];
  if(!Array.isArray(types)||seen.has(row.object_type)||row.scope!=='public'||row.owner!=='cloud_admin'||row.owner_superuser!==true||!Array.isArray(row.entries)||row.entries.length!==types.length)return false;
  seen.add(row.object_type);
  for(let j=0;j<types.length;j++){const x=row.entries[j];if(x?.grantor!=='cloud_admin'||x.grantee!=='neon_superuser'||x.privilege_type!==types[j]||x.is_grantable!==true)return false;}
 }
 return seen.has('S')&&seen.has('r');
}
function clean(i){
 pristine(i);assert.deepEqual(i.schemas,[]);assert.equal(defaultPrivilegesAllowed(i.defaults),true);
 assert.ok(['pg_database_owner',OWNER].includes(i.schema_owner));
}
async function otherSessionCount(c){
 const r=(await c.query("SELECT count(*)::int AS count FROM pg_stat_activity WHERE datname=current_database() AND backend_type='client backend' AND pid<>pg_backend_pid()")).rows[0];
 assert.ok(Number.isInteger(r?.count)&&r.count>=0);return r.count;
}
async function noOtherSessions(c){assert.equal(await otherSessionCount(c),0)}
// No names of tables, functions, unknown schemas, or unexpected users are emitted.
function inventoryReport(i,sessions,boot){
 const counts={};
 for(const [k,label] of Object.entries({relations:'public_relations',functions:'public_functions',types:'public_types',roles:'tracker_roles',schemas:'other_schemas',defaults:'default_privileges',owner_memberships:'owner_memberships'})){
  assert.ok(Array.isArray(i[k]));counts[label]=i[k].length;
 }
 return {...counts,default_privileges_allowed:defaultPrivilegesAllowed(i.defaults),other_client_sessions:sessions,public_schema_owner:['pg_database_owner',OWNER].includes(i.schema_owner)?i.schema_owner:'unexpected',bootstrap_role_present:!!boot,bootstrap_role_superuser:boot?.rolsuper===true};
}
function inventoryBlockers(report){
 const blockers=[];
 if(report.other_client_sessions!==0)blockers.push('other database client sessions present');
 for(const k of ['public_relations','public_functions','public_types','tracker_roles','other_schemas','default_privileges'])if(report[k]!==0&&!(k==='default_privileges'&&report.default_privileges_allowed===true))blockers.push(k+' not empty');
 if(report.public_schema_owner==='unexpected')blockers.push('unexpected public schema owner');
 if(!report.bootstrap_role_present||!report.bootstrap_role_superuser)blockers.push('bootstrap superuser not verified');
 return blockers;
}
async function defaultPrivilegeDetails(c){
 // Category labels only. Never return arbitrary role names or ACL text.
 const rows=(await c.query(`SELECT d.defaclobjtype AS object_type,CASE WHEN d.defaclnamespace=0 THEN 'global' ELSE 'public' END AS scope,
 CASE WHEN pg_get_userbyid(d.defaclrole) IN ('neondb_owner','neon_superuser','cloud_admin','postgres') THEN pg_get_userbyid(d.defaclrole) ELSE 'other' END AS owner,
 CASE WHEN x.grantee=0 THEN 'PUBLIC' WHEN pg_get_userbyid(x.grantee) IN ('neondb_owner','neon_superuser','cloud_admin','postgres') THEN pg_get_userbyid(x.grantee) ELSE 'other' END AS grantee,
 CASE WHEN pg_get_userbyid(x.grantor) IN ('neondb_owner','neon_superuser','cloud_admin','postgres') THEN pg_get_userbyid(x.grantor) ELSE 'other' END AS grantor,
 (SELECT rolsuper FROM pg_roles WHERE oid=d.defaclrole) AS owner_superuser,x.privilege_type,x.is_grantable
 FROM pg_default_acl d CROSS JOIN LATERAL aclexplode(d.defaclacl) x WHERE d.defaclnamespace IN (0,'public'::regnamespace) ORDER BY 1,2,3,4,5,6 LIMIT 100`)).rows;
 return rows;
}
async function state(c,grantor='postgres',expectedDefaults=[]){
 // Required exact matrices and RLS behavior from the reviewed rehearsal; add persistent-only checks.
 await verifyRoles(c);
 const members=(await c.query(`SELECT r.rolname AS role,m.rolname AS member,g.rolname AS grantor,
 am.admin_option,am.inherit_option,am.set_option,g.rolsuper AS bootstrap
 FROM pg_auth_members am JOIN pg_roles r ON r.oid=am.roleid JOIN pg_roles m ON m.oid=am.member
 JOIN pg_roles g ON g.oid=am.grantor WHERE left(r.rolname,8)='tracker_' OR left(m.rolname,8)='tracker_' ORDER BY role,member,grantor`)).rows;
 assert.equal(members.length,5);
 for(let i=0;i<roleNames.length;i++){const x=members[i];assert.deepEqual(x,{role:roleNames[i],member:OWNER,grantor,admin_option:true,inherit_option:false,set_option:false,bootstrap:true})}
 const ownerMembership=(await c.query("SELECT rolname,pg_has_role($1,oid,'SET') AS can_set,pg_has_role($1,oid,'USAGE') AS can_inherit FROM pg_roles WHERE left(rolname,8)='tracker_' ORDER BY rolname",[OWNER])).rows;
 assert.deepEqual(ownerMembership.map(x=>x.rolname),roleNames);
 for(const x of ownerMembership){assert.equal(x.can_set,false);assert.equal(x.can_inherit,false)}
 const functions=(await c.query(`SELECT proname AS name,pg_get_function_identity_arguments(oid) AS args,pg_get_functiondef(oid) AS definition,
 pg_get_userbyid(proowner) AS owner,proacl::text AS acl,
 has_function_privilege('tracker_auditor',oid,'EXECUTE') AS auditor,
 has_function_privilege('tracker_release_operator',oid,'EXECUTE') AS operator,
 has_function_privilege('tracker_release_approver',oid,'EXECUTE') AS approver
 FROM pg_proc WHERE pronamespace='public'::regnamespace ORDER BY proname`)).rows;
 // Names returned in lexical order: approve, audit, begin, enable, finish.
 const signatures=['t text','','','t text','g bigint'];
 for(let i=0;i<functions.length;i++){const f=functions[i];assert.equal(f.args,signatures[i]);assert.equal(f.auditor,f.name==='tracker_audit_change');assert.equal(f.operator,['tracker_begin_drain','tracker_finish_drain','tracker_enable_release'].includes(f.name));assert.equal(f.approver,f.name==='tracker_approve_release')}
 const policies=(await c.query("SELECT tablename,policyname,cmd,permissive,roles::text[] AS roles,qual,with_check FROM pg_policies WHERE schemaname='public' ORDER BY tablename,policyname")).rows;
 assert.deepEqual(policies.map(x=>[x.tablename,x.policyname,x.cmd,x.permissive,x.roles.join(',')].join(':')),['transaction_access:access_self:SELECT:PERMISSIVE:public','transaction_audit:audit_read:SELECT:PERMISSIVE:public','transaction_audit:audit_trigger_insert:INSERT:PERMISSIVE:tracker_auditor','transaction_records:record_edit:UPDATE:PERMISSIVE:public','transaction_records:record_read:SELECT:PERMISSIVE:public']);
 const relations=(await c.query("SELECT c.relname AS name,c.relkind,pg_get_userbyid(c.relowner) AS owner,c.relrowsecurity,c.relforcerowsecurity,c.relacl::text AS acl,CASE WHEN relkind='i' THEN pg_get_indexdef(c.oid) END AS indexdef FROM pg_class c WHERE relnamespace='public'::regnamespace ORDER BY relname")).rows;
 assert.ok(relations.every(x=>['r','i'].includes(x.relkind)&&x.owner===OWNER));
 const columns=(await c.query("SELECT c.relname AS name,a.attname,format_type(a.atttypid,a.atttypmod) AS type,a.attnotnull,a.attacl::text AS acl,pg_get_expr(d.adbin,d.adrelid) AS default_expr FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid LEFT JOIN pg_attrdef d ON d.adrelid=a.attrelid AND d.adnum=a.attnum WHERE c.relnamespace='public'::regnamespace AND c.relkind='r' AND a.attnum>0 AND NOT a.attisdropped ORDER BY c.relname,a.attnum")).rows;
 const constraints=(await c.query("SELECT conrelid::regclass::text AS relation,conname,pg_get_constraintdef(oid) AS definition FROM pg_constraint WHERE connamespace='public'::regnamespace ORDER BY relation,conname")).rows;
 const publicAcl=(await c.query(`SELECT 'table' AS kind,pg_get_userbyid(x.grantor) AS grantor,CASE WHEN x.grantee=0 THEN 'PUBLIC' ELSE pg_get_userbyid(x.grantee) END AS grantee,x.privilege_type,x.is_grantable
 FROM pg_class c CROSS JOIN LATERAL aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) x WHERE c.relnamespace='public'::regnamespace AND c.relkind='r'
 UNION ALL SELECT 'column',pg_get_userbyid(x.grantor),CASE WHEN x.grantee=0 THEN 'PUBLIC' ELSE pg_get_userbyid(x.grantee) END,x.privilege_type,x.is_grantable
 FROM pg_class c JOIN pg_attribute a ON a.attrelid=c.oid CROSS JOIN LATERAL aclexplode(a.attacl) x WHERE c.relnamespace='public'::regnamespace AND c.relkind='r' AND a.attnum>0 AND NOT a.attisdropped
 UNION ALL SELECT 'function',pg_get_userbyid(x.grantor),CASE WHEN x.grantee=0 THEN 'PUBLIC' ELSE pg_get_userbyid(x.grantee) END,x.privilege_type,x.is_grantable
 FROM pg_proc p CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) x WHERE p.pronamespace='public'::regnamespace`)).rows;
 for(const x of publicAcl){assert.ok([OWNER,...roleNames].includes(x.grantee));assert.ok([OWNER,'tracker_auditor'].includes(x.grantor));assert.equal(x.is_grantable,false)}
 const schema=(await c.query("SELECT nspacl::text AS acl,pg_get_userbyid(nspowner) AS owner,EXISTS(SELECT FROM aclexplode(coalesce(nspacl,acldefault('n',nspowner))) WHERE grantee=0 AND privilege_type='CREATE') AS public_create FROM pg_namespace WHERE nspname='public'")).rows[0];
 assert.equal(schema.public_create,false);
 const inv=await baseline(c);assert.deepEqual(inv.schemas,[]);assert.equal(defaultPrivilegesAllowed(inv.defaults),true);assert.deepEqual(inv.defaults,expectedDefaults);
 const counts={};for(const t of tableNames){const n=(await c.query('SELECT count(*)::int AS n FROM public.'+t)).rows[0].n;counts[t]=n;assert.equal(n,t==='tracker_release_gate'?1:0)}
 const gate=(await c.query('SELECT * FROM public.tracker_release_gate')).rows;assert.equal(gate.length,1);assert.equal(gate[0].id,1);assert.equal(gate[0].enabled,false);assert.equal(gate[0].draining,true);
 return {inv,members,functions,policies,relations,columns,constraints,schema,counts,gate};
}
async function initializeIsolated(input){
 let run,config;
 try{run=prepare();config=validateInput(input,run)}catch{return hold('authorization, source, or isolated target prerequisite')}
 return initialize(config,run);
}
function fingerprint(i){return approval.sha(JSON.stringify(i))}
async function bootstrapInfo(c){return (await c.query('SELECT rolname::text AS name,rolsuper FROM pg_roles WHERE oid=10')).rows[0]}
async function bootstrap(c){const r=await bootstrapInfo(c);assert.ok(r&&r.rolsuper===true);return r.name}
async function initialize(config,run){
 const live=config.mode==='neon';
 if(live&&!LIVE_EXECUTION_ENABLED)return hold('live execution disabled');
 const result=hold(null);let c,original,expected,pid,grantor,stage='connect';
 try{
  ({c,pid}=await connect(config));
  stage='baseline';await noOtherSessions(c);original=await baseline(c);clean(original);
  grantor=await bootstrap(c);
  if(live){assert.equal(fingerprint(original),config.release.baseline_fingerprint);assert.equal(grantor,config.release.bootstrap_grantor)}
  stage='transaction';result.transaction_attempted=true;await c.query('BEGIN');
  await c.query("SET LOCAL idle_in_transaction_session_timeout='30s'; SET LOCAL lock_timeout='2s'; SET LOCAL statement_timeout='10s'; SET LOCAL search_path=public,pg_catalog");
  assert.equal((await c.query('SELECT pg_try_advisory_xact_lock(490049) AS locked')).rows[0].locked,true);
  await noOtherSessions(c);assert.deepEqual(await baseline(c),original);
  const tx=(await c.query('SELECT pg_current_xact_id()::text AS id')).rows[0].id;
  stage='pinned migrations';await c.query('REVOKE CREATE ON SCHEMA public FROM PUBLIC; CREATE ROLE tracker_runtime NOLOGIN NOSUPERUSER NOBYPASSRLS');
  for(const m of run){await c.query(m.sql);assert.equal((await c.query('SELECT pg_current_xact_id()::text AS id')).rows[0].id,tx)}
  await c.query('GRANT USAGE ON SCHEMA public TO tracker_runtime,tracker_auth,tracker_release_operator,tracker_release_approver');
  stage='fictional checks';await c.query('SAVEPOINT fictional_only');await fictional(c);await c.query('ROLLBACK TO SAVEPOINT fictional_only');await c.query('RELEASE SAVEPOINT fictional_only');
  await c.query('REVOKE tracker_auditor FROM neondb_owner GRANTED BY neondb_owner');
  await c.query('SET LOCAL search_path=pg_catalog,public');
  stage='precommit validation';expected=await state(c,grantor,original.defaults);
  assert.equal((await c.query('SELECT pg_current_xact_id()::text AS id')).rows[0].id,tx);
  await noOtherSessions(c);
  if(['precommit-failure','rollback-response-lost'].includes(config.scenario))throw Error('isolated injected precommit interruption');
  if(live)approval.validateRelease(config.release,{digest:digest(run),hashes:approval.sourceHashes(),approvalId:config.release.approval_id});
  stage='commit';result.commit_attempted=true;
  const committed=await c.query('COMMIT');
  assert.equal(committed.command,'COMMIT');
  if(config.scenario==='commit-response-lost')throw Error('isolated lost commit acknowledgement');
  result.commit_acknowledged=true;
 }catch(e){
  result.failed_stage=stage;
  result.diagnostic_code=typeof e?.code==='string'&&/^(?:[0-9A-Z]{5}|ERR_ASSERTION)$/.test(e.code)?e.code:'check_failed';
  const line=String(e?.stack||'').match(/initialization\.js:(\d+):\d+/);if(line)result.diagnostic_line=Number(line[1]);
  if(result.transaction_attempted&&!result.commit_attempted&&c){try{await c.query('ROLLBACK');if(config.scenario!=='rollback-response-lost')result.explicit_rollback=true}catch{}}
 }finally{if(c)await c.end().catch(()=>{})}
 if(result.transaction_attempted){
  let observer;
  try{
   const o=await connect(config,true);observer=o.c;assert.notEqual(o.pid,pid);
   await observer.query('BEGIN READ ONLY');
   const i=await baseline(observer);
   if(require('node:util').isDeepStrictEqual(i,original)){clean(i);result.independent_baseline_verified=true;result.observed_state='original_empty_baseline'}
   else if(result.commit_attempted&&expected){const persisted=await state(observer,grantor,original.defaults);assert.deepEqual(persisted,expected);result.independent_schema_verified=true;result.observed_state='expected_schema_only'}
   else result.observed_state='unexpected';
   await observer.query('ROLLBACK');
   if(config.scenario==='postcommit-verification-failure'){result.independent_schema_verified=false;result.observed_state='verification_failed';throw Error('isolated observer error')}
  }catch{result.independent_baseline_verified=false;result.independent_schema_verified=false;result.observed_state='verification_failed';if(!result.failed_stage)result.failed_stage='independent observation'}
  finally{if(observer)await observer.end().catch(()=>{})}
 }
 if(!result.failed_stage&&result.commit_acknowledged&&result.independent_schema_verified){result.result=live?'LIVE_SCHEMA_ONLY_PASS':'ISOLATED_PASS';result.migrations_initialized=run.length;result.permanent_initialization_authorized=live}
 else if(!result.failed_stage)result.failed_stage='independent observation';
 return result;
}
// Read-only observations, twice on independent direct sessions. No advisory locks,
// schema writes, or approval record changes. A result is evidence, not permission.
async function readiness(raw){
 const result={result:'HOLD',failed_stage:'local prerequisites',permanent_initialization_authorized:false,transaction_attempted:false};
 let config,run,prior,pid,grantor;
 try{
  result.failed_stage='macOS prerequisite';assert.equal(process.platform,'darwin');
  result.failed_stage='isolated local environment required';assert.equal(process.env.GITHUB_ACTIONS,undefined);
  result.failed_stage='Node 22 prerequisite';assert.equal(Number(process.versions.node.split('.')[0]),22);
  result.failed_stage='unexpected PG environment variables';assert.equal(Object.keys(process.env).some(k=>/^PG[A-Z_]/.test(k)),false);
  result.failed_stage='reviewed migration source hash mismatch';run=prepare();
  result.failed_stage=approval.directInputProblem(raw);if(result.failed_stage)return result;
  result.failed_stage='validated connection options';config={mode:'neon',opts:approval.directOptions(raw)};raw='';
  for(let i=0;i<2;i++){
   let c;
   try{
    result.failed_stage='direct verified TLS and identity';const o=await connect(config,true);c=o.c;
    assert.notEqual(o.pid,pid);pid=o.pid;
    result.client_tls=o.tls;result.independent_session_number=i+1;
    result.failed_stage='start read-only repeatable-read transaction';await c.query('BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY');
    result.failed_stage='verify transaction read-only';assert.equal((await c.query("SELECT current_setting('transaction_read_only') AS mode")).rows[0].mode,'on');
    result.failed_stage='other client session count';const sessions=await otherSessionCount(c);
    const b=await baseline(c,stage=>{result.failed_stage=stage});
    result.failed_stage='bootstrap role inventory';const boot=await bootstrapInfo(c);
    result.failed_stage='inventory shape validation';result.inventory=inventoryReport(b,sessions,boot);
    const blockers=inventoryBlockers(result.inventory);result.inventory_blockers=blockers;
    if(b.defaults.length){result.failed_stage='default privileges detail inventory';result.default_privilege_details=await defaultPrivilegeDetails(c)}
    result.failed_stage='end read-only transaction';await c.query('ROLLBACK');result.read_only_transactions_completed=i+1;
    if(blockers.length){result.failed_stage='inventory safety checks';return result}
    result.failed_stage='pristine inventory validation';clean(b);assert.equal(sessions,0);assert.ok(boot&&boot.rolsuper===true);const g=boot.name;
    result.failed_stage='independent inventory comparison';
    if(i){assert.deepEqual(b,prior);assert.equal(g,grantor)}else{prior=b;grantor=g}
   }finally{if(c)await c.end().catch(()=>{})}
  }
  Object.assign(result,{result:'READ_ONLY_READY',failed_stage:null,independent_inventory_verified:true,read_only_transactions_completed:2,baseline_fingerprint:fingerprint(prior),migration_digest:digest(run),bootstrap_grantor:grantor,public_relations:prior.relations.length,public_functions:prior.functions.length,public_types:prior.types.length,tracker_roles:prior.roles.length,other_schemas:prior.schemas.length,default_privileges:prior.defaults.length,managed_defaults_preserved:prior.defaults.length===2,source_hashes:approval.sourceHashes(),checked_at:new Date().toISOString()});
 }catch(e){result.result='HOLD';result.diagnostic_code=typeof e?.code==='string'&&/^(?:[0-9A-Z]{5}|ERR_ASSERTION)$/.test(e.code)?e.code:'check_failed'}
 finally{raw='';if(config)config.opts.password=''}
 return result;
}
async function liveCLI(){
 // This condition is evaluated before stdin, dependency loading for a connection,
 // local receipt creation, or network activity. Never accept an approval via stdin.
 if(!LIVE_EXECUTION_ENABLED||!approval.RELEASE)return hold('live execution disabled; separate reviewed activation and explicit user approval required');
 let raw='',opts,invoked=false,stage='local Mac or isolation prerequisite';
 try{
  assert.equal(process.platform,'darwin');assert.equal(process.env.GITHUB_ACTIONS,undefined);
  assert.equal(Number(process.versions.node.split('.')[0]),22);
  stage='private stdin transport';approval.assertPrivateStdin();
  stage='approval argument';assert.equal(process.argv.length,4);assert.equal(process.argv[2],'--approval');
  stage='unexpected PG environment';assert.equal(Object.keys(process.env).some(k=>/^PG[A-Z_]/.test(k)),false);
  stage='pinned migrations or reviewed release';const run=prepare(),bindings={digest:digest(run),hashes:approval.sourceHashes(),approvalId:process.argv[3]};
  const reviewed=approval.validateLocalReview(approval.RELEASE,bindings);
  stage='reviewed checkout';approval.verifyCheckout(reviewed);
  stage='existing attempt receipt';approval.assertUnusedReceipt(reviewed.approval_id);
  stage='explicit local confirmation';const phrase=approval.readLocalConfirmation();
  const r=approval.activateLocalRelease(reviewed,bindings,phrase);
  stage='private stdin read';for await(const chunk of process.stdin){raw+=chunk;assert.ok(raw.length<=4096)}
  stage='direct connection validation';opts=approval.directOptions(raw);
  // Fresh independent read-only snapshots are required before the write receipt.
  // The original baseline and migration binding are never replaced by the fresh result.
  stage='fresh read-only baseline verification';const proof=await readiness(raw);raw='';
  if(proof.result!=='READ_ONLY_READY')return {...hold(stage),readiness_failed_stage:proof.failed_stage,diagnostic_code:proof.diagnostic_code||'check_failed'};
  approval.assertReadinessMatches(proof,r);
  stage='release expiry or source recheck';approval.validateRelease(r,{digest:digest(run),hashes:approval.sourceHashes(),approvalId:process.argv[3]});
  stage='one-attempt receipt';approval.privateAttempt(r.approval_id);
  invoked=true;const result=await initialize({mode:'neon',opts,release:r,scenario:'normal'},run);return {...result,fresh_read_only_baseline_verified:true};
 }catch(e){
  if(invoked)return {...hold('initializer response unavailable; do not retry'),transaction_attempted:null,commit_attempted:null,manual_review_required:true};
  return {...hold(stage),diagnostic_code:typeof e?.code==='string'&&/^[A-Z_0-9]{1,32}$/.test(e.code)?e.code:'check_failed'};
 }
 finally{raw='';if(opts)opts.password=''}
}
if(require.main===module)liveCLI().then(r=>{console.log(JSON.stringify(r));process.exitCode=r.result==='LIVE_SCHEMA_ONLY_PASS'?0:1}).catch(()=>{console.log(JSON.stringify(hold('live execution stopped')));process.exitCode=1});
async function inspectInitializedSchema(c){
 assert.equal((await c.query("SELECT current_setting('transaction_read_only') AS mode")).rows[0].mode,'on');
 return inspectInitializedState(c);
}
// Same strict zero-data schema inspector, explicitly limited to pre-mutation
// provisioning transactions. The original recovery read-only guard is unchanged.
async function inspectProvisioningBaseline(c){
 assert.equal((await c.query("SELECT current_setting('transaction_read_only') AS mode")).rows[0].mode,'off');
 return inspectInitializedState(c);
}
async function inspectInitializedState(c){
 const grantor=await bootstrap(c);assert.equal(grantor,'cloud_admin');const current=await baseline(c);
 assert.equal(defaultPrivilegesAllowed(current.defaults),true);
 const observed=await state(c,grantor,current.defaults);
 // pg_dump may omit an explicitly stored owner-only ACL identical to the
 // PostgreSQL default. Compare effective ACL entries from the catalog, not
 // NULL versus explicit representation; every grant and grant option stays.
 const acl=(await c.query("SELECT relname AS name, coalesce(relacl,acldefault('r',relowner))::text AS acl FROM pg_class WHERE relnamespace='public'::regnamespace AND relkind='r' ORDER BY relname")).rows;
 assert.equal(acl.length,tableNames.length);for(const r of observed.relations)if(r.relkind==='r'){const e=acl.find(x=>x.name===r.name);assert.ok(e&&e.acl);r.acl=e.acl}
 return observed;
}
module.exports={inspectInitializedSchema,inspectProvisioningBaseline,initializeIsolated,digest,LIVE_EXECUTION_ENABLED,readiness,inventoryReport,inventoryBlockers,defaultPrivilegesAllowed};
