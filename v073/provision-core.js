'use strict';
// Transaction coordinator. No network discovery or connections of its own.
// Live caller pins owner identity and TLS; CI caller supplies disposable sockets.
const a=require('node:assert/strict'),I=require('../v071/initialization'),R=require('../v071/schema-recovery'),P=require('./provision-plan');
const {ROLES}=require('../v072/neon-runtime'),{ROLE_LIMITS}=require('./preview');
const names=Object.values(ROLES),groups={gate:null,auth:'tracker_auth',runtime:'tracker_runtime'};
const tableNames=['tracker_bootstrap_proofs','tracker_browser_handoffs','tracker_challenges','tracker_disabled_grants','tracker_oauth_states','tracker_oauth_tokens','tracker_rate_windows','tracker_reenable_audit','tracker_release_approvals','tracker_release_events','tracker_release_gate','tracker_replays','tracker_sessions','transaction_access','transaction_audit','transaction_records'];
const sorted=xs=>xs.slice().sort((x,y)=>JSON.stringify(x).localeCompare(JSON.stringify(y),'en'));
const same=(x,y)=>a.equal(R.fingerprint(x),R.fingerprint(y));
const one=async(c,q,v)=>(await c.query(q,v)).rows[0];
async function alone(c){
 const row=await one(c,"SELECT count(*)::int AS n FROM pg_stat_activity WHERE datname=current_database() AND backend_type='client backend' AND pid<>pg_backend_pid()");
 a.equal(row.n,0);
 const budget=await one(c,"SELECT current_setting('max_connections')::int AS max,current_setting('superuser_reserved_connections')::int AS super_reserved,current_setting('reserved_connections')::int AS reserved");
 P.checkBudget(budget);
}
// Catalog-only snapshot excludes changing statistics, OIDs and raw password
// verifiers. ACLs include the precise grantor and grant option for every entry.
async function catalog(c){
 const rows=async q=>(await c.query(q)).rows;
 const structure={
  relations:await rows("SELECT relname::text AS name,relkind,pg_get_userbyid(relowner)::text AS owner,relrowsecurity,relforcerowsecurity,CASE WHEN relkind='i' THEN pg_get_indexdef(oid) END AS indexdef FROM pg_class WHERE relnamespace='public'::regnamespace ORDER BY relname"),
  columns:await rows("SELECT c.relname::text AS name,a.attname::text AS col,format_type(a.atttypid,a.atttypmod) AS type,a.attnotnull,pg_get_expr(d.adbin,d.adrelid) AS default_expr FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid LEFT JOIN pg_attrdef d ON d.adrelid=a.attrelid AND d.adnum=a.attnum WHERE c.relnamespace='public'::regnamespace AND c.relkind='r' AND a.attnum>0 AND NOT a.attisdropped ORDER BY c.relname,a.attnum"),
  functions:await rows("SELECT proname::text AS name,pg_get_function_identity_arguments(oid) AS args,pg_get_functiondef(oid) AS definition,pg_get_userbyid(proowner)::text AS owner FROM pg_proc WHERE pronamespace='public'::regnamespace ORDER BY proname,args"),
  policies:await rows("SELECT tablename,policyname,cmd,permissive,roles::text[] AS roles,qual,with_check FROM pg_policies WHERE schemaname='public' ORDER BY tablename,policyname"),
  constraints:await rows("SELECT conrelid::regclass::text AS relation,conname::text,pg_get_constraintdef(oid) AS definition FROM pg_constraint WHERE connamespace='public'::regnamespace ORDER BY relation,conname"),
  triggers:await rows("SELECT c.relname::text AS relation,tgname::text,tgenabled,pg_get_triggerdef(t.oid) AS definition FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid WHERE c.relnamespace='public'::regnamespace AND NOT tgisinternal ORDER BY relation,tgname"),
  schemas:await rows("SELECT nspname::text,pg_get_userbyid(nspowner)::text AS owner FROM pg_namespace WHERE left(nspname,3)<>'pg_' AND nspname<>'information_schema' ORDER BY nspname"),
  types:await rows("SELECT typname::text,typtype,pg_get_userbyid(typowner)::text AS owner,format_type(oid,NULL) AS definition,typnotnull,typdefault FROM pg_type WHERE typnamespace='public'::regnamespace ORDER BY typname"),
  defaults:await rows("SELECT pg_get_userbyid(defaclrole)::text AS owner,defaclobjtype,CASE WHEN defaclnamespace=0 THEN 'global' ELSE defaclnamespace::regnamespace::text END AS scope,defaclacl::text AS acl FROM pg_default_acl WHERE defaclnamespace IN (0,'public'::regnamespace) ORDER BY owner,defaclobjtype,scope")
 };
 const acl=await rows(`SELECT 'schema' AS kind,nspname::text AS obj,'' AS sub,pg_get_userbyid(x.grantor)::text AS grantor,CASE WHEN x.grantee=0 THEN 'PUBLIC' ELSE pg_get_userbyid(x.grantee)::text END AS grantee,x.privilege_type AS privilege,x.is_grantable AS grantable FROM pg_namespace n CROSS JOIN LATERAL aclexplode(coalesce(nspacl,acldefault('n',nspowner))) x WHERE nspname='public'
 UNION ALL SELECT 'table',c.relname::text,'',pg_get_userbyid(x.grantor)::text,CASE WHEN x.grantee=0 THEN 'PUBLIC' ELSE pg_get_userbyid(x.grantee)::text END,x.privilege_type,x.is_grantable FROM pg_class c CROSS JOIN LATERAL aclexplode(coalesce(relacl,acldefault('r',relowner))) x WHERE relnamespace='public'::regnamespace AND relkind='r'
 UNION ALL SELECT 'column',c.relname::text,a.attname::text,pg_get_userbyid(x.grantor)::text,CASE WHEN x.grantee=0 THEN 'PUBLIC' ELSE pg_get_userbyid(x.grantee)::text END,x.privilege_type,x.is_grantable FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid CROSS JOIN LATERAL aclexplode(a.attacl) x WHERE c.relnamespace='public'::regnamespace AND relkind='r' AND a.attnum>0 AND NOT a.attisdropped
 UNION ALL SELECT 'function',p.proname::text,pg_get_function_identity_arguments(p.oid),pg_get_userbyid(x.grantor)::text,CASE WHEN x.grantee=0 THEN 'PUBLIC' ELSE pg_get_userbyid(x.grantee)::text END,x.privilege_type,x.is_grantable FROM pg_proc p CROSS JOIN LATERAL aclexplode(coalesce(proacl,acldefault('f',proowner))) x WHERE pronamespace='public'::regnamespace
 UNION ALL SELECT 'database',datname::text,'',pg_get_userbyid(x.grantor)::text,CASE WHEN x.grantee=0 THEN 'PUBLIC' ELSE pg_get_userbyid(x.grantee)::text END,x.privilege_type,x.is_grantable FROM pg_database d CROSS JOIN LATERAL aclexplode(coalesce(datacl,acldefault('d',datdba))) x WHERE datname=current_database()`);
 const roles=await rows("SELECT rolname::text AS name,rolsuper,rolinherit,rolcreaterole,rolcreatedb,rolcanlogin,rolreplication,rolconnlimit,rolvaliduntil,rolbypassrls,rolconfig FROM pg_roles WHERE left(rolname,8)='tracker_' OR rolname=current_user ORDER BY rolname");
 const members=await rows("SELECT r.rolname::text AS role,m.rolname::text AS member,g.rolname::text AS grantor,am.admin_option AS admin,am.inherit_option AS inh,am.set_option AS can_set FROM pg_auth_members am JOIN pg_roles r ON r.oid=am.roleid JOIN pg_roles m ON m.oid=am.member JOIN pg_roles g ON g.oid=am.grantor WHERE left(r.rolname,8)='tracker_' OR left(m.rolname,8)='tracker_' OR m.rolname=current_user ORDER BY role,member,grantor");
 const counts={};for(const t of tableNames)counts[t]=(await one(c,'SELECT count(*)::int AS n FROM public.'+t)).n;
 const gate=await rows('SELECT * FROM public.tracker_release_gate');
 const records=await rows('SELECT account_id::text,deal_id::text,schema_version::text,revision::text,field_values,updated_at FROM public.transaction_records');
 const access=await rows('SELECT account_id::text,deal_id::text,user_id::text,person_id::text,can_edit FROM public.transaction_access');
 return {structure,acl:sorted(acl),roles,members,counts,gate,records,access};
}
function verifyDelta(before,after,phase='complete'){
 a.ok(['complete','no-login'].includes(phase));
 same(before.structure,after.structure);same(before.gate,after.gate);
 a.equal(after.gate.length,1);a.equal(after.gate[0].enabled,false);a.equal(after.gate[0].draining,true);
 same(after.roles.filter(r=>!names.includes(r.name)),before.roles);
 const additions=after.roles.filter(r=>names.includes(r.name));a.equal(additions.length,3);
 for(const [k,name] of Object.entries(ROLES)){const r=additions.find(r=>r.name===name);a.ok(r);a.equal(r.rolconnlimit,ROLE_LIMITS[k]);a.equal(r.rolcanlogin,phase==='complete');a.equal(r.rolinherit,true);for(const f of ['rolsuper','rolcreaterole','rolcreatedb','rolreplication','rolbypassrls'])a.equal(r[f],false);a.equal(r.rolconfig,null);a.equal(r.rolvaliduntil,null)}
 same(after.members.filter(m=>!names.includes(m.role)&&!names.includes(m.member)),before.members);
 const memberAdds=after.members.filter(m=>names.includes(m.role)||names.includes(m.member));
 const expectedMembers=[...names.map(role=>({role,member:'neondb_owner',grantor:'cloud_admin',admin:true,inh:false,can_set:false})),...Object.entries(groups).filter(([,g])=>g).map(([k,role])=>({role,member:ROLES[k],grantor:'neondb_owner',admin:false,inh:true,can_set:false}))];
 same(sorted(memberAdds),sorted(expectedMembers));
 same(after.acl.filter(x=>!names.includes(x.grantee)&&!names.includes(x.grantor)),before.acl);
 const direct=after.acl.filter(x=>names.includes(x.grantee)||names.includes(x.grantor));
 a.equal(direct.length,2);
 const expectedGrant=(kind,obj,privilege,grantors)=>{const r=direct.find(x=>x.kind===kind&&x.obj===obj);a.ok(r);a.equal(r.sub,'');a.equal(r.grantee,ROLES.gate);a.equal(r.privilege,privilege);a.equal(r.grantable,false);a.ok(grantors.includes(r.grantor))};
 expectedGrant('schema','public','USAGE',['neondb_owner','pg_database_owner']);expectedGrant('table','tracker_release_gate','SELECT',['neondb_owner']);
 if(phase==='no-login'){same(after.counts,before.counts);same(after.records,before.records);same(after.access,before.access);return}
 same(after.counts,{...before.counts,transaction_records:1,transaction_access:1});
 a.equal(after.records.length,1);const {updated_at,...rec}=after.records[0];a.ok(updated_at instanceof Date);
 same(rec,{account_id:String(P.PILOT.accountId),deal_id:String(P.PILOT.dealId),schema_version:'1',revision:'0',field_values:P.fixture()});
 same(after.access,[{account_id:String(P.PILOT.accountId),deal_id:String(P.PILOT.dealId),user_id:String(P.PILOT.userId),person_id:String(P.PILOT.personId),can_edit:true}]);
}
async function verifyEffective(c){
 for(const [k,role] of Object.entries(ROLES)){
  const group=groups[k];
  const r=await one(c,"SELECT has_schema_privilege($1::name,'public','CREATE') AS schema_create,has_schema_privilege($1::name,'public','USAGE') AS schema_usage,has_database_privilege($1::name,current_database(),'CONNECT') AS connect,pg_has_role($1::name,'neon_superuser','MEMBER') AS elevated",[role]);
  same(r,{schema_create:false,schema_usage:true,connect:true,elevated:false});
  const members=(await c.query("SELECT rolname::text AS role FROM pg_roles WHERE rolname<>$1 AND pg_has_role($1::name,oid,'MEMBER') ORDER BY rolname",[role])).rows.map(x=>x.role);
  same(members,group?[group]:[]);
  const matrix=(await c.query(`SELECT t,p,has_table_privilege($1::name,'public.'||t,p) AS actual,CASE WHEN $2::text IS NULL THEN t='tracker_release_gate' AND p='SELECT' ELSE has_table_privilege($2::name,'public.'||t,p) END AS expected FROM unnest($3::text[]) t CROSS JOIN unnest(ARRAY['SELECT','INSERT','UPDATE','DELETE','TRUNCATE','REFERENCES','TRIGGER','MAINTAIN']) p`,[role,group,tableNames])).rows;
  a.equal(matrix.length,16*8);a.ok(matrix.every(x=>x.actual===x.expected));
  const cols=(await c.query(`SELECT has_column_privilege($1::name,c.oid,a.attnum,p) AS actual,CASE WHEN $2::text IS NULL THEN c.relname='tracker_release_gate' AND p='SELECT' ELSE has_column_privilege($2::name,c.oid,a.attnum,p) END AS expected FROM pg_class c JOIN pg_attribute a ON a.attrelid=c.oid CROSS JOIN unnest(ARRAY['SELECT','INSERT','UPDATE','REFERENCES']) p WHERE c.relnamespace='public'::regnamespace AND c.relkind='r' AND a.attnum>0 AND NOT a.attisdropped`,[role,group])).rows;
  a.ok(cols.length>0&&cols.every(x=>x.actual===x.expected));
  const funcs=(await c.query("SELECT has_function_privilege($1::name,oid,'EXECUTE') AS execute,pg_has_role($1::name,proowner,'MEMBER') AS owns FROM pg_proc WHERE pronamespace='public'::regnamespace",[role])).rows;a.equal(funcs.length,5);a.ok(funcs.every(x=>!x.execute&&!x.owns));
  const owns=(await c.query("SELECT pg_has_role($1::name,relowner,'MEMBER') AS owns FROM pg_class WHERE relnamespace='public'::regnamespace",[role])).rows;a.ok(owns.length>0&&owns.every(x=>!x.owns));
 }
}
async function readonly(connectOwner,fn){const c=await connectOwner();try{await c.query("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY; SET LOCAL statement_timeout='15s'; SET LOCAL lock_timeout='2s'; SET LOCAL idle_in_transaction_session_timeout='60s'");return await fn(c)}finally{try{await c.query('ROLLBACK')}finally{await c.end()}}}
async function provision({connectOwner,expectedFingerprint,stageCredentials,verifyLogins,isolatedFailure=false}){
 const result={result:'HOLD',failed_stage:null,baseline_verified:false,neon_write_attempted:false,commit_attempted:false,commit_acknowledged:false,rollback_acknowledged:false,independent_baseline_verified:false,independent_provisioning_verified:false,restricted_logins_verified:false,release_gate_closed:false};
 let stage='read-only baseline',c,before,after,writerPid,txStarted=false;
 try{
  a.match(expectedFingerprint,/^[a-f0-9]{64}$/);a.equal(typeof stageCredentials,'function');a.equal(typeof verifyLogins,'function');
  before=await readonly(connectOwner,async c=>{await alone(c);const baseline=await I.inspectInitializedSchema(c);a.equal(R.fingerprint(baseline),expectedFingerprint);return catalog(c)});
  result.baseline_verified=true;
  stage='exclusive transaction baseline';c=await connectOwner();writerPid=(await one(c,'SELECT pg_backend_pid() AS pid')).pid;
  await c.query("BEGIN ISOLATION LEVEL SERIALIZABLE READ WRITE; SET LOCAL statement_timeout='15s'; SET LOCAL lock_timeout='2s'; SET LOCAL idle_in_transaction_session_timeout='60s'");
  txStarted=true;
  a.equal((await one(c,'SELECT pg_try_advisory_xact_lock(490049) AS locked')).locked,true);
  await c.query('LOCK TABLE '+tableNames.map(n=>'public.'+n).join(',')+' IN ACCESS EXCLUSIVE MODE NOWAIT');
  await alone(c);a.equal(R.fingerprint(await I.inspectProvisioningBaseline(c)),expectedFingerprint);same(await catalog(c),before);
  stage='private credential staging';const passwords=P.generatePasswords();await stageCredentials(P.credentials(passwords));
  stage='approved nine statements';result.neon_write_attempted=true;
  for(const q of P.changes(passwords)){const r=await c.query(q);if(q.text.startsWith('INSERT'))a.equal(r.rowCount,1)}
  stage='precommit exact delta';after=await catalog(c);verifyDelta(before,after);await verifyEffective(c);await alone(c);
  if(isolatedFailure)throw Error('isolated precommit fault');
  stage='commit';result.commit_attempted=true;const committed=await c.query('COMMIT');a.equal(committed.command,'COMMIT');result.commit_acknowledged=true;txStarted=false;
 }catch(e){
  result.failed_stage=stage;result.diagnostic_code=typeof e?.code==='string'&&/^[A-Z0-9_]{1,32}$/.test(e.code)?e.code:'check_failed';
  if(txStarted&&!result.commit_attempted&&c){try{const r=await c.query('ROLLBACK');result.rollback_acknowledged=r.command==='ROLLBACK'}catch{}}
 }finally{if(c)await c.end().catch(()=>{})}
 // Independent owner observer never attempts writes or compensation.
 if(result.baseline_verified&&txStarted||result.commit_attempted){
  try{
   await readonly(connectOwner,async c=>{
    a.notEqual((await one(c,'SELECT pg_backend_pid() AS pid')).pid,writerPid);await alone(c);
    const observed=await catalog(c);
    if(R.fingerprint(observed)===R.fingerprint(before)){
     a.equal(R.fingerprint(await I.inspectInitializedSchema(c)),expectedFingerprint);result.independent_baseline_verified=true;
    }else if(result.commit_attempted&&after){verifyDelta(before,observed);same(after,observed);await verifyEffective(c);result.independent_provisioning_verified=true;result.release_gate_closed=true}
    else throw Error('unexpected observed state');
   });
  }catch{if(!result.failed_stage)result.failed_stage='independent owner verification'}
 }
 if(result.commit_acknowledged&&result.independent_provisioning_verified){
  try{a.equal(await verifyLogins(),true);result.restricted_logins_verified=true}catch{if(!result.failed_stage)result.failed_stage='independent restricted login verification'}
 }
 if(!result.failed_stage&&result.commit_acknowledged&&result.independent_provisioning_verified&&result.restricted_logins_verified)result.result='RUNTIME_PROVISION_PASS';
 else if(!result.failed_stage)result.failed_stage='independent observation';
 return result;
}
module.exports={provision,catalog,verifyDelta,verifyEffective,readonly,alone,tableNames};
