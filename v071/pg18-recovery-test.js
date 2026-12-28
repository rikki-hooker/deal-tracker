'use strict';
// Ephemeral GitHub Actions Docker-only recovery exercise. No network or host ports,
// no Neon connection, no user environment credentials, no production initializer.
const a=require('node:assert/strict'),{execFileSync}=require('node:child_process');
const fs=require('node:fs'),os=require('node:os'),path=require('node:path'),crypto=require('node:crypto');
const {prepare}=require('./rehearsal'),backup=require('../v063/backup');
const roles=['tracker_auditor','tracker_auth','tracker_release_approver','tracker_release_operator','tracker_runtime'];
const tables=['tracker_bootstrap_proofs','tracker_browser_handoffs','tracker_challenges','tracker_disabled_grants','tracker_oauth_states','tracker_oauth_tokens','tracker_rate_windows','tracker_reenable_audit','tracker_release_approvals','tracker_release_events','tracker_release_gate','tracker_replays','tracker_sessions','transaction_access','transaction_audit','transaction_records'];
const db='tracker_fictional_recovery';
const owner='neondb_owner';
const env={PATH:process.env.PATH,HOME:process.env.HOME};
const run=(args,input)=>execFileSync('docker',args,{env,input,timeout:120000,maxBuffer:32*1024*1024,stdio:['pipe','pipe','pipe']});
const sql=(c,s,user='postgres',database=db)=>run(['exec','-i',c,'psql','-XAt','-v','ON_ERROR_STOP=1','-v','VERBOSITY=verbose','-U',user,'-d',database],s).toString().trim();
const rows=(c,s,user)=>JSON.parse(sql(c,s,user));
const groups=roles.map(r=>"'"+r+"'").join(',');
const fixture=`INSERT INTO transaction_records(account_id,deal_id,field_values)
 SELECT a,d,(SELECT jsonb_object_agg('fictional_'||i,false) FROM generate_series(0,63)i)
 FROM (VALUES(910001,920001),(910002,920002)) x(a,d);
 INSERT INTO transaction_access VALUES(910001,920001,930001,940001,true);`;
const access=`SET ROLE tracker_runtime;
 SELECT set_config('tracker.account','910001',false),set_config('tracker.user','930001',false),set_config('tracker.person','940001',false);
 DO $$ BEGIN
 IF (SELECT count(*) FROM transaction_records)<>1 THEN RAISE EXCEPTION 'visibility'; END IF;
 UPDATE transaction_records SET field_values=jsonb_set(field_values,'{fictional_0}','true'),revision=revision+1 WHERE deal_id=920002;
 IF FOUND THEN RAISE EXCEPTION 'cross account'; END IF;
 UPDATE transaction_records SET field_values=jsonb_set(field_values,'{fictional_0}','true'),revision=revision+1 WHERE deal_id=920001;
 IF NOT FOUND OR (SELECT count(*) FROM transaction_audit WHERE field_id='fictional_0' AND revision=1 AND old_value='false'::jsonb AND new_value='true'::jsonb)<>1 THEN RAISE EXCEPTION 'audit'; END IF;
 END $$;
 SELECT set_config('tracker.user','930099',false);
 DO $$ BEGIN IF EXISTS(SELECT FROM transaction_records) OR EXISTS(SELECT FROM transaction_audit) THEN RAISE EXCEPTION 'unknown actor'; END IF; END $$;
 RESET ROLE;`;
function check(c,empty){
 const r=rows(c,`SELECT jsonb_agg(to_jsonb(t) ORDER BY rolname) FROM
 (SELECT rolname,rolcanlogin,rolsuper,rolbypassrls,rolcreaterole,rolcreatedb,rolreplication,
 has_schema_privilege(oid,'public','CREATE') AS create_schema,
 has_schema_privilege(oid,'public','USAGE') AS usage_schema FROM pg_roles WHERE left(rolname,8)='tracker_')t;`);
 a.deepEqual(r.map(x=>x.rolname),roles);
 for(const x of r){for(const k of ['rolcanlogin','rolsuper','rolbypassrls','rolcreaterole','rolcreatedb','rolreplication','create_schema'])a.equal(x[k],false);a.equal(x.usage_schema,true)}
 const members=rows(c,`SELECT coalesce(jsonb_agg(to_jsonb(t) ORDER BY role,member,grantor),'[]') FROM
 (SELECT r.rolname AS role,m.rolname AS member,g.rolname AS grantor,am.admin_option,am.inherit_option,am.set_option
 FROM pg_auth_members am JOIN pg_roles r ON r.oid=am.roleid JOIN pg_roles m ON m.oid=am.member JOIN pg_roles g ON g.oid=am.grantor
 WHERE r.rolname IN (${groups}) OR m.rolname IN (${groups}))t;`);
 a.deepEqual(members,roles.map(role=>({role,member:owner,grantor:'postgres',admin_option:true,inherit_option:false,set_option:false})));
 const catalog=rows(c,`SELECT jsonb_agg(to_jsonb(t) ORDER BY name) FROM
 (SELECT relname AS name,pg_get_userbyid(relowner) AS owner,relrowsecurity AS rls,relforcerowsecurity AS forced,
 (SELECT coalesce(jsonb_agg(jsonb_build_object('grantor',pg_get_userbyid(x.grantor),'grantee',CASE WHEN x.grantee=0 THEN 'PUBLIC' ELSE pg_get_userbyid(x.grantee) END,'privilege',x.privilege_type,'grantable',x.is_grantable) ORDER BY pg_get_userbyid(x.grantor),CASE WHEN x.grantee=0 THEN 'PUBLIC' ELSE pg_get_userbyid(x.grantee) END,x.privilege_type,x.is_grantable),'[]') FROM aclexplode(coalesce(relacl,acldefault('r',relowner))) x) AS acl FROM pg_class WHERE relnamespace='public'::regnamespace AND relkind='r')t;`);
 a.deepEqual(catalog.map(x=>x.name),tables);for(const x of catalog){a.equal(x.owner,owner);a(x.acl.every(y=>y.grantee!=='PUBLIC'));if(x.name.startsWith('transaction_')){a.equal(x.rls,true);a.equal(x.forced,true)}}
 const funcs=rows(c,`SELECT jsonb_agg(to_jsonb(t) ORDER BY name) FROM (SELECT proname AS name,pg_get_userbyid(proowner) AS owner,
 prosecdef,proconfig,pg_get_functiondef(oid) AS definition,proacl::text AS acl,
 has_function_privilege('tracker_runtime',oid,'EXECUTE') AS runtime,
 has_function_privilege('tracker_auth',oid,'EXECUTE') AS auth,
 has_function_privilege('tracker_auditor',oid,'EXECUTE') AS auditor,
 has_function_privilege('tracker_release_operator',oid,'EXECUTE') AS operator,
 has_function_privilege('tracker_release_approver',oid,'EXECUTE') AS approver,
 EXISTS(SELECT FROM aclexplode(coalesce(proacl,acldefault('f',proowner))) WHERE grantee=0 AND privilege_type='EXECUTE') AS public_exec
 FROM pg_proc WHERE pronamespace='public'::regnamespace)t;`);
 a.deepEqual(funcs.map(x=>x.name),['tracker_approve_release','tracker_audit_change','tracker_begin_drain','tracker_enable_release','tracker_finish_drain']);
 for(const f of funcs){a.equal(f.owner,f.name==='tracker_audit_change'?'tracker_auditor':owner);a.equal(f.prosecdef,true);a(f.proconfig.some(x=>x.replace(/\s/g,'')==='search_path=pg_catalog,public'));a.equal(f.runtime,false);a.equal(f.auth,false);a.equal(f.auditor,f.name==='tracker_audit_change');a.equal(f.operator,['tracker_begin_drain','tracker_finish_drain','tracker_enable_release'].includes(f.name));a.equal(f.approver,f.name==='tracker_approve_release');a.equal(f.public_exec,false)}
 a.equal(sql(c,"SELECT tgname||':'||tgenabled::text FROM pg_trigger WHERE NOT tgisinternal AND tgrelid='public.transaction_records'::regclass;"),'tracker_audit:O');
 const gate=rows(c,'SELECT jsonb_agg(to_jsonb(g)) FROM tracker_release_gate g;');a.equal(gate.length,1);a.equal(gate[0].enabled,false);a.equal(gate[0].draining,true);
 const matrix=rows(c,`SELECT jsonb_agg(to_jsonb(q) ORDER BY q.r,q.t,q.p) FROM (SELECT r,t,p,has_table_privilege(r,'public.'||t,p) AS yes FROM unnest(ARRAY[${groups}]) AS roles(r) CROSS JOIN unnest(ARRAY[${tables.map(x=>"'"+x+"'").join(',')}]) AS tables(t) CROSS JOIN unnest(ARRAY['SELECT','INSERT','UPDATE','DELETE','TRUNCATE','REFERENCES','TRIGGER','MAINTAIN']) AS privileges(p)) q;`);
 const allowed={tracker_auditor:{transaction_access:['SELECT'],transaction_audit:['INSERT']},tracker_release_approver:{},tracker_release_operator:{tracker_disabled_grants:['SELECT','DELETE'],tracker_reenable_audit:['INSERT']},tracker_runtime:{transaction_records:['SELECT'],transaction_access:['SELECT'],transaction_audit:['SELECT'],tracker_release_gate:['SELECT']},tracker_auth:{tracker_replays:['INSERT'],tracker_bootstrap_proofs:['INSERT'],tracker_rate_windows:['SELECT','INSERT','UPDATE','DELETE'],tracker_oauth_states:['SELECT','INSERT','DELETE'],tracker_oauth_tokens:['SELECT','INSERT','UPDATE','DELETE'],tracker_sessions:['SELECT','INSERT','DELETE'],tracker_challenges:['SELECT','INSERT','DELETE'],tracker_disabled_grants:['SELECT','INSERT'],tracker_browser_handoffs:['SELECT','INSERT','UPDATE','DELETE'],tracker_release_gate:['SELECT']}};
 a.equal(matrix.length,640);for(const x of matrix){a.equal(typeof x,'object');a(Object.hasOwn(allowed,x.r));a(tables.includes(x.t));a.equal(x.yes,Boolean(allowed[x.r][x.t]?.includes(x.p)));}
 const columns=rows(c,`SELECT jsonb_agg(to_jsonb(q) ORDER BY q.r,q.t,q.col,q.p) FROM (SELECT r,c.relname AS t,attname AS col,p,has_column_privilege(r,c.oid,attnum,p) AS yes FROM pg_class c JOIN pg_attribute b ON b.attrelid=c.oid CROSS JOIN unnest(ARRAY[${groups}]) AS roles(r) CROSS JOIN unnest(ARRAY['SELECT','INSERT','UPDATE','REFERENCES']) AS privileges(p) WHERE c.relnamespace='public'::regnamespace AND c.relkind='r' AND attnum>0 AND NOT attisdropped) q;`);
 a(columns.length>0);for(const x of columns){a.equal(typeof x,'object');a(Object.hasOwn(allowed,x.r));a(tables.includes(x.t));a.equal(x.yes,Boolean(allowed[x.r][x.t]?.includes(x.p)||(x.r==='tracker_runtime'&&x.t==='transaction_records'&&x.p==='UPDATE'&&['field_values','revision','updated_at'].includes(x.col))));}
 const policies=rows(c,"SELECT jsonb_agg(to_jsonb(p) ORDER BY tablename,policyname) FROM pg_policies p WHERE schemaname='public';");a.equal(policies.length,5);
 const data={};for(const t of tables){data[t]=rows(c,`SELECT coalesce(jsonb_agg(to_jsonb(x) ORDER BY to_jsonb(x)::text),'[]') FROM ${t} x;`);if(empty&&t!=='tracker_release_gate')a.equal(data[t].length,0)}
 return {catalog,funcs,members,matrix,columns,policies,data};
}
async function main(){
 a.equal(process.env.GITHUB_ACTIONS,'true');a.equal(process.env.RUNNER_OS,'Linux');a.equal(process.argv.length,2);
 a.equal(Number(process.versions.node.split('.')[0]),22);
 const migrations=prepare();
 const image='postgres:18';run(['pull',image]);const imageId=run(['image','inspect','--format','{{.Id}}',image]).toString().trim();a.match(imageId,/^sha256:[a-f0-9]{64}$/);console.log('PG18 isolated image '+imageId);
 const prefix='tracker-pg18-'+crypto.randomBytes(8).toString('hex');const source=prefix+'-source',target=prefix+'-restore',containers=[];
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'tracker-pg18-'));fs.chmodSync(dir,0o700);
 let stage='setup';
 async function start(c){run(['run','-d','--network','none','--name',c,'-e','POSTGRES_HOST_AUTH_METHOD=trust',imageId]);containers.push(c);
  a.equal(run(['inspect','--format','{{.HostConfig.NetworkMode}}',c]).toString().trim(),'none');
  for(let i=0;i<60;i++){try{const v=sql(c,'SHOW server_version_num;','postgres','postgres');if(/^18\d{4}$/.test(v)){console.log('PostgreSQL '+v);return}}catch{}await new Promise(r=>setTimeout(r,1000))}throw Error('database not ready')}
 try{
  await start(source);await start(target);
  for(const c of containers)sql(c,`CREATE ROLE ${owner} LOGIN NOSUPERUSER CREATEROLE BYPASSRLS; CREATE DATABASE ${db} OWNER ${owner};`,'postgres','postgres');
  stage='isolated migration and membership cleanup';
  sql(source,`BEGIN; REVOKE CREATE ON SCHEMA public FROM PUBLIC; CREATE ROLE tracker_runtime NOLOGIN NOSUPERUSER NOBYPASSRLS;
  ${migrations.map(x=>x.sql).join('\n')}
  GRANT USAGE ON SCHEMA public TO tracker_runtime,tracker_auth,tracker_release_operator,tracker_release_approver;
  SAVEPOINT fake; ${fixture}
  GRANT tracker_runtime TO neondb_owner WITH SET TRUE, INHERIT FALSE;
  ${access} ROLLBACK TO fake;
  REVOKE tracker_auditor FROM neondb_owner GRANTED BY neondb_owner;
  COMMIT;`,owner);
  check(source,true);console.log('Schema-only and grantor-specific membership cleanup passed');
  stage='synthetic fixture backup';
  sql(source,fixture);sql(source,access);
  const baseline=check(source,false);a.equal(baseline.data.transaction_records.length,2);a.equal(baseline.data.transaction_audit.length,1);
  const dump=run(['exec',source,'pg_dump','-U',owner,'-d',db,'-Fc']);
  const roleManifest=Buffer.from(JSON.stringify({roles,owner,members:baseline.members}));
  const key=path.join(dir,'key'),archive=path.join(dir,'backup'),wrong=path.join(dir,'wrong'),bad=path.join(dir,'damaged');
  backup.writeNew(key,crypto.randomBytes(32));backup.writeNew(wrong,crypto.randomBytes(32));backup.seal(archive,key,dump,roleManifest);
  a.equal(fs.statSync(archive).mode&0o777,0o600);a.throws(()=>backup.open(archive,wrong));const damaged=fs.readFileSync(archive);damaged[damaged.length-1]^=1;backup.writeNew(bad,damaged);a.throws(()=>backup.open(bad,key));
  const restored=backup.open(archive,key);a.deepEqual(restored.dump,dump);a.deepEqual(restored.roles,roleManifest);
  stage='independent restore and security parity';
  sql(target,roles.map(r=>'CREATE ROLE '+r+' NOLOGIN NOSUPERUSER NOBYPASSRLS;').join('\n'),owner);
  a.equal(sql(target,"SELECT count(*) FROM pg_class WHERE relnamespace='public'::regnamespace;"),'0');
  run(['exec','-i',target,'pg_restore','-U','postgres','-d',db,'--exit-on-error','--single-transaction'],restored.dump);
  const actual=check(target,false);a.deepEqual(actual,baseline);
  sql(target,`BEGIN; SET ROLE tracker_runtime; SELECT set_config('tracker.account','910001',true),set_config('tracker.user','930001',true),set_config('tracker.person','940001',true);
  DO $$ BEGIN IF (SELECT count(*) FROM transaction_records)<>1 OR (SELECT count(*) FROM transaction_audit)<>1 THEN RAISE EXCEPTION 'restore visibility';END IF;
  UPDATE transaction_records SET field_values=jsonb_set(field_values,'{fictional_1}','true'),revision=revision+1 WHERE deal_id=920002;IF FOUND THEN RAISE EXCEPTION 'cross account';END IF;
  UPDATE transaction_records SET field_values=jsonb_set(field_values,'{fictional_1}','true'),revision=revision+1 WHERE deal_id=920001;
  IF NOT FOUND OR (SELECT count(*) FROM transaction_audit WHERE revision=2 AND field_id='fictional_1')<>1 THEN RAISE EXCEPTION 'restored audit'; END IF; END $$;
  RESET ROLE;ROLLBACK;`);
  a.deepEqual(check(target,false),baseline);a.deepEqual(check(source,false),baseline);
  console.log('PASS: two network-isolated PG18 clusters, 12 pinned migrations, schema-only baseline, membership cleanup, authenticated encrypted backup, independent restore, full ACL/data parity and restored RLS/audit. No Neon contacted.');
 }catch(e){console.error('HOLD at '+stage);if(e.stderr?.length)console.error(String(e.stderr).split('\n').filter(x=>/^(ERROR|DETAIL|HINT|psql:)/.test(x)).join('\n'));else console.error(String(e.stack||e.message||e.name).slice(0,2500));throw e}finally{for(const c of containers.reverse()){try{run(['rm','-f','-v',c])}catch{process.exitCode=1}}fs.rmSync(dir,{force:true,recursive:true})}
}
main().catch(()=>{console.error('PG18 recovery test failed; no external database attempted.');process.exitCode=1});
