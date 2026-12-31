'use strict';
// Review core. No remote connection code; callers supply independently verified
// clients. The only restore path here is a fresh private Unix-socket-only PG18 lab.
const a=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path'),os=require('node:os'),{execFileSync}=require('node:child_process');
const base=require('./mac-live-baseline.cjs');
const roleNames=['review074_auth','review074_control','review074_enrollment_approver','review074_enrollment_operator','review074_owner','review074_runtime','tracker_auditor','tracker_auth','tracker_release_approver','tracker_release_operator','tracker_runtime'];
const appRole=n=>roleNames.includes(n),same=(x,y)=>a.equal(base.fingerprint(x),base.fingerprint(y));
const one=async(c,q,args)=>(await c.query(q,args)).rows[0];
async function readCatalog(c){return base.catalog((await c.query(base.catalogSQL)).rows)}
const membershipKey=x=>appRole(x.role)||appRole(x.member);
function checkDelta(before,after){
 same(after.roles.filter(x=>!appRole(x.name)),before.roles);same(after.memberships.filter(x=>!membershipKey(x)),before.memberships);
 const roles=after.roles.filter(x=>appRole(x.name));a.deepEqual(roles.map(x=>x.name).sort(),roleNames);
 for(const r of roles)a.deepEqual(r,{name:r.name,login:false,super:false,inherit:true,create_db:false,bypass_rls:false,create_role:false,replication:false,connection_limit:-1});
 for(const m of after.memberships.filter(membershipKey)){a.ok(appRole(m.role));a.equal(m.member,'neondb_owner');a.equal(m.admin,true);a.equal(m.inherit,false);a.equal(m.set,false);}
 same(after.default_acl,before.default_acl);same(after.extensions,before.extensions);same(after.other_objects,before.other_objects);
 same(after.database,{...before.database,acl:'{=c/neondb_owner,neondb_owner=CTc/neondb_owner,neon_superuser=CTc/neondb_owner}'});
 a.deepEqual(after.schemas.map(x=>[x.name,x.owner]),[['public','pg_database_owner'],['review074','review074_owner']]);
 a.ok(after.relations.every(x=>['public','review074'].includes(x.schema)&&['neondb_owner','review074_owner'].includes(x.owner)));
 a.equal(after.relations.filter(x=>x.kind==='r').length,23);
}
const appSchemas="n.nspname IN ('public','review074')";
const detailed={
 columns:`SELECT n.nspname AS schema,c.relname AS relation,a.attnum,a.attname AS name,format_type(a.atttypid,a.atttypmod) AS type,a.attnotnull,a.attacl::text AS acl,a.attidentity,a.attgenerated,pg_get_expr(d.adbin,d.adrelid) AS default_expr FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid JOIN pg_namespace n ON n.oid=c.relnamespace LEFT JOIN pg_attrdef d ON d.adrelid=c.oid AND d.adnum=a.attnum WHERE ${appSchemas} AND c.relkind='r' AND a.attnum>0 AND NOT a.attisdropped ORDER BY n.nspname,c.relname,a.attnum`,
 constraints:`SELECT n.nspname AS schema,c.relname AS relation,k.conname AS name,k.contype,pg_get_constraintdef(k.oid) AS definition,k.convalidated,k.condeferrable,k.condeferred FROM pg_constraint k JOIN pg_class c ON c.oid=k.conrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE ${appSchemas} ORDER BY n.nspname,c.relname,k.conname`,
 indexes:`SELECT n.nspname AS schema,c.relname AS name,pg_get_indexdef(c.oid) AS definition,i.indisvalid,i.indisready FROM pg_index i JOIN pg_class c ON c.oid=i.indexrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE ${appSchemas} ORDER BY n.nspname,c.relname`,
 functions:`SELECT n.nspname AS schema,p.proname AS name,pg_get_function_identity_arguments(p.oid) AS args,pg_get_functiondef(p.oid) AS definition,p.proconfig,p.provolatile,p.prosecdef,pg_get_userbyid(p.proowner) AS owner,p.proacl::text AS acl FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE ${appSchemas} ORDER BY n.nspname,p.proname,pg_get_function_identity_arguments(p.oid)`,
 policies:`SELECT schemaname AS schema,tablename AS relation,policyname AS name,permissive,roles::text[] AS roles,cmd,qual,with_check FROM pg_policies WHERE schemaname IN ('public','review074') ORDER BY schemaname,tablename,policyname`,
 triggers:`SELECT n.nspname AS schema,c.relname AS relation,t.tgname AS name,t.tgenabled,pg_get_triggerdef(t.oid) AS definition FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE ${appSchemas} AND NOT t.tgisinternal ORDER BY n.nspname,c.relname,t.tgname`,
 effective:`SELECT rolname AS role,pg_has_role(rolname,'neon_superuser','MEMBER') AS elevated,pg_has_role(rolname,'pg_read_all_data','MEMBER') AS all_read,pg_has_role(rolname,'pg_write_all_data','MEMBER') AS all_write,has_database_privilege(rolname,current_database(),'TEMP') AS temp,has_schema_privilege(rolname,'public','CREATE') AS public_create,has_any_column_privilege(rolname,'public.transaction_records','INSERT') OR has_any_column_privilege(rolname,'public.transaction_records','UPDATE') OR has_table_privilege(rolname,'public.transaction_records','DELETE,TRUNCATE') AS deal_write FROM pg_roles WHERE rolname=ANY($1::name[]) ORDER BY rolname`};
async function captureDetails(c){
 const detail={};for(const [k,sql] of Object.entries(detailed))detail[k]=(await c.query(sql,k==='effective'?[roleNames]:[])).rows;
 return detail;
}
async function captureExpanded(c,before,p){
 await c.query(p.post);const after=await readCatalog(c);checkDelta(before,after);
 const detail=await captureDetails(c);
 a.equal(detail.effective.length,roleNames.length);for(const r of detail.effective){for(const k of ['elevated','all_read','all_write','temp','public_create','deal_write'])a.equal(r[k],false)}
 const gate=(await c.query('SELECT id,enabled,draining,generation::text AS generation FROM public.tracker_release_gate')).rows;a.deepEqual(gate,[{id:1,enabled:false,draining:true,generation:'1'}]);
 // Provider baseline metadata is verified exactly on the same target, not
 // mistaken for a locally restorable cluster-wide catalog. Compare app delta.
 const application={schemas:after.schemas,relations:after.relations,routines:after.routines,types:after.types,database:after.database,roles:after.roles.filter(x=>appRole(x.name)),memberships:after.memberships.filter(membershipKey),detail,gate};
 return {application,application_fingerprint:base.fingerprint(application),full_catalog_fingerprint:base.fingerprint({after,detail,gate})};
}
async function begin(c,readOnly){await c.query(`BEGIN ISOLATION LEVEL ${readOnly?'REPEATABLE READ READ ONLY':'SERIALIZABLE READ WRITE'}; SET LOCAL statement_timeout='30s'; SET LOCAL lock_timeout='2s'; SET LOCAL idle_in_transaction_session_timeout='120s'; SET LOCAL search_path=pg_catalog,public`);a.equal((await one(c,'SHOW transaction_read_only')).transaction_read_only,readOnly?'on':'off')}
async function checkAlone(c){const x=await one(c,"SELECT (SELECT count(*)::int FROM pg_stat_activity WHERE datname=current_database() AND backend_type='client backend' AND pid<>pg_backend_pid()) AS others, current_setting('max_connections')::int-current_setting('superuser_reserved_connections')::int-current_setting('reserved_connections')::int-(SELECT count(*)::int FROM pg_stat_activity) AS headroom");a.equal(x.others,0);a.ok(x.headroom>=30);return x.headroom}
async function checkPristine(c,expected){const s=await readCatalog(c);base.validate(s);same(s,expected);return s}
async function apply(c,p,before,{live=false,expectedFingerprint,onBeforeWrite,onBeforeCommit}={}){
 const status={write_attempted:false,commit_attempted:false,commit_acknowledged:false,rollback_acknowledged:false,commit_outcome_unknown:false};let initial;
 try{
  await begin(c,false);a.equal((await one(c,'SELECT pg_try_advisory_xact_lock(490049) AS locked')).locked,true);if(live)await checkAlone(c);
  await checkPristine(c,before);if(onBeforeWrite)await onBeforeWrite();
  await c.query('SET LOCAL search_path=public,pg_catalog');status.write_attempted=true;await c.query(p.ddl);
  initial=await captureExpanded(c,before,p);if(expectedFingerprint)a.equal(initial.application_fingerprint,expectedFingerprint);
  if(live)await checkAlone(c);if(onBeforeCommit)await onBeforeCommit(initial);
  status.commit_attempted=true;const ack=await c.query('COMMIT');a.equal(ack.command,'COMMIT');status.commit_acknowledged=true;return {status,initial};
 }catch(e){if(!status.commit_attempted){try{a.equal((await c.query('ROLLBACK')).command,'ROLLBACK');status.rollback_acknowledged=true}catch{}}else if(!status.commit_acknowledged)status.commit_outcome_unknown=true;e.safe_status=status;throw e}
}
const home=os.homedir(),bins=process.platform==='darwin'?'/opt/homebrew/opt/postgresql@18/bin':'/usr/lib/postgresql/18/bin',env={PATH:'/usr/bin:/bin:/opt/homebrew/bin',LC_ALL:'C',HOME:home};
function run(bin,args,settings=env,input){return execFileSync(path.join(bins,bin),args,{env:settings,input,timeout:120000,maxBuffer:32*1024*1024,stdio:['pipe','pipe','pipe']})}
function labDir(){const d=fs.mkdtempSync(path.join(fs.realpathSync('/tmp'),'dtr-v074-'));fs.chmodSync(d,0o700);return d}
function socketEnv(sock,user='cloud_admin',database='neondb'){a.match(sock,/^\/(?:private\/)?tmp\/dtr-v074-[a-zA-Z0-9]+\/sock$/);a.ok(['cloud_admin','neondb_owner'].includes(user)&&['postgres','neondb'].includes(database));return {...env,PGHOST:sock,PGPORT:'5432',PGUSER:user,PGDATABASE:database,PGSSLMODE:'disable',PGCONNECT_TIMEOUT:'5'}}
function sql(sock,x,db='neondb'){return run('psql',['-XAt','-w','-v','ON_ERROR_STOP=1'],socketEnv(sock,'cloud_admin',db),x).toString().trim()}
function createLocal(lab){
 const sock=path.join(lab,'sock'),data=path.join(lab,'data');fs.mkdirSync(sock,{mode:0o700});run('initdb',['-D',data,'-U','cloud_admin','--auth-local=trust','--auth-host=reject','--locale=C','-E','UTF8','--no-sync']);run('pg_ctl',['-D',data,'-l',path.join(lab,'local.log'),'-o',`-c listen_addresses='' -c unix_socket_directories='${sock}' -c unix_socket_permissions=0700 -p 5432`,'-w','start']);
 a.equal(sql(sock,"SELECT inet_client_addr() IS NULL AND current_setting('listen_addresses')='' AND current_user='cloud_admin' AND current_setting('server_version_num')::int=180007",'postgres'),'t');
 // Known managed provider simulation, solely in disposable cluster; never
 // attempt to change the actual Neon managed roles or their baseline grants.
 sql(sock,`CREATE ROLE neon_superuser NOLOGIN CREATEDB CREATEROLE BYPASSRLS REPLICATION;
CREATE ROLE neon_service LOGIN CREATEDB CREATEROLE BYPASSRLS REPLICATION;
CREATE ROLE neondb_owner LOGIN CREATEDB CREATEROLE BYPASSRLS REPLICATION;
CREATE ROLE neon_extension_manager NOLOGIN;
CREATE ROLE token_roles NOLOGIN;
GRANT pg_monitor,pg_signal_backend,pg_read_all_data,pg_write_all_data,pg_create_subscription,neon_extension_manager TO neon_superuser WITH ADMIN TRUE, INHERIT TRUE, SET TRUE;
GRANT pg_maintain,pg_signal_autovacuum_worker TO neon_superuser WITH ADMIN TRUE, INHERIT TRUE, SET FALSE;
GRANT neon_superuser TO neondb_owner,neon_service WITH ADMIN FALSE, INHERIT TRUE, SET TRUE;
CREATE DATABASE neondb OWNER neondb_owner;`,'postgres');
 sql(sock,'SET ROLE neondb_owner; GRANT CONNECT,CREATE,TEMPORARY ON DATABASE neondb TO neon_superuser; RESET ROLE;');return sock;
}
async function localClient(sock){socketEnv(sock,'neondb_owner');const {Client}=require('pg'),c=new Client({host:sock,port:5432,user:'neondb_owner',database:'neondb',ssl:false,connectionTimeoutMillis:5000,query_timeout:45000,statement_timeout:30000});c.on('error',()=>{});try{await c.connect();const x=await one(c,"SELECT inet_client_addr() IS NULL AS local,current_setting('listen_addresses') AS listen,current_database() AS db,current_user AS login,session_user AS session,current_setting('server_version_num')::int AS version,pg_backend_pid() AS pid");a.equal(x.local,true);a.equal(x.listen,'');a.equal(x.db,'neondb');a.equal(x.login,'neondb_owner');a.equal(x.session,x.login);a.equal(x.version,180007);return {c,pid:x.pid}}catch(e){await c.end().catch(()=>{});throw e}}
function stopLocal(lab){const data=path.join(lab,'data');if(fs.existsSync(path.join(data,'postmaster.pid')))run('pg_ctl',['-D',data,'-m','fast','-w','stop']);a.equal(fs.existsSync(path.join(data,'postmaster.pid')),false);fs.rmSync(lab,{recursive:true,force:true});a.equal(fs.existsSync(lab),false)}
function restoreDump(lab,sock,dump){const R=require('../v071/schema-recovery');const toc=R.restoreList(run('pg_restore',['--list'],env,dump).toString());const list=path.join(lab,'restore.list');fs.writeFileSync(list,toc,{mode:0o600,flag:'wx'});run('pg_restore',['-w','--exit-on-error','--single-transaction','--use-list='+list,'--dbname=neondb'],socketEnv(sock),dump)}
async function rehearseArchive(archive,key,p,{forceRollback=false}={}){
 const B=require('../v063/backup');const opened=B.open(archive,key);let lab,client;
 try{
  const meta=JSON.parse(opened.roles.toString('utf8'));a.equal(meta.format,'tracker-v074-live-empty-schema-reconstruction-1');a.equal(meta.body_sha,p.body_sha);a.equal(meta.reviewed_ddl,p.ddl);a.equal(meta.post_sha,p.post_sha);a.equal(base.fingerprint(meta.baseline),meta.baseline_fingerprint);base.validate(meta.baseline);
  lab=labDir();const socket=createLocal(lab);restoreDump(lab,socket,opened.dump);opened.dump.fill(0);opened.roles.fill(0);
  client=await localClient(socket);await begin(client.c,true);const before=await readCatalog(client.c);base.validate(before);same(base.localPart(before),base.localPart(meta.baseline));await client.c.query('ROLLBACK');
  if(forceRollback){let status;try{await apply(client.c,p,before,{expectedFingerprint:'0'.repeat(64)})}catch(e){status=e.safe_status}a.equal(status?.write_attempted,true);a.equal(status?.commit_attempted,false);a.equal(status?.rollback_acknowledged,true);await client.c.end();client=null;client=await localClient(socket);await begin(client.c,true);await checkPristine(client.c,before);await client.c.query('ROLLBACK');return {rollback_verified:true}}
  const first=await apply(client.c,p,before);a.equal(first.status.commit_acknowledged,true);const pid=client.pid;await client.c.end();client=null;
  client=await localClient(socket);a.notEqual(client.pid,pid);await begin(client.c,true);const next=await captureExpanded(client.c,before,p);same(next,first.initial);await client.c.query('ROLLBACK');return next;
 }finally{opened.dump.fill(0);opened.roles.fill(0);if(client)await client.c.end().catch(()=>{});if(lab)stopLocal(lab)}
}
module.exports={same,roleNames,readCatalog,checkDelta,captureExpanded,begin,checkAlone,checkPristine,apply,run,env,labDir,socketEnv,sql,createLocal,localClient,stopLocal,rehearseArchive,captureDetails,restoreDump};
