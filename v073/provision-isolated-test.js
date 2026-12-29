'use strict';
// Disposable isolated PostgreSQL only. No live or remote endpoints.
const a=require('node:assert/strict'),fs=require('node:fs'),crypto=require('node:crypto'),path=require('node:path');
const {execFileSync}=require('node:child_process'),{Client}=require('pg');
const I=require('../v071/initialization'),R=require('../v071/schema-recovery'),P=require('./provision-plan');
const db='tracker_init_fixture',owner='neondb_owner',env={PATH:process.env.PATH,HOME:process.env.HOME};
const docker=(args,input)=>execFileSync('docker',args,{env,input,timeout:120000,stdio:['pipe','pipe','pipe'],maxBuffer:8*1024*1024});
async function main(){
 a.equal(process.env.GITHUB_ACTIONS,'true');a.equal(process.env.RUNNER_OS,'Linux');a.equal(I.LIVE_EXECUTION_ENABLED,false);
 a.equal(require('../v071/neon-release.json'),null);a.equal(require('./activation.json'),null);
 const root=fs.mkdtempSync('/tmp/tracker-init-'),sock=path.join(root,'sock'),name='tracker-provision-'+crypto.randomBytes(8).toString('hex'),token=crypto.randomBytes(32).toString('hex');
 fs.chmodSync(root,0o700);fs.mkdirSync(sock,{mode:0o777});fs.chmodSync(sock,0o777);
 let started=false,c;
 const psql=(sql,database='postgres')=>docker(['exec','-i',name,'psql','-XAt','-v','ON_ERROR_STOP=1','-U','cloud_admin','-d',database],sql).toString().trim();
 const connect=async(user=owner,password)=>{const client=new Client({host:sock,port:5432,user,password,database:db,ssl:false,connectionTimeoutMillis:5000,query_timeout:30000});await client.connect();await client.query('SET search_path=pg_catalog,public');return client};
 async function baseline(){const client=await connect();try{await client.query('BEGIN READ ONLY');return R.fingerprint(await I.inspectInitializedSchema(client))}finally{await client.end()}}
 async function apply(client,queries){for(const q of queries){const r=await client.query(q);if(q.text.startsWith('INSERT'))a.equal(r.rowCount,1)}}
 async function verify(client){
  const roles=(await client.query("SELECT rolname::text AS name,rolconnlimit AS cap,rolcanlogin AS login,rolinherit AS inh,rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls OR pg_has_role(oid,'neon_superuser','MEMBER') AS elevated FROM pg_roles WHERE rolname LIKE 'tracker_staging_%' ORDER BY rolname")).rows;
  a.deepEqual(roles,[{name:'tracker_staging_auth',cap:10,login:true,inh:true,elevated:false},{name:'tracker_staging_gate',cap:6,login:true,inh:true,elevated:false},{name:'tracker_staging_runtime',cap:6,login:true,inh:true,elevated:false}]);
  const grants=(await client.query("SELECT r.rolname::text AS role,m.rolname::text AS member,am.admin_option AS admin,am.inherit_option AS inh,am.set_option AS can_set FROM pg_auth_members am JOIN pg_roles r ON r.oid=am.roleid JOIN pg_roles m ON m.oid=am.member WHERE m.rolname LIKE 'tracker_staging_%' ORDER BY role")).rows;
  a.deepEqual(grants,[{role:'tracker_auth',member:'tracker_staging_auth',admin:false,inh:true,can_set:false},{role:'tracker_runtime',member:'tracker_staging_runtime',admin:false,inh:true,can_set:false}]);
  const g=(await client.query('SELECT enabled,draining FROM public.tracker_release_gate')).rows;a.deepEqual(g,[{enabled:false,draining:true}]);
  const r=(await client.query('SELECT account_id::text,deal_id::text,revision::text,field_values FROM public.transaction_records')).rows;
  a.deepEqual(r,[{account_id:'1578419160',deal_id:'115',revision:'0',field_values:P.fixture()}]);
  a.deepEqual((await client.query('SELECT account_id::text,deal_id::text,user_id::text,person_id::text,can_edit FROM public.transaction_access')).rows,[{account_id:'1578419160',deal_id:'115',user_id:'2',person_id:'911',can_edit:true}]);
  a.equal((await client.query('SELECT count(*)::int AS n FROM public.transaction_audit')).rows[0].n,0);
 }
 try{
  docker(['pull','postgres:18']);const image=docker(['image','inspect','--format','{{.Id}}','postgres:18']).toString().trim();a.match(image,/^sha256:[a-f0-9]{64}$/);
  docker(['run','-d','--network','none','--name',name,'--mount','type=bind,source='+sock+',target=/var/run/postgresql','-e','POSTGRES_HOST_AUTH_METHOD=trust','-e','POSTGRES_USER=cloud_admin','-e','POSTGRES_DB=postgres',image]);started=true;
  a.equal(docker(['inspect','--format','{{.HostConfig.NetworkMode}}',name]).toString().trim(),'none');
  let ready=false;for(let i=0;i<60;i++){try{if(/^18\d{4}$/.test(psql('SHOW server_version_num'))&&fs.lstatSync(path.join(sock,'.s.PGSQL.5432')).isSocket()){await new Promise(r=>setTimeout(r,500));if(/^18\d{4}$/.test(psql('SHOW server_version_num'))){ready=true;break}}}catch{}await new Promise(r=>setTimeout(r,1000))}a.equal(ready,true);
  psql("CREATE ROLE neon_superuser NOLOGIN; CREATE ROLE neondb_owner LOGIN NOSUPERUSER CREATEROLE BYPASSRLS; GRANT neon_superuser TO neondb_owner; CREATE DATABASE "+db+" OWNER neondb_owner;");
  psql("ALTER DATABASE "+db+" SET tracker.fixture_token TO '"+token+"';");
  const result=await I.initializeIsolated({socketDir:sock,token,approval:{scope:'isolated-ci-schema-only',token,digest:I.digest(),approved:true}});
  a.equal(result.result,'ISOLATED_PASS');
  const original=await baseline(),passwords=P.generatePasswords(),queries=P.changes(passwords);
  c=await connect();await c.query('BEGIN ISOLATION LEVEL SERIALIZABLE');await apply(c,queries);await verify(c);await c.query('ROLLBACK');await c.end();c=null;
  a.equal(await baseline(),original);
  console.log('PASS: exact change set applied in PG18 and full original baseline independently restored after rollback');
  c=await connect();await c.query('BEGIN ISOLATION LEVEL SERIALIZABLE');await apply(c,queries);await verify(c);await c.query('COMMIT');await c.end();c=null;
  c=await connect();await c.query('BEGIN READ ONLY');await verify(c);await c.end();c=null;
  // A second clean login sees the grant through the intended group only;
  // local auth is trust, so TLS and credential authentication remain live checks.
  for(const [key,role] of Object.entries(require('../v072/neon-runtime').ROLES)){
   c=await connect(role,passwords[key]);await c.query('BEGIN READ ONLY');
   const gate=(await c.query('SELECT enabled,draining FROM public.tracker_release_gate')).rows;a.deepEqual(gate,[{enabled:false,draining:true}]);
   a.equal((await c.query("SELECT has_schema_privilege(current_user,'public','CREATE') AS ok")).rows[0].ok,false);
   await c.end();c=null;
  }
  console.log('PASS: isolated commit independently verified; all three restricted local logins see closed gate');
 }finally{if(c)await c.end().catch(()=>{});if(started){docker(['exec','-u','0',name,'chmod','0777','/var/run/postgresql']);docker(['rm','-f','-v',name])}fs.rmSync(root,{recursive:true,force:true})}
}
main().catch(()=>{console.error('HOLD: isolated provisioning assertion failed (details suppressed)');process.exitCode=1});
