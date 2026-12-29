'use strict';
// Only disposable containers. No published network ports; test clients use private Unix sockets.
const assert=require('node:assert/strict'),crypto=require('node:crypto'),fs=require('node:fs'),path=require('node:path');
const {execFileSync}=require('node:child_process');
const {initializeIsolated,digest,LIVE_EXECUTION_ENABLED,inspectInitializedSchema}=require('./initialization');
const recovery=require('./schema-recovery');
const env={PATH:process.env.PATH,HOME:process.env.HOME};
const docker=(args,input)=>execFileSync('docker',args,{env,input,timeout:120000,stdio:['pipe','pipe','pipe'],maxBuffer:8*1024*1024});
const pause=ms=>new Promise(r=>setTimeout(r,ms));
const psql=(c,sql,db='postgres')=>docker(['exec','-i',c,'psql','-XAt','-v','ON_ERROR_STOP=1','-U','cloud_admin','-d',db],sql).toString().trim();
const db='tracker_init_fixture';
function approval(token){return {scope:'isolated-ci-schema-only',token,digest:digest(),approved:true}}
async function main(){
 assert.equal(process.env.GITHUB_ACTIONS,'true');assert.equal(process.env.RUNNER_OS,'Linux');assert.equal(Number(process.versions.node.split('.')[0]),22);assert.equal(LIVE_EXECUTION_ENABLED,false);
 let r=await initializeIsolated({});assert.equal(r.transaction_attempted,false);assert.equal(r.result,'HOLD');
 const token=crypto.randomBytes(32).toString('hex');
 r=await initializeIsolated({socketDir:'ep-example.neon.tech',token,approval:approval(token)});assert.equal(r.transaction_attempted,false);assert.equal(r.result,'HOLD');
 const denied=execFileSync; // CLI must refuse independent of stdin or runtime credential inputs.
 assert.throws(()=>denied(process.execPath,[path.join(__dirname,'initialization.js')],{input:'fictional-input',env,stdio:['pipe','pipe','pipe'] }),e=>e.status===1&&String(e.stdout).includes('live execution disabled'));
 docker(['pull','postgres:18']);const image=docker(['image','inspect','--format','{{.Id}}','postgres:18']).toString().trim();assert.match(image,/^sha256:[a-f0-9]{64}$/);
 const resources=[];
 async function start(setup=true){
  const root=fs.mkdtempSync('/tmp/tracker-init-');fs.chmodSync(root,0o700);const socketDir=path.join(root,'sock');fs.mkdirSync(socketDir,{mode:0o777});fs.chmodSync(socketDir,0o777);
  const name='tracker-initialization-'+crypto.randomBytes(8).toString('hex'),token=crypto.randomBytes(32).toString('hex');
  const resource={root,name,socketDir,token,started:false};resources.push(resource);
  docker(['run','-d','--network','none','--name',name,'--mount','type=bind,source='+socketDir+',target=/var/run/postgresql','-e','POSTGRES_HOST_AUTH_METHOD=trust','-e','POSTGRES_USER=cloud_admin','-e','POSTGRES_DB=postgres',image]);resource.started=true;
  assert.equal(docker(['inspect','--format','{{.HostConfig.NetworkMode}}',name]).toString().trim(),'none');
  let ready=false;for(let i=0;i<60;i++){try{const v=psql(name,'SHOW server_version_num;');if(/^18\d{4}$/.test(v)&&fs.lstatSync(path.join(socketDir,'.s.PGSQL.5432')).isSocket()){await pause(500);if(/^18\d{4}$/.test(psql(name,'SHOW server_version_num;'))){ready=true;break}}}catch{}await pause(1000)}
  assert.equal(ready,true);
  assert.equal(psql(name,"SELECT rolname FROM pg_roles WHERE oid=10 AND rolsuper"),'cloud_admin');
  if(!setup)return resource;
  psql(name,"CREATE ROLE neon_superuser NOLOGIN; CREATE ROLE neondb_owner LOGIN NOSUPERUSER CREATEROLE BYPASSRLS; GRANT neon_superuser TO neondb_owner; CREATE DATABASE "+db+" OWNER neondb_owner;");
  psql(name,"ALTER DATABASE "+db+" SET tracker.fixture_token TO '"+token+"';");
  return resource;
 }
 const invoke=(x,scenario='normal',override={})=>initializeIsolated({socketDir:x.socketDir,token:x.token,approval:approval(x.token),scenario,...override});
 function prove(r,expect){for(const [k,v] of Object.entries(expect))assert.equal(r[k],v,k+' '+JSON.stringify(r));assert.equal(r.permanent_initialization_authorized,false)}
 try{
  const first=await start();
  prove(await invoke(first,'normal',{approval:{...approval(first.token),approved:false}}),{result:'HOLD',transaction_attempted:false,commit_attempted:false});
  prove(await invoke(first,'normal',{approval:{...approval(first.token),digest:'0'.repeat(64)}}),{result:'HOLD',transaction_attempted:false,commit_attempted:false});
  const fake=crypto.randomBytes(32).toString('hex');
  prove(await invoke(first,'normal',{token:fake,approval:approval(fake)}),{result:'HOLD',failed_stage:'connect',transaction_attempted:false,commit_attempted:false});
  console.log('PASS: CLI HOLD, wrong socket, unapproved scope, wrong migration digest and wrong fixture identity');
  prove(await invoke(first,'precommit-failure'),{result:'HOLD',failed_stage:'precommit validation',transaction_attempted:true,commit_attempted:false,explicit_rollback:true,independent_baseline_verified:true,observed_state:'original_empty_baseline'});
  prove(await invoke(first,'rollback-response-lost'),{result:'HOLD',commit_attempted:false,explicit_rollback:false,independent_baseline_verified:true});
  console.log('PASS: precommit interruption and lost rollback acknowledgement independently leave original baseline');
  // Simulate the exact provider-owned default grants in a disposable fixture, not Neon.
  psql(first.name,"SET ROLE cloud_admin; ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, UPDATE, USAGE ON SEQUENCES TO neon_superuser WITH GRANT OPTION; ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT DELETE, INSERT, MAINTAIN, SELECT, TRUNCATE, UPDATE ON TABLES TO neon_superuser WITH GRANT OPTION; RESET ROLE;",db);
  const defaults=()=>psql(first.name,"SELECT pg_get_userbyid(defaclrole),defaclobjtype,defaclacl::text FROM pg_default_acl ORDER BY 1,2;",db);
  const originalDefaults=defaults();assert.equal(originalDefaults.split('\n').length,2);
  psql(first.name,"ALTER DEFAULT PRIVILEGES FOR ROLE neondb_owner IN SCHEMA public GRANT SELECT ON TABLES TO PUBLIC;",db);
  prove(await invoke(first),{result:'HOLD',failed_stage:'baseline',transaction_attempted:false,commit_attempted:false});
  psql(first.name,"ALTER DEFAULT PRIVILEGES FOR ROLE neondb_owner IN SCHEMA public REVOKE SELECT ON TABLES FROM PUBLIC;",db);
  psql(first.name,"ALTER DEFAULT PRIVILEGES FOR ROLE cloud_admin IN SCHEMA public GRANT REFERENCES ON TABLES TO neon_superuser WITH GRANT OPTION;",db);
  prove(await invoke(first),{result:'HOLD',failed_stage:'baseline',transaction_attempted:false,commit_attempted:false});
  psql(first.name,"ALTER DEFAULT PRIVILEGES FOR ROLE cloud_admin IN SCHEMA public REVOKE REFERENCES ON TABLES FROM neon_superuser;",db);
  assert.equal(defaults(),originalDefaults);
  prove(await invoke(first,'precommit-failure'),{result:'HOLD',failed_stage:'precommit validation',transaction_attempted:true,commit_attempted:false,explicit_rollback:true,independent_baseline_verified:true});
  assert.equal(defaults(),originalDefaults);
  prove(await invoke(first),{result:'ISOLATED_PASS',transaction_attempted:true,commit_attempted:true,commit_acknowledged:true,independent_schema_verified:true,observed_state:'expected_schema_only',migrations_initialized:12});
  prove(await invoke(first),{result:'HOLD',failed_stage:'baseline',transaction_attempted:false,commit_attempted:false});
  assert.equal(defaults(),originalDefaults);
  // Exercise the same actual-source inspector, snapshot dump, limited role
  // reconstruction and full parity on a separate disposable PG18 cluster.
  const {Client}=require('pg');
  async function open(resource,database){const c=new Client({host:resource.socketDir,port:5432,user:'neondb_owner',database,ssl:false,connectionTimeoutMillis:5000});await c.connect();await c.query('SET search_path=pg_catalog,public; BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY');return c}
  console.log("Recovery fixture: source observation and snapshot");
  let original,dump,src=await open(first,db);
  try{original=await inspectInitializedSchema(src);const snap=(await src.query('SELECT pg_export_snapshot() AS snap')).rows[0].snap;
   dump=docker(['exec',first.name,'pg_dump','-U','neondb_owner','-d',db,'-Fc','--schema=public','--snapshot='+snap]);
  }finally{await src.end()}
  console.log("Recovery fixture: create private restore target and roles");
  const restored=await start(false);psql(restored.name,recovery.createRoles(original));
  assert.equal(psql(restored.name,"SELECT count(*) FROM pg_class WHERE relnamespace='public'::regnamespace",'tracker_recovery_only'),'0');
  assert.equal(psql(restored.name,"SELECT pg_get_userbyid(nspowner) FROM pg_namespace WHERE nspname='public'",'tracker_recovery_only'),'pg_database_owner');
  const toc=recovery.restoreList(docker(['exec','-i',restored.name,'pg_restore','--list'],dump).toString());
  docker(['exec','-i',restored.name,'tee','/tmp/tracker-recovery.list'],toc);
  console.log("Recovery fixture: restoring snapshot");
  docker(['exec','-i',restored.name,'pg_restore','-U','cloud_admin','-d','tracker_recovery_only','--exit-on-error','--single-transaction','--use-list=/tmp/tracker-recovery.list'],dump);
  console.log("Recovery fixture: comparing restored inventory");
  const dest=await open(restored,'tracker_recovery_only');
  try{const actual=await inspectInitializedSchema(dest);for(const k of Object.keys(original)){if(recovery.fingerprint(actual[k])!==recovery.fingerprint(original[k])){if(k==='relations'||k==='columns'||k==='functions')for(let i=0;i<original[k].length;i++){if(recovery.fingerprint(actual[k][i])!==recovery.fingerprint(original[k][i]))console.error('Disposable fixture '+k+' difference: '+JSON.stringify({original:original[k][i],restored:actual[k][i]}).slice(0,1000))}if(k==='inv')for(const field of Object.keys(original.inv)){if(recovery.fingerprint(actual.inv[field])!==recovery.fingerprint(original.inv[field]))console.error('Disposable fixture inventory difference '+field+': '+JSON.stringify({original:original.inv[field],restored:actual.inv[field]}))}assert.equal(recovery.fingerprint(actual[k]),recovery.fingerprint(original[k]),'restored parity '+k)}}assert.equal(recovery.fingerprint(actual),recovery.fingerprint(original))}finally{await dest.end();dump.fill(0)}
  console.log('PASS: actual initialized schema-only snapshot dump and independent complete restored parity');
  console.log('PASS: exact provider default privileges preserved through rollback and permanent isolated commit; altered defaults and dirty baseline rejected');
  const uncertain=await start();
  prove(await invoke(uncertain,'commit-response-lost'),{result:'HOLD',failed_stage:'commit',commit_attempted:true,commit_acknowledged:false,independent_schema_verified:true,observed_state:'expected_schema_only'});
  prove(await invoke(uncertain),{result:'HOLD',failed_stage:'baseline',transaction_attempted:false,commit_attempted:false});
  console.log('PASS: lost commit acknowledgement holds despite verified schema; repeat refused');
  const mismatch=await start();
  prove(await invoke(mismatch,'postcommit-verification-failure'),{result:'HOLD',failed_stage:'independent observation',commit_attempted:true,commit_acknowledged:true,independent_schema_verified:false,observed_state:'verification_failed'});
  prove(await invoke(mismatch),{result:'HOLD',failed_stage:'baseline',transaction_attempted:false,commit_attempted:false});
  console.log('PASS: postcommit observer failure holds; repeat refused');
 }finally{
  let cleanupOK=true;
  for(const x of resources.reverse()){
   // The socket mount is inside a runner-owned 0700 directory; PostgreSQL changes
   // its child permissions to the container UID. Stop cleanly and allow the
   // runner to unlink any remaining socket/lock files, never touch other paths.
   if(x.started){
    try{docker(['exec','-u','0',x.name,'chmod','0777','/var/run/postgresql'])}catch{cleanupOK=false}
    try{docker(['stop','--time','10',x.name])}catch{cleanupOK=false}
    try{docker(['rm','-f','-v',x.name])}catch{cleanupOK=false}
   }
   try{fs.rmSync(x.root,{recursive:true,force:true});assert.equal(fs.existsSync(x.root),false)}catch{cleanupOK=false}
  }
  assert.equal(cleanupOK,true,'disposable fixture cleanup');
  console.log('PASS: all temporary initializer containers and private socket directories removed');
 }
}
main().catch(e=>{if(e.stderr)console.error(String(e.stderr).slice(0,1600));else console.error(String(e.stack||e.message).slice(0,1600));console.error('Isolated initializer acceptance HOLD: '+(e.code==='ERR_ASSERTION'?e.message:'fixture setup or execution failure ('+(typeof e.code==='string'&&/^[A-Z_0-9]+$/.test(e.code)?e.code:'unknown')+')'));process.exitCode=1});
