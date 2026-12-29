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
 const connect=async(user=owner,password)=>{const client=new Client({host:sock,port:5432,user,password,database:db,ssl:false,connectionTimeoutMillis:5000,query_timeout:30000});try{await client.connect();await client.query('SET search_path=pg_catalog,public');return client}catch(e){await client.end().catch(()=>{});throw e}};
 async function baseline(){const client=await connect();try{await client.query('BEGIN READ ONLY');return R.fingerprint(await I.inspectInitializedSchema(client))}finally{await client.end()}}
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
  // Require actual SCRAM authentication for the three new login names on
  // the private Unix socket. The owner/fixture initializer still uses trust.
  const hba=psql('SHOW hba_file');a.match(hba,/^\/var\/lib\/postgresql\/[A-Za-z0-9_./-]+\/pg_hba\.conf$/);
  docker(['exec','-u','postgres',name,'sh','-c','set -eu; f=$(mktemp "$1.XXXXXX"); printf "%s\\n" "local tracker_init_fixture tracker_staging_gate,tracker_staging_auth,tracker_staging_runtime scram-sha-256" > "$f"; cat "$1" >> "$f"; chmod 0600 "$f"; mv "$f" "$1"','sh',hba]);
  a.equal(psql('SELECT pg_reload_conf()'),'t');
  await new Promise(r=>setTimeout(r,750));
  a.equal(psql("SELECT count(*) FROM pg_hba_file_rules WHERE type='local' AND auth_method='scram-sha-256' AND 'tracker_staging_gate'=ANY(user_name)"),'1');
  const original=await baseline(),Core=require('./provision-core'),S=require('./staged-provision');
  let attempts=0,evidence;
  const attempt=async()=>{attempts++},saveVerified=async e=>{evidence=JSON.parse(JSON.stringify(e))};
  const config={phase:'roles',connectOwner:()=>connect(),expectedFingerprint:original,attempt,saveVerified};
  let r=await S.execute({...config,expectedFingerprint:'0'.repeat(64)});a.equal(r.result,'HOLD');a.equal(r.neon_write_attempted,false);a.equal(attempts,0);
  r=await S.execute({...config,isolatedFailure:true});if(r.failed_stage!=='precommit exact delta')console.error('Stage one interrupted: '+JSON.stringify(r));
  a.equal(r.result,'HOLD');a.equal(r.commit_attempted,false);a.equal(r.rollback_acknowledged,true);a.equal(r.independent_pre_stage_verified,true);a.equal(await baseline(),original);a.equal(attempts,1);
  r=await S.execute(config);if(r.result!=='NOLOGIN_ROLES_PASS')console.error('Stage one: '+JSON.stringify(r));
  a.equal(r.result,'NOLOGIN_ROLES_PASS');a.equal(r.independent_post_stage_verified,true);a.equal(r.release_gate_closed,true);a.equal(attempts,2);
  S.checkEvidence(evidence,original);
  const current=await Core.readonly(()=>connect(),Core.catalog);Core.verifyDelta(evidence.original,current,'no-login');
  a.equal(current.roles.filter(x=>x.name.startsWith('tracker_staging_')&&x.rolcanlogin).length,0);
  a.equal(current.records.length,0);a.equal(current.access.length,0);
  const duplicate=await S.execute(config);a.equal(duplicate.result,'HOLD');a.equal(duplicate.neon_write_attempted,false);a.equal(attempts,2);
  console.log('PASS: exact original baseline, guarded NOLOGIN commit, independent original-state rollback and repeat refused');
  // Simulate provider-generated password reset only in the private PG18
  // cluster. SQL plaintext here is disposable CI-only input; live resets
  // must occur via Neon Console/API and never use these statements.
  // Model the actual Neon-generated format with fresh random fixture-only test passwords.
  const alphabet='ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789',keys=Object.keys(P.NAMES);
  const passwords=Object.fromEntries(keys.map(k=>[k,'npg_'+Array.from({length:12},()=>alphabet[crypto.randomInt(alphabet.length)]).join('')]));
  const {ROLES}=require('../v072/neon-runtime'),{TARGET}=require('../v071/neon-approval');
  const urls=Object.fromEntries(keys.map(k=>[k,'postgresql://'+ROLES[k]+':'+passwords[k]+'@'+TARGET.host+'/'+TARGET.database+'?sslmode=verify-full&channel_binding=require']));
  a.equal(S.clipboardUri(" psql '"+urls.gate+"'\n"),urls.gate);
  a.equal(S.clipboardUri(urls.gate+'\n'),urls.gate);
  a.throws(()=>S.clipboardUri("psql '"+urls.gate+"' -c 'SELECT 1'"));
  a.throws(()=>S.checkFinalUrls({...urls,gate:urls.gate.replace(passwords.gate,'arbitrary-short')},evidence.disposableDigests));
  S.checkFinalUrls(urls,evidence.disposableDigests);
  c=await connect();for(const [k,role] of Object.entries(require('../v072/neon-runtime').ROLES))await c.query("ALTER ROLE "+role+" PASSWORD '"+passwords[k]+"'");await c.end();c=null;
  const rotated=await Core.readonly(()=>connect(),Core.catalog);a.equal(R.fingerprint(rotated),evidence.stagedCatalogFingerprint);
  const verifyLogins=async()=>{
   for(const [key,role] of Object.entries(require('../v072/neon-runtime').ROLES)){
    await a.rejects(connect(role,'wrong-'+passwords[key]),e=>e.code==='28P01');
    let login;try{login=await connect(role,passwords[key]);await login.query('BEGIN READ ONLY');
     a.deepEqual((await login.query('SELECT enabled,draining FROM public.tracker_release_gate')).rows,[{enabled:false,draining:true}]);
     a.equal((await login.query("SELECT has_schema_privilege(current_user,'public','CREATE') AS ok")).rows[0].ok,false);
    }finally{if(login)await login.end()}
   }return true;
  };
  const finish={phase:'finish',connectOwner:()=>connect(),expectedFingerprint:original,evidence,urls,attempt,verifyLogins};
  r=await S.execute({...finish,urls:{...urls,gate:urls.auth}});a.equal(r.result,'HOLD');a.equal(r.neon_write_attempted,false);a.equal(attempts,2);
  r=await S.execute({...finish,isolatedFailure:true});if(r.failed_stage!=='precommit exact delta')console.error('Stage two interrupted: '+JSON.stringify(r));
  a.equal(r.result,'HOLD');a.equal(r.commit_attempted,false);a.equal(r.rollback_acknowledged,true);a.equal(r.independent_pre_stage_verified,true);a.equal(R.fingerprint(await Core.readonly(()=>connect(),Core.catalog)),evidence.stagedCatalogFingerprint);
  r=await S.execute(finish);if(r.result!=='RUNTIME_PROVISION_PASS')console.error('Stage two: '+JSON.stringify(r));
  a.equal(r.result,'RUNTIME_PROVISION_PASS');a.equal(r.commit_acknowledged,true);a.equal(r.independent_post_stage_verified,true);a.equal(r.restricted_logins_verified,true);a.equal(r.release_gate_closed,true);a.equal(attempts,4);
  c=await connect();await c.query('BEGIN READ ONLY');await verify(c);await c.end();c=null;
  r=await S.execute(finish);a.equal(r.result,'HOLD');a.equal(r.neon_write_attempted,false);a.equal(attempts,4);
  console.log('PASS: simulated password rotation, exact final atomic LOGIN+fixture commit, independently verified SCRAM logins, rollback leaves NOLOGIN, bad/duplicate execution rejected');
  const localCLI=path.join(__dirname,'mac-staged-provision.js');
  a.throws(()=>execFileSync(process.execPath,[localCLI,'roles','0'.repeat(40)],{env,stdio:['ignore','pipe','pipe']}),e=>e.status===1&&String(e.stdout).includes('local prerequisites'));
  a.throws(()=>execFileSync(process.execPath,[path.join(__dirname,'mac-provision.js')],{env,stdio:['ignore','pipe','pipe']}),e=>e.status===1&&String(e.stdout).includes('previous attempt disabled'));
  console.log('PASS: Mac-only and retired-entrypoint safeguards');

 }finally{if(c)await c.end().catch(()=>{});if(started){docker(['exec','-u','0',name,'chmod','0777','/var/run/postgresql']);docker(['rm','-f','-v',name])}fs.rmSync(root,{recursive:true,force:true})}
}
main().catch(()=>{console.error('HOLD: isolated provisioning assertion failed (details suppressed)');process.exitCode=1});
