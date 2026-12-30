'use strict';
// Explicit Mac-only runner. No hosted route, activation, or control identity writes.
const a=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto');
const H=require('./mac-provisioned-recovery.cjs'),M=require('./migration-plan'),C=require('../v073/provision-core'),R=require('../v071/schema-recovery'),A=require('../v071/neon-approval'),P=require('../v071/preflight'),S=require('../v073/staged-provision'),Plan=require('../v073/provision-plan'),B=require('../v063/backup');
const fp=R.fingerprint,sha=x=>crypto.createHash('sha256').update(x).digest('hex');
const sql=fs.readFileSync(path.join(__dirname,'migration.review.sql'),'utf8');
const one=async(c,q)=>(await c.query(q)).rows[0];
const localOpts=socket=>({host:socket,port:5432,user:'neondb_owner',database:'neondb',ssl:false,connectionTimeoutMillis:5000});

// Only the disposable socket cluster receives the documented inherited grants.
// Never execute this against Neon or give any restricted login new privileges.
async function simulateManagedProvider(socket){
 a.match(socket,/^\/(?:private\/)?tmp\/dtr-[a-zA-Z0-9]+\/sock$/);
 const c=await H.connect({...localOpts(socket),user:'cloud_admin'},false);
 try{
  a.deepEqual(await one(c,"SELECT current_database() AS db,current_user AS owner,session_user AS session,inet_client_addr() IS NULL AS local,current_setting('listen_addresses') AS listen,(SELECT rolsuper FROM pg_roles WHERE rolname=current_user) AS superuser"),{db:'neondb',owner:'cloud_admin',session:'cloud_admin',local:true,listen:'',superuser:true});
  await c.query("BEGIN READ WRITE; GRANT pg_read_all_data,pg_write_all_data TO neon_superuser WITH ADMIN FALSE, INHERIT TRUE, SET FALSE; COMMIT");
 }finally{await c.end()}
}

async function identity(c,live){
 if(live){P.checkIdentity(await one(c,P.identitySQL));P.checkClientTLS(c,A.TARGET.host)}
 else a.deepEqual(await one(c,"SELECT current_database() AS db,current_user AS owner,session_user AS session,inet_client_addr() IS NULL AS local,current_setting('listen_addresses') AS listen"),{db:'neondb',owner:'neondb_owner',session:'neondb_owner',local:true,listen:''});
}
async function observe(c,baseline){
 const pub=await C.catalog(c);M.delta(baseline,pub);await C.verifyEffective(c);return {public:pub,passkey:await M.capture(c)};
}
async function independent(opts,live,baseline,previousPid){
 const c=await H.connect(opts,live);
 try{await identity(c,live);a.notEqual((await one(c,'SELECT pg_backend_pid() AS pid')).pid,previousPid);await c.query("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY; SET LOCAL statement_timeout='15s'; SET LOCAL lock_timeout='2s'");if(live)await C.alone(c);return await observe(c,baseline)}
 finally{try{await c.query('ROLLBACK')}finally{await c.end()}}
}
async function apply(opts,live,baseline,expected,r,beforeCommit){
 const c=await H.connect(opts,live);let commitAttempted=false,committed=false;let value,pid;
 try{
  await identity(c,live);pid=(await one(c,'SELECT pg_backend_pid() AS pid')).pid;
  await c.query("BEGIN ISOLATION LEVEL SERIALIZABLE READ WRITE; SET LOCAL statement_timeout='15s'; SET LOCAL lock_timeout='2s'; SET LOCAL idle_in_transaction_session_timeout='60s'; SELECT pg_advisory_xact_lock(490049)");
  if(live)await C.alone(c);
  const current=await C.catalog(c);M.baseline(current);M.same(current,baseline);await C.verifyEffective(c);await M.provider(c);
  if(live){r.baseline_verified=true;r.neon_write_attempted=true}
  const migrationBody=M.body(sql);
  try{await c.query(migrationBody)}catch(e){
   const pos=Number(e?.position);
   if(Number.isSafeInteger(pos)&&pos>=1&&pos<=migrationBody.length+1){r.migration_sql_position=pos;r.migration_sql_line=migrationBody.slice(0,pos-1).split('\n').length}
   throw e;
  }
  value=await observe(c,baseline);
  if(expected)M.same(value,expected);
  if(beforeCommit)await beforeCommit(value);
  commitAttempted=true;if(live)r.commit_attempted=true;
  await c.query('COMMIT');committed=true;if(live)r.commit_acknowledged=true;
 }catch(e){
  if(!commitAttempted)try{await c.query('ROLLBACK');if(live)r.rollback_acknowledged=true}catch{}
  // A failed/ambiguous COMMIT must never be retried automatically.
  if(live&&commitAttempted&&!committed)r.commit_outcome_unknown=true;
  throw e;
 }finally{await c.end()}
 const verified=await independent(opts,live,baseline,pid);M.same(verified,value);
 if(live)r.independent_post_migration_verified=true;
 return verified;
}
async function main(){
 const r={result:'HOLD',failed_stage:null,neon_write_attempted:false,commit_attempted:false,commit_acknowledged:false,rollback_acknowledged:false,independent_post_migration_verified:false,release_activation_attempted:false,expanded_backup_authenticated:false,expanded_restore_verified:false,temporary_clusters_removed:false};
 let stage='local prerequisites',opts,opened,expected,source,lab;const labs=[];
 function temp(){const d=fs.mkdtempSync(path.join(fs.realpathSync('/tmp'),'dtr-'));fs.chmodSync(d,0o700);labs.push(d);return d}
 function cleanup(d){a.equal(fs.existsSync(path.join(d,'data','postmaster.pid')),false);fs.rmSync(d,{recursive:true,force:true});a.equal(fs.existsSync(d),false)}
 try{
  a.equal(process.platform,'darwin');a.equal(Number(process.versions.node.split('.')[0]),22);a.equal(process.argv.length,3);a.equal(process.stdin.isTTY,true);a.equal(process.stdout.isTTY,true);a.equal(process.env.GITHUB_ACTIONS,undefined);
  const pin=process.argv[2];a.match(pin,/^[a-f0-9]{40}$/);a.equal(H.git('rev-parse','HEAD'),pin);H.git('merge-base','--is-ancestor','edee75bab054361aa4a69725921abe32bcc4a2a0','HEAD');H.git('diff','--quiet','HEAD','--');a.equal(H.git('status','--porcelain','--untracked-files=normal'),'');
  a.equal(A.RELEASE,null);a.equal(require('../v073/activation.json'),null);a.equal(require('./activation.json'),null);a.equal(require('../vercel.json').git.deploymentEnabled,false);a.equal(sha(sql),M.SQL_SHA);M.body(sql);
  for(const b of ['pg_dump','pg_restore','postgres','initdb','pg_ctl','psql'])a.match(H.run(b,['--version']).toString(),/PostgreSQL\)?\s+18\./);
  const base=path.join(H.home,'.deal-tracker-neon-runtime','staged-v073');H.secure(path.dirname(base),true);H.secure(base,true);const f=path.join(base,'roles.verified.json');a.ok(H.secure(f).size<1024*1024);const evidence=JSON.parse(fs.readFileSync(f,'utf8'));S.checkEvidence(evidence,Plan.EXPECTED);
  stage='authenticate prior provisioned recovery';const archives=path.join(H.home,'.deal-tracker-neon-backups'),keys=path.join(H.home,'.deal-tracker-neon-recovery-keys');H.secure(archives,true);H.secure(keys,true);
  const names=fs.readdirSync(archives).filter(n=>/^provisioned-v073-\d{4}-\d{2}-\d{2}T\d{2}-\d{2}-\d{2}-\d{3}Z-[a-f0-9]{10}\.tracker$/.test(n)).sort();a.ok(names.length>0);
  const name=names.at(-1),archive=path.join(archives,name),key=path.join(keys,name.replace(/\.tracker$/,'.key'));H.secure(archive);H.secure(key);opened=B.open(archive,key);source=JSON.parse(opened.roles.toString('utf8'));M.baseline(source);r.prior_backup_authenticated=true;
  stage='exact archive socket-only migration rehearsal';console.log('Rehearsing the approved migration against your authenticated local backup. No Neon connection yet.');
  lab=temp();await H.restore(lab,archive,key,source,{},async socket=>{await simulateManagedProvider(socket);expected=await apply(localOpts(socket),false,source,null,r)});cleanup(lab);r.local_migration_rehearsal_pass=true;r.expected_expanded_fingerprint=fp(expected);
  // Approval is specific to this one testing migration. Never ask for a password in terminal.
  stage='explicit testing migration consent';const rl=require('node:readline/promises').createInterface({input:process.stdin,output:process.stdout});let answer;try{answer=await rl.question('Local migration rehearsal PASS. Confirm TESTING database only, SQL Editor closed, no other sessions. Type MIGRATE TEST ONLY: ')}finally{rl.close()}a.equal(answer,'MIGRATE TEST ONLY');
  stage='owner clipboard';opts=await H.clipboard();stage='independent live baseline';await C.readonly(()=>H.connect(opts,true),async c=>{r.client_tls=P.checkClientTLS(c,A.TARGET.host);M.same(await H.verifySource(c,evidence),source);await M.provider(c)});r.independent_baseline_verified=true;
  const tag='passkey-empty-v073-'+new Date().toISOString().replace(/[:.]/g,'-')+'-'+crypto.randomBytes(5).toString('hex'),out=path.join(archives,tag+'.tracker'),outKey=path.join(keys,tag+'.key');
  // This is an encrypted reconstruction archive for the NEW EMPTY schema, not
  // a dump of future enrolled credentials. Existing public tables contain only
  // the gate + one exact fictional record/access row (verified twice).
  stage='guarded live migration';const live=await apply(opts,true,source,expected,r,async value=>{
   stage='seal expanded empty-schema recovery before commit';
   const metadata={format:'tracker-v073-empty-passkey-reconstruction-1',baseline:source,expanded:value,reviewed_migration:sql,migration_sha:M.SQL_SHA};
   B.writeNew(outKey,crypto.randomBytes(32));B.seal(out,outKey,opened.dump,Buffer.from(JSON.stringify(metadata)));
   const o=B.open(out,outKey);try{a.deepEqual(o.dump,opened.dump);M.same(JSON.parse(o.roles.toString('utf8')),metadata);r.expanded_backup_authenticated=true}finally{o.dump.fill(0);o.roles.fill(0)}
   stage='commit and independent verification';
  });M.same(live,expected);opts.password='';
  stage='expanded encrypted archive isolated restore';
  const o=B.open(out,outKey);let meta;try{meta=JSON.parse(o.roles.toString('utf8'));a.equal(meta.format,'tracker-v073-empty-passkey-reconstruction-1');a.equal(meta.migration_sha,M.SQL_SHA);a.equal(meta.reviewed_migration,sql);M.same(meta.baseline,source);M.same(meta.expanded,live);a.deepEqual(o.dump,opened.dump)}finally{o.dump.fill(0);o.roles.fill(0)}
  lab=temp();await H.restore(lab,out,outKey,meta.baseline,{},async socket=>{await simulateManagedProvider(socket);const restored=await apply(localOpts(socket),false,meta.baseline,meta.expanded,r);M.same(restored,live)},true);cleanup(lab);
  r.expanded_restore_verified=true;r.expanded_catalog_fingerprint=fp(live);r.public_tables=16;r.passkey_tables=7;r.passkey_scope_empty=true;r.release_gate_closed=true;r.recovery_kind='authenticated_baseline_plus_exact_empty_schema_reconstruction';r.result='PASSKEY_MIGRATION_RECOVERY_PASS';
 }catch(e){r.failed_stage=stage;r.diagnostic_code=typeof e?.code==='string'&&/^[A-Z0-9_]{1,32}$/.test(e.code)?e.code:'check_failed';const loc=String(e?.stack||'').match(/(?:mac-passkey-migration\.cjs|migration-plan\.js|mac-provisioned-recovery\.cjs|provision-core\.js|schema-recovery\.js|backup\.js):\d+:\d+/);if(loc)r.diagnostic_location=loc[0];if(typeof e?.safe_check==='string'&&/^[a-z_]{1,40}$/.test(e.safe_check) ){r.diagnostic_check=e.safe_check;if(typeof e?.safe_role==='string'&&/^(?:neondb_owner|tracker_[a-z_]+)$/.test(e.safe_role))r.diagnostic_role=e.safe_role}}
 finally{if(opts)opts.password='';if(opened){opened.dump.fill(0);opened.roles.fill(0)}try{for(const d of labs)if(fs.existsSync(d))cleanup(d);r.temporary_clusters_removed=true}catch{r.result='HOLD';r.failed_stage='cleanup'}console.log(JSON.stringify(r,null,2));process.exitCode=r.result==='PASSKEY_MIGRATION_RECOVERY_PASS'?0:1}
}
if(require.main===module)main();
