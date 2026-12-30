'use strict';
// Existing TESTING DB read-only backup and new socket-only Mac restore.
// Invocation is explicit; CI checks only syntax/pure plan. No live DDL/DML.
const a=require('node:assert/strict'),fs=require('node:fs'),os=require('node:os'),path=require('node:path'),crypto=require('node:crypto'),{execFileSync}=require('node:child_process');
const root=path.resolve(__dirname,'..'),A=require('../v071/neon-approval'),P=require('../v071/preflight'),C=require('../v073/provision-core'),S=require('../v073/staged-provision'),Plan=require('../v073/provision-plan'),R=require('../v071/schema-recovery'),B=require('../v063/backup');
const {localRoleSQL,recoveryDbACL,aclDifference,dbAclRepairSQL}=require('./recovery-plan');
const fp='1df992acd1a4b9cf8cba54eeb49ef0fddbbc4f6e1554ad6b590b3481bf879639';
const reviewed='c5597118c77bbbaf8615f4a6987b160fc3ba3a0016f612e6f825e540ba939ef2';
const prior='ddd82fd95dd9498ac98de4c379f9a528d1d9fca0';
const bins='/opt/homebrew/opt/postgresql@18/bin',home=os.homedir(),env={PATH:'/usr/bin:/bin:/opt/homebrew/bin',LC_ALL:'C',HOME:home};
function run(bin,args,settings=env,input){return execFileSync(path.join(bins,bin),args,{env:settings,input,timeout:120000,maxBuffer:32*1024*1024,stdio:['pipe','pipe','pipe']})}
function git(...args){return execFileSync('/usr/bin/git',['-C',root,...args],{env:{...env,GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:'/dev/null',GIT_NO_REPLACE_OBJECTS:'1'},timeout:12000,encoding:'utf8',stdio:['ignore','pipe','ignore']}).trim()}
function secure(p,dir=false){const s=fs.lstatSync(p);a.ok(!s.isSymbolicLink()&&(dir?s.isDirectory():s.isFile())&&s.uid===process.getuid()&&(s.mode&0o777)===(dir?0o700:0o600));return s}
function dir(p){try{fs.mkdirSync(p,{mode:0o700})}catch(e){if(e.code!=='EEXIST')throw e}secure(p,true);return p}
function local(socket,user='cloud_admin',db='neondb'){a.match(socket,/^\/(?:private\/)?tmp\/dtr-[a-zA-Z0-9]+\/sock$/);a.ok(['cloud_admin','neondb_owner'].includes(user)&&['postgres','neondb'].includes(db));return {...env,PGHOST:socket,PGPORT:'5432',PGDATABASE:db,PGUSER:user,PGSSLMODE:'disable',PGCONNECT_TIMEOUT:'5'}}
function psql(socket,sql,db='postgres'){return run('psql',['-XAt','-w','-v','ON_ERROR_STOP=1'],local(socket,'cloud_admin',db),sql).toString().trim()}
const clear=()=>execFileSync('/usr/bin/pbcopy',[],{input:'',timeout:5000,stdio:['pipe','ignore','ignore']});
async function clipboard(){clear();console.log('Copy the direct owner connection string for the existing TESTING Neon project, pooling OFF. Do not paste. Waiting up to two minutes.');try{const end=Date.now()+120000;while(Date.now()<end){const s=execFileSync('/usr/bin/pbpaste',[],{encoding:'utf8',maxBuffer:8192,timeout:5000,stdio:['ignore','pipe','ignore']});if(s.trim()){try{return A.directOptions(S.clipboardUri(s))}catch{clear();console.log('Wrong role or endpoint. Copy again.')}}await new Promise(r=>setTimeout(r,1000))}throw Error('clipboard deadline')}finally{clear()}}
async function connect(opts,live){const {Client}=require('pg'),c=new Client({...opts,query_timeout:45000,statement_timeout:15000,options:'-c default_transaction_read_only=on -c search_path=pg_catalog,public'});c.on('error',()=>{});try{await c.connect();if(live){P.checkClientTLS(c,A.TARGET.host);const id=(await c.query(P.identitySQL)).rows[0];P.checkIdentity(id);a.equal(id.rolbypassrls,true);a.equal(id.neon_superuser,true)}await c.query('SET default_transaction_read_only=on; SET search_path=pg_catalog,public');return c}catch(e){await c.end().catch(()=>{});throw e}}
async function verifySource(c,evidence){await C.alone(c);a.equal((await c.query('SHOW transaction_read_only')).rows[0].transaction_read_only,'on');const v=await C.catalog(c);C.verifyDelta(evidence.original,v,'complete');await C.verifyEffective(c);a.equal(R.fingerprint(v),fp);localRoleSQL(v);recoveryDbACL(v);return v}
async function restore(lab,archive,key,source,receipt,afterRestore,expanded=false){
 const socket=path.join(lab,'sock'),data=path.join(lab,'data');fs.mkdirSync(socket,{mode:0o700});let c;
 try{
  run('initdb',['-D',data,'-U','cloud_admin','--auth-local=trust','--auth-host=reject','--locale=C','-E','UTF8','--no-sync']);
  run('pg_ctl',['-D',data,'-l',path.join(lab,'local.log'),'-o',"-c listen_addresses='' -c unix_socket_directories='"+socket+"' -c unix_socket_permissions=0700 -p 5432",'-w','start']);
  a.equal(psql(socket,"SELECT inet_client_addr() IS NULL AND current_user='cloud_admin' AND current_setting('listen_addresses')=''"),'t');
  psql(socket,localRoleSQL(source));a.equal(psql(socket,"SELECT count(*) FROM pg_class WHERE relnamespace='public'::regnamespace",'neondb'),'0');
  a.equal(psql(socket,"SELECT pg_get_userbyid(nspowner) FROM pg_namespace WHERE nspname='public'",'neondb'),'pg_database_owner');
  const opened=B.open(archive,key);try{
   const metadata=JSON.parse(opened.roles.toString('utf8'));a.equal(R.fingerprint(expanded?metadata.baseline:metadata),fp);
   const list=R.restoreList(run('pg_restore',['--list'],env,opened.dump).toString());const toc=path.join(lab,'restore.list');fs.writeFileSync(toc,list,{flag:'wx',mode:0o600});
   run('pg_restore',['-w','--exit-on-error','--single-transaction','--use-list='+toc,'--dbname=neondb'],local(socket),opened.dump);
  }finally{opened.dump.fill(0);opened.roles.fill(0)}
  async function observeLocal(){
   c=await connect({host:socket,port:5432,user:'neondb_owner',database:'neondb',ssl:false,connectionTimeoutMillis:5000},false);
   try{
    const i=(await c.query("SELECT current_database() AS db,current_user AS owner,inet_client_addr() IS NULL AS local,current_setting('listen_addresses') AS listen")).rows[0];a.deepEqual(i,{db:'neondb',owner:'neondb_owner',local:true,listen:''});
    await c.query('BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY');const v=await C.catalog(c);await c.query('ROLLBACK');return v;
   }finally{await c.end();c=null}
  }
  let restored=await observeLocal();
  const differences=()=>Object.keys(source).filter(k=>R.fingerprint(source[k])!==R.fingerprint(restored[k]));
  let sections=differences(),delta=aclDifference(source.acl,restored.acl);
  // pg_dump --schema=public does not include database-level ACLs. Reproduce
  // only that exact, authenticated delta on the verified socket-only database.
  if(sections.length===1&&sections[0]==='acl'&&[...delta.missing,...delta.unexpected].length>0&&[...delta.missing,...delta.unexpected].every(x=>x.kind==='database')){
   a.equal(psql(socket,"SELECT inet_client_addr() IS NULL AND current_user='cloud_admin' AND current_setting('listen_addresses')='' AND current_database()='neondb'",'neondb'),'t');
   psql(socket,dbAclRepairSQL(source.acl.filter(x=>x.kind==='database'),restored.acl.filter(x=>x.kind==='database')),'neondb');
   receipt.local_database_acl_reconstructed=true;restored=await observeLocal();sections=differences();delta=aclDifference(source.acl,restored.acl);
  }
  const actual=R.fingerprint(restored);receipt.restored_catalog_matches=actual===fp;
  if(actual!==fp){receipt.catalog_difference_sections=sections;receipt.acl_missing_count=delta.missing.length;receipt.acl_unexpected_count=delta.unexpected.length;receipt.acl_missing=delta.missing.slice(0,16);receipt.acl_unexpected=delta.unexpected.slice(0,16);throw Error('restored catalog mismatch')}
  receipt.isolated_restore_verified=true;
  if(afterRestore)await afterRestore(socket);
 }finally{
  if(c)await c.end().catch(()=>{});
  if(fs.existsSync(path.join(data,'postmaster.pid')))run('pg_ctl',['-D',data,'-m','fast','-w','stop']);
 }
}
async function main(){
 const receipt={result:'HOLD',failed_stage:null,neon_write_attempted:false,release_activation_attempted:false,backup_authenticated:false,isolated_restore_verified:false,temporary_cluster_removed:false,independent_source_verified:false};
 let stage='local prerequisites',lab,c,opts,archive,key,dump;
 try{
  a.equal(process.platform,'darwin');a.equal(Number(process.versions.node.split('.')[0]),22);a.ok(process.argv.length===3||process.argv.length===4&&process.argv[3]==='--restore-existing');a.equal(process.stdin.isTTY,true);a.equal(process.stdout.isTTY,true);a.equal(process.env.GITHUB_ACTIONS,undefined);
  const pin=process.argv[2];a.match(pin,/^[a-f0-9]{40}$/);a.equal(git('rev-parse','HEAD'),pin);git('merge-base','--is-ancestor',prior,'HEAD');git('diff','--quiet','HEAD','--');a.equal(git('status','--porcelain','--untracked-files=normal'),'');a.equal(A.RELEASE,null);a.equal(require('../v073/activation.json'),null);a.equal(require('./activation.json'),null);a.equal(require('../vercel.json').git.deploymentEnabled,false);
  a.equal(crypto.createHash('sha256').update(fs.readFileSync(path.join(__dirname,'migration.review.sql'))).digest('hex'),reviewed);
  for(const b of ['pg_dump','pg_restore','postgres','initdb','pg_ctl','psql'])a.match(run(b,['--version']).toString(),/PostgreSQL\)?\s+18\./);
  stage='private baseline evidence';const base=path.join(home,'.deal-tracker-neon-runtime','staged-v073');secure(path.dirname(base),true);secure(base,true);const f=path.join(base,'roles.verified.json');a.ok(secure(f).size<1024*1024);const evidence=JSON.parse(fs.readFileSync(f,'utf8'));S.checkEvidence(evidence,Plan.EXPECTED);
  if(process.argv[3]==='--restore-existing'){
   stage='authenticate existing encrypted archive';receipt.live_database_contacted=false;receipt.existing_archive_reused=true;
   const archives=path.join(home,'.deal-tracker-neon-backups'),keys=path.join(home,'.deal-tracker-neon-recovery-keys');secure(archives,true);secure(keys,true);
   const names=fs.readdirSync(archives).filter(n=>/^provisioned-v073-\d{4}-\d{2}-\d{2}T\d{2}-\d{2}-\d{2}-\d{3}Z-[a-f0-9]{10}\.tracker$/.test(n)).sort();a.ok(names.length>0);
   const name=names[names.length-1];archive=path.join(archives,name);key=path.join(keys,name.replace(/\.tracker$/,'.key'));secure(archive);secure(key);
   const opened=B.open(archive,key);let source;try{source=JSON.parse(opened.roles.toString('utf8'));a.equal(R.fingerprint(source),fp);localRoleSQL(source);recoveryDbACL(source);receipt.backup_authenticated=true}finally{opened.dump.fill(0);opened.roles.fill(0)}
   stage='isolated existing archive restoration';lab=fs.mkdtempSync(path.join(fs.realpathSync('/tmp'),'dtr-'));fs.chmodSync(lab,0o700);await restore(lab,archive,key,source,receipt);
   stage='cleanup';fs.rmSync(lab,{recursive:true,force:true});a.equal(fs.existsSync(lab),false);receipt.temporary_cluster_removed=true;receipt.result='PROVISIONED_BACKUP_RESTORE_PASS';receipt.provisioned_catalog_fingerprint=fp;receipt.public_tables=16;receipt.fixture_records=1;receipt.access_rows=1;receipt.release_gate_closed=true;receipt.prior_source_verification_requires_original_receipt=true;
   return;
  }
  const archives=dir(path.join(home,'.deal-tracker-neon-backups')),keys=dir(path.join(home,'.deal-tracker-neon-recovery-keys')),tag='provisioned-v073-'+new Date().toISOString().replace(/[:.]/g,'-')+'-'+crypto.randomBytes(5).toString('hex');archive=path.join(archives,tag+'.tracker');key=path.join(keys,tag+'.key');
  stage='operator consent';const rl=require('node:readline/promises').createInterface({input:process.stdin,output:process.stdout});let answer;try{answer=await rl.question('Confirm TESTING project only, SQL Editor closed, no other DB sessions. Read-only backup and temporary isolated local restore. Type BACKUP TEST STATE: ')}finally{rl.close()}a.equal(answer,'BACKUP TEST STATE');
  stage='owner clipboard';opts=await clipboard();stage='verified snapshot';c=await connect(opts,true);receipt.client_tls=P.checkClientTLS(c,A.TARGET.host);await c.query("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY; SET LOCAL idle_in_transaction_session_timeout='180s'; SET LOCAL statement_timeout='15s'; SET LOCAL lock_timeout='2s'");const source=await verifySource(c,evidence);const pid=(await c.query('SELECT pg_backend_pid() AS pid')).rows[0].pid;
  const snap=(await c.query('SELECT pg_export_snapshot() AS snap')).rows[0].snap;a.match(snap,/^[0-9A-Fa-f-]+$/);
  stage='snapshot-bound encrypted backup input';lab=fs.mkdtempSync(path.join(fs.realpathSync('/tmp'),'dtr-'));fs.chmodSync(lab,0o700);const passfile=path.join(lab,'pass');
  const line=[opts.host,'5432',opts.database,opts.user,opts.password].map(R.escapePass).join(':')+'\n';fs.writeFileSync(passfile,line,{flag:'wx',mode:0o600});
  try{dump=run('pg_dump',['-w','--format=custom','--schema=public','--snapshot='+snap],R.dumpEnvironment(opts,passfile))}finally{fs.unlinkSync(passfile);await c.query('ROLLBACK');await c.end();c=null}
  stage='independent source recheck';await C.readonly(()=>connect(opts,true),async next=>{a.notEqual((await next.query('SELECT pg_backend_pid() AS pid')).rows[0].pid,pid);await verifySource(next,evidence)});receipt.independent_source_verified=true;opts.password='';
  stage='authenticate encrypted archive';B.writeNew(key,crypto.randomBytes(32));try{B.seal(archive,key,dump,Buffer.from(JSON.stringify(source)));const opened=B.open(archive,key);try{a.deepEqual(opened.dump,dump);a.equal(R.fingerprint(JSON.parse(opened.roles.toString('utf8'))),fp);receipt.backup_authenticated=true}finally{opened.dump.fill(0);opened.roles.fill(0)}}finally{dump.fill(0);dump=null}
  stage='isolated restoration';await restore(lab,archive,key,source,receipt);
  stage='cleanup';fs.rmSync(lab,{recursive:true,force:true});a.equal(fs.existsSync(lab),false);receipt.temporary_cluster_removed=true;receipt.result='PROVISIONED_BACKUP_RESTORE_PASS';receipt.provisioned_catalog_fingerprint=fp;receipt.public_tables=16;receipt.fixture_records=1;receipt.access_rows=1;receipt.release_gate_closed=true;receipt.backup_directory=archives;receipt.key_directory=keys;
 }catch(e){receipt.failed_stage=stage;receipt.diagnostic_code=typeof e?.code==='string'&&/^[A-Z0-9_]{1,32}$/.test(e.code)?e.code:'check_failed';const loc=String(e?.stack||'').match(/(?:recovery-plan\.js|mac-provisioned-recovery\.cjs|provision-core\.js|staged-provision\.js|schema-recovery\.js|preflight\.js|backup\.js):\d+:\d+/);if(loc)receipt.diagnostic_location=loc[0]}finally{if(opts)opts.password='';if(dump)dump.fill(0);if(c)await c.end().catch(()=>{});if(lab&&!receipt.temporary_cluster_removed){try{if(!fs.existsSync(path.join(lab,'data','postmaster.pid'))){fs.rmSync(lab,{recursive:true,force:true});receipt.temporary_cluster_removed=true}}catch{}}console.log(JSON.stringify(receipt,null,2));process.exitCode=receipt.result==='PROVISIONED_BACKUP_RESTORE_PASS'?0:1}
}
if(require.main===module)main().catch(()=>{console.log('{"result":"HOLD","failed_stage":"unexpected local error"}');process.exitCode=1});

module.exports={restore,connect,clipboard,secure,dir,git,run,verifySource,fp,reviewed,home};
