'use strict';
// Staged Neon TESTING provisioning only. The failed SCRAM-only attempt is
// immutable evidence. Use a fresh owner-only directory and one marker/stage.
const a=require('node:assert/strict'),fs=require('node:fs'),os=require('node:os'),path=require('node:path');
const {execFileSync}=require('node:child_process');
const A=require('../v071/neon-approval'),P=require('../v071/preflight'),Plan=require('./provision-plan'),S=require('./staged-provision');
const {createPools,options,ROLES}=require('../v072/neon-runtime'),{probe}=require('../v072/privileges'),{ROLE_LIMITS,MIN_BUDGET}=require('./preview');
const root=path.resolve(__dirname,'..'),parent='6505d38de98ed42b5b0e48385c16c238b038e848';
function git(args){return execFileSync('git',args,{cwd:root,env:{PATH:process.env.PATH||'/usr/bin:/bin',HOME:os.homedir(),GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:'/dev/null',GIT_NO_REPLACE_OBJECTS:'1'},timeout:15000,stdio:['ignore','pipe','ignore'],maxBuffer:1024*1024}).toString().trim()}
function checkout(sha){a.match(sha,/^[a-f0-9]{40}$/);a.equal(git(['rev-parse','HEAD']),sha);git(['merge-base','--is-ancestor',parent,'HEAD']);git(['diff','--quiet','HEAD','--']);a.equal(require('../vercel.json').git.deploymentEnabled,false);a.equal(require('./activation.json'),null);a.equal(A.RELEASE,null)}
function secureStat(p,mode,dir=false){const s=fs.lstatSync(p);a.ok(!s.isSymbolicLink()&&(dir?s.isDirectory():s.isFile()));a.equal(s.uid,process.getuid());a.equal(s.mode&0o777,mode);return s}
function privateDir(p){try{fs.mkdirSync(p,{mode:0o700})}catch(e){if(e.code!=='EEXIST')throw e}secureStat(p,0o700,true)}
function absent(p){try{fs.lstatSync(p);throw Error('prior stage attempt exists')}catch(e){if(e.code!=='ENOENT')throw e}}
function writeNew(p,value){const fd=fs.openSync(p,'wx',0o600);try{fs.writeFileSync(fd,JSON.stringify(value,null,2)+'\n');fs.fsyncSync(fd)}finally{fs.closeSync(fd)}}
function readPrivate(p){const s=secureStat(p,0o600);a.ok(s.size<1024*1024);return JSON.parse(fs.readFileSync(p,'utf8'))}
const clear=()=>execFileSync('/usr/bin/pbcopy',[],{input:'',timeout:5000,stdio:['pipe','ignore','ignore']});
async function copyPrivate(message,validate){clear();let raw='';console.log(message+' Do not paste. Waiting up to two minutes per requested connection.');try{const until=Date.now()+120000;while(Date.now()<until){raw=execFileSync('/usr/bin/pbpaste',[],{encoding:'utf8',maxBuffer:4096,timeout:5000,stdio:['ignore','pipe','ignore']});if(raw.trim()){try{return validate(S.clipboardUri(raw))}catch{clear();console.log('Copied item did not match the requested role, direct endpoint or URI format. Select the exact role and copy again (do not paste).')}}await new Promise(r=>setTimeout(r,1000))}throw Error('clipboard deadline')}finally{raw='';clear()}}
async function main(){
 let stage='local prerequisites',opts,urls={},sessionTLS,phase='unknown';const receipt={result:'HOLD',failed_stage:null,neon_write_attempted:false,commit_attempted:false,release_activation_attempted:false};
 try{
  a.equal(process.platform,'darwin');a.equal(Number(process.versions.node.split('.')[0]),22);a.equal(process.env.GITHUB_ACTIONS,undefined);a.equal(process.argv.length,4);a.equal(process.stdin.isTTY,true);a.equal(process.stdout.isTTY,true);
  phase=process.argv[2];a.equal(phase,'finish');const sha=process.argv[3];checkout(sha);
  const base=path.join(os.homedir(),'.deal-tracker-neon-runtime');secureStat(base,0o700,true);
  // Verify only metadata of the failed attempt, never read/reuse its secrets.
  secureStat(path.join(base,'v073-fictional-runtime.json'),0o600);
  const dir=path.join(base,'staged-v073');privateDir(dir);
  const attemptFile=path.join(dir,phase+'.attempt.json'),verifiedFile=path.join(dir,'roles.verified.json'),runtimeFile=path.join(dir,'runtime.json');
  absent(attemptFile);absent(runtimeFile);
  let evidence;
  if(phase==='roles'){absent(verifiedFile)}
  else{secureStat(path.join(dir,'roles.attempt.json'),0o600);evidence=readPrivate(verifiedFile);a.equal(evidence.candidate,parent);S.checkEvidence(evidence,Plan.EXPECTED)}
  stage='operator confirmation';const rl=require('node:readline/promises').createInterface({input:process.stdin,output:process.stdout});
  const phrase=phase==='roles'?'CREATE DISABLED TEST ROLES':'FINISH TEST RUNTIME';
  let answer;try{answer=await rl.question(phase==='roles'?'Confirm existing TESTING project, disconnected from Vercel, Auth/Data API off, backup retained, no other SQL editor connection. Only three NOLOGIN roles and minimum grants; no fixture. Type '+phrase+': ':'Confirm all three existing SQL-created roles have been reset in Neon, reset operations completed, all still NOLOGIN, and only the TESTING project is selected. Type '+phrase+': ')}finally{rl.close()}a.equal(answer,phrase);
  stage='private owner connection';opts=await copyPrivate('Copy the direct Neon owner connection string for the TESTING project, pooling OFF.',A.directOptions);
  if(phase==='finish'){
   stage='private new role credentials';
   for(const [k,name] of Object.entries(ROLES))urls[k]=await copyPrivate('Copy the NEW direct Neon connection string for '+name+', pooling OFF.',raw=>{options(raw,k);return raw});
   S.checkFinalUrls(urls,evidence.disposableDigests);
  }
  const {Client,Pool}=require('pg');
  async function connectOwner(){
   const c=new Client({...opts,query_timeout:45000,statement_timeout:15000,application_name:'tracker-v073-staged-'+phase});c.on('error',()=>{});
   try{await c.connect();sessionTLS=P.checkClientTLS(c,A.TARGET.host);const id=(await c.query(P.identitySQL)).rows[0];P.checkIdentity(id);a.equal(id.rolbypassrls,true);a.equal(id.neon_superuser,true);await c.query('SET default_transaction_read_only=on; SET search_path=pg_catalog,public');return c}catch(e){await c.end().catch(()=>{});throw e}
  }
  stage='guarded stage transaction';
  const r=await S.execute({phase,connectOwner,expectedFingerprint:Plan.EXPECTED,evidence,urls,
   attempt:async e=>{writeNew(attemptFile,{...e,candidate:sha,scope:'fictional-testing-only'});if(phase==='finish')writeNew(runtimeFile,{scope:'fictional-testing-only',candidate:sha,target:{project:A.TARGET.project,branch:A.TARGET.branch,database:A.TARGET.database},...Object.fromEntries(Object.keys(ROLES).map(k=>[Plan.NAMES[k],urls[k]]))})},
   saveVerified:async e=>writeNew(verifiedFile,{...e,candidate:sha}),
   verifyLogins:async()=>{const {pools,close}=createPools(urls,Pool,ROLE_LIMITS);try{return await probe(pools,{state:'dark',connectionLimits:ROLE_LIMITS,connectionBudget:MIN_BUDGET})}finally{await close()}}
  });
  Object.assign(receipt,r,{client_tls:sessionTLS||null,original_failed_attempt_preserved:true});
  if(r.result==='NOLOGIN_ROLES_PASS'){receipt.roles_created=3;receipt.application_rows_created=0;receipt.connection_limits=ROLE_LIMITS;receipt.all_roles_nologin=true;receipt.next_step='reset each SQL-created role password in Neon Console; do not enable LOGIN'}
  if(r.result==='RUNTIME_PROVISION_PASS'){receipt.fixture_records=1;receipt.access_rows=1;receipt.connection_limits=ROLE_LIMITS;receipt.credential_file=runtimeFile;receipt.original_schema_fingerprint=Plan.EXPECTED}
 }catch(e){receipt.failed_stage=stage;receipt.diagnostic_code=typeof e?.code==='string'&&/^[A-Z0-9_]{1,32}$/.test(e.code)?e.code:'check_failed'}finally{if(opts)opts.password='';for(const k of Object.keys(urls))urls[k]='';console.log(JSON.stringify(receipt,null,2));process.exitCode=['NOLOGIN_ROLES_PASS','RUNTIME_PROVISION_PASS'].includes(receipt.result)?0:1}
}
if(require.main===module)main().catch(()=>{console.log('{"result":"HOLD","failed_stage":"unexpected local error"}');process.exitCode=1});
