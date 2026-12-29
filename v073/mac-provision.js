'use strict';
// One-shot, Mac-only, approved fictional testing Neon provisioning.
// No module import side effects, no deployment, no release gate writes.
const a=require('node:assert/strict'),fs=require('node:fs'),os=require('node:os'),path=require('node:path');
const {execFileSync}=require('node:child_process');
const A=require('../v071/neon-approval'),P=require('../v071/preflight'),Plan=require('./provision-plan'),Core=require('./provision-core');
const {createPools}=require('../v072/neon-runtime'),{probe}=require('../v072/privileges'),{ROLE_LIMITS,MIN_BUDGET}=require('./preview');
const root=path.resolve(__dirname,'..'),phrase='PROVISION TEST RUNTIME';
const knownParent='2f29a4e98ddac39f7fd5af006ebf5cb33aaf5e5a';
function git(args){return execFileSync('git',args,{cwd:root,env:{PATH:process.env.PATH||'/usr/bin:/bin',HOME:os.homedir(),GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:'/dev/null',GIT_NO_REPLACE_OBJECTS:'1'},timeout:15000,stdio:['ignore','pipe','ignore'],maxBuffer:1024*1024}).toString().trim()}
function verifyCheckout(sha){
 a.match(sha,/^[a-f0-9]{40}$/);a.equal(git(['rev-parse','HEAD']),sha);git(['merge-base','--is-ancestor',knownParent,'HEAD']);git(['diff','--quiet','HEAD','--']);
 a.equal(require('../vercel.json').git.deploymentEnabled,false);a.equal(require('./activation.json'),null);a.equal(A.RELEASE,null);
}
function privateDirectory(dir){try{fs.mkdirSync(dir,{mode:0o700})}catch(e){if(e.code!=='EEXIST')throw e}const s=fs.lstatSync(dir);a.ok(s.isDirectory()&&!s.isSymbolicLink());a.equal(s.uid,process.getuid());a.equal(s.mode&0o777,0o700)}
const clear=()=>execFileSync('/usr/bin/pbcopy',[],{input:'',timeout:5000,stdio:['pipe','ignore','ignore']});
async function clipboard(){
 let raw='';clear();
 console.log('Copy the NEW direct Neon owner connection string for the existing Deal Tracker TESTING project (pooling OFF). Do not paste it. Waiting up to two minutes.');
 try{const until=Date.now()+120000;while(Date.now()<until){raw=execFileSync('/usr/bin/pbpaste',[],{encoding:'utf8',maxBuffer:4096,timeout:5000,stdio:['ignore','pipe','ignore']});if(raw.trim())return A.directOptions(raw);await new Promise(r=>setTimeout(r,1000))}throw Error('clipboard deadline')}
 finally{raw='';clear()}
}
async function main(){
 let stage='local prerequisites',opts,urls,sessionTLS,fileCreated=false;const receipt={result:'HOLD',failed_stage:null,neon_write_attempted:false,commit_attempted:false};
 try{
  a.equal(process.platform,'darwin');a.equal(Number(process.versions.node.split('.')[0]),22);a.equal(process.env.GITHUB_ACTIONS,undefined);a.equal(process.argv.length,3);a.equal(process.stdin.isTTY,true);a.equal(process.stdout.isTTY,true);
  verifyCheckout(process.argv[2]);
  // No repeat after an attempted provisioning, even if the outcome is unknown.
  const dir=path.join(os.homedir(),'.deal-tracker-neon-runtime'),file=path.join(dir,'v073-fictional-runtime.json');
  try{const st=fs.lstatSync(dir);a.ok(st.isDirectory()&&!st.isSymbolicLink());a.equal(st.uid,process.getuid());a.equal(st.mode&0o777,0o700)}catch(e){if(e.code!=='ENOENT')throw e}
  try{fs.lstatSync(file);throw Error('existing attempt')}catch(e){if(e.code!=='ENOENT')throw e}
  stage='operator confirmation';const rl=require('node:readline/promises').createInterface({input:process.stdin,output:process.stdout});
  let answer;try{answer=await rl.question('Confirm: existing TESTING project, disconnected from Vercel, Auth/Data API off, verified backup retained, no production data, no other SQL editor connection. Only three roles and two fictional rows. Type '+phrase+' and press Return: ')}finally{rl.close()}
  a.equal(answer,phrase);
  stage='private connection input';opts=await clipboard();
  const {Client,Pool}=require('pg');
  async function connectOwner(){
   const c=new Client({...opts,query_timeout:45000,statement_timeout:15000,application_name:'tracker-v073-controlled-provision'});c.on('error',()=>{});
   try{await c.connect();sessionTLS=P.checkClientTLS(c,A.TARGET.host);const identity=(await c.query(P.identitySQL)).rows[0];P.checkIdentity(identity);a.equal(identity.rolbypassrls,true);a.equal(identity.neon_superuser,true);await c.query('SET default_transaction_read_only=on; SET search_path=pg_catalog,public');return c}catch(e){await c.end().catch(()=>{});throw e}
  }
  stage='guarded provisioning';const result=await Core.provision({
   expectedFingerprint:Plan.EXPECTED,connectOwner,
   stageCredentials:async credentials=>{
    privateDirectory(dir);const fd=fs.openSync(file,'wx',0o600);fileCreated=true;
    try{fs.writeFileSync(fd,JSON.stringify({scope:'fictional-testing-only',target:{project:A.TARGET.project,branch:A.TARGET.branch,database:A.TARGET.database},candidate:process.argv[2],...credentials},null,2)+'\n');fs.fsyncSync(fd)}finally{fs.closeSync(fd)}
    urls={gate:credentials[Plan.NAMES.gate],auth:credentials[Plan.NAMES.auth],runtime:credentials[Plan.NAMES.runtime]};
   },
   verifyLogins:async()=>{a.ok(urls);const {pools,close}=createPools(urls,Pool,ROLE_LIMITS);try{return await probe(pools,{state:'dark',connectionLimits:ROLE_LIMITS,connectionBudget:MIN_BUDGET})}finally{await close()}}
  });
  Object.assign(receipt,result,{client_tls:sessionTLS||null,credentials_file_created:fileCreated,release_activation_attempted:false});
  if(receipt.result==='RUNTIME_PROVISION_PASS'){receipt.credential_file=file;receipt.fixture_records=1;receipt.access_rows=1;receipt.connection_limits=ROLE_LIMITS;receipt.pre_provisioning_schema_fingerprint=Plan.EXPECTED}
 }catch(e){receipt.failed_stage=stage;receipt.diagnostic_code=typeof e?.code==='string'&&/^[A-Z0-9_]{1,32}$/.test(e.code)?e.code:'check_failed'}finally{
  receipt.credentials_file_created=fileCreated;if(opts)opts.password='';if(urls)for(const k of Object.keys(urls))urls[k]='';console.log(JSON.stringify(receipt,null,2));process.exitCode=receipt.result==='RUNTIME_PROVISION_PASS'?0:1;
 }
}
if(require.main===module)main().catch(()=>{console.log('{"result":"HOLD","failed_stage":"unexpected local error"}');process.exitCode=1});
