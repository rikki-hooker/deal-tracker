'use strict';
// Separate release activation required. Never log, paste or pass a URL as an argument.
const {execFileSync,spawnSync}=require('node:child_process'),{join}=require('node:path');
const A=require('./neon-approval'),I=require('./initialization');
const stop=(stage,attempt=false)=>{console.log(JSON.stringify({result:'HOLD',failed_stage:stage,transaction_attempted:attempt?null:false,permanent_initialization_authorized:false,manual_review_required:attempt}));process.exitCode=1};
const clear=()=>execFileSync('/usr/bin/pbcopy',[],{input:'',timeout:5000,stdio:['pipe','ignore','ignore']});
const copy=()=>execFileSync('/usr/bin/pbpaste',[],{encoding:'utf8',maxBuffer:4096,timeout:5000,stdio:['ignore','pipe','ignore']});
async function main(){
 if(!I.LIVE_EXECUTION_ENABLED||!A.RELEASE)return stop('live execution disabled; separate reviewed activation required');
 if(process.platform!=='darwin'||process.env.GITHUB_ACTIONS!==undefined||Number(process.versions.node.split('.')[0])!==22||process.argv.length!==2||!process.stdin.isTTY)return stop('Mac Node 22 interactive prerequisite');
 let r,raw='',launched=false,stage='release validity';
 try{
  if(Date.now()>=A.RELEASE.expires_at)return stop('release expired; request reviewed renewal');
  r=A.validateRelease(A.RELEASE,{digest:I.digest(),hashes:A.sourceHashes(),approvalId:A.RELEASE.approval_id});
  stage='reviewed checkout';A.verifyCheckout(r);
  stage='existing attempt receipt';A.assertUnusedReceipt(r.approval_id);
  stage='locked dependency prerequisite';require.resolve('pg');
 }catch{return stop(stage)}
 try{
  clear();
  console.log('SCHEMA ONLY: no customer data or production connection. Copy the NEW direct Neon connection string with pooling OFF. Do not paste. Waiting up to 2 minutes.');
  const deadline=Date.now()+120000;
  while(Date.now()<deadline){raw=copy();if(raw.trim())break;await new Promise(r=>setTimeout(r,1000))}
  if(!raw.trim())return stop('clipboard empty; no new copy received within 2 minutes');
  clear();
  const problem=A.directInputProblem(raw);if(problem)return stop(problem);
  launched=true;
  const child=spawnSync(process.execPath,[join(__dirname,'initialization.js'),'--approval',r.approval_id],{input:raw,env:{PATH:process.env.PATH||'/usr/bin:/bin',HOME:require('node:os').homedir()},encoding:'utf8',stdio:['pipe','pipe','pipe'],timeout:300000,maxBuffer:65536});
  raw='';
  if(child.error||child.status===null)return stop('initializer response unavailable; do not retry',true);
  let result;
  try{result=JSON.parse(child.stdout)}catch{return stop('unrecognized initializer response; do not retry',true)}
  if(!result||!['HOLD','LIVE_SCHEMA_ONLY_PASS'].includes(result.result))return stop('unrecognized initializer response; do not retry',true);
  // Only reviewed result fields, never stderr or arbitrary exception messages.
  const safe={};
  for(const k of ['result','failed_stage','diagnostic_code','diagnostic_line','transaction_attempted','commit_attempted','commit_acknowledged','explicit_rollback','independent_baseline_verified','independent_schema_verified','observed_state','migrations_initialized','permanent_initialization_authorized','manual_review_required','fresh_read_only_baseline_verified','readiness_failed_stage']){
   const v=result[k];if(v===null||typeof v==='boolean'||typeof v==='number'||(typeof v==='string'&&/^[a-zA-Z0-9_; ,.-]{1,130}$/.test(v)))safe[k]=v;
  }
  console.log(JSON.stringify(safe,null,2));process.exitCode=child.status;
 }catch{return stop(launched?'initializer response unavailable; do not retry':'clipboard read or clear failed',launched)}finally{raw=''}
}
main().catch(()=>stop('launcher stopped; review before retry',true));
