'use strict';
// Mac-only launcher. Copy the secret only after this command starts; no raw URL in shell history or output.
const {execFileSync,spawnSync}=require('node:child_process');
const {join}=require('node:path');
const {prepare}=require('./rehearsal');
function stop(reason){console.log(JSON.stringify({result:'HOLD',failed_stage:reason,transaction_attempted:false,permanent_initialization_authorized:false},null,2));process.exitCode=1}
async function main(){
 if(process.platform!=='darwin')return stop('Mac launcher requires macOS');
 if(process.argv.length!==2||Number(process.versions.node.split('.')[0])!==22)return stop('Node 22 required');
 try{prepare();require.resolve('pg')}catch{return stop('migration hashes or locked dependency failed')}
 console.log('Copy the NEW direct Neon connection string now (pooling OFF). Do not paste it. Running in 30 seconds.');
 await new Promise(resolve=>setTimeout(resolve,30000));
 let raw;try{raw=execFileSync('/usr/bin/pbpaste',[],{encoding:'utf8',maxBuffer:4096,timeout:5000,stdio:['ignore','pipe','ignore']})}catch{return stop('unable to read Mac clipboard')}
 try{
  const r=spawnSync(process.execPath,[join(__dirname,'rehearsal.js')],{input:raw,env:{PATH:process.env.PATH||'/usr/bin:/bin'},stdio:['pipe','inherit','inherit']});
  if(r.error||r.status===null){console.log(JSON.stringify({result:'HOLD',failed_stage:'rehearsal process failed; verify inventory before retry',transaction_attempted:null,independent_cleanup_verified:false,permanent_initialization_authorized:false},null,2));process.exitCode=1;return}
  process.exitCode=r.status;
 }finally{raw=''}
}
if(require.main===module)main().catch(()=>stop('unexpected launcher error'));
