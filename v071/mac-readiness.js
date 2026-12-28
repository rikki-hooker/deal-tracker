'use strict';
// No URL on command line or output. Copy only after the prompt; do not paste.
const {execFileSync,spawnSync}=require('node:child_process'),{join}=require('node:path');
function stop(){console.log(JSON.stringify({result:'HOLD',failed_stage:'Mac, Node 22, clipboard or dependency prerequisite',permanent_initialization_authorized:false}));process.exitCode=1}
async function main(){
 if(process.platform!=='darwin'||Number(process.versions.node.split('.')[0])!==22||process.argv.length!==2)return stop();
 try{require('./rehearsal').prepare();require.resolve('pg')}catch{return stop()}
 console.log('Copy the NEW direct Neon connection string now (pooling OFF). Do not paste. Running in 30 seconds.');
 await new Promise(r=>setTimeout(r,30000));
 let raw='';
 try{
  raw=execFileSync('/usr/bin/pbpaste',[],{encoding:'utf8',maxBuffer:4096,timeout:5000,stdio:['ignore','pipe','ignore']});
  execFileSync('/usr/bin/pbcopy',[],{input:'',timeout:5000,stdio:['pipe','ignore','ignore']});
  const r=spawnSync(process.execPath,[join(__dirname,'readiness.js')],{input:raw,env:{PATH:process.env.PATH||'/usr/bin:/bin'},stdio:['pipe','inherit','inherit'],timeout:90000});
  if(r.error||r.status===null)return stop();process.exitCode=r.status;
 }catch{return stop()}finally{raw=''}
}
main().catch(stop);
