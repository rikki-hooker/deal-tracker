'use strict';
// No URL in arguments or output. Discard stale clipboard before prompting.
const {execFileSync,spawnSync}=require('node:child_process'),{join}=require('node:path');
function stop(reason='Mac, Node 22, clipboard or dependency prerequisite'){console.log(JSON.stringify({result:'HOLD',failed_stage:reason,permanent_initialization_authorized:false,transaction_attempted:false}));process.exitCode=1}
const clear=()=>execFileSync('/usr/bin/pbcopy',[],{input:'',timeout:5000,stdio:['pipe','ignore','ignore']});
const copy=()=>execFileSync('/usr/bin/pbpaste',[],{encoding:'utf8',maxBuffer:4096,timeout:5000,stdio:['ignore','pipe','ignore']});
async function main(){
 if(process.platform!=='darwin'||Number(process.versions.node.split('.')[0])!==22||process.argv.length!==2)return stop();
 try{require('./rehearsal').prepare();require.resolve('pg')}catch{return stop('reviewed source hash or locked dependency prerequisite')}
 let raw='';
 try{
  clear();
  console.log('Clipboard cleared. Open Neon Connect, choose Connection string, turn pooling OFF, click Copy snippet. Do not paste. Waiting up to 2 minutes for your copy.');
  const deadline=Date.now()+120000;
  while(Date.now()<deadline){raw=copy();if(raw.trim())break;await new Promise(r=>setTimeout(r,1000))}
  if(!raw.trim())return stop('clipboard empty; no new copy received within 2 minutes');
  clear();
  const r=spawnSync(process.execPath,[join(__dirname,'readiness.js')],{input:raw,env:{PATH:process.env.PATH||'/usr/bin:/bin'},stdio:['pipe','inherit','inherit'],timeout:90000});
  if(r.error||r.status===null)return stop('readiness child process could not finish');process.exitCode=r.status;
 }catch{return stop('clipboard read or clear failed')}finally{raw=''}
}
main().catch(()=>stop());
