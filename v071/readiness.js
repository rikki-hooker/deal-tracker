'use strict';
const {readiness}=require('./initialization');
async function main(){
 if(process.stdin.isTTY||process.argv.length!==2)throw Error('private stdin required');
 let raw='';try{
 for await(const chunk of process.stdin){raw+=chunk;if(raw.length>4096)throw Error('invalid input')}
 const r=await readiness(raw);console.log(JSON.stringify(r,null,2));process.exitCode=r.result==='READ_ONLY_READY'?0:1;
 }finally{raw=''}
}
if(require.main===module)main().catch(()=>{console.log(JSON.stringify({result:'HOLD',failed_stage:'private input or local prerequisite',permanent_initialization_authorized:false}));process.exitCode=1});
