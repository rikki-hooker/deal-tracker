'use strict';
// Proposed isolated enrollment-only policy. Never mount for the existing preview scope.
// Shared release lock and global two-slot limit are identical to business admission.
const {KEY,NAMESPACE,SLOTS}=require('../v072/admission');
const SCOPE='single-fictional-hosted-passkey-enrollment-only';
const GET=new Set(['/embedded','/launch','/launch.js','/pilot.css','/embed.js']);
const POST=new Set(['/logout','/passkey/enroll/start','/passkey/enroll/register','/passkey/enroll/possession']);
const denied=()=>({status:503,data:{error:'Unavailable'}});
function permits(req){
 const u=new URL(req.url);
 if(req.method==='GET'){
  if(!GET.has(u.pathname))return false;
  if(u.pathname==='/embedded'){
   return [...u.searchParams.keys()].sort().join(',')==='context,signature'&&!!u.searchParams.get('context')&&!!u.searchParams.get('signature');
  }
  return !u.search;
 }
 return req.method==='POST'&&POST.has(u.pathname)&&!u.search;
}
async function guardedClosedEnrollment(pool,work){
 let c,releaseHeld=false,slot=null,discard=false;
 try{
  c=await pool.connect();
  releaseHeld=(await c.query('SELECT pg_try_advisory_lock_shared($1) AS ok',[KEY])).rows[0]?.ok===true;
  if(!releaseHeld)return denied();
  const g=(await c.query('SELECT enabled,draining FROM tracker_release_gate WHERE id=1')).rows[0];
  // No business-open, inconsistent, missing, or unexpected state is accepted.
  if(g?.enabled!==false||g.draining!==true)return denied();
  for(let i=1;i<=SLOTS;i++)if((await c.query('SELECT pg_try_advisory_lock($1,$2) AS ok',[NAMESPACE,i])).rows[0]?.ok===true){slot=i;break}
  if(slot===null)return denied();
  return await work();
 }catch{discard=true;return denied()}
 finally{
  if(c){
   if(slot!==null)try{if((await c.query('SELECT pg_advisory_unlock($1,$2) AS ok',[NAMESPACE,slot])).rows[0]?.ok!==true)discard=true}catch{discard=true}
   if(releaseHeld)try{if((await c.query('SELECT pg_advisory_unlock_shared($1) AS ok',[KEY])).rows[0]?.ok!==true)discard=true}catch{discard=true}
   c.release(discard);
  }
 }
}
module.exports={SCOPE,permits,guardedClosedEnrollment};
