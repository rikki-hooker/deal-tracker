'use strict';
// Retain the existing shared release lock, and bound admitted requests globally
// across instances via a separate two-integer PostgreSQL advisory lock namespace.
// Attempts do not wait for slots; connection-count/instance budget remains a
// provider approval requirement. No release-enable or DDL in this module.
const KEY=490049,NAMESPACE=490072,SLOTS=2;
const denied=()=>({status:503,data:{error:'Unavailable'}});
async function guardedCloud(pool,work){
 const c=await pool.connect();let releaseHeld=false,slot=null,discard=false;
 try{
  releaseHeld=(await c.query('SELECT pg_try_advisory_lock_shared($1) AS ok',[KEY])).rows[0]?.ok===true;
  if(!releaseHeld)return denied();
  const g=(await c.query('SELECT enabled,draining FROM tracker_release_gate WHERE id=1')).rows[0];
  if(g?.enabled!==true||g.draining!==false)return denied();
  for(let i=1;i<=SLOTS;i++)if((await c.query('SELECT pg_try_advisory_lock($1,$2) AS ok',[NAMESPACE,i])).rows[0]?.ok===true){slot=i;break}
  if(slot===null)return denied();
  return await work();
 }catch{discard=true;return denied()}
 finally{
  if(slot!==null)try{if((await c.query('SELECT pg_advisory_unlock($1,$2) AS ok',[NAMESPACE,slot])).rows[0]?.ok!==true)discard=true}catch{discard=true}
  if(releaseHeld)try{if((await c.query('SELECT pg_advisory_unlock_shared($1) AS ok',[KEY])).rows[0]?.ok!==true)discard=true}catch{discard=true}
  c.release(discard);
 }
}
module.exports={guardedCloud,KEY,NAMESPACE,SLOTS};
