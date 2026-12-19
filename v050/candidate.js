// Candidate composition only, no deployed endpoint or live credentials.
const {candidate}=require('../v049/vercel-adapter');
// Require the new durable-drain schema: an unmigrated database fails closed.
async function guarded50(pool,work){const db=await pool.connect();let held=false;try{
 held=(await db.query('SELECT pg_try_advisory_lock_shared(490049) AS ok')).rows[0].ok;
 if(!held)return {status:503,data:{error:'Unavailable'}};
 const state=(await db.query('SELECT enabled,draining FROM tracker_release_gate WHERE id=1')).rows[0];
 if(!state?.enabled||state.draining!==false)return {status:503,data:{error:'Unavailable'}};
 return await work();
 }finally{try{if(held)await db.query('SELECT pg_advisory_unlock_shared(490049)');db.release()}catch(e){db.release(e)}}}
const unavailable=()=>Response.json({error:'Unavailable'},{status:503,headers:{'Cache-Control':'no-store'}});
function readinessCandidate({gatePool,authPool,runtimePool,maxActive=4,bodyTimeoutMs=5000,browser,...opts}){
 if(typeof browser!=='function'||'route' in opts||'pool' in opts||'guard' in opts||new Set([gatePool,authPool,runtimePool]).size!==3||!Number.isSafeInteger(maxActive)||maxActive<1||maxActive>32||!Number.isSafeInteger(bodyTimeoutMs)||bodyTimeoutMs<10||bodyTimeoutMs>5000)throw Error('Configuration');
 for(const [pool,min] of [[gatePool,maxActive+1],[authPool,maxActive*2+1],[runtimePool,maxActive+1]]){
  const o=pool?.options;if(!o||!Number.isSafeInteger(o.max)||o.max<min||!Number.isSafeInteger(o.connectionTimeoutMillis)||o.connectionTimeoutMillis<1||o.connectionTimeoutMillis>5000)throw Error('Configuration');
 }
 const dispatch=candidate({...opts,browser,pool:gatePool,bodyTimeoutMs,guard:guarded50});let active=0;
 return async req=>{if(active>=maxActive)return unavailable();active++;try{return await dispatch(req)}finally{active--}};
}
module.exports={readinessCandidate};
