// Candidate composition only, no deployed endpoint or live credentials.
const {candidate}=require('../v049/vercel-adapter');
const unavailable=()=>Response.json({error:'Unavailable'},{status:503,headers:{'Cache-Control':'no-store'}});
function readinessCandidate({gatePool,authPool,runtimePool,maxActive=4,bodyTimeoutMs=5000,browser,...opts}){
 if(typeof browser!=='function'||'route' in opts||'pool' in opts||new Set([gatePool,authPool,runtimePool]).size!==3||!Number.isSafeInteger(maxActive)||maxActive<1||maxActive>32||!Number.isSafeInteger(bodyTimeoutMs)||bodyTimeoutMs<10||bodyTimeoutMs>5000)throw Error('Configuration');
 for(const [pool,min] of [[gatePool,maxActive+1],[authPool,maxActive*2+1],[runtimePool,maxActive+1]]){
  const o=pool?.options;if(!o||!Number.isSafeInteger(o.max)||o.max<min||!Number.isSafeInteger(o.connectionTimeoutMillis)||o.connectionTimeoutMillis<1||o.connectionTimeoutMillis>5000)throw Error('Configuration');
 }
 const dispatch=candidate({...opts,browser,pool:gatePool,bodyTimeoutMs});let active=0;
 return async req=>{if(active>=maxActive)return unavailable();active++;try{return await dispatch(req)}finally{active--}};
}
module.exports={readinessCandidate};
