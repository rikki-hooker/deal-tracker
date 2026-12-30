'use strict';
// Read-only Basic API-key transport. No live call during import or review.
const deny=()=>{throw Error('Denied')};
const positive=n=>Number.isSafeInteger(n)&&n>0;
async function boundedJson(response,limit=1024*1024){
 if(!response?.ok||!response.body?.getReader)deny();
 const declared=response.headers.get('content-length');if(declared!==null&&(!/^\d+$/.test(declared)||Number(declared)>limit))deny();
 const r=response.body.getReader(),chunks=[];let n=0;
 try{for(;;){const {done,value}=await r.read();if(done)break;n+=value.byteLength;if(n>limit){await r.cancel();deny()}chunks.push(Buffer.from(value))}}finally{r.releaseLock()}
 return JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(Buffer.concat(chunks)));
}
function scope({pilot,key,system,systemKey,send}){
 if(!pilot||!['accountId','userId','personId','dealId'].every(k=>positive(pilot[k]))||![key,system,systemKey].every(s=>typeof s==='string'&&s.length>0&&s.length<=4096&&!/[\r\n\0]/.test(s))||typeof send!=='function')deny();
 const exact=c=>!!c&&['accountId','userId','personId'].every(k=>c[k]===pilot[k]);
 const permitted=new Set(['/v1/identity','/v1/people/'+pilot.personId,'/v1/deals?personId='+pilot.personId]);
 async function get(p){if(!permitted.has(p))deny();return boundedJson(await send('https://api.followupboss.com'+p,{method:'GET',redirect:'error',headers:{Authorization:'Basic '+Buffer.from(key+':').toString('base64'),'X-System':system,'X-System-Key':systemKey,Accept:'application/json'},signal:AbortSignal.timeout(8000)}))}
 async function member(c){if(!exact(c))return false;try{
  const i=await get('/v1/identity');if(i.account?.id!==pilot.accountId||i.user?.id!==pilot.userId)return false;
  const p=await get('/v1/people/'+pilot.personId);if(p.id!==pilot.personId)return false;
  const b=await get('/v1/deals?personId='+pilot.personId);
  return Array.isArray(b.deals)&&b.deals.length<=100&&!b._metadata?.next&&b.deals.filter(d=>d?.id===pilot.dealId).length===1;
 }catch{return false}}
 return {member,async ids(c){if(!await member(c))deny();return [pilot.dealId]},async permit(c,id){if(id!==pilot.dealId||!await member(c))deny()}};
}
module.exports={scope,boundedJson};
