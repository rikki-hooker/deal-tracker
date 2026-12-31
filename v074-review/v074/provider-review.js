'use strict';
// Isolated review only. Reuse the pinned provider HMAC verifier and bounded
// JSON reader. No network is available unless the caller injects a transport.
const {verify}=require('../../lib/pilot');
const {boundedJson}=require('../../v073-passkey/scope');
const {createPolicy}=require('./multi-contact-review');
const positive=n=>Number.isSafeInteger(n)&&n>0;
const deny=()=>{throw Error('Unavailable')};
const check=b=>{if(!b)deny()};
function createProviderReview({input,key,system,systemKey,secret,send,clock=Date.now}){
 const policy=createPolicy(input);
 check([key,system,systemKey,secret].every(s=>typeof s==='string'&&s.length>0&&s.length<=4096&&!/[\r\n\0]/.test(s))&&typeof send==='function');
 const current=()=>{const n=clock();check(Number.isSafeInteger(n)&&n>=policy.issuedAt&&n<policy.expiresAt)};
 function listed(c){
  current();check(c&&c.accountId===policy.accountId&&c.userId===policy.userId&&positive(c.personId)&&positive(c.dealId));
  check(policy.grants.some(g=>g.personId===c.personId&&g.dealId===c.dealId));
 }
 function verifyContext(x){
  try{
   current();check(x&&Object.keys(x).sort().join(',')==='context,signature');
   const c=verify(x.context,x.signature,secret);check(c&&c.context==='person'&&!('example'in c)&&!('debugState'in c)&&c.account?.id===policy.accountId&&c.user?.id===policy.userId&&policy.grants.some(g=>g.personId===c.person?.id));
   return c;
  }catch{return null}
 }
 async function readMembership(c){
  try{
   listed(c);
   const paths=['/v1/identity','/v1/people/'+c.personId,'/v1/deals?personId='+c.personId+'&limit=100&includeArchived=1'];
   const signal=AbortSignal.timeout(8000);
   async function get(p){check(paths.includes(p)&&!signal.aborted);const r=await send('https://api.followupboss.com'+p,{method:'GET',redirect:'error',headers:{Authorization:'Basic '+Buffer.from(key+':').toString('base64'),'X-System':system,'X-System-Key':systemKey,Accept:'application/json'},signal});check(!signal.aborted&&r?.redirected!==true);const b=await boundedJson(r);check(!signal.aborted);return b}
   const i=await get(paths[0]);check(i.account?.id===c.accountId&&i.user?.id===c.userId);
   const p=await get(paths[1]);check(p.id===c.personId);
   const b=await get(paths[2]),m=b?._metadata;
   // Do not follow arbitrary next URLs or infer that an incomplete page is complete.
   // Require provider-declared complete collection; unsupported response shapes hold.
   check(Array.isArray(b?.deals)&&b.deals.length<=100&&m&&m.collection==='deals'&&m.offset===0&&Number.isSafeInteger(m.total)&&m.total===b.deals.length&&
    (m.next===undefined||m.next===null||m.next==='')&&(m.nextLink===undefined||m.nextLink===null||m.nextLink===''));
   const ids=b.deals.map(d=>{check(positive(d?.id)&&d.status!=='Deleted');return d.id});
   check(new Set(ids).size===ids.length&&ids.includes(c.dealId));current();
   return {accountId:c.accountId,userId:c.userId,personId:c.personId,relationshipDealIds:ids,complete:true};
  }catch{return null}
 }
 return Object.freeze({verifyContext,readMembership});
}
module.exports={createProviderReview};
