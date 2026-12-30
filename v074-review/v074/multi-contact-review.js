'use strict';
// Isolated fictional rehearsal only. Not an enrollment, database migration,
// provider client, release manifest or session issuer. Each stored session must
// eventually come from a verified, user-bound passkey challenge tied to ONE
// original signed contact. No cross-contact token reuse is permitted.
const {createHash}=require('node:crypto');
const positive=x=>Number.isSafeInteger(x)&&x>0;
const exact=(x,keys)=>x&&typeof x==='object'&&!Array.isArray(x)&&Object.keys(x).sort().join(',')===[...keys].sort().join(',');
const deny=()=>{throw Error('Unavailable')};
const check=b=>{if(!b)deny()};
const digest=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
const same=(a,b)=>a&&b&&['accountId','userId','personId'].every(k=>positive(a[k])&&a[k]===b[k]);
const token=x=>typeof x==='string'&&/^[A-Za-z0-9_-]{43}$/.test(x);
function createPolicy(input){
 check(exact(input,['targetClass','accountId','userId','issuedAt','expiresAt','grants']));
 check(input.targetClass==='isolated-fictional-rehearsal'&&positive(input.accountId)&&positive(input.userId));
 check(Number.isSafeInteger(input.issuedAt)&&Number.isSafeInteger(input.expiresAt)&&input.expiresAt>input.issuedAt&&input.expiresAt-input.issuedAt<=86400000);
 check(Array.isArray(input.grants)&&input.grants.length>0&&input.grants.length<=10);
 const people=new Set(),deals=new Set();
 const grants=input.grants.map(g=>{
  check(exact(g,['personId','dealId','generation','canEdit'])&&positive(g.personId)&&positive(g.dealId)&&positive(g.generation)&&g.canEdit===false);
  check(!people.has(g.personId)&&!deals.has(g.dealId));people.add(g.personId);deals.add(g.dealId);
  return Object.freeze({personId:g.personId,dealId:g.dealId,generation:g.generation,canEdit:false});
 }).sort((a,b)=>a.personId-b.personId);
 const policy={targetClass:input.targetClass,accountId:input.accountId,userId:input.userId,issuedAt:input.issuedAt,expiresAt:input.expiresAt,grants:Object.freeze(grants)};
 return Object.freeze({...policy,digest:digest(policy)});
}
function createMultiContactReview({input,verifyContext,lookupSession,loadGrant,readMembership,clock=Date.now}){
 const policy=createPolicy(input);
 for(const f of [verifyContext,lookupSession,loadGrant,readMembership,clock])check(typeof f==='function');
 const validTime=()=>{const n=clock();check(Number.isSafeInteger(n)&&n>=policy.issuedAt&&n<policy.expiresAt);return n};
 function listed(c){
  validTime();check(c&&c.accountId===policy.accountId&&c.userId===policy.userId&&positive(c.personId));
  const g=policy.grants.find(x=>x.personId===c.personId);check(g);return g;
 }
 function sessionClaims(s){
  const now=validTime(),g=listed(s);
  check(s.kind==='passkey'&&s.policyDigest===policy.digest&&s.generation===g.generation&&s.dealId===g.dealId);
  check(Number.isSafeInteger(s.issuedAt)&&Number.isSafeInteger(s.expiresAt)&&s.issuedAt>=policy.issuedAt&&s.issuedAt<=now&&s.expiresAt>now&&s.expiresAt-s.issuedAt<=900000&&s.expiresAt<=policy.expiresAt);
  return g;
 }
 async function current(c,g){
  // Both independent server-side ACL and provider membership must be current.
  const acl=await loadGrant({accountId:c.accountId,userId:c.userId,personId:c.personId,dealId:g.dealId});
  check(exact(acl,['accountId','userId','personId','dealId','generation','enabled','canEdit'])&&same(c,acl)&&acl.dealId===g.dealId&&acl.generation===g.generation&&acl.enabled===true&&acl.canEdit===false);
  const p=await readMembership({accountId:c.accountId,userId:c.userId,personId:c.personId,dealId:g.dealId});
  check(exact(p,['accountId','userId','personId','relationshipDealIds','complete'])&&same(c,p)&&p.complete===true);
  check(Array.isArray(p.relationshipDealIds)&&p.relationshipDealIds.length<=100&&p.relationshipDealIds.every(positive)&&new Set(p.relationshipDealIds).size===p.relationshipDealIds.length&&p.relationshipDealIds.includes(g.dealId));
  validTime();
 }
 async function authorizeLaunch(context){
  validTime();
  const x=await verifyContext(context);
  check(x&&x.context==='person'&&!('example'in x)&&!('debugState'in x));
  const c={accountId:x.account?.id,userId:x.user?.id,personId:x.person?.id};
  const g=listed(c);await current(c,g);
  // A challenge issuer must bind its proof to these claims and the original
  // signed context digest. This alone is NOT a session or proof of possession.
  return Object.freeze({...c,dealId:g.dealId,generation:g.generation,policyDigest:policy.digest,policyExpiresAt:policy.expiresAt,readOnly:true});
 }
 async function authenticate(t){
  try{
   check(token(t));
   const s=await lookupSession(t),g=sessionClaims(s);
   await current(s,g);
   const again=await lookupSession(t);sessionClaims(again);
   check(same(s,again)&&again.issuedAt===s.issuedAt&&again.expiresAt===s.expiresAt);
   return Object.freeze({accountId:s.accountId,userId:s.userId,personId:s.personId,dealId:g.dealId,generation:g.generation,policyDigest:policy.digest,kind:'passkey',issuedAt:s.issuedAt,expiresAt:s.expiresAt});
  }catch{return null}
 }
 async function permittedDeals(c){
  const g=sessionClaims(c);await current(c,g);sessionClaims(c);return [g.dealId];
 }
 return Object.freeze({authorizeLaunch,authenticate,permittedDeals,policyDigest:policy.digest,writeAuthorization:false});
}
module.exports={createPolicy,createMultiContactReview};
