'use strict';
// Held review only. No route mounting. Dependency injection keeps access decisions server-side.
const exact = (a,b) => !!a&&!!b&&['accountId','userId','personId'].every(k=>Number.isSafeInteger(a[k])&&a[k]>0&&a[k]===b[k]);
const deny=()=>{throw Error('Unavailable')};
const noncePattern=/^[A-Za-z0-9_-]{43}$/;
// A signed FUB context alone never suffices. Authenticated session and current membership are required.
async function readWidget({session,context,verifyContext,authenticate,permittedDeals,loadRecord,confirmRecordAccess,project,clock=Date.now}) {
 if(typeof session!=='string'||!session||typeof context!=='object'||!context)deny();
 const signed=await verifyContext(context);
 if(!signed||'example' in signed||'debugState' in signed||signed.context!=='person')deny();
 const claims={accountId:signed.account?.id,userId:signed.user?.id,personId:signed.person?.id};
 const auth=await authenticate(session);
 const validSession=(c,now)=>exact(claims,c)&&c.kind==='passkey'&&Number.isSafeInteger(c.generation)&&c.generation>0&&typeof c.policyDigest==='string'&&/^[a-f0-9]{64}$/.test(c.policyDigest)&&Number.isSafeInteger(c.issuedAt)&&Number.isSafeInteger(c.expiresAt)&&c.issuedAt<=now&&c.expiresAt>now&&c.expiresAt-c.issuedAt<=900000;
 if(!validSession(auth,clock()))deny();
 const ids=await permittedDeals(auth);
 if(!Array.isArray(ids)||ids.length>100||new Set(ids).size!==ids.length||!ids.every(x=>Number.isSafeInteger(x)&&x>0))deny();
 const records=[];
 for(const id of ids) {
  const record=await loadRecord(auth,id,session);
  if(!record||record.id!==id||record.personId!==claims.personId||record.accountId!==claims.accountId)deny();
  const summary=await project(record);
  if(!summary||summary.id!==id)deny();
  records.push(sanitize(summary));
 }
 // Recheck the same scope and permission after asynchronous reads before returning any data.
 const renewed=await authenticate(session);
 if(!validSession(renewed,clock())||!['generation','policyDigest','issuedAt','expiresAt'].every(k=>renewed[k]===auth[k]))deny();
 const again=await permittedDeals(renewed);
 if(!Array.isArray(again)||again.length!==ids.length||!ids.every(x=>again.includes(x)))deny();
 if(typeof confirmRecordAccess!=='function')deny();for(const id of ids)if(await confirmRecordAccess(renewed,id,session)!==true)deny();
 const now=clock();if(!validSession(renewed,now))deny();
 return {expiresAt:Math.min(now+60000,renewed.expiresAt),records};
}
// Explicit projection: never send raw values, customer names, contact IDs, tokens or internal metadata.
function sanitize(s) {
 const str=(x,max)=>typeof x==='string'&&x.length>0&&x.length<=max;
 if(!Number.isSafeInteger(s.id)||s.id<=0||!str(s.property,200)||!['Active','Pending','Closed'].includes(s.status)||!['Buyer','Seller'].includes(s.side)||
 (s.price!==null&&(!Number.isFinite(s.price)||s.price<0))||
 (s.closing!==null&&!/^\d{4}-\d{2}-\d{2}$/.test(s.closing))||
 (s.progress!==null&&(!Number.isInteger(s.progress)||s.progress<0||s.progress>100))||
 !Array.isArray(s.deadlines)||s.deadlines.length>20||!Array.isArray(s.sections)||s.sections.length>20)deny();
 const deadlines=s.deadlines.map(x=>{if(!str(x.label,100)||!/^\d{4}-\d{2}-\d{2}$/.test(x.date)||!['overdue','today','upcoming','later'].includes(x.state))deny();return {label:x.label,date:x.date,state:x.state}});
 const sections=s.sections.map(x=>{if(!str(x.label,100)||!Number.isInteger(x.done)||!Number.isInteger(x.total)||x.done<0||x.total<x.done||x.total>64)deny();return {label:x.label,done:x.done,total:x.total}});
 return {id:s.id,property:s.property,status:s.status,side:s.side,price:s.price,closing:s.closing,progress:s.progress,deadlines,sections};
}
function acceptMessage(event,{origin,popup,nonce,now=Date.now()}) {
 // Window reference and cryptographic nonce are both required; no bearer token is exchanged.
 if(!popup||event.origin!==origin||event.source!==popup||!noncePattern.test(nonce))return null;
 const p=event.data;if(!p||p.type!=='tracker-widget-summary-v1'||p.nonce!==nonce||!Number.isSafeInteger(p.expiresAt)||p.expiresAt<=now||p.expiresAt>now+60000||!Array.isArray(p.records)||p.records.length>100)return null;
 try{return {expiresAt:p.expiresAt,records:p.records.map(sanitize)}}catch{return null}
}
module.exports={readWidget,acceptMessage,exact,sanitize};
