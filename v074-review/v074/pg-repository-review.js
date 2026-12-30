'use strict';
// Synthetic adapter only: maps exact SQL functions from the isolated review074 lab.
// No connection creation, credentials, deployment or production target support.
const {hash}=require('./multi-contact-passkey-review');
const dig=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const positive=n=>Number.isSafeInteger(n)&&n>0;
const check=b=>{if(!b)throw Error('Unavailable')};
const tuple=c=>{check(c&&['accountId','userId','personId','dealId','generation'].every(k=>positive(c[k]))&&dig(c.policyDigest));return [c.accountId,c.userId,c.personId,c.dealId,c.generation,c.policyDigest]};
const date=n=>{check(Number.isSafeInteger(n));return new Date(n)};
const credential=r=>({id:r.id,key:r.key,handle:r.handle,counter:Number(r.counter),backup:r.backup});
function createPgReviewRepository({pool,targetClass}){
 check(targetClass==='isolated-fictional-rehearsal'&&typeof pool?.query==='function');
 const q=async(sql,args)=>{const r=await pool.query(sql,args);return r.rows};
 const one=async(sql,args)=>{const r=await q(sql,args);check(r.length===1);return r[0]};
 return Object.freeze({
  async begin(x){check(dig(x.bindingDigest)&&dig(x.nonceDigest)&&dig(x.contextDigest));return credential(await one('SELECT * FROM review074.begin_assertion($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)',[x.bindingDigest,x.nonceDigest,x.contextDigest,...tuple(x.claims),date(x.expiresAt)]))},
  async get(x){check(dig(x.bindingDigest)&&dig(x.nonceDigest));const r=await q('SELECT * FROM review074.get_assertion($1,$2)',[x.bindingDigest,x.nonceDigest]);if(!r.length)return null;check(r.length===1);const v=r[0];return {claims:{accountId:Number(v.account_id),userId:Number(v.user_id),personId:Number(v.person_id),dealId:Number(v.deal_id),generation:Number(v.generation),policyDigest:v.policy_digest},contextDigest:v.context_digest,expiresAt:Number(v.expires_ms),credential:credential(v)}},
  async consume(x){check(dig(x.bindingDigest)&&dig(x.nonceDigest)&&dig(x.contextDigest)&&dig(x.proofDigest));return (await one('SELECT review074.consume_assertion($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15) AS ok',[x.bindingDigest,x.nonceDigest,x.contextDigest,...tuple(x.claims),x.credentialId,x.previousCounter,x.nextCounter,x.backup,x.proofDigest,date(x.expiresAt)])).ok===true},
  async issue(x){check(dig(x.proofDigest)&&dig(x.contextDigest)&&dig(x.sessionDigest));return (await one('SELECT review074.issue($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) AS ok',[x.proofDigest,x.contextDigest,x.sessionDigest,...tuple(x.claims),date(x.expiresAt)])).ok===true},
  async revoke(d){check(dig(d));return (await one('SELECT review074.revoke_session($1) AS ok',[d])).ok===true},
  async lookupSession(t){check(typeof t==='string'&&/^[A-Za-z0-9_-]{43}$/.test(t));return (await one('SELECT review074.lookup($1) AS value',[hash(t)])).value},
  async loadGrant(c){check(c&&['accountId','userId','personId','dealId'].every(k=>positive(c[k])));return (await one('SELECT review074.current_grant($1,$2,$3,$4) AS value',[c.accountId,c.userId,c.personId,c.dealId])).value}
 });
}
module.exports={createPgReviewRepository};
