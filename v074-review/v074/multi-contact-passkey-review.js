'use strict';
// Held assertion service only. No route, credential provisioning, database adapter,
// live FUB call or deployment authorization. The injected repository must implement
// atomic counter/challenge/proof/session transitions on a separately reviewed target.
const {randomBytes,createHash}=require('node:crypto');
const hash=s=>createHash('sha256').update(s).digest('hex');
const random=()=>randomBytes(32).toString('base64url');
const deny=()=>{throw Error('Unavailable')},check=b=>{if(!b)deny()};
const canon=(s,max=4096)=>typeof s==='string'&&s.length>0&&s.length<=max&&/^[A-Za-z0-9_-]+$/.test(s)&&Buffer.from(s,'base64url').toString('base64url')===s;
const token=s=>canon(s,43)&&s.length===43;
const counter=x=>Number.isSafeInteger(x)&&x>=0&&x<=4294967295;
const proofCounter=(a,b)=>counter(a)&&counter(b)&&((a===0&&b===0)||b>a);
const same=(a,b)=>a&&b&&['accountId','userId','personId','dealId','generation','policyDigest'].every(k=>a[k]===b[k]);
const bound=c=>['accountId','userId','personId','dealId','generation','policyExpiresAt'].every(k=>Number.isSafeInteger(c?.[k])&&c[k]>0)&&/^[a-f0-9]{64}$/.test(c?.policyDigest)&&c.readOnly===true;
function launchDigest(c){
 check(c&&Object.keys(c).sort().join(',')==='context,signature'&&typeof c.context==='string'&&c.context.length>0&&c.context.length<=12000&&typeof c.signature==='string'&&c.signature.length>0&&c.signature.length<=512);
 return hash(JSON.stringify([c.context,c.signature]));
}
function selected(c){
 check(c&&canon(c.id,128)&&Buffer.isBuffer(c.key)&&c.key.length>=24&&c.key.length<=1536&&token(c.handle)&&counter(c.counter)&&typeof c.backup==='boolean');
 return c;
}
function challengeOf(response,origin){
 check(response?.type==='public-key'&&canon(response.id,128)&&response.rawId===response.id&&canon(response.response?.clientDataJSON)&&canon(response.response?.authenticatorData)&&canon(response.response?.signature));
 const c=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(Buffer.from(response.response.clientDataJSON,'base64url')));
 check(c.type==='webauthn.get'&&token(c.challenge)&&c.origin===origin&&(c.crossOrigin===undefined||c.crossOrigin===false)&&!('topOrigin' in c));
 return c.challenge;
}
function createAssertionReview({origin,authorization,repo,lib,clock=Date.now}){
 const u=new URL(origin);check(u.origin===origin&&u.protocol==='https:'&&u.hostname.includes('.')&&!u.port);
 check(typeof authorization?.authorizeLaunch==='function'&&typeof authorization?.authenticate==='function'&&typeof clock==='function');
 for(const k of ['begin','get','consume','issue','revoke'])check(typeof repo?.[k]==='function');
 for(const k of ['generateAuthenticationOptions','verifyAuthenticationResponse'])check(typeof lib?.[k]==='function');
 const rpID=u.hostname;
 return Object.freeze({
  async begin(launch){
   const contextDigest=launchDigest(launch),claims=await authorization.authorizeLaunch(launch);check(bound(claims));
   const binding=random(),nonce=random(),now=clock();check(Number.isSafeInteger(now));
   const c=selected(await repo.begin({bindingDigest:hash(binding),nonceDigest:hash(nonce),contextDigest,claims,expiresAt:Math.min(now+60000,claims.policyExpiresAt)}));
   const options=await lib.generateAuthenticationOptions({rpID,challenge:Buffer.from(nonce,'base64url'),allowCredentials:[{id:c.id}],userVerification:'required',timeout:60000});
   check(options.challenge===nonce&&options.rpId===rpID&&options.userVerification==='required');
   return {binding,options};
  },
  async complete(binding,launch,response){
   check(token(binding));const contextDigest=launchDigest(launch),nonce=challengeOf(response,origin),bindingDigest=hash(binding),nonceDigest=hash(nonce);
   const claims=await authorization.authorizeLaunch(launch);check(bound(claims));
   const h=await repo.get({bindingDigest,nonceDigest});check(h&&same(h.claims,claims)&&h.contextDigest===contextDigest&&Number.isSafeInteger(h.expiresAt)&&h.expiresAt>clock());
   const c=selected(h.credential);check(response.id===c.id&&(response.response.userHandle===undefined||response.response.userHandle===null||response.response.userHandle===c.handle));
   const verification=await lib.verifyAuthenticationResponse({response,expectedChallenge:nonce,expectedOrigin:origin,expectedRPID:rpID,requireUserVerification:true,credential:{id:c.id,publicKey:c.key,counter:c.counter}});
   const i=verification.authenticationInfo;
   check(verification.verified===true&&i?.userVerified===true&&i.credentialID===c.id&&i.origin===origin&&i.rpID===rpID&&['singleDevice','multiDevice'].includes(i.credentialDeviceType)&&typeof i.credentialBackedUp==='boolean'&&(!i.credentialBackedUp||i.credentialDeviceType==='multiDevice')&&(i.credentialDeviceType==='multiDevice')===c.backup&&proofCounter(c.counter,i.newCounter));
   const current=await authorization.authorizeLaunch(launch);check(bound(current)&&same(current,claims)&&current.policyExpiresAt===claims.policyExpiresAt&&h.expiresAt>clock());
   const proof=random(),session=random(),sessionDigest=hash(session),now=clock();
   check(await repo.consume({bindingDigest,nonceDigest,contextDigest,claims,credentialId:c.id,previousCounter:c.counter,nextCounter:i.newCounter,backup:c.backup,proofDigest:hash(proof),expiresAt:Math.min(now+50000,h.expiresAt)})===true);
   // Issue only after atomic proof consumption, and revoke on any ambiguous issuance.
   try{
    check(await repo.issue({proofDigest:hash(proof),contextDigest,sessionDigest,claims,expiresAt:Math.min(now+900000,claims.policyExpiresAt)})===true);
    const verified=await authorization.authenticate(session);check(same(verified,claims)&&verified.kind==='passkey'&&verified.expiresAt>clock());
    return session;
   }catch(e){try{await repo.revoke(sessionDigest)}catch{}throw e}
  }
 });
}
module.exports={createAssertionReview,hash};
