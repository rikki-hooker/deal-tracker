'use strict';
const {test}=require('node:test'),a=require('node:assert/strict');
const {generateKeyPairSync,randomBytes,createHash,sign}=require('node:crypto');
const lib=require('@simplewebauthn/server');
const {createAssertionReview,hash}=require('../v074/multi-contact-passkey-review');
const {createMultiContactReview}=require('../v074/multi-contact-review');
const origin='https://fixture.example', rpID='fixture.example';
const base64=x=>Buffer.from(x).toString('base64url'), sha=x=>createHash('sha256').update(x).digest();
const launch1={context:'synthetic-one',signature:'synthetic-signature'},launch2={context:'synthetic-two',signature:'synthetic-signature'};
const assertClaims=(a,b)=>['accountId','userId','personId','dealId','generation','policyDigest'].every(k=>a[k]===b[k]);
function fixture(){
 const {publicKey,privateKey}=generateKeyPairSync('ec',{namedCurve:'prime256v1'}),jwk=publicKey.export({format:'jwk'});
 // COSE ES256 public key: EC2, algorithm -7, P-256, x and y coordinates.
 const cose=Buffer.concat([Buffer.from('a5010203262001215820','hex'),Buffer.from(jwk.x,'base64url'),Buffer.from('225820','hex'),Buffer.from(jwk.y,'base64url')]);
 const credential={id:base64(randomBytes(32)),handle:base64(randomBytes(32)),key:cose,counter:0,backup:false};
 const challenges=new Map(),proofs=new Map(),sessions=new Map();let active=true,ambiguousIssue=false;
 const issuedAt=Date.now()-1000,expiresAt=issuedAt+3600000;
 const input={targetClass:'isolated-fictional-rehearsal',accountId:11,userId:22,issuedAt,expiresAt,grants:[{personId:33,dealId:44,generation:1,canEdit:false},{personId:34,dealId:45,generation:2,canEdit:false}]};
 const auth=createMultiContactReview({input,verifyContext:async x=>{if(x.signature!=='synthetic-signature')return null;const id=x.context==='synthetic-one'?33:x.context==='synthetic-two'?34:null;return id?{context:'person',account:{id:11},user:{id:22},person:{id}}:null},lookupSession:async t=>sessions.get(hash(t)),loadGrant:async c=>({...c,generation:c.personId===33?1:2,enabled:active,canEdit:false}),readMembership:async c=>({accountId:c.accountId,userId:c.userId,personId:c.personId,relationshipDealIds:[c.dealId],complete:true})});
 const repo={
  async begin(x){challenges.set(x.bindingDigest,{...x,credential:{...credential}});return {...credential}},
  async get(x){const h=challenges.get(x.bindingDigest);return h?.nonceDigest===x.nonceDigest?h:null},
  async consume(x){const h=challenges.get(x.bindingDigest);if(!h||h.nonceDigest!==x.nonceDigest||h.contextDigest!==x.contextDigest||!assertClaims(h.claims,x.claims)||x.previousCounter!==credential.counter||x.credentialId!==credential.id||x.expiresAt<=Date.now())return false;challenges.delete(x.bindingDigest);credential.counter=x.nextCounter;proofs.set(x.proofDigest,x);return true},
  async issue(x){const p=proofs.get(x.proofDigest);if(!p||x.contextDigest!==p.contextDigest||!assertClaims(p.claims,x.claims)||x.expiresAt>expiresAt||!active)return false;proofs.delete(x.proofDigest);sessions.set(x.sessionDigest,{kind:'passkey',accountId:x.claims.accountId,userId:x.claims.userId,personId:x.claims.personId,dealId:x.claims.dealId,generation:x.claims.generation,policyDigest:x.claims.policyDigest,issuedAt:Date.now(),expiresAt:x.expiresAt});if(ambiguousIssue)throw Error('simulated issuance acknowledgement lost');return true},
  async revoke(d){sessions.delete(d)}
 };
 const svc=createAssertionReview({origin,authorization:auth,repo,lib});
 function response(options,{counter=1,clientOrigin=origin,flags=5,clientCrossOrigin=false,credentialId=credential.id,corrupt=false,actualRP=rpID}={}){
  const clientData=Buffer.from(JSON.stringify({type:'webauthn.get',challenge:options.challenge,origin:clientOrigin,crossOrigin:clientCrossOrigin}));
  const data=Buffer.alloc(37);sha(actualRP).copy(data);data[32]=flags;data.writeUInt32BE(counter,33);
  const signature=sign('sha256',Buffer.concat([data,sha(clientData)]),privateKey);if(corrupt)signature[signature.length-1]^=1;
  return {type:'public-key',id:credentialId,rawId:credentialId,response:{clientDataJSON:base64(clientData),authenticatorData:base64(data),signature:base64(signature),userHandle:credential.handle}};
 }
 return {svc,auth,response,sessions,credential,disable:()=>{active=false},loseAck:()=>{ambiguousIssue=true}};
}
test('real pinned WebAuthn library verifies signed synthetic P-256 assertions for separate contact-bound sessions',async()=>{
 const f=fixture(),first=await f.svc.begin(launch1),one=await f.svc.complete(first.binding,launch1,f.response(first.options));a.deepEqual(await f.auth.permittedDeals(await f.auth.authenticate(one)),[44]);
 const second=await f.svc.begin(launch2),two=await f.svc.complete(second.binding,launch2,f.response(second.options,{counter:2}));a.deepEqual(await f.auth.permittedDeals(await f.auth.authenticate(two)),[45]);
 a.notEqual(one,two);a.ok(!f.sessions.has(one));a.equal(f.credential.counter,2);
 await a.rejects(()=>f.svc.complete(first.binding,launch1,f.response(first.options)));
});
test('cryptographic assertion rejects wrong RP, origin, missing user verification, wrong credential, signature corruption and cross-origin',async()=>{
 for(const bad of [{actualRP:'other.example'},{clientOrigin:'https://other.example'},{flags:1},{credentialId:base64(randomBytes(32))},{corrupt:true},{clientCrossOrigin:true}]){
  const f=fixture(),x=await f.svc.begin(launch1);await a.rejects(()=>f.svc.complete(x.binding,launch1,f.response(x.options,bad)));a.equal(f.sessions.size,0);a.equal(f.credential.counter,0);
 }
});
test('different signed launch, rotated context or revoked contact cannot complete another challenge',async()=>{
 const f=fixture(),x=await f.svc.begin(launch1);
 await a.rejects(()=>f.svc.complete(x.binding,launch2,f.response(x.options)));
 await a.rejects(()=>f.svc.complete(x.binding,{...launch1,signature:'different'},f.response(x.options)));
 f.disable();await a.rejects(()=>f.svc.complete(x.binding,launch1,f.response(x.options)));a.equal(f.sessions.size,0);
});
test('lost session issuance acknowledgement revokes potentially issued session',async()=>{
 const f=fixture(),x=await f.svc.begin(launch1);f.loseAck();await a.rejects(()=>f.svc.complete(x.binding,launch1,f.response(x.options)));a.equal(f.sessions.size,0);
});
