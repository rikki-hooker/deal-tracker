'use strict';
// Held enrollment service; not mounted on HTTP and not authorized on live targets.
const {randomBytes}=require('node:crypto'),{hash}=require('./multi-contact-passkey-review');
const check=b=>{if(!b)throw Error('Unavailable')};
const random=()=>randomBytes(32).toString('base64url');
const canon=(s,m=4096)=>typeof s==='string'&&s.length>0&&s.length<=m&&/^[A-Za-z0-9_-]+$/.test(s)&&Buffer.from(s,'base64url').toString('base64url')===s;
const token=s=>canon(s,43)&&s.length===43;
const dig=s=>typeof s==='string'&&/^[a-f0-9]{64}$/.test(s);
const count=n=>Number.isSafeInteger(n)&&n>=0&&n<=4294967295;
const exact=(o,k)=>o&&typeof o==='object'&&!Array.isArray(o)&&Object.keys(o).sort().join(',')===k;
const tuple=c=>{check(c&&['accountId','userId','personId','dealId','generation'].every(k=>Number.isSafeInteger(c[k])&&c[k]>0)&&dig(c.policyDigest));return [c.accountId,c.userId,c.personId,c.dealId,c.generation,c.policyDigest]};
const same=(a,b)=>tuple(a).every((v,i)=>v===tuple(b)[i]);
const device=i=>{check(['singleDevice','multiDevice'].includes(i?.credentialDeviceType)&&typeof i.credentialBackedUp==='boolean'&&(!i.credentialBackedUp||i.credentialDeviceType==='multiDevice'));return i.credentialDeviceType==='multiDevice'};
function client(r,type,origin){
 check(r?.type==='public-key'&&canon(r.id,128)&&r.rawId===r.id&&canon(r.response?.clientDataJSON));
 const c=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(Buffer.from(r.response.clientDataJSON,'base64url')));
 check(c.type===type&&token(c.challenge)&&c.origin===origin&&(c.crossOrigin===undefined||c.crossOrigin===false)&&!('topOrigin'in c));return c.challenge;
}
function createPgEnrollmentReview({pool,targetClass}){
 check(targetClass==='isolated-fictional-rehearsal'&&typeof pool?.query==='function');
 const q=async(sql,p)=>{const r=await pool.query(sql,p);check(r.rows.length===1);return r.rows[0]};
 const core=x=>{check([x.cap,x.nonce,x.context].every(dig));return [x.cap,x.nonce,x.context,...tuple(x.claims)]};
 return Object.freeze({
  async begin(x){return (await q('SELECT review074.enrollment_begin($1,$2,$3,$4,$5,$6,$7,$8,$9) AS v',core(x))).v},
  async get(x,stage){const p=core(x);return q('SELECT * FROM review074.enrollment_get($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)',[...p.slice(0,3),stage,...p.slice(3)])},
  async stage(x,c,next){return (await q('SELECT review074.enrollment_stage($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15) AS v',[...core(x),c.handle,c.id,c.key,c.counter,c.backup,next])).v===true},
  async possess(x,c,next){return (await q('SELECT review074.enrollment_possess($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13) AS v',[...core(x),c.id,c.counter,next,c.backup])).v}
 });
}
function createEnrollmentReview({origin,authorization,repo,lib,targetClass}){
 const u=new URL(origin);check(targetClass==='isolated-fictional-rehearsal'&&u.origin===origin&&u.protocol==='https:'&&u.hostname.endsWith('.example'));
 check(typeof authorization?.authorizeLaunch==='function'&&['begin','get','stage','possess'].every(k=>typeof repo?.[k]==='function')&&['generateRegistrationOptions','verifyRegistrationResponse','generateAuthenticationOptions','verifyAuthenticationResponse'].every(k=>typeof lib?.[k]==='function'));
 const rpID=u.hostname;
 async function input(b,response){
  check(exact(b,response?'cap,context,response,signature':'cap,context,signature')&&token(b.cap)&&typeof b.context==='string'&&b.context.length>0&&b.context.length<=12000&&typeof b.signature==='string'&&b.signature.length>0&&b.signature.length<=512);
  const launch={context:b.context,signature:b.signature},claims=await authorization.authorizeLaunch(launch);check(claims.readOnly===true);tuple(claims);
  return {launch,claims,cap:hash(b.cap),context:hash(JSON.stringify([b.context,b.signature]))};
 }
 async function recheck(x){check(same(await authorization.authorizeLaunch(x.launch),x.claims))}
 return Object.freeze({
  async begin(b){const x=await input(b,false),nonce=random();const h=await repo.begin({...x,nonce:hash(nonce)});check(token(h));
   const o=await lib.generateRegistrationOptions({rpName:'Team Elysse Deal Tracker',rpID,userName:'reviewed-owner',userID:Buffer.from(h,'base64url'),challenge:Buffer.from(nonce,'base64url'),attestationType:'none',supportedAlgorithmIDs:[-7],authenticatorSelection:{residentKey:'required',userVerification:'required'},timeout:60000});check(o.challenge===nonce);return o},
  async register(b){const x=await input(b,true),n=client(b.response,'webauthn.create',origin),req={...x,nonce:hash(n)},row=await repo.get(req,'registering');check(token(row.handle)&&canon(b.response.response.attestationObject,12000));
   const v=await lib.verifyRegistrationResponse({response:b.response,expectedChallenge:n,expectedOrigin:origin,expectedRPID:rpID,requireUserVerification:true,supportedAlgorithmIDs:[-7]}),i=v.registrationInfo,c=i?.credential;
   check(v.verified===true&&i?.userVerified===true&&c?.id===b.response.id&&c.publicKey instanceof Uint8Array&&count(c.counter));const key=Buffer.from(c.publicKey);check(key.length>=24&&key.length<=1536);
   const next=random();await recheck(x);check(await repo.stage(req,{handle:row.handle,id:c.id,key,counter:c.counter,backup:device(i)},hash(next)));
   const o=await lib.generateAuthenticationOptions({rpID,challenge:Buffer.from(next,'base64url'),allowCredentials:[{id:c.id}],userVerification:'required',timeout:60000});check(o.challenge===next&&o.rpId===rpID);return o},
  async possess(b){const x=await input(b,true),n=client(b.response,'webauthn.get',origin),req={...x,nonce:hash(n)},row=await repo.get(req,'possession'),c={...row,counter:Number(row.counter)};
   check(token(c.handle)&&canon(c.id,128)&&Buffer.isBuffer(c.key)&&c.key.length>=24&&c.key.length<=1536&&row.counter!==null&&count(c.counter)&&typeof c.backup==='boolean'&&b.response.id===c.id&&(b.response.response.userHandle===null||b.response.response.userHandle===undefined||b.response.response.userHandle===c.handle)&&canon(b.response.response.authenticatorData)&&canon(b.response.response.signature));
   const v=await lib.verifyAuthenticationResponse({response:b.response,expectedChallenge:n,expectedOrigin:origin,expectedRPID:rpID,requireUserVerification:true,credential:{id:c.id,publicKey:c.key,counter:c.counter}}),i=v.authenticationInfo;
   check(v.verified===true&&i?.userVerified===true&&i.credentialID===c.id&&i.origin===origin&&i.rpID===rpID&&device(i)===c.backup&&count(i.newCounter)&&((c.counter===0&&i.newCounter===0)||i.newCounter>c.counter));
   await recheck(x);const f=await repo.possess(req,c,i.newCounter);check(dig(f));return {pending:true,fingerprint:f}}
 });
}
module.exports={createEnrollmentReview,createPgEnrollmentReview};
