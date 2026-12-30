'use strict';
// Review candidate; no automatic mount, credentials, fetch or connection.
const crypto=require('node:crypto');
const random=()=>crypto.randomBytes(32).toString('base64url');
const hash=s=>crypto.createHash('sha256').update(s).digest('hex');
const deny=()=>{throw Error('Denied')};
const check=b=>{if(!b)deny()};
const canon=(s,max=4096)=>typeof s==='string'&&s.length>0&&s.length<=max&&/^[A-Za-z0-9_-]+$/.test(s)&&Buffer.from(s,'base64url').toString('base64url')===s;
const token=s=>canon(s,43)&&s.length===43;
const raw=s=>Buffer.from(s,'base64url');
const exact=(o,keys)=>o&&typeof o==='object'&&!Array.isArray(o)&&Object.keys(o).sort().join(',')===keys;
const counter=x=>Number.isSafeInteger(x)&&x>=0&&x<=4294967295;
const proofCounter=(a,b)=>counter(a)&&counter(b)&&((a===0&&b===0)||b>a);
function client(response,type,origin){
 check(response&&response.type==='public-key'&&canon(response.id,128)&&response.rawId===response.id&&canon(response.response?.clientDataJSON));
 const c=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(raw(response.response.clientDataJSON)));
 check(c.type===type&&token(c.challenge)&&c.origin===origin&&(c.crossOrigin===undefined||c.crossOrigin===false)&&!('topOrigin'in c));return c.challenge;
}
function device(i){check(['singleDevice','multiDevice'].includes(i?.credentialDeviceType)&&typeof i.credentialBackedUp==='boolean'&&(!i.credentialBackedUp||i.credentialDeviceType==='multiDevice'));return i.credentialDeviceType==='multiDevice'}
function selected(r){const c={id:r?.credential_id,key:r?.public_key,handle:r?.handle,counter:Number(r?.counter),backup:r?.backup_eligible};check(canon(c.id,128)&&Buffer.isBuffer(c.key)&&c.key.length>=24&&c.key.length<=1536&&token(c.handle)&&r.counter!==null&&counter(c.counter)&&typeof c.backup==='boolean');return c}
function store(pool){
 async function invoke(name,params,table=false){
  const allowed=new Set(['begin_registration','get_enrollment','stage_registration','confirm_possession','begin_assertion','get_assertion','consume_assertion','issue','lookup','revoke_session','sweep']);
  check(allowed.has(name));
  const q=(table?'SELECT * FROM ':'SELECT ')+ 'tracker_passkey.'+name+'('+params.map((_,i)=>'$'+(i+1)).join(',')+')'+(table?'':' AS value');
  const result=await pool.query(q,params);check(result.rows.length===1);return table?result.rows[0]:result.rows[0].value;
 }
 return {invoke,async issue(p,r,t,c,e){await invoke('issue',[p,r,t,JSON.stringify(c),e]);return true},lookup:d=>invoke('lookup',[d]),revoke:d=>invoke('revoke_session',[d])};
}
function service({origin,pilot,pool,verify,bootstrap,vault,secret,launchKey,member,lib,clock=Date.now}){
 check(new URL(origin).origin===origin&&origin.startsWith('https://')&&['accountId','userId','personId','dealId'].every(k=>Number.isSafeInteger(pilot[k])&&pilot[k]>0));
 check(typeof verify==='function'&&typeof bootstrap==='function'&&typeof member==='function'&&typeof secret==='string'&&secret.length>=32&&Buffer.isBuffer(launchKey)&&launchKey.length===32);
 for(const k of ['generateRegistrationOptions','generateAuthenticationOptions','verifyRegistrationResponse','verifyAuthenticationResponse'])check(typeof lib?.[k]==='function');
 const rpID=new URL(origin).hostname,box=vault(launchKey),repo=store(pool),claims={accountId:pilot.accountId,userId:pilot.userId,personId:pilot.personId};
 const same=c=>!!c&&Object.keys(claims).every(k=>c[k]===claims[k]);
 function signed(launch){const c=verify(launch?.context,launch?.signature,secret);check(c&&c.context==='person'&&!('example'in c)&&!('debugState'in c)&&same({accountId:c.account?.id,userId:c.user?.id,personId:c.person?.id}));return claims}
 async function assertSignature(response,c,nonce){
  check(client(response,'webauthn.get',origin)===nonce&&response.id===c.id&&(response.response.userHandle===undefined||response.response.userHandle===null||response.response.userHandle===c.handle));
  const v=await lib.verifyAuthenticationResponse({response,expectedChallenge:nonce,expectedOrigin:origin,expectedRPID:rpID,requireUserVerification:true,credential:{id:c.id,publicKey:c.key,counter:c.counter}});
  const i=v.authenticationInfo;check(v.verified===true&&i?.userVerified===true&&i.credentialID===c.id&&i.origin===origin&&i.rpID===rpID&&device(i)===c.backup&&proofCounter(c.counter,i.newCounter));return i.newCounter;
 }
 async function options(c,nonce=random()){
  const o=await lib.generateAuthenticationOptions({rpID,challenge:raw(nonce),allowCredentials:[{id:c.id}],userVerification:'required',timeout:60000});check(o.challenge===nonce);return o;
 }
 const auth=p=>bootstrap({repo,secret,prove:async v=>v===p?p:null,member:async c=>same(c)&&await member(c),clock});
 return {
  async begin(launch){check(exact(launch,'context,signature'));signed(launch);check(await member(claims));const binding=random(),nonce=random(),replay=hash(launch.context);
   const aad='passkey:'+hash(binding)+':'+hash(nonce);const c=selected(await repo.invoke('begin_assertion',[hash(binding),hash(nonce),replay,box.seal(launch,aad)],true));
   return {binding,options:await options(c,nonce)};
  },
  async complete(binding,response){check(token(binding));const nonce=client(response,'webauthn.get',origin),b=hash(binding),nh=hash(nonce);
   const c=selected(await repo.invoke('get_assertion',[b,nh],true));const next=await assertSignature(response,c,nonce);const p=random();
   const cipher=await repo.invoke('consume_assertion',[b,nh,c.id,c.counter,next,c.backup,hash(p)]);
   const launch=box.open(cipher,'passkey:'+b+':'+nh);signed(launch);
   const proof={...claims,nonce:p,expires:clock()+50000};let issued;
   try{issued=await auth(proof).exchange({...launch,proof});check(await this.authenticate(issued));return issued}
   catch(e){if(issued)await repo.revoke(hash(issued));throw e}
  },
  async authenticate(t){if(!token(t))return null;const c=await repo.lookup(hash(t));if(!same(c)||!await member(c))return null;return same(await repo.lookup(hash(t)))?c:null},
  async resume(t,context,signature){signed({context,signature});const c=await this.authenticate(t);check(c);return c},
  async revoke(t){if(token(t))await repo.revoke(hash(t))},
  async enrollStart(body){check(exact(body,'cap,context,signature')&&token(body.cap));const launch={context:body.context,signature:body.signature};signed(launch);check(await member(claims));const nonce=random(),cap=hash(body.cap);
   const handle=await repo.invoke('begin_registration',[cap,hash(nonce),hash(body.context)]);check(token(handle));
   const o=await lib.generateRegistrationOptions({rpName:'Team Elysse Deal Tracker',rpID,userName:'reviewed-owner',userID:raw(handle),challenge:raw(nonce),attestationType:'none',supportedAlgorithmIDs:[-7],authenticatorSelection:{residentKey:'required',userVerification:'required'},timeout:60000});check(o.challenge===nonce);return o;
  },
  async enrollRegister(body){check(exact(body,'cap,context,response,signature')&&token(body.cap));signed(body);check(await member(claims));const cap=hash(body.cap),nonce=client(body.response,'webauthn.create',origin);
   const row=await repo.invoke('get_enrollment',[cap,hash(nonce),'registering',hash(body.context)],true);check(token(row.handle));
   const v=await lib.verifyRegistrationResponse({response:body.response,expectedChallenge:nonce,expectedOrigin:origin,expectedRPID:rpID,requireUserVerification:true,supportedAlgorithmIDs:[-7]});
   const i=v.registrationInfo,c=i?.credential;check(v.verified===true&&i?.userVerified===true&&c?.id===body.response.id&&c.publicKey instanceof Uint8Array&&counter(c.counter));
   const key=Buffer.from(c.publicKey),backup=device(i);check(key.length>=24&&key.length<=1536);const next=random();
   await repo.invoke('stage_registration',[cap,hash(nonce),row.handle,c.id,key,c.counter,backup,hash(next)]);
   return options({id:c.id},next);
  },
  async enrollPossession(body){check(exact(body,'cap,context,response,signature')&&token(body.cap));signed(body);check(await member(claims));const nonce=client(body.response,'webauthn.get',origin),cap=hash(body.cap);
   const c=selected(await repo.invoke('get_enrollment',[cap,hash(nonce),'possession',hash(body.context)],true));
   const next=await assertSignature(body.response,c,nonce);const fingerprint=await repo.invoke('confirm_possession',[cap,hash(nonce),c.id,c.counter,next,c.backup]);
   check(typeof fingerprint==='string'&&/^[0-9a-f]{64}$/.test(fingerprint));return {pending:true,fingerprint};
  }
 };
}
module.exports={service,store,token,hash,exact};
