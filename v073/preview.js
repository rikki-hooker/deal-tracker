'use strict';
// Reviewed preview bootstrap. Empty tracked activation denies before reading
// environment values, constructing a pool or making any provider request.
const {createPools,options,LIMITS,approvedPasswordFormat}=require('../v072/neon-runtime');
const {probe}=require('../v072/privileges');
const {createHosted,checkConfig,denied,validPath}=require('../v072/hosted');
const {isIP}=require('node:net');
const BRANCH='v0.7.3-preview-preparation';
const ROLE_LIMITS=Object.freeze({gate:2*LIMITS.gate,auth:2*LIMITS.auth,runtime:2*LIMITS.runtime});
const RESERVED=8;
const MIN_BUDGET=Object.values(ROLE_LIMITS).reduce((a,b)=>a+b,RESERVED);
const FUB_NAMES=['FUB_EMBEDDED_APP_SECRET','FUB_SYSTEM','FUB_SYSTEM_KEY','FUB_ACCOUNT_ID','FUB_PILOT_USER_ID','FUB_PILOT_PERSON_ID','FUB_PILOT_DEAL_ID','FUB_OAUTH_CLIENT_ID','FUB_OAUTH_CLIENT_SECRET'];
const KEY_NAMES=['TRACKER_TOKEN_KEY','TRACKER_RATE_KEY','TRACKER_LAUNCH_KEY'];
const DB_NAMES={gate:'TRACKER_DB_GATE_URL',auth:'TRACKER_AUTH_DATABASE_URL',runtime:'TRACKER_RUNTIME_DATABASE_URL'};
const REQUIRED=Object.freeze([...FUB_NAMES,...KEY_NAMES,...Object.values(DB_NAMES),'TRACKER_ORIGIN','TRACKER_FRAME_ORIGIN']);
const REVIEW_FIELDS=['schema','scope','branch','origin','frameOrigin','pilot','issuedAt','expiresAt','connectionBudget','evidence'];
const EVIDENCE=['credentialRotation','recovery','ingress','databaseRoles','schema','pilot','oauth','providerBudget'];
const bad=()=>Error('Preview configuration unavailable');
const exact=(x,keys)=>x&&typeof x==='object'&&!Array.isArray(x)&&Object.keys(x).sort().join(',')===[...keys].sort().join(',');
const positive=x=>Number.isSafeInteger(x)&&x>0;
function checkReview(r,now){
 if(!exact(r,REVIEW_FIELDS)||r.schema!==1||r.scope!=='single-fictional-hosted-preview'||r.branch!==BRANCH||
 !Number.isSafeInteger(now)||!Number.isSafeInteger(r.issuedAt)||!Number.isSafeInteger(r.expiresAt)||
 r.issuedAt>now||r.expiresAt<=now||r.expiresAt-r.issuedAt>86400000||
 !Number.isSafeInteger(r.connectionBudget)||r.connectionBudget<MIN_BUDGET||
 !exact(r.pilot,['accountId','userId','personId','dealId'])||!Object.values(r.pilot).every(positive)||
 !exact(r.evidence,EVIDENCE)||!Object.values(r.evidence).every(x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x)))throw bad();
 return r;
}
function inventory(env){
 return {required:REQUIRED.map(name=>({name,present:typeof env[name]==='string'&&env[name].length>0})),
 legacyOnly:['FUB_API_KEY','FUB_LIVE_READS','TRACKER_DB_AUTH_URL','TRACKER_DB_RUNTIME_URL'].map(name=>({name,present:typeof env[name]==='string'&&env[name].length>0}))};
}
function parseConfig(env,review,now=Date.now()){
 const r=checkReview(review,now);
 if(env.VERCEL!=='1'||env.VERCEL_ENV!=='preview'||env.VERCEL_GIT_COMMIT_REF!==BRANCH||
 env.TRACKER_ORIGIN!==r.origin||env.TRACKER_FRAME_ORIGIN!==r.frameOrigin||
 REQUIRED.some(k=>typeof env[k]!=='string'||!env[k]||env[k]!==env[k].trim()))throw bad();
 const keys=KEY_NAMES.map(name=>{const s=env[name];if(!/^[a-f0-9]{64}$/i.test(s))throw bad();return Buffer.from(s,'hex')});
 const ids=Object.fromEntries([['accountId','FUB_ACCOUNT_ID'],['userId','FUB_PILOT_USER_ID'],['personId','FUB_PILOT_PERSON_ID'],['dealId','FUB_PILOT_DEAL_ID']].map(([k,n])=>{
  if(!/^[1-9]\d*$/.test(env[n])||!positive(Number(env[n]))||Number(env[n])!==r.pilot[k])throw bad();return [k,Number(env[n])];
 }));
 const passwords=[];
 const urls=Object.fromEntries(Object.entries(DB_NAMES).map(([role,name])=>{
  const raw=env[name];const o=options(raw,role);
  if(!approvedPasswordFormat(o.password))throw bad();passwords.push(o.password);return [role,raw];
 }));
 if(new Set(passwords).size!==3)throw bad();
 const config=checkConfig({mode:'hosted-candidate',origin:r.origin,frameOrigin:r.frameOrigin,pilot:ids,
 secret:env.FUB_EMBEDDED_APP_SECRET,system:env.FUB_SYSTEM,systemKey:env.FUB_SYSTEM_KEY,clientId:env.FUB_OAUTH_CLIENT_ID,clientSecret:env.FUB_OAUTH_CLIENT_SECRET,
 tokenKey:keys[0],rateKey:keys[1],launchKey:keys[2],verifiedIngress:true,connectionBudgetVerified:true,credentialRotationVerified:true,recoveryVerified:true,scopeReviewed:true,enabled:true});
 return {config,urls};
}
// Ingress screening before any DB checkout. Full browser admission is reused.
function presented(req,origin){
 try{const u=new URL(req.url);return u.origin===origin&&validPath(u.pathname)&&req.headers.get('host')===u.host&&
 req.headers.get('x-forwarded-host')===u.host&&req.headers.get('x-forwarded-proto')==='https'&&
 isIP(req.headers.get('x-vercel-forwarded-for')||'')&&!req.headers.has('authorization')}catch{return false}
}
function createPreviewHandler({review,env,Pool,send,clock=Date.now,probeRoles=probe}){
 // Capture only a tracked immutable reviewed packet (never read an env enable flag).
 const reviewed=review===null?null:JSON.parse(JSON.stringify(review));
 let runtime=null,initializing=null,retryAt=0;
 async function init(){
  const {config,urls}=parseConfig(env(),reviewed,clock());
  const {pools,close}=createPools(urls,Pool(),ROLE_LIMITS);
  try{
   // The full dark privilege probe is retained. A valid active gate is allowed
   // for cold starts only; every dispatched request is still gate-guarded.
   if(!await probeRoles(pools,{state:'ready',connectionLimits:ROLE_LIMITS,connectionBudget:reviewed.connectionBudget}))throw bad();
   return {dispatch:createHosted({config,pools,send,clock}),close};
  }catch{await close();throw bad()}
 }
 return async request=>{
  try{
   checkReview(reviewed,clock());
   if(!presented(request,reviewed.origin))return denied(403);
   if(!runtime){
    if(clock()<retryAt)return denied();
    if(!initializing)initializing=init().then(x=>{runtime=x;return x},()=>{retryAt=clock()+5000;return null}).finally(()=>{initializing=null});
    if(!await initializing)return denied();
   }
   checkReview(reviewed,clock());
   return await runtime.dispatch(request);
  }catch{return denied()}
 };
}
module.exports={BRANCH,ROLE_LIMITS,MIN_BUDGET,REQUIRED,inventory,checkReview,parseConfig,createPreviewHandler};
