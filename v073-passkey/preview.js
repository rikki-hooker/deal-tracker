'use strict';
// Restricted passkey candidate. Tracked review must remain null until explicit authorization.
const {service}=require('./service'),{scope}=require('./scope'),{sessionHandler,paths,record}=require('./http'),{probePasskey}=require('./probe');
const enrollment=require('./enrollment-admission'),presentation=require('./presentation-admission');
const fs=require('node:fs'),path=require('node:path'),{isIP}=require('node:net');
const BRANCH='v0.7.3-passkey-preparation';
const NAMES=['FUB_API_KEY','FUB_SYSTEM','FUB_SYSTEM_KEY','FUB_EMBEDDED_APP_SECRET','FUB_ACCOUNT_ID','FUB_PILOT_USER_ID','FUB_PILOT_PERSON_ID','FUB_PILOT_DEAL_ID','TRACKER_DB_GATE_URL','TRACKER_AUTH_DATABASE_URL','TRACKER_RUNTIME_DATABASE_URL','TRACKER_RATE_KEY','TRACKER_LAUNCH_KEY','TRACKER_ORIGIN','TRACKER_FRAME_ORIGIN'];
const EVIDENCE=['credentialRotation','recovery','ingress','databaseRoles','schema','pilot','passkey','providerIdentity','providerBudget','functionFingerprint'];
const exact=(a,b)=>a&&typeof a==='object'&&!Array.isArray(a)&&Object.keys(a).sort().join(',')===[...b].sort().join(',');
const bad=()=>Error('Unavailable');
const check=b=>{if(!b)throw bad()};
const positive=x=>Number.isSafeInteger(x)&&x>0;
const denied=status=>Response.json({error:'Unavailable'},{status,headers:{'Cache-Control':'no-store','Referrer-Policy':'no-referrer','Content-Security-Policy':"default-src 'none'; frame-ancestors 'none'"}});
function https(s){const u=new URL(s);check(u.origin===s&&u.protocol==='https:'&&u.hostname.includes('.')&&!isIP(u.hostname)&&!u.port&&!u.username&&!u.password);return u}
function reviewOK(r,now){
 check(exact(r,['schema','branch','scope','origin','frameOrigin','pilot','issuedAt','expiresAt','evidence','connectionBudget','enrollmentAllowed'])&&r.schema===1&&r.branch===BRANCH&&(['single-fictional-hosted-passkey-preview',enrollment.SCOPE,presentation.SCOPE].includes(r.scope))&&typeof r.enrollmentAllowed==='boolean');
 check(Number.isSafeInteger(now)&&Number.isSafeInteger(r.issuedAt)&&Number.isSafeInteger(r.expiresAt)&&r.issuedAt<=now&&r.expiresAt>now&&r.expiresAt-r.issuedAt<=86400000&&positive(r.connectionBudget)&&r.connectionBudget>=30);
 if(r.scope===enrollment.SCOPE)check(r.enrollmentAllowed===true&&r.connectionBudget===30&&r.expiresAt-r.issuedAt<=21600000);
 if(r.scope===presentation.SCOPE)check(r.enrollmentAllowed===false&&r.connectionBudget===30&&r.expiresAt-r.issuedAt<=21600000);
 check(exact(r.pilot,['accountId','userId','personId','dealId'])&&Object.values(r.pilot).every(positive)&&exact(r.evidence,EVIDENCE)&&Object.values(r.evidence).every(x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x)));
 const o=https(r.origin),f=https(r.frameOrigin);check(o.origin!==f.origin&&(f.hostname==='followupboss.com'||f.hostname.endsWith('.followupboss.com')));return r;
}
function parse(env,r,options,approvedPasswordFormat,clock=Date.now,at=()=>{}){
 at('CONFIG_REVIEW');reviewOK(r,clock());at('CONFIG_ENV');check(env.VERCEL==='1'&&env.VERCEL_ENV==='preview'&&env.VERCEL_GIT_COMMIT_REF===BRANCH&&env.TRACKER_ORIGIN===r.origin&&env.TRACKER_FRAME_ORIGIN===r.frameOrigin&&NAMES.every(k=>typeof env[k]==='string'&&env[k]&&env[k]===env[k].trim()));
 at('CONFIG_PILOT');for(const [k,n] of [['accountId','FUB_ACCOUNT_ID'],['userId','FUB_PILOT_USER_ID'],['personId','FUB_PILOT_PERSON_ID'],['dealId','FUB_PILOT_DEAL_ID']])check(/^[1-9]\d*$/.test(env[n])&&Number(env[n])===r.pilot[k]);
 at('CONFIG_KEYS');const keys=[env.TRACKER_RATE_KEY,env.TRACKER_LAUNCH_KEY];check(keys.every(k=>/^[a-f0-9]{64}$/i.test(k))&&keys[0].toLowerCase()!==keys[1].toLowerCase());
 at('CONFIG_DB_URLS');const urls={gate:env.TRACKER_DB_GATE_URL,auth:env.TRACKER_AUTH_DATABASE_URL,runtime:env.TRACKER_RUNTIME_DATABASE_URL};
 const pw=Object.entries(urls).map(([role,url])=>options(url,role).password);check(pw.every(approvedPasswordFormat)&&new Set(pw).size===3);
 return {urls,config:{origin:r.origin,frameOrigin:r.frameOrigin,pilot:r.pilot,key:env.FUB_API_KEY,system:env.FUB_SYSTEM,systemKey:env.FUB_SYSTEM_KEY,secret:env.FUB_EMBEDDED_APP_SECRET,rateKey:Buffer.from(keys[0],'hex'),launchKey:Buffer.from(keys[1],'hex')}};
}
const assets={'/launch':['v073-passkey/launch.html','text/html; charset=utf-8'],'/launch.js':['v073-passkey/launch.js','application/javascript'],'/workspace':['v070/interface.html','text/html; charset=utf-8'],'/pilot.js':[['engine.js','v068/workflow.js','v070/interface.js'],'application/javascript'],'/pilot.css':['v068/interface.css','text/css'],'/embed.js':['v070/embed.js','application/javascript']};
function page(files,type,frame){const body=(Array.isArray(files)?files:[files]).map(f=>fs.readFileSync(path.join(__dirname,'..',f),'utf8')).join('\n;\n');return new Response(body,{headers:{'Content-Type':type,'Cache-Control':'no-store','Referrer-Policy':'no-referrer','X-Content-Type-Options':'nosniff','Content-Security-Policy':"default-src 'none'; script-src 'self'"+(frame?' https://eia.followupboss.com':'')+"; style-src 'self'; connect-src 'self'; frame-ancestors "+(frame||"'none'")+"; base-uri 'none'; form-action 'none'; object-src 'none'"}})}
function reqFixtures(){return require('../demo-data.json')}
function validPath(x){return x==='/embedded'||Object.hasOwn(assets,x)||paths.has(x)||record(x)}
// Fixed-label server-only diagnostics: no request, identity, credential, or exception data.
function logInit(status){try{console.info('V073_HOSTED_INITIALIZATION_'+status+' nodeMajor='+process.versions.node.split('.')[0])}catch{}}
// Additional fixed-label diagnostics, emitted only to protected server logs on failure.
const DIAGNOSTIC=Object.freeze({
 INIT:['CONFIG_REVIEW','CONFIG_ENV','CONFIG_PILOT','CONFIG_KEYS','CONFIG_DB_URLS','POOL_SETUP','BASE_PROBE','PASSKEY_PROBE','ADAPTER_SETUP'],
 CONNECTION:['CONNECT','TLS','IDENTITY'],
 BASE:['CONNECT','TLS','IDENTITY','BUDGET','MEMBERSHIP','TABLE_ACL','INVENTORY','COLUMN_ACL','POLICIES','FUNCTIONS','TRIGGERS','GATE'],
 PASSKEY:['CONNECT','OWNER','SCHEMA','TABLES','FUNCTIONS','FINGERPRINT']
});
function diagnostic(kind,role,stage){
 try{if(!Object.hasOwn(DIAGNOSTIC,kind)||!DIAGNOSTIC[kind].includes(stage)||!(kind==='INIT'?role==='NONE':['gate','auth','runtime'].includes(role)))return;
  console.info('V073_HOSTED_DIAGNOSTIC_HOLD kind='+kind+' role='+role+' stage='+stage+' nodeMajor='+process.versions.node.split('.')[0])
 }catch{}
}
// Caller must inject pinned existing modules. Mounted only on the separate passkey candidate branch.
function createPreview({review,env,Pool,send,deps,clock=Date.now}){
 const r=review===null?null:JSON.parse(JSON.stringify(review));let live=null,initializing=null,retryAt=0;
 const enrollmentOnly=r?.scope===enrollment.SCOPE,presentationOnly=r?.scope===presentation.SCOPE,closedOnly=enrollmentOnly||presentationOnly;
 const permitted=req=>enrollmentOnly?enrollment.permits(req):presentationOnly?presentation.permits(req):true;
 const routeHold=(label,status=503)=>{if(closedOnly)try{console.info((presentationOnly?'V073_PRESENTATION_ROUTE_HOLD ':'V073_ENROLLMENT_ROUTE_HOLD ')+label)}catch{}return denied(status)};
 async function init(){
  let stage='CONFIG_REVIEW';const at=s=>{stage=s};
  try{
  const {urls,config:c}=parse(env(),r,deps.options,deps.approvedPasswordFormat,clock,at);
  at('POOL_SETUP');const {pools,close}=deps.createPools(urls,Pool(),{gate:6,auth:10,runtime:6},(role,s)=>diagnostic('CONNECTION',role,s));
  try{
   at('BASE_PROBE');check(await deps.probe(pools,{state:closedOnly?'dark':'ready',connectionLimits:{gate:6,auth:10,runtime:6},connectionBudget:r.connectionBudget,onHold:(role,s)=>diagnostic('BASE',role,s)}));
   at('PASSKEY_PROBE');check(await probePasskey(pools,r.evidence.functionFingerprint,(role,s)=>diagnostic('PASSKEY',role,s)));
   at('ADAPTER_SETUP');const sc=scope({...c,send}),repo=deps.distributed(pools.auth);
   const auth=service({...c,pool:pools.auth,member:sc.member,verify:deps.verify,bootstrap:deps.bootstrap,vault:deps.vault,lib:deps.webauthn(),clock});
   // Do not initialize business handlers in the distinct enrollment-only candidate.
   let route=async()=>({status:403,data:{error:'Unavailable'}});
   if(presentationOnly)route=presentation.route(auth,c.pilot,reqFixtures());
   else if(!enrollmentOnly){
    const storage=deps.scopedStorage(pools.runtime,t=>auth.authenticate(t),sc);
    route=deps.endpoints({auth,storage,repo,origin:c.origin,ids:sc.ids,clock});
   }
   const session=sessionHandler({origin:c.origin,auth,route,fields:deps.fields,limit:(k,m)=>repo.limit(k,clock(),m),enrollmentAllowed:r.enrollmentAllowed,enrollmentOnly,presentationOnly});
   const browser=async(req,k)=>{const u=new URL(req.url);if(closedOnly){reviewOK(r,clock());if(!permitted(req))return denied(403);}if(u.pathname==='/embedded'){
    if(req.method!=='GET'||u.search.length>12000||[...u.searchParams.keys()].sort().join(',')!=='context,signature')return denied(403);
    const x=deps.verify(u.searchParams.get('context'),u.searchParams.get('signature'),c.secret);
    if(!x||x.context!=='person'||'example'in x||'debugState'in x||x.account?.id!==c.pilot.accountId||x.user?.id!==c.pilot.userId||x.person?.id!==c.pilot.personId)return denied(403);
    return page('v070/embed.html','text/html; charset=utf-8',c.frameOrigin)
   }
   if(Object.hasOwn(assets,u.pathname)){if(req.method!=='GET'||u.search)return denied(403);if(presentationOnly&&u.pathname==='/workspace')return page('v073-passkey/presentation-workspace.html','text/html; charset=utf-8');if(presentationOnly&&u.pathname==='/pilot.js')return page(['engine.js','v068/workflow.js','v073-passkey/presentation-interface.js'],'application/javascript');if(presentationOnly&&u.pathname==='/launch.js')return page('v073-passkey/presentation-launch.js','application/javascript');if(presentationOnly&&u.pathname==='/launch')return page('v073-passkey/presentation-launch.html','text/html; charset=utf-8');return page(...assets[u.pathname])}return session(req,k)};
   return {dispatch:deps.candidate({origin:c.origin,frameOrigin:c.frameOrigin,rateKey:c.rateKey,browser,pool:pools.gate,verifiedIngress:true,enabled:true,guard:closedOnly?enrollment.guardedClosedEnrollment:deps.guardedCloud}),close};
  }catch{await close();throw bad()}
  }catch(e){diagnostic('INIT','NONE',stage);throw e}
 }
 let active=0;
 return async req=>{let stage='REVIEW';try{
  reviewOK(r,clock());stage='INGRESS';const u=new URL(req.url);
  if(u.origin!==r.origin)return routeHold('INGRESS_ORIGIN',403);
  if(!validPath(u.pathname))return routeHold('INGRESS_PATH',403);
  if(req.headers.get('host')!==u.host)return routeHold('INGRESS_HOST',403);
  if(req.headers.get('x-forwarded-host')!==u.host)return routeHold('INGRESS_FORWARDED_HOST',403);
  if(req.headers.get('x-forwarded-proto')!=='https')return routeHold('INGRESS_PROTO',403);
  if(!isIP(req.headers.get('x-vercel-forwarded-for')||''))return routeHold('INGRESS_CLIENT_IP',403);
  if(req.headers.has('authorization'))return routeHold('INGRESS_AUTHORIZATION',403);
  stage='ALLOWLIST';if(closedOnly&&!permitted(req))return routeHold(u.search?'ALLOWLIST_QUERY_PRESENT':'ALLOWLIST_PATH_OR_METHOD',403);
  stage='INITIALIZE';
  if(!live){if(clock()<retryAt)return denied(503);if(!initializing)initializing=init().then(x=>{logInit('PASS');live=x;return x},()=>{logInit('HOLD');retryAt=clock()+5000;return null}).finally(()=>{initializing=null});if(!await initializing)return routeHold('INITIALIZE')}
  stage='RECHECK';reviewOK(r,clock());if(active>=2)return routeHold('CONCURRENCY');active++;try{stage='DISPATCH';const out=await live.dispatch(req);if(presentationOnly)try{console.info(out.status===200?'V073_PRESENTATION_DISPATCH_PASS':out.status===403?'V073_PRESENTATION_DISPATCH_DENIED':'V073_PRESENTATION_DISPATCH_HOLD')}catch{}else if(enrollmentOnly)try{console.info(out.status===200?'V073_ENROLLMENT_DISPATCH_PASS':out.status===403?'V073_ENROLLMENT_DISPATCH_DENIED':'V073_ENROLLMENT_DISPATCH_HOLD')}catch{}return out}finally{active--}
 }catch{return routeHold(stage)}};
}
module.exports={createPreview,reviewOK,parse,BRANCH,NAMES,validPath};
