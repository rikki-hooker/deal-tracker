'use strict';
// A composed, dependency-injected hosted candidate, not a public activation.
// The current API entry is hard-held; live credential/transport wiring requires
// an exact later approval. No environment variables or network are read here.
const {isIP}=require('node:net');
const {buildBrowser}=require('../v070/pilot');
const {candidate}=require('../v049/vercel-adapter');
const {guardedCloud,SLOTS}=require('./admission');
const {atomic}=require('../v047/atomic');
const {authorization}=require('../v047/authorization');
const {credentials}=require('../v047/credentials');
const {vault}=require('../v046/vault');
const {LIMITS,createPools}=require('./neon-runtime');
const {probe}=require('./privileges');
const PATHS=new Set(['/embedded','/embed.js','/launch','/launch.js','/workspace','/pilot.js','/pilot.css','/oauth/start','/oauth/callback','/session/ready','/session/denied','/session/resume','/records','/logout']);
const validPath=p=>PATHS.has(p)||/^\/records\/[1-9]\d*(?:\/history)?$/.test(p);
const positive=n=>Number.isSafeInteger(n)&&n>0;
const error=()=>Error('Hosted configuration rejected');
const denied=(status=503)=>Response.json({error:'Unavailable'},{status,headers:{'Cache-Control':'no-store','Referrer-Policy':'no-referrer','X-Content-Type-Options':'nosniff','Content-Security-Policy':"default-src 'none'; frame-ancestors 'none'"}});
function httpsOrigin(raw){
 let u;try{u=new URL(raw)}catch{throw error()}
 if(u.origin!==raw||u.protocol!=='https:'||u.port||u.username||u.password||!u.hostname.includes('.')||isIP(u.hostname)||u.hostname.endsWith('.localhost'))throw error();
 return u;
}
function checkConfig(c){
 if(!c||c.mode!=='hosted-candidate'||c.verifiedIngress!==true||c.connectionBudgetVerified!==true||
    c.credentialRotationVerified!==true||c.recoveryVerified!==true||c.scopeReviewed!==true||c.enabled!==true)throw error();
 const origin=httpsOrigin(c.origin),frame=httpsOrigin(c.frameOrigin);
 if(!(frame.hostname==='followupboss.com'||frame.hostname.endsWith('.followupboss.com'))||origin.origin===frame.origin)throw error();
 if(!c.pilot||Object.keys(c.pilot).sort().join(',')!=='accountId,dealId,personId,userId'||!Object.values(c.pilot).every(positive))throw error();
 for(const k of ['secret','system','systemKey','clientId','clientSecret'])if(typeof c[k]!=='string'||!c[k].trim()||c[k].length>4096)throw error();
 for(const k of ['rateKey','tokenKey','launchKey'])if(!Buffer.isBuffer(c[k])||c[k].length!==32)throw error();
 if(new Set([c.rateKey,c.tokenKey,c.launchKey].map(x=>x.toString('hex'))).size!==3)throw error();
 return Object.freeze({...c,pilot:Object.freeze({...c.pilot}),rateKey:Buffer.from(c.rateKey),tokenKey:Buffer.from(c.tokenKey),launchKey:Buffer.from(c.launchKey)});
}
// FUB data transport is strictly GET-only; the only POST is the provider's OAuth
// token exchange/refresh. No CRUD, redirects, pagination or alternate endpoints.
// A future approved runtime may inject fetch; current public entry does not.
function boundedTransport(pilot,send){
 if(typeof send!=='function'||!positive(pilot?.personId))throw error();
 return async (raw,req)=>{
  const u=new URL(raw);
  if(u.username||u.password||u.hash||req?.redirect!=='error')throw error();
  const get=u.origin==='https://api.followupboss.com'&&req.method==='GET'&&(
   (u.pathname==='/v1/identity'||u.pathname==='/v1/people/'+pilot.personId)&&!u.search||
   u.pathname==='/v1/deals'&&u.search==='?personId='+pilot.personId);
  const grant=req.body instanceof URLSearchParams?req.body.get('grant_type'):null;
  const formKeys=grant==='authorization_code'?'code,grant_type,redirect_uri,state':grant==='refresh_token'?'grant_type,refresh_token':null;
  const token=u.href==='https://app.followupboss.com/oauth/token'&&req.method==='POST'&&!!formKeys&&
   [...req.body.keys()].sort().join(',')===formKeys;
  if(!get&&!token)throw error();
  return send(u.href,req);
 };
}
function createHosted({config,pools,send,clock=Date.now}){
 const c=checkConfig(config);
 if(!pools||new Set(Object.values(pools)).size!==3||Object.keys(pools).sort().join(',')!=='auth,gate,runtime')throw error();
 for(const role of Object.keys(LIMITS))if(pools[role]?.options?.max!==LIMITS[role]||
  pools[role].options.connectionTimeoutMillis!==1500||typeof pools[role].connect!=='function')throw error();
 const transport=boundedTransport(c.pilot,send),tokenVault=vault(c.tokenKey),launchVault=vault(c.launchKey);
 const repo=atomic(pools.auth,tokenVault,clock),cred=credentials({pool:pools.auth,vault:tokenVault,transport,clientId:c.clientId,clientSecret:c.clientSecret,clock});
 const authFactory=(stateStore,member)=>authorization({repo,credentials:cred,transport,system:c.system,systemKey:c.systemKey,member,
  secret:c.secret,clock,clientId:c.clientId,clientSecret:c.clientSecret,redirectUri:c.origin+'/oauth/callback',stateStore});
 const browser=buildBrowser({origin:c.origin,frameOrigin:c.frameOrigin,pilot:c.pilot,credentials:cred,transport,system:c.system,
  systemKey:c.systemKey,secret:c.secret,authFactory,authPool:pools.auth,runtimePool:pools.runtime,launchVault,repo,clock});
 const dispatch=candidate({origin:c.origin,frameOrigin:c.frameOrigin,rateKey:c.rateKey,browser,pool:pools.gate,
  verifiedIngress:c.verifiedIngress,enabled:c.enabled,guard:guardedCloud});
 let active=0;
 return async req=>{
  try{
   const u=new URL(req.url);
   if(u.origin!==c.origin||req.headers.get('host')!==u.host||req.headers.get('x-forwarded-host')!==u.host||
    req.headers.get('x-forwarded-proto')!=='https'||req.headers.has('authorization')||!isIP(req.headers.get('x-vercel-forwarded-for')||''))return denied(403);
   // Only canonical original routes. Alternate function URLs never fall through.
   if(!validPath(u.pathname))return denied(404);
   if(active>=SLOTS)return denied();
   active++;try{return await dispatch(req)}finally{active--}
  }catch{return denied()}
 };
}
// Explicit initialization for a separately approved runtime. Never invoked by
// the held public entry. Verify the dark role/privilege matrix before returning
// the dispatcher; do not enable the release gate or make any permanent changes.
async function prepareRuntime({config,urls,Pool,send,clock=Date.now}){
 checkConfig(config);
 if(typeof send!=='function')throw error();
 const {pools,close}=createPools(urls,Pool);
 try{
  if(!await probe(pools))throw error();
  return {dispatch:createHosted({config,pools,send,clock}),close};
 }catch{await close();throw error()}
}
module.exports={createHosted,prepareRuntime,checkConfig,boundedTransport,validPath,denied};
