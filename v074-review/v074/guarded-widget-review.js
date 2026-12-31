'use strict';
// This is a held lab composition, NOT an installed route or deployment manifest.
// The existing release gate remains authoritative. No closed-gate exception.
const {candidate}=require('../../v049/vercel-adapter');
const {guardedCloud}=require('../../v072/admission');
const {createPolicy}=require('./multi-contact-review');
const {createWidgetEndpoint}=require('./widget-endpoint');
const {createAssertionHttpReview,PATHS}=require('./assertion-http-review');
const {readCookie,SESSION}=require('../../v073-passkey/http');
const {createWidgetPagesReview,PATHS:PAGE_PATHS}=require('./widget-pages-review');
const {isIP}=require('node:net');
const headers={'Cache-Control':'no-store','Referrer-Policy':'no-referrer','X-Content-Type-Options':'nosniff','Content-Security-Policy':"default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"};
const fail=s=>Response.json({error:'Unavailable'},{status:s,headers});
const check=b=>{if(!b)throw Error('Invalid configuration')};
function createGuardedWidgetReview({input,origin,frameOrigin,rateKey,pool,endpointDependencies,assertionDependencies,pagesEnabled=false,clock=Date.now}){
 const policy=createPolicy(input),o=new URL(origin),f=new URL(frameOrigin);
 // Hard-bound to reserved synthetic domains. Never mount at a live Vercel/FUB origin.
 check(o.origin===origin&&o.protocol==='https:'&&o.hostname.endsWith('.example')&&f.origin===frameOrigin&&f.protocol==='https:'&&f.hostname.endsWith('.example')&&origin!==frameOrigin);
 check(Buffer.isBuffer(rateKey)&&rateKey.length===32&&typeof pool?.connect==='function');
 const within=()=>{const n=clock();return Number.isSafeInteger(n)&&n>=policy.issuedAt&&n<policy.expiresAt};
 const authenticate=async token=>{const s=await endpointDependencies.authenticate(token);return s&&s.kind==='passkey'&&s.accountId===policy.accountId&&s.userId===policy.userId&&s.policyDigest===policy.digest&&s.expiresAt<=policy.expiresAt&&policy.grants.some(g=>g.personId===s.personId&&g.dealId===s.dealId&&g.generation===s.generation)?s:null};
 const assertion=assertionDependencies===undefined?null:createAssertionHttpReview({origin,policy,service:assertionDependencies.service,authenticate,revoke:assertionDependencies.revoke,limit:endpointDependencies.limit,clock});
 const endpoint=createWidgetEndpoint({...endpointDependencies,authenticate,origin,clock,...(assertion?{readSession:req=>readCookie(req,SESSION)}:{})});
 check(typeof pagesEnabled==='boolean'&&(!pagesEnabled||!!assertion));
 const pages=pagesEnabled?createWidgetPagesReview({input,origin,frameOrigin,verifyContext:endpointDependencies.verifyContext,limit:endpointDependencies.limit,clock}):null;
 const allowed=(p,m)=>m==='POST'&&(p==='/widget/summary'||!!assertion&&PATHS.includes(p))||m==='GET'&&!!pages&&PAGE_PATHS.includes(p);
 const browser=async(req,k)=>{if(!within())return fail(503);const p=new URL(req.url).pathname;const response=await (req.method==='GET'?pages:p==='/widget/summary'?endpoint:assertion)(req,k);return within()?response:fail(503)};
 const dispatch=candidate({origin,frameOrigin,rateKey,verifiedIngress:true,enabled:true,browser,pool,guard:guardedCloud});
 let active=0;
 return async req=>{
  try{
   if(!within())return fail(503);
   const u=new URL(req.url);
   if(u.origin!==origin||!allowed(u.pathname,req.method)||(u.pathname!=='/embedded'&&u.search)||req.headers.get('host')!==u.host||req.headers.get('x-forwarded-host')!==u.host||req.headers.get('x-forwarded-proto')!=='https'||!isIP(req.headers.get('x-vercel-forwarded-for')||'')||req.headers.has('authorization'))return fail(403);
   if(active>=2)return fail(503);active++;
   try{const result=await dispatch(req);if(!within())return fail(503);if(result.status!==200)return fail(result.status);return result}finally{active--}
  }catch{return fail(503)}
 };
}
module.exports={createGuardedWidgetReview};
