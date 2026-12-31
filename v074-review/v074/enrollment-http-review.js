'use strict';
// Reserved-origin isolated rehearsal. This is not a mounted Vercel/FUB route.
// Business routes are never admitted here, even when their gate is open.
const {candidate}=require('../../v049/vercel-adapter');
const {KEY,NAMESPACE,SLOTS}=require('../../v072/admission');
const {isIP}=require('node:net');
const {createPolicy}=require('./multi-contact-review');
const {createEnrollmentPagesReview,PAGE_PATHS}=require('./enrollment-pages-review');
const PATHS=Object.freeze(['/enrollment/start','/enrollment/register','/enrollment/possess']);
const headers={'Cache-Control':'no-store','Referrer-Policy':'no-referrer','X-Content-Type-Options':'nosniff','Content-Security-Policy':"default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"};
const fail=s=>Response.json({error:'Unavailable'},{status:s,headers});
const check=b=>{if(!b)throw Error('Unavailable')};
const exact=(o,k)=>o&&typeof o==='object'&&!Array.isArray(o)&&Object.keys(o).sort().join(',')===k;
const cap=s=>typeof s==='string'&&/^[A-Za-z0-9_-]{43}$/.test(s)&&Buffer.from(s,'base64url').toString('base64url')===s;
async function closedEnrollmentGuard(pool,work){
 const c=await pool.connect();let held=false,slot=null,discard=false;
 try{
  held=(await c.query('SELECT pg_try_advisory_lock_shared($1) AS ok',[KEY])).rows[0]?.ok===true;
  if(!held)return fail(503);
  const read=async()=>{const r=await c.query('SELECT enabled,draining FROM tracker_release_gate WHERE id=1');return r.rows.length===1&&r.rows[0].enabled===false&&r.rows[0].draining===false};
  if(!await read())return fail(503);
  for(let i=1;i<=SLOTS;i++)if((await c.query('SELECT pg_try_advisory_lock($1,$2) AS ok',[NAMESPACE,i])).rows[0]?.ok===true){slot=i;break}
  if(slot===null)return fail(503);
  const r=await work();return await read()?r:fail(503);
 }catch{discard=true;return fail(503)}
 finally{
  if(slot!==null)try{if((await c.query('SELECT pg_advisory_unlock($1,$2) AS ok',[NAMESPACE,slot])).rows[0]?.ok!==true)discard=true}catch{discard=true}
  if(held)try{if((await c.query('SELECT pg_advisory_unlock_shared($1) AS ok',[KEY])).rows[0]?.ok!==true)discard=true}catch{discard=true}
  c.release(discard);
 }
}
function createEnrollmentHttpReview({input,origin,rateKey,pool,service,limit,pagesEnabled=false,frameOrigin,verifyContext,clock=Date.now}){
 const policy=createPolicy(input),o=new URL(origin);
 check(o.origin===origin&&o.protocol==='https:'&&o.hostname.endsWith('.example')&&Buffer.isBuffer(rateKey)&&rateKey.length===32&&typeof pool?.connect==='function'&&['begin','register','possess'].every(k=>typeof service?.[k]==='function')&&typeof limit==='function');
 check(typeof pagesEnabled==='boolean');
 const pages=pagesEnabled?createEnrollmentPagesReview({input,origin,frameOrigin,verifyContext,limit,clock}):null;
 const within=()=>{const n=clock();return Number.isSafeInteger(n)&&n>=policy.issuedAt&&n<policy.expiresAt};
 const browser=async(req,k)=>{
  try{
   if(!within())return fail(503);
   if(req.method==='GET')return pages?pages(req,k):fail(403);
   if(!await limit('v074-enrollment:'+k,12)||!await limit('v074-enrollment:scope',24))return fail(429);
   // candidate has already bounded and timed the original stream.
   let b;try{b=await req.json()}catch{return fail(400)}
   const p=new URL(req.url).pathname;
   if(!exact(b,p===PATHS[0]?'cap,context,signature':'cap,context,response,signature')||!cap(b.cap)||typeof b.context!=='string'||!b.context||b.context.length>12000||typeof b.signature!=='string'||!b.signature||b.signature.length>512)return fail(403);
   if(p!==PATHS[0]&&(!b.response||typeof b.response!=='object'||Array.isArray(b.response)))return fail(403);
   const result=await service[p===PATHS[0]?'begin':p===PATHS[1]?'register':'possess'](b);
   if(!within())return fail(503);
   if(p===PATHS[2]){check(exact(result,'fingerprint,pending')&&result.pending===true&&/^[a-f0-9]{64}$/.test(result.fingerprint));return Response.json({pending:true,fingerprint:result.fingerprint},{headers})}
   check(result&&typeof result==='object'&&cap(result.challenge));
   // Explicitly allowlist outputs: never reflect a service receipt, token or capability.
   const keys=p===PATHS[0]?['rp','user','challenge','pubKeyCredParams','timeout','attestation','excludeCredentials','authenticatorSelection','extensions']:['rpId','challenge','allowCredentials','timeout','userVerification','extensions'];
   const options=Object.fromEntries(keys.filter(k=>Object.hasOwn(result,k)).map(k=>[k,result[k]]));
   return Response.json({options},{headers});
  }catch{return fail(403)}
 };
 const dispatch=candidate({origin,rateKey,verifiedIngress:true,enabled:true,browser,pool,guard:closedEnrollmentGuard});
 let active=0;
 return async req=>{
  try{
   if(!within())return fail(503);
   const u=new URL(req.url),h=req.headers;
   const get=req.method==='GET'&&pagesEnabled&&PAGE_PATHS.includes(u.pathname),post=req.method==='POST'&&PATHS.includes(u.pathname);
   if((!get&&!post)||u.origin!==origin||(u.pathname!=='/embedded'&&u.search)||h.get('host')!==u.host||h.get('x-forwarded-host')!==u.host||h.get('x-forwarded-proto')!=='https'||!isIP(h.get('x-vercel-forwarded-for')||'')||h.has('authorization'))return fail(403);
   if(post&&(h.has('cookie')||h.get('origin')!==origin||h.get('sec-fetch-site')!=='same-origin'||h.get('content-type')!=='application/json'||h.get('x-tracker-request')!=='1'))return fail(403);
   if(active>=2)return fail(503);active++;
   try{const r=await dispatch(req);return within()&&r.status===200?r:fail(within()?r.status:503)}finally{active--}
  }catch{return fail(503)}
 };
}
module.exports={createEnrollmentHttpReview,closedEnrollmentGuard,PATHS};
