'use strict';
// Held top-level assertion HTTP adapter. No enrollment, production mount,
// credential provisioning, network or live deployment is authorized here.
const {readCookie,cookie,SESSION,BIND}=require('../../v073-passkey/http');
const {token}=require('../../v073-passkey/service');
const {hash}=require('./multi-contact-passkey-review');
const PATHS=Object.freeze(['/passkey/start','/passkey/complete','/logout']);
const exact=(o,k)=>o&&typeof o==='object'&&!Array.isArray(o)&&Object.keys(o).sort().join(',')===k;
const headers={'Cache-Control':'no-store','Referrer-Policy':'no-referrer','X-Content-Type-Options':'nosniff','Content-Security-Policy':"default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"};
function reply(status,data,cookies=[]){const h=new Headers(headers);for(const c of cookies)h.append('Set-Cookie',c);return Response.json(data,{status,headers:h})}
const fail=s=>reply(s,{error:'Unavailable'});
const check=b=>{if(!b)throw Error('Unavailable')};
function cookieValue(req,name){
 const found=(req.headers.get('cookie')||'').split(';').map(x=>x.trim()).filter(x=>x===name||x.startsWith(name+'='));
 const v=readCookie(req,name);check(found.length===0||found.length===1&&v);return v;
}
function createAssertionHttpReview({origin,policy,service,authenticate,revoke,limit,clock=Date.now}){
 const o=new URL(origin);check(o.origin===origin&&o.protocol==='https:'&&o.hostname.endsWith('.example'));
 check(policy?.targetClass==='isolated-fictional-rehearsal'&&typeof service?.begin==='function'&&typeof service?.complete==='function'&&[authenticate,revoke,limit,clock].every(f=>typeof f==='function'));
 const live=()=>{const n=clock();check(Number.isSafeInteger(n)&&policy.issuedAt<=n&&n<policy.expiresAt);return n};
 const age=expiry=>Math.floor((Math.min(expiry,policy.expiresAt)-live())/1000);
 return async function assertionHttp(req,key){
  let issued=null;
  try{
   live();const u=new URL(req.url);
   if(u.origin!==origin||!PATHS.includes(u.pathname)||u.search||req.method!=='POST'||req.headers.has('authorization')||req.headers.get('origin')!==origin||req.headers.get('sec-fetch-site')!=='same-origin'||req.headers.get('content-type')!=='application/json'||req.headers.get('x-tracker-request')!=='1'||typeof key!=='string'||!/^[a-f0-9]{64}$/.test(key))return fail(403);
   const declared=req.headers.get('content-length');if(declared!==null&&(!/^\d+$/.test(declared)||Number(declared)>16384))return fail(413);
   if(!await limit('v074-pk:'+key,30)||!await limit('v074-pk:scope',60))return fail(429);
   const reader=req.body?.getReader();if(!reader)return fail(400);
   let bytes=0,chunks=[];try{for(;;){const {done,value}=await reader.read();if(done)break;bytes+=value.byteLength;if(bytes>16384){await reader.cancel();return fail(413)}chunks.push(Buffer.from(value))}}finally{reader.releaseLock()}
   let b;try{b=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(Buffer.concat(chunks)))}catch{return fail(400)}
   const session=cookieValue(req,SESSION),binding=cookieValue(req,BIND);
   if(u.pathname==='/logout'){
    if(!exact(b,''))return fail(403);
    if(session){const result=await revoke(hash(session));check(typeof result==='boolean')}
    return reply(200,{ok:true},[cookie(SESSION,'',0),cookie(BIND,'',0)]);
   }
   if(u.pathname==='/passkey/start'){
    if(session||binding||!exact(b,'context,signature'))return fail(403);
    const x=await service.begin(b);check(token(x.binding)&&x.options&&typeof x.options==='object');
    const maxAge=Math.min(60,age(policy.expiresAt));check(maxAge>0);
    return reply(200,{options:x.options},[cookie(BIND,x.binding,maxAge)]);
   }
   if(session||!binding||!exact(b,'context,response,signature'))return fail(403);
   const launch={context:b.context,signature:b.signature};
   issued=await service.complete(binding,launch,b.response);check(token(issued));
   const s=await authenticate(issued);check(s&&s.kind==='passkey'&&s.accountId===policy.accountId&&s.userId===policy.userId&&s.policyDigest===policy.digest&&policy.grants.some(g=>g.personId===s.personId&&g.dealId===s.dealId&&g.generation===s.generation));
   check(Number.isSafeInteger(s.expiresAt)&&s.expiresAt<=policy.expiresAt);
   const maxAge=Math.min(900,age(s.expiresAt));check(maxAge>0);
   const response=reply(200,{authenticated:true},[cookie(BIND,'',0),cookie(SESSION,issued,maxAge)]);issued=null;return response;
  }catch{if(token(issued))try{await revoke(hash(issued))}catch{}return fail(403)}
 };
}
module.exports={createAssertionHttpReview,PATHS};
