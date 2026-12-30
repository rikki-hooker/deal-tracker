'use strict';
const {exact,token}=require('./service');
const SESSION='__Host-tracker-passkey-session',BIND='__Host-tracker-passkey-binding';
const cookie=(name,value,age)=>name+'='+value+'; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age='+age;
function readCookie(req,name){const m=(req.headers.get('cookie')||'').split(';').map(x=>x.trim()).filter(x=>x.startsWith(name+'='));return m.length===1&&token(m[0].slice(name.length+1))?m[0].slice(name.length+1):null}
const headers={'Cache-Control':'no-store','Referrer-Policy':'no-referrer','X-Content-Type-Options':'nosniff','Content-Security-Policy':"default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"};
function reply(status,body,cookies=[],location){const h=new Headers(headers);for(const c of cookies)h.append('Set-Cookie',c);if(location){h.set('Location',location);return new Response(null,{status,headers:h})}return Response.json(body,{status,headers:h})}
const bad=status=>reply(status,{error:'Unavailable'});
const paths=new Set(['/passkey/start','/passkey/complete','/passkey/enroll/start','/passkey/enroll/register','/passkey/enroll/possession','/session/ready','/session/resume','/logout','/records']);
const record=p=>/^\/records\/[1-9]\d*(?:\/history)?$/.test(p);
// Mount exclusively behind v049/vercel-adapter and guardedCloud. No HTTP operator routes.
function sessionHandler({origin,auth,route,limit,fields,enrollmentAllowed=false,enrollmentOnly=false,presentationOnly=false}){
 if(new URL(origin).origin!==origin||!origin.startsWith('https:')||typeof route!=='function'||typeof limit!=='function')throw Error('Configuration');
 return async(req,key)=>{try{
  const u=new URL(req.url),p=u.pathname,m=req.method;
  if(u.origin!==origin||u.search||req.headers.has('authorization')||(!paths.has(p)&&!record(p))||typeof key!=='string'||!/^[a-f0-9]{64}$/.test(key))return bad(403);
  // A second boundary prevents session or business dispatch if an enrollment-only caller is misrouted.
  if(enrollmentOnly&&(!enrollmentAllowed||m!=='POST'||!['/logout','/passkey/enroll/start','/passkey/enroll/register','/passkey/enroll/possession'].includes(p)))return bad(403);
  if(presentationOnly&&(enrollmentAllowed||!((m==='GET'&&['/session/ready','/records'].includes(p))||(m==='POST'&&['/logout','/passkey/start','/passkey/complete'].includes(p)))))return bad(403);
  const site=req.headers.get('sec-fetch-site');
  if(m==='GET'){if(!['same-origin','none'].includes(site)||req.headers.has('origin')&&req.headers.get('origin')!==origin)return bad(403)}
  else if(!['POST','PATCH'].includes(m)||site!=='same-origin'||req.headers.get('origin')!==origin||req.headers.get('content-type')!=='application/json'||req.headers.get('x-tracker-request')!=='1')return bad(403);
  // Count authenticated and denied requests by provider-verified IP and fixed pilot scope.
  if(!await limit('pk:'+key,60)||!await limit('pk:scope',120))return bad(429);
  let b={};if(m!=='GET'){const text=await req.text();if(Buffer.byteLength(text)>16384)return bad(413);try{b=JSON.parse(text)}catch{return bad(400)}if(!b||typeof b!=='object'||Array.isArray(b))return bad(400)}
  const t=readCookie(req,SESSION),binding=readCookie(req,BIND);
  if(p==='/passkey/start'&&m==='POST'){if(t||binding||!exact(b,'context,signature'))return bad(403);const x=await auth.begin(b);if(!token(x.binding))return bad(503);return reply(200,{options:x.options},[cookie(BIND,x.binding,120)])}
  if(p==='/passkey/complete'&&m==='POST'){if(t||!binding||!exact(b,'response'))return bad(403);const issued=await auth.complete(binding,b.response);if(!token(issued))return bad(503);return reply(200,{authenticated:true},[cookie(BIND,'',0),cookie(SESSION,issued,900)])}
  if(p.startsWith('/passkey/enroll/')){if(!enrollmentAllowed||m!=='POST'||t||binding)return bad(403);const method={'/passkey/enroll/start':'enrollStart','/passkey/enroll/register':'enrollRegister','/passkey/enroll/possession':'enrollPossession'}[p];if(!method)return bad(404);return reply(200,await auth[method](b))}
  if(p==='/session/ready'&&m==='GET')return await auth.authenticate(t)?reply(303,null,[],'/workspace'):bad(401);
  if(p==='/logout'&&m==='POST'){if(!exact(b,''))return bad(403);if(t&&!enrollmentOnly)await auth.revoke(t);return reply(200,{ok:true},[cookie(SESSION,'',0),cookie(BIND,'',0)])}
  if(p==='/session/resume'&&m!=='POST'||p.startsWith('/passkey/')||p==='/session/ready'||p==='/logout')return bad(405);
  // Existing endpoint receives ONLY the passkey-specific HttpOnly session.
  const h=Object.fromEntries(req.headers);if(t)h.authorization='Bearer '+t;
  const result=await route({method:m,path:p,headers:h,body:b,trustedRateKey:'pk-route:'+key});
  if(p==='/records'&&result.status===200)result.data.fields=fields;
  return reply(result.status,result.data);
 }catch(e){return bad(e.message==='Denied'?403:503)}};
}
module.exports={sessionHandler,readCookie,cookie,SESSION,BIND,paths,record};
