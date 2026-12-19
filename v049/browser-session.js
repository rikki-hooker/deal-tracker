// First-party browser flow. Mount ONLY behind the verified-ingress adapter and shared gate.
const crypto=require('node:crypto');
const {hash}=require('../v045/auth'),{stateStore}=require('../v045/oauth-state');
const {endpoints}=require('../v046/endpoints'),{locked}=require('../v047/atomic');
const BIND='__Host-tracker-oauth',SESSION='__Host-tracker-session';
const valid=t=>typeof t==='string'&&/^[A-Za-z0-9_-]{43}$/.test(t);
const token=()=>crypto.randomBytes(32).toString('base64url');
const cookie=(name,value,age)=>`${name}=${value}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=${age}`;
function readCookie(req,name){const matches=(req.headers.get('cookie')||'').split(';').map(x=>x.trim()).filter(x=>x.startsWith(name+'='));return matches.length===1&&valid(matches[0].slice(name.length+1))?matches[0].slice(name.length+1):null}
const security={'Cache-Control':'no-store','Referrer-Policy':'no-referrer','X-Content-Type-Options':'nosniff','Content-Security-Policy':"default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"};
function reply(status,data,cookies=[],location){const headers=new Headers(security);for(const c of cookies)headers.append('Set-Cookie',c);if(location){headers.set('Location',location);return new Response(null,{status,headers})}headers.set('Content-Type','application/json');return new Response(JSON.stringify(data),{status,headers})}
// Encrypt signed launch material with a separate key. Store it alongside the existing state,
// so expiry, one-time consumption and scope disconnect apply to both in the same row.
function browserSession({origin,pool,launchVault,authFactory,storageFactory,ids,repo,fields,clock=Date.now}){
 if(new URL(origin).origin!==origin||!origin.startsWith('https://'))throw Error('Configuration');
 const states=stateStore(pool),auth=authFactory(states),storage=storageFactory(auth.authenticate),route=endpoints({auth,storage,repo,origin,ids,clock});
 const denied=()=>reply(403,{error:'Denied'}),clearBind=()=>cookie(BIND,'',0),clearSession=()=>cookie(SESSION,'',0);
 return async (req,trustedRateKey)=>{try{
  const u=new URL(req.url),path=u.pathname,method=req.method;
  if(u.origin!==origin||req.headers.has('authorization'))return denied();
  if(path==='/oauth/callback'){
   if(method!=='GET'||u.search.length>8192||req.headers.get('sec-fetch-mode')!=='navigate'||req.headers.get('sec-fetch-dest')!=='document')return denied();
   const keys=[...u.searchParams.keys()];if(keys.some(k=>!['state','code','response'].includes(k))||new Set(keys).size!==keys.length)return denied();
   const state=u.searchParams.get('state'),code=u.searchParams.get('code'),response=u.searchParams.get('response'),binding=readCookie(req,BIND);
   if(!valid(state)||!binding||!['approved','denied'].includes(response)||(response==='approved'?(!code||code.length>4096):code!==null))return denied();
   if(!await repo.limit('callback:'+trustedRateKey,clock(),30))return reply(429,{error:'Rate limit'});
   const d=hash(state),b=hash(binding);let issued;try{return await locked(pool,'browser:'+b,async db=>{
   const handoff=(await db.query('SELECT session_digest FROM tracker_browser_handoffs WHERE binding=$1 AND expires>$2',[b,clock()])).rows[0];if(!handoff||handoff.session_digest)return denied();
   const saved=(await pool.query('SELECT claims FROM tracker_oauth_states WHERE digest=$1 AND binding=$2 AND expires>$3',[d,b,clock()])).rows[0];
   if(!saved?.claims?._browserLaunch)return denied();
   if(response==='denied'){if(!await states.take(d,b,clock()))return denied();await db.query('DELETE FROM tracker_browser_handoffs WHERE binding=$1',[b]);return reply(303,null,[clearBind()],'/session/denied')}
   const launch=launchVault.open(saved.claims._browserLaunch,'oauth-launch:'+d+':'+b);
   try{issued=await auth.complete({...launch,binding,state,code,response},true)}catch{const h=(await db.query('DELETE FROM tracker_browser_handoffs WHERE binding=$1 RETURNING session_digest',[b])).rows[0];if(h?.session_digest)await db.query('DELETE FROM tracker_sessions WHERE digest=$1',[h.session_digest]);return reply(303,null,[clearBind()],'/session/denied')}
   const published=(await db.query('SELECT session_digest FROM tracker_browser_handoffs WHERE binding=$1',[b])).rows[0];if(published?.session_digest!==hash(issued))throw Error('Unavailable');return reply(303,null,[clearBind(),cookie(SESSION,issued,900)],'/session/ready');
   })}catch(e){if(issued)await auth.revoke(issued);throw e}
  }
  if(!u.search&&method==='GET'&&path==='/session/ready'){if(!await repo.limit('ready:'+trustedRateKey,clock(),60))return reply(429,{error:'Rate limit'});return await auth.authenticate(readCookie(req,SESSION))?reply(200,{authenticated:true}):reply(401,{error:'Denied'})}
  if(!u.search&&method==='GET'&&path==='/session/denied')return denied();
  if(u.search||req.headers.get('sec-fetch-site')!=='same-origin'&&req.headers.get('sec-fetch-site')!=='none')return denied();
  if(!['GET','POST','PATCH'].includes(method))return reply(405,{error:'Method not allowed'});
  const headers=Object.fromEntries(req.headers),session=readCookie(req,SESSION);
  if(method!=='GET'&&(headers.origin!==origin||headers['content-type']!=='application/json'||headers['x-tracker-request']!=='1'))return denied();
  let body={};if(method!=='GET'){try{body=await req.json();if(!body||typeof body!=='object'||Array.isArray(body))return denied()}catch{return reply(400,{error:'Invalid body'})}}
  if(path==='/oauth/start'&&method==='POST'){
   if(!await repo.limit('start:'+trustedRateKey,clock(),15))return reply(429,{error:'Rate limit'});
   if(session||readCookie(req,BIND)||Object.keys(body).sort().join(',')!=='context,signature')return denied();
   const binding=token(),bound={...states,put(d,s){return states.put(d,{...s,claims:{...s.claims,_browserLaunch:launchVault.seal({context:body.context,signature:body.signature},'oauth-launch:'+d+':'+s.binding)}})}};
   const url=await authFactory(bound).begin({...body,binding});await pool.query('INSERT INTO tracker_browser_handoffs VALUES($1,$2,NULL)',[hash(binding),clock()+120000]);return reply(200,{url},[cookie(BIND,binding,120)]);
  }
  if(path==='/oauth/complete'||path==='/oauth/start')return reply(404,{error:'Not found'});
  if(!/^\/(?:session\/resume|logout|records(?:\/[1-9]\d*(?:\/history)?)?)$/.test(path))return reply(404,{error:'Not found'});
  if(path==='/logout'&&method==='POST'){
   // Revoke even expired/invalid upstream grants; do not require successful upstream identity.
   if(session)await auth.revoke(session);
   const binding=readCookie(req,BIND);if(binding){const b=hash(binding);await locked(pool,'browser:'+b,async db=>{const h=(await db.query('DELETE FROM tracker_browser_handoffs WHERE binding=$1 RETURNING session_digest',[b])).rows[0];if(h?.session_digest)await db.query('DELETE FROM tracker_sessions WHERE digest=$1',[h.session_digest]);await db.query('DELETE FROM tracker_oauth_states WHERE binding=$1',[b])})}
   return reply(200,{ok:true},[clearSession(),clearBind()]);
  }
  const result=await route({method,path,headers:{...headers,...(session?{authorization:'Bearer '+session}:{})},body,trustedRateKey});
  if(path==='/records'&&result.status===200&&fields)result.data.fields=fields;
  return reply(result.status,result.data);
 }catch(e){return e.message==='Denied'?denied():reply(503,{error:'Unavailable'})}};
}
// Retain spent handoffs for the full maximum session lifetime before sweeping.
async function sweepBrowser(pool,now=Date.now()){if(!Number.isSafeInteger(now))throw Error('Configuration');return (await pool.query('DELETE FROM tracker_browser_handoffs WHERE expires<$1',[now-900000])).rowCount}
module.exports={browserSession,sweepBrowser};

