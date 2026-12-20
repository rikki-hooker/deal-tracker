const {isIP}=require('node:net'),{Readable}=require('node:stream');
// No provider attestation is assumed. Exact peer IPs and a single overwritten client-IP
// header are acceptable only after the hosting owner independently proves this contract.
function verifiedProxy({approved=false,peers=[]}={}){
 if(!approved)return ()=>null;
 if(!Array.isArray(peers)||!peers.length||peers.some(p=>!isIP(p)))throw Error('Configuration');
 const exact=new Set(peers);
 return req=>{const peer=req.socket.remoteAddress;if(!exact.has(peer)||req.headers['x-forwarded-proto']!=='https')return null;const ip=req.headers['x-forwarded-for'];return typeof ip==='string'&&isIP(ip)?ip:null}
}
function renderAdapter({origin,dispatch,verify=()=>null,probe=async()=>false,monitor,clock=Date.now,maxActive=4}){
 const host=new URL(origin).host;if(new URL(origin).origin!==origin||!origin.startsWith('https://')||!Number.isSafeInteger(maxActive)||maxActive<1||maxActive>4)throw Error('Configuration');
 let accepting=true,probePending=null;const active=new Set();
 const json=(status,data)=>Response.json(data,{status,headers:{'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer'}});
 const unavailable=()=>json(503,{error:'Unavailable'}),denied=()=>json(403,{error:'Denied'});
 function send(res,r){if(res.destroyed)return;for(const [k,v] of r.headers)if(k!=='set-cookie')res.setHeader(k,v);const cookies=r.headers.getSetCookie();if(cookies.length)res.setHeader('Set-Cookie',cookies);res.writeHead(r.status);if(!r.body)return res.end();return new Promise((resolve,reject)=>{const stream=Readable.fromWeb(r.body);stream.on('error',reject);res.once('close',resolve);res.once('finish',resolve);stream.pipe(res)})}
 function safeHeaders(req){const seen=new Set();for(let i=0;i<req.rawHeaders.length;i+=2){const k=req.rawHeaders[i].toLowerCase();if(['host','content-length','transfer-encoding','cookie','origin','authorization','x-forwarded-for','x-forwarded-proto','x-tracker-request'].includes(k)){if(seen.has(k))return false;seen.add(k)}}return true}
 async function health(){if(!accepting)return false;if(!probePending){probePending=Promise.resolve().then(probe).then(Boolean,()=>false).finally(()=>{probePending=null})}return probePending}
 async function handle(req,res){
  const start=clock();let status=503,kind='request',done,pending;
  try{
   if(!accepting){res.setHeader('Connection','close');return await send(res,unavailable())}
   if(req.headers.host!==host||!safeHeaders(req)||typeof req.url!=='string'||req.url.length>9000||!/^\/(?!\/)/.test(req.url)||/[\\#\x00-\x20]/.test(req.url)){status=403;return await send(res,denied())}
   if(req.method==='GET'&&req.url==='/healthz'){kind='health';status=await health()?200:503;return await send(res,json(status,{ok:status===200}))}
   const ip=verify(req);if(!ip||!isIP(ip)||typeof dispatch!=='function'){status=503;return await send(res,unavailable())}
   if(active.size>=maxActive){status=503;return await send(res,unavailable())}
   pending=new Promise(r=>done=r);active.add(pending);
   const headers=new Headers();for(const [k,v] of Object.entries(req.headers)){if(k.startsWith('x-forwarded-')||k.startsWith('x-vercel-')||k==='forwarded'||k==='connection'||k==='transfer-encoding'||v===undefined)continue;headers.set(k,Array.isArray(v)?v.join(', '):v)}
   // Internal normalized gateway contract: never trust caller-supplied Vercel headers.
   headers.set('x-forwarded-proto','https');headers.set('x-vercel-forwarded-for',ip);
   const method=req.method;if(!['GET','POST','PATCH'].includes(method)){status=405;return await send(res,json(status,{error:'Method not allowed'}))}
   // GET bodies are not accepted; Node handles the framing before dispatch.
   if(method==='GET'&&(req.headers['transfer-encoding']||Number(req.headers['content-length']||0)!==0)){status=400;return await send(res,json(status,{error:'Invalid body'}))}
   const r=await dispatch(new Request(origin+req.url,{method,headers,...(method==='GET'?{}:{body:Readable.toWeb(req),duplex:'half'})}));status=r.status;await send(res,r);
  }catch{if(!res.headersSent)await send(res,unavailable());else res.destroy()}finally{if(pending){active.delete(pending);done()}try{monitor?.record(kind,status,Math.max(0,clock()-start))}catch{}}
 }
 return {handle,async drain(){accepting=false;await Promise.all([...active]);try{monitor?.record('shutdown',200,0)}catch{}},status:()=>({accepting,active:active.size})};
}
module.exports={renderAdapter,verifiedProxy};
