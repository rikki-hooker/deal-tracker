'use strict';
// Static held page and asset assembly. Exact paths only; no production mount.
// Client assets embed no contact context, credentials, session or runtime data.
const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto');
const {createPolicy}=require('./multi-contact-review');
const PATHS=Object.freeze(['/embedded','/widget/popup','/widget/client.js']);
const style=':root{color-scheme:light;font-family:system-ui,sans-serif;color:#19332d;background:#f6f7f2}body{margin:0;padding:12px}main{max-width:640px;margin:auto}h2{font-size:18px;margin:0 0 8px}h3{font-size:16px;margin:0 0 8px}h4{font-size:13px;margin:12px 0 4px}p{font-size:13px;margin:6px 0}button{border:0;border-radius:6px;background:#214a3d;color:white;padding:10px 14px;font:inherit;font-weight:600;cursor:pointer}button:disabled{opacity:.6}button:focus-visible{outline:3px solid #9cbca5;outline-offset:2px}.deal-summary{background:white;border:1px solid #d9e2db;border-radius:8px;padding:12px;margin:12px 0}progress{width:100%;accent-color:#214a3d}ul{font-size:13px;padding-left:20px;margin:4px 0}li{margin:4px 0}';
const styleHash=crypto.createHash('sha256').update(style).digest('base64');
const security={'Cache-Control':'no-store','Referrer-Policy':'no-referrer','X-Content-Type-Options':'nosniff','Permissions-Policy':'camera=(), microphone=(), geolocation=(), payment=()'};
const exact=(a,b)=>a&&typeof a==='object'&&!Array.isArray(a)&&Object.keys(a).sort().join(',')===b;
const check=b=>{if(!b)throw Error('Unavailable')};
const denied=s=>Response.json({error:'Unavailable'},{status:s,headers:{...security,'Content-Security-Policy':"default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"}});
function pageMarkup(kind){
 check(kind==='embedded'||kind==='popup');
 const inner=kind==='embedded'?'<h2>Team Elysse Deal Tracker</h2><button id="open" type="button" hidden>Sign in to view deal</button><p id="status" role="status" aria-live="polite"></p><section id="result" aria-label="Transaction details"></section>':'<h2>Sign in to Deal Tracker</h2><p>Verify your passkey to view the authorized transaction.</p><button id="verify" type="button" hidden>Verify passkey</button><p id="status" role="status" aria-live="polite"></p>';
 return '<!doctype html><html lang="en" data-tracker-page="'+kind+'"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Team Elysse Deal Tracker</title><style>'+style+'</style></head><body><main>'+inner+'</main><script src="/widget/client.js" defer></script></body></html>';
}
function pageCsp(kind,frameOrigin){
 check(kind==='embedded'||kind==='popup');const f=new URL(frameOrigin);check(f.origin===frameOrigin&&['https:','http:'].includes(f.protocol));
 return "default-src 'none'; script-src 'self'; style-src 'sha256-"+styleHash+"'; connect-src 'self'; frame-ancestors "+(kind==='embedded'?frameOrigin:"'none'")+"; base-uri 'none'; form-action 'none'; object-src 'none'";
}
function clientBundle(){
 const local=n=>fs.readFileSync(path.join(__dirname,n),'utf8');
 const summary='(function(){const module={exports:{}};\n'+local('widget-summary.js')+'\nwindow.TrackerWidgetSummary=Object.freeze(module.exports);})();';
 const wrap=n=>'(function(){const module=undefined;\n'+local(n)+'\n})();';
 const init="(function(){const mode=document.documentElement.dataset.trackerPage,button=document.getElementById(mode==='embedded'?'open':'verify'),status=document.getElementById('status'),client=window.TrackerWidgetClient,summary=window.TrackerWidgetSummary,popup=window.TrackerWidgetPopup;if(mode==='embedded')popup.createEmbed({win:window,doc:document,client,summary,container:document.getElementById('result'),status,button});else if(mode==='popup')popup.createPopup({win:window,client,summary,button,status});})();";
 return [summary,wrap('widget-client.js'),wrap('widget-popup-review.js'),init].join('\n;\n');
}
function createWidgetPagesReview({input,origin,frameOrigin,verifyContext,limit,clock=Date.now}){
 const policy=createPolicy(input),o=new URL(origin),f=new URL(frameOrigin);
 check(o.origin===origin&&o.protocol==='https:'&&o.hostname.endsWith('.example')&&f.origin===frameOrigin&&f.protocol==='https:'&&f.hostname.endsWith('.example')&&origin!==frameOrigin);
 check(typeof verifyContext==='function'&&typeof limit==='function');
 const bundle=clientBundle();
 const within=()=>{const n=clock();return Number.isSafeInteger(n)&&n>=policy.issuedAt&&n<policy.expiresAt};
 return async(req,key)=>{
  try{
   if(!within())return denied(503);
   const u=new URL(req.url),p=u.pathname,d=req.headers.get('sec-fetch-dest'),s=req.headers.get('sec-fetch-site');
   if(req.method!=='GET'||u.origin!==origin||!PATHS.includes(p)||req.headers.has('authorization')||req.headers.has('range')||!(/^[a-f0-9]{64}$/.test(key)))return denied(403);
   if(p==='/embedded'){
    if(d!=='iframe'||!['cross-site','same-site','same-origin'].includes(s)||u.search.length>12500||[...u.searchParams.keys()].sort().join(',')!=='context,signature')return denied(403);
   }else if(u.search||s!=='same-origin'||(p==='/widget/popup'?d!=='document':d!=='script'))return denied(403);
   if(!await limit('v074-page:'+key,60)||!await limit('v074-page:scope',120))return denied(429);
   if(p==='/embedded'){
    const launch={context:u.searchParams.get('context'),signature:u.searchParams.get('signature')};
    const c=await verifyContext(launch);
    if(!c||c.context!=='person'||'example'in c||'debugState'in c||c.account?.id!==policy.accountId||c.user?.id!==policy.userId||!policy.grants.some(g=>g.personId===c.person?.id))return denied(403);
   }
   if(!within())return denied(503);
   if(p==='/widget/client.js')return new Response(bundle,{headers:{...security,'Content-Type':'application/javascript; charset=utf-8','Content-Security-Policy':"default-src 'none'; frame-ancestors 'none'"}});
   const kind=p==='/embedded'?'embedded':'popup';
   return new Response(pageMarkup(kind),{headers:{...security,'Content-Type':'text/html; charset=utf-8','Content-Security-Policy':pageCsp(kind,frameOrigin)}});
  }catch{return denied(403)}
 };
}
module.exports={createWidgetPagesReview,PATHS,pageMarkup,pageCsp,clientBundle};
