'use strict';
// Held static pages. No actual FUB SDK mount or production origin permitted.
const fs=require('node:fs'),path=require('node:path'),{createHash}=require('node:crypto');
const {createPolicy}=require('./multi-contact-review');
const PAGE_PATHS=Object.freeze(['/embedded','/enrollment/popup','/enrollment/client.js']);
const headers={'Cache-Control':'no-store','Referrer-Policy':'no-referrer','X-Content-Type-Options':'nosniff','Permissions-Policy':'camera=(), microphone=(), geolocation=(), payment=()'};
const unavailable=s=>Response.json({error:'Unavailable'},{status:s,headers:{...headers,'Content-Security-Policy':"default-src 'none'; frame-ancestors 'none'"}});
const check=b=>{if(!b)throw Error('Unavailable')};
const css=':root{font-family:system-ui,sans-serif;color:#19332d;background:#f6f7f2}body{margin:0;padding:16px}main{max-width:420px;margin:auto}h2{font-size:19px}label{display:block;font-size:14px;margin:12px 0 4px}input{box-sizing:border-box;width:100%;padding:10px;border:1px solid #a4b6ae;border-radius:6px}button{background:#214a3d;color:white;padding:10px 14px;border:0;border-radius:6px;font:inherit;margin:12px 0}button:disabled{opacity:.6}p{font-size:14px}output{overflow-wrap:anywhere;font-family:monospace}';
const hash=createHash('sha256').update(css).digest('base64');
function markup(kind){
 check(kind==='embedded'||kind==='popup');const body=kind==='embedded'?'<h2>Team Elysse Deal Tracker</h2><p>Enrollment only. Transaction details remain unavailable.</p><button id="open" type="button" hidden>Enroll approved passkey</button>':'<h2>Enroll approved passkey</h2><p>Use the one-time code from the authorized operator.</p><label for="cap">Enrollment code</label><input id="cap" type="password" autocomplete="off" autocapitalize="off" spellcheck="false" maxlength="43"><button id="open" type="button" hidden>Enroll passkey</button><output id="receipt" aria-label="Pending approval fingerprint"></output>';
 return '<!doctype html><html lang="en" data-enrollment-page="'+kind+'"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Deal Tracker enrollment</title><style>'+css+'</style></head><body><main>'+body+'<p id="status" role="status" aria-live="polite"></p></main><script src="/enrollment/client.js" defer></script></body></html>';
}
function csp(kind,frame){check(kind==='embedded'||kind==='popup');return "default-src 'none'; script-src 'self'; style-src 'sha256-"+hash+"'; connect-src 'self'; frame-ancestors "+(kind==='embedded'?frame:"'none'")+"; base-uri 'none'; form-action 'none'; object-src 'none'"}
function bundle(){return '(function(){const module=undefined;\n'+fs.readFileSync(path.join(__dirname,'enrollment-client-review.js'),'utf8')+'\n})();\n(function(){const base={win:window,button:document.getElementById("open"),status:document.getElementById("status")};if(document.documentElement.dataset.enrollmentPage==="embedded")TrackerEnrollment.embed(base);else TrackerEnrollment.popup({...base,input:document.getElementById("cap"),receipt:document.getElementById("receipt")});})();'}
function createEnrollmentPagesReview({input,origin,frameOrigin,verifyContext,limit,clock=Date.now}){
 const policy=createPolicy(input),o=new URL(origin),f=new URL(frameOrigin);
 check(o.origin===origin&&o.protocol==='https:'&&o.hostname.endsWith('.example')&&f.origin===frameOrigin&&f.protocol==='https:'&&f.hostname.endsWith('.example')&&f.origin!==o.origin&&typeof verifyContext==='function'&&typeof limit==='function');
 const within=()=>{const n=clock();return Number.isSafeInteger(n)&&n>=policy.issuedAt&&n<policy.expiresAt};
 return async(req,key)=>{
  try{if(!within())return unavailable(503);const u=new URL(req.url),d=req.headers.get('sec-fetch-dest'),s=req.headers.get('sec-fetch-site'),p=u.pathname;
   if(req.method!=='GET'||u.origin!==origin||!PAGE_PATHS.includes(p)||req.headers.has('authorization')||req.headers.has('range')||!(/^[a-f0-9]{64}$/.test(key)))return unavailable(403);
   if(p==='/embedded'){
    if(d!=='iframe'||!['cross-site','same-site','same-origin'].includes(s)||u.search.length>12500||[...u.searchParams.keys()].sort().join(',')!=='context,signature')return unavailable(403);
   }else if(u.search||s!=='same-origin'||(p==='/enrollment/popup'?d!=='document':d!=='script'))return unavailable(403);
   if(!await limit('v074-enrollment-page:'+key,30)||!await limit('v074-enrollment-page:scope',60))return unavailable(429);
   if(p==='/embedded'){
    const x=await verifyContext({context:u.searchParams.get('context'),signature:u.searchParams.get('signature')});
    if(!x||x.context!=='person'||'example'in x||'debugState'in x||x.account?.id!==policy.accountId||x.user?.id!==policy.userId||!policy.grants.some(g=>g.personId===x.person?.id))return unavailable(403);
   }
   if(!within())return unavailable(503);
   if(p==='/enrollment/client.js')return new Response(bundle(),{headers:{...headers,'Content-Type':'application/javascript; charset=utf-8','Content-Security-Policy':"default-src 'none'; frame-ancestors 'none'"}});
   const kind=p==='/embedded'?'embedded':'popup';return new Response(markup(kind),{headers:{...headers,'Content-Type':'text/html; charset=utf-8','Content-Security-Policy':csp(kind,frameOrigin)}});
  }catch{return unavailable(403)}
 };
}
module.exports={createEnrollmentPagesReview,PAGE_PATHS,markup,csp,bundle};
