'use strict';
// Browser controller for the held inline widget. Never returns a credential or
// session token to the FUB frame; signed context is passed in a URL fragment.
(function(root){
 const check=b=>{if(!b)throw Error('Sign-in unavailable')};
 const noncePattern=/^[A-Za-z0-9_-]{43}$/;
 const hex=/^[a-f0-9]{64}$/i;
 const exact=(o,k)=>o&&typeof o==='object'&&!Array.isArray(o)&&Object.keys(o).sort().join(',')===k;
 function parse(raw,withNonce=false){
  check(typeof raw==='string'&&raw.length<=12500);
  const p=new URLSearchParams(raw),keys=[...p.keys()].sort().join(',');
  check(keys===(withNonce?'context,nonce,signature':'context,signature'));
  const context=p.get('context'),signature=p.get('signature'),nonce=p.get('nonce');
  check(context&&context.length<=12000&&/^[A-Za-z0-9_-]+={0,2}$/.test(context)&&hex.test(signature));
  if(withNonce)check(noncePattern.test(nonce));
  return {launch:{context,signature},...(withNonce?{nonce}:{})};
 }
 function b64(bytes){
  const a=new Uint8Array(bytes);let s='';for(const n of a)s+=String.fromCharCode(n);
  return btoa(s).replaceAll('+','-').replaceAll('/','_').replaceAll('=','');
 }
 function decode(s,max=4096){
  check(typeof s==='string'&&s.length>0&&s.length<=max&&/^[A-Za-z0-9_-]+$/.test(s));
  const a=Uint8Array.from(atob(s.replaceAll('-','+').replaceAll('_','/')),c=>c.charCodeAt(0));
  check(b64(a)===s);return a;
 }
 function generateNonce(win){const b=new Uint8Array(32);win.crypto.getRandomValues(b);return b64(b)}
 function optionsForBrowser(o,hostname){
  check(o&&typeof o==='object'&&noncePattern.test(o.challenge)&&o.rpId===hostname&&o.userVerification==='required'&&Number.isFinite(o.timeout)&&o.timeout>0&&o.timeout<=60000&&Array.isArray(o.allowCredentials)&&o.allowCredentials.length===1);
  const c=o.allowCredentials[0];check(c.type==='public-key');
  return {challenge:decode(o.challenge,43),rpId:o.rpId,userVerification:'required',timeout:o.timeout,allowCredentials:[{type:'public-key',id:decode(c.id,128)}]};
 }
 function serialize(c){
  check(c?.type==='public-key'&&c.response&&typeof c.id==='string'&&c.id===b64(c.rawId));
  const a=c.response;
  const response={clientDataJSON:b64(a.clientDataJSON),authenticatorData:b64(a.authenticatorData),signature:b64(a.signature),userHandle:a.userHandle===null?null:b64(a.userHandle)};
  check(Object.values(response).every(v=>v===null||v.length>0&&v.length<=4096));
  return {id:c.id,rawId:c.id,type:'public-key',response,clientExtensionResults:{}};
 }
 function createEmbed({win,doc,client,summary,container,status,button}){
  try{
   const {launch}=parse(win.location.search);
   win.history.replaceState(null,'',win.location.pathname);
   const ctl=client.controller({win,doc,container,status,accept:summary.acceptMessage,makeNonce:()=>generateNonce(win),openPopup:nonce=>{
    const url=new URL('/widget/popup',win.location.origin);url.hash=new URLSearchParams({...launch,nonce}).toString();
    try{return win.open(url.href,'_blank','popup,width=500,height=650')}catch{return null}
   }});
   button.addEventListener('click',()=>ctl.start());button.hidden=false;status.textContent='Sign in to view transaction details.';return ctl;
  }catch{button.hidden=true;status.textContent='Reopen Deal Tracker from the contact profile.';return null}
 }
 function createPopup({win,client,summary,button,status,send=win.fetch.bind(win),clock=Date.now}){
  let parsed;
  try{check(win.top===win&&win.opener&&win.isSecureContext&&(win.location.protocol==='https:'||['localhost','127.0.0.1'].includes(win.location.hostname)));parsed=parse(win.location.hash.slice(1),true);win.history.replaceState(null,'',win.location.pathname)}
  catch{button.hidden=true;status.textContent='Reopen Deal Tracker from the contact profile.';return null}
  let busy=false,used=false;
  async function post(path,body){
   const r=await send(new URL(path,win.location.origin).href,{method:'POST',credentials:'same-origin',redirect:'error',cache:'no-store',headers:{'Content-Type':'application/json','X-Tracker-Request':'1'},body:JSON.stringify(body)});
   check(r?.ok&&r.status===200&&!r.redirected);return await r.json();
  }
  async function run(){
   if(busy||used)return false;busy=true;button.disabled=true;status.textContent='Verifying your passkey…';
   try{
    const cleared=await post('/logout',{});check(exact(cleared,'ok')&&cleared.ok===true);
    const start=await post('/passkey/start',parsed.launch);check(exact(start,'options'));
    const credential=await win.navigator.credentials.get({publicKey:optionsForBrowser(start.options,win.location.hostname)});
    const completed=await post('/passkey/complete',{...parsed.launch,response:serialize(credential)});check(exact(completed,'authenticated')&&completed.authenticated===true);
    const result=await post('/widget/summary',parsed.launch),now=clock();
    check(exact(result,'expiresAt,records')&&Number.isSafeInteger(result.expiresAt)&&result.expiresAt>now&&result.expiresAt<=now+60000&&Array.isArray(result.records)&&result.records.length===1);
    const safe={expiresAt:result.expiresAt,records:result.records.map(summary.sanitize)};
    check(client.relay(win,parsed.nonce,safe));used=true;status.textContent='Transaction details sent.';win.close();return true;
   }catch{try{await post('/logout',{})}catch{}status.textContent='Sign-in unavailable. Retry from the contact profile.';used=true;return false}
   finally{busy=false;button.disabled=true}
  }
  button.hidden=false;button.addEventListener('click',()=>{void run()});return {run};
 }
 const api={parse,optionsForBrowser,serialize,generateNonce,createEmbed,createPopup};
 if(typeof module!=='undefined')module.exports=api;else root.TrackerWidgetPopup=Object.freeze(api);
})(typeof globalThis!=='undefined'?globalThis:this);
