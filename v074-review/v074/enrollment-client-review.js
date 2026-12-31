'use strict';
// Held enrollment UI: never issues or relays a session, never stores a capability.
(function(root){
 const check=b=>{if(!b)throw Error('Enrollment unavailable')};
 const exact=(o,k)=>o&&typeof o==='object'&&!Array.isArray(o)&&Object.keys(o).sort().join(',')===k;
 const b64=b=>{let s='';for(const v of new Uint8Array(b))s+=String.fromCharCode(v);return btoa(s).replaceAll('+','-').replaceAll('/','_').replaceAll('=','')};
 function decode(s,max=4096){check(typeof s==='string'&&s.length>0&&s.length<=max&&/^[A-Za-z0-9_-]+$/.test(s));const a=Uint8Array.from(atob(s.replaceAll('-','+').replaceAll('_','/')),c=>c.charCodeAt(0));check(b64(a)===s);return a}
 function token(s){return typeof s==='string'&&s.length===43&&decode(s,43).length===32}
 function parse(s){
  check(typeof s==='string'&&s.length<=12500);const p=new URLSearchParams(s);check([...p.keys()].sort().join(',')==='context,signature');
  const context=p.get('context'),signature=p.get('signature');check(context&&context.length<=12000&&/^[A-Za-z0-9_-]+={0,2}$/.test(context)&&/^[a-f0-9]{64}$/i.test(signature));return {context,signature};
 }
 function registration(o,host){
  check(o&&token(o.challenge)&&o.rp?.id===host&&typeof o.rp.name==='string'&&o.rp.name.length<=80&&token(o.user?.id)&&typeof o.user.name==='string'&&typeof o.user.displayName==='string'&&o.user.name.length<=80&&o.user.displayName.length<=80&&o.attestation==='none'&&o.authenticatorSelection?.residentKey==='required'&&o.authenticatorSelection?.userVerification==='required'&&Array.isArray(o.pubKeyCredParams)&&o.pubKeyCredParams.length===1&&o.pubKeyCredParams[0].alg===-7&&o.pubKeyCredParams[0].type==='public-key'&&Number.isFinite(o.timeout)&&o.timeout>0&&o.timeout<=60000&&Array.isArray(o.excludeCredentials)&&o.excludeCredentials.length===0);
  return {rp:{id:host,name:o.rp.name},user:{id:decode(o.user.id,43),name:o.user.name,displayName:o.user.displayName},challenge:decode(o.challenge,43),pubKeyCredParams:[{type:'public-key',alg:-7}],attestation:'none',timeout:o.timeout,excludeCredentials:[],authenticatorSelection:{residentKey:'required',requireResidentKey:true,userVerification:'required'}};
 }
 function possession(o,host,id){
  check(o&&token(o.challenge)&&o.rpId===host&&o.userVerification==='required'&&Number.isFinite(o.timeout)&&o.timeout>0&&o.timeout<=60000&&Array.isArray(o.allowCredentials)&&o.allowCredentials.length===1&&o.allowCredentials[0].id===id&&o.allowCredentials[0].type==='public-key');
  return {challenge:decode(o.challenge,43),rpId:host,userVerification:'required',timeout:o.timeout,allowCredentials:[{id:decode(id,128),type:'public-key'}]};
 }
 function serialize(c,create){
  check(c?.type==='public-key'&&c.response&&c.id===b64(c.rawId)&&decode(c.id,128).length>0);
  const r=c.response,encoded={clientDataJSON:b64(r.clientDataJSON)};
  if(create){encoded.attestationObject=b64(r.attestationObject);encoded.transports=typeof r.getTransports==='function'?r.getTransports().filter(x=>['usb','nfc','ble','internal','hybrid','smart-card'].includes(x)):[]}
  else{encoded.authenticatorData=b64(r.authenticatorData);encoded.signature=b64(r.signature);encoded.userHandle=r.userHandle===null?null:b64(r.userHandle)}
  check(Object.entries(encoded).every(([k,v])=>k==='transports'?Array.isArray(v)&&v.length<=6:v===null||typeof v==='string'&&v.length>0&&v.length<=(k==='attestationObject'?12000:4096)));
  return {id:c.id,rawId:c.id,type:'public-key',response:encoded,clientExtensionResults:{}};
 }
 function embed({win,button,status}){
  try{check(win.top!==win&&win.isSecureContext);const launch=parse(win.location.search);win.history.replaceState(null,'',win.location.pathname);
   button.hidden=false;button.addEventListener('click',()=>{const u=new URL('/enrollment/popup',win.location.origin);u.hash=new URLSearchParams(launch).toString();win.open(u.href,'_blank','noopener,popup,width=500,height=650');status.textContent='Continue in the secure enrollment window.'});return true;
  }catch{button.hidden=true;status.textContent='Reopen Deal Tracker from the contact profile.';return false}
 }
 function popup({win,input,button,status,receipt,send=win.fetch.bind(win)}){
  let launch;try{check(win.top===win&&win.isSecureContext&&win.location.search===''&&win.opener===null);launch=parse(win.location.hash.slice(1));win.history.replaceState(null,'',win.location.pathname)}
  catch{input.value='';input.disabled=true;button.hidden=true;status.textContent='Reopen enrollment from the contact profile.';return null}
  let active=false,used=false,stopped=false;const abort=new AbortController();
  const clear=()=>{input.value='';input.disabled=true;button.disabled=true;stopped=true;abort.abort();launch=null};
  win.addEventListener('pagehide',clear);
  async function post(path,payload){check(!stopped);const r=await send(new URL(path,win.location.origin).href,{method:'POST',credentials:'omit',redirect:'error',cache:'no-store',referrerPolicy:'no-referrer',headers:{'Content-Type':'application/json','X-Tracker-Request':'1'},body:JSON.stringify(payload),signal:abort.signal});check(r?.ok&&r.status===200&&!r.redirected&&!stopped);return r.json()}
  async function run(){
   if(active||used||stopped)return false;
   let cap=input.value;input.value='';
   try{check(token(cap))}catch{cap='';status.textContent='Enter the one-time enrollment code.';return false}
   active=true;used=true;input.disabled=true;button.disabled=true;status.textContent='Creating passkey…';
   try{
    const start=await post('/enrollment/start',{...launch,cap});check(exact(start,'options'));
    const created=serialize(await win.navigator.credentials.create({publicKey:registration(start.options,win.location.hostname),signal:abort.signal}),true);
    const next=await post('/enrollment/register',{...launch,cap,response:created});check(exact(next,'options'));
    status.textContent='Verify possession of the new passkey…';
    const verified=serialize(await win.navigator.credentials.get({publicKey:possession(next.options,win.location.hostname,created.id),signal:abort.signal}),false);
    const done=await post('/enrollment/possess',{...launch,cap,response:verified});check(exact(done,'fingerprint,pending')&&done.pending===true&&/^[a-f0-9]{64}$/.test(done.fingerprint));
    receipt.textContent=done.fingerprint;status.textContent='Passkey verified. Independent approval is still required. No business access granted.';return true;
   }catch{receipt.textContent='';status.textContent='Enrollment unavailable. Request a fresh approved enrollment code.';return false}
   finally{cap='';launch=null;active=false;clear()}
  }
  button.hidden=false;button.addEventListener('click',()=>{void run()});return {run};
 }
 const api={parse,registration,possession,serialize,embed,popup};
 if(typeof module!=='undefined')module.exports=api;else root.TrackerEnrollment=Object.freeze(api);
})(typeof globalThis!=='undefined'?globalThis:this);
