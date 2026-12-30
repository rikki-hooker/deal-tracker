'use strict';
const $=id=>document.getElementById(id),status=$('status');
let p=new URLSearchParams(location.hash.slice(1));
history.replaceState(null,'','/launch');
const b=s=>Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/')+'='.repeat((4-s.length%4)%4)),c=>c.charCodeAt(0));
const e=x=>btoa(String.fromCharCode(...new Uint8Array(x))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
async function post(path,body){const r=await fetch(path,{method:'POST',headers:{'Content-Type':'application/json','X-Tracker-Request':'1'},body:JSON.stringify(body),cache:'no-store'});if(!r.ok)throw Error('Denied');return r.json()}
const launch=()=>({context:p.get('context'),signature:p.get('signature')});
async function assertion(o){const c=await navigator.credentials.get({publicKey:{...o,challenge:b(o.challenge),allowCredentials:(o.allowCredentials||[]).map(x=>({...x,id:b(x.id)}))}});return {id:c.id,rawId:e(c.rawId),type:c.type,clientExtensionResults:c.getClientExtensionResults(),authenticatorAttachment:c.authenticatorAttachment,response:{clientDataJSON:e(c.response.clientDataJSON),authenticatorData:e(c.response.authenticatorData),signature:e(c.response.signature),userHandle:c.response.userHandle?e(c.response.userHandle):undefined}}}
async function registration(o){const c=await navigator.credentials.create({publicKey:{...o,challenge:b(o.challenge),user:{...o.user,id:b(o.user.id)},excludeCredentials:(o.excludeCredentials||[]).map(x=>({...x,id:b(x.id)}))}});return {id:c.id,rawId:e(c.rawId),type:c.type,clientExtensionResults:c.getClientExtensionResults(),authenticatorAttachment:c.authenticatorAttachment,response:{clientDataJSON:e(c.response.clientDataJSON),attestationObject:e(c.response.attestationObject),transports:c.response.getTransports?.()||[]}}}
function unavailable(){p=null;$('cap').value='';$('approval').hidden=true;status.textContent='Sign-in unavailable. Reopen Deal Tracker from the contact profile.'}
if(window.top!==window.self||!isSecureContext||!navigator.credentials||[...p.keys()].sort().join(',')!=='context,signature'||!p.get('context')||!p.get('signature'))unavailable();
else{
 $('connect').hidden=false;$('enroll').hidden=false;
 $('connect').onclick=async()=>{ $('connect').disabled=true;$('enroll').disabled=true;try{await post('/logout',{});const x=await post('/passkey/start',launch());const response=await assertion(x.options);await post('/passkey/complete',{response});p=null;location.assign('/session/ready')}catch{unavailable()}};
 $('enroll').onclick=()=>{$('approval').hidden=false};
 $('confirm').onclick=async()=>{const cap=$('cap').value;$('cap').value='';$('confirm').disabled=true;$('connect').disabled=true;$('enroll').disabled=true;try{await post('/logout',{});const l=launch(),o=await post('/passkey/enroll/start',{...l,cap}),reg=await registration(o),next=await post('/passkey/enroll/register',{...l,cap,response:reg}),proof=await assertion(next),r=await post('/passkey/enroll/possession',{...l,cap,response:proof});p=null;$('approval').hidden=true;if(!r.pending||!/^[a-f0-9]{64}$/.test(r.fingerprint))throw Error('Denied');status.textContent='Pending independent approval. Credential fingerprint: '+r.fingerprint}catch{unavailable()}};
}
