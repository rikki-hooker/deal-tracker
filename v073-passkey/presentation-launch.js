'use strict';
const $=id=>document.getElementById(id),status=$('status');
let p=new URLSearchParams(location.hash.slice(1));
history.replaceState(null,'','/launch');
const b=s=>Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/')+'='.repeat((4-s.length%4)%4)),c=>c.charCodeAt(0));
const e=x=>btoa(String.fromCharCode(...new Uint8Array(x))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
async function post(path,body){const r=await fetch(path,{method:'POST',headers:{'Content-Type':'application/json','X-Tracker-Request':'1'},body:JSON.stringify(body),cache:'no-store'});if(!r.ok)throw Error('Denied');return r.json()}
const launch=()=>({context:p.get('context'),signature:p.get('signature')});
async function assertion(o){const c=await navigator.credentials.get({publicKey:{...o,challenge:b(o.challenge),allowCredentials:(o.allowCredentials||[]).map(x=>({...x,id:b(x.id)}))}});return {id:c.id,rawId:e(c.rawId),type:c.type,clientExtensionResults:c.getClientExtensionResults(),authenticatorAttachment:c.authenticatorAttachment,response:{clientDataJSON:e(c.response.clientDataJSON),authenticatorData:e(c.response.authenticatorData),signature:e(c.response.signature),userHandle:c.response.userHandle?e(c.response.userHandle):undefined}}}
function unavailable(){p=null;status.textContent='Sign-in unavailable. Reopen Deal Tracker from the contact profile.'}
if(window.top!==window.self||!isSecureContext||!navigator.credentials||[...p.keys()].sort().join(',')!=='context,signature'||!p.get('context')||!p.get('signature'))unavailable();
else{
 $('connect').hidden=false;
 $('connect').onclick=async()=>{ $('connect').disabled=true;try{await post('/logout',{});const x=await post('/passkey/start',launch());const response=await assertion(x.options);await post('/passkey/complete',{response});p=null;location.assign('/session/ready')}catch{unavailable()}};
}
