'use strict';
const button=document.getElementById('connect'),status=document.getElementById('status');
let p=new URLSearchParams(location.hash.slice(1));
history.replaceState(null,'','/launch');
async function post(path,body){const r=await fetch(path,{method:'POST',headers:{'Content-Type':'application/json','X-Tracker-Request':'1'},body:JSON.stringify(body),cache:'no-store'});if(!r.ok)throw Error('Denied');return r.json()}
if(window.top!==window.self||[...p.keys()].sort().join(',')!=='context,signature'||!p.get('context')||!p.get('signature'))status.textContent='Reopen Deal Tracker from the contact profile.';
else{
 button.hidden=false;button.onclick=async()=>{button.disabled=true;
 try{await post('/logout',{});const {url}=await post('/oauth/start',{context:p.get('context'),signature:p.get('signature')});const u=new URL(url);
 if(u.origin!=='https://app.followupboss.com'||u.pathname!=='/oauth/authorize')throw Error('Denied');
 p=null;location.assign(u.href);
 }catch{p=null;status.textContent='Authorization unavailable. Reopen from Follow Up Boss.'}
 };
}
