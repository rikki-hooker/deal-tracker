'use strict';
const p=new URLSearchParams(location.search),link=document.getElementById('launch');
if([...p.keys()].sort().join(',')==='context,signature'&&p.get('context')&&p.get('signature')){
 const target=new URL('/launch',location.origin);target.hash=new URLSearchParams({context:p.get('context'),signature:p.get('signature')}).toString();
 link.href=target.href;link.hidden=false;history.replaceState(null,'','/embedded');
}else document.getElementById('status').textContent='Launch unavailable. Reopen from the contact profile.';
