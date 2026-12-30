'use strict';
// Proposed browser adapter. Do not mount until same-origin popup and FUB sandbox E2E pass.
// The popup must perform a fresh top-level passkey assertion and a server authorized
// summary request for the original signed contact. No session tokens are relayed.
(function(root){
 const validNonce=n=>typeof n==='string'&&/^[A-Za-z0-9_-]{43}$/.test(n);
 const title=(doc,parent,tag,value)=>{const e=doc.createElement(tag);e.textContent=String(value??'');parent.append(e);return e};
 function render(doc,container,records){
  container.replaceChildren();
  for(const r of records){
   const article=doc.createElement('article');article.className='deal-summary';container.append(article);
   title(doc,article,'h3',r.property);
   title(doc,article,'p',r.side+' · '+r.status);
   title(doc,article,'p','Closing: '+(r.closing||'Unknown'));
   title(doc,article,'p','Purchase price: '+(r.price==null?'Unknown':r.price.toLocaleString('en-US',{style:'currency',currency:'USD'})));
   if(r.progress===null)title(doc,article,'p','No applicable checklist tasks');
   else{const meter=doc.createElement('progress');meter.max=100;meter.value=r.progress;meter.setAttribute('aria-label','Transaction progress');article.append(meter);
    title(doc,article,'p',r.progress+'% complete');}
   if(r.deadlines.length){title(doc,article,'h4','Open deadlines');const ul=doc.createElement('ul');article.append(ul);for(const d of r.deadlines)title(doc,ul,'li',d.label+' · '+d.date+' · '+d.state)}
   if(r.sections.length){title(doc,article,'h4','Checklist');const ul=doc.createElement('ul');article.append(ul);for(const s of r.sections)title(doc,ul,'li',s.label+' · '+s.done+'/'+s.total)}
  }
  if(!records.length)title(doc,container,'p','No authorized transactions for this contact.');
 }
 function controller({win,doc,container,status,accept,openPopup,makeNonce,clock=Date.now}){
  let popup=null,nonce=null,timer=null,expiresAt=0;
  function clear(message){
   if(timer!==null)win.clearTimeout(timer);
   timer=null;expiresAt=0;nonce=null;popup=null;container.replaceChildren();status.textContent=message;
  }
  function onMessage(ev){
   const out=accept(ev,{origin:win.location.origin,popup,nonce,now:clock()});
   if(!out)return;
   // A successful response consumes the nonce, so replay cannot extend exposure.
   nonce=null;popup=null;expiresAt=out.expiresAt;
   render(doc,container,out.records);
   status.textContent='Authorized read-only summary';
   if(timer!==null)win.clearTimeout(timer);
   timer=win.setTimeout(()=>clear('Summary expired. Sign in again.'),Math.max(0,expiresAt-clock()));
  }
  win.addEventListener('message',onMessage);
  win.addEventListener('pagehide',()=>clear('Summary cleared.'));
  doc.addEventListener('visibilitychange',()=>{if(expiresAt&&(doc.hidden||clock()>=expiresAt))clear('Summary cleared. Sign in again.')});
  function start(){
   clear('Opening secure sign-in…');
   nonce=makeNonce();if(!validNonce(nonce)){clear('Sign-in unavailable.');return false}
   popup=openPopup(nonce);
   if(!popup){clear('Allow the secure sign-in popup and retry.');return false;}
   timer=win.setTimeout(()=>clear('Sign-in request expired.'),120000);
   return true;
  }
  return {start,clear,destroy(){clear('Summary cleared.');win.removeEventListener('message',onMessage)}};
 }
 // Popup must derive result from a fresh, server-authenticated and context-bound request.
 function relay(win,nonce,result){
  if(!win.opener||!validNonce(nonce)||!result||!Array.isArray(result.records))return false;
  win.opener.postMessage({type:'tracker-widget-summary-v1',nonce,expiresAt:result.expiresAt,records:result.records},win.location.origin);
  return true;
 }
 const api={render,controller,relay};
 if(typeof module!=='undefined')module.exports=api;else root.TrackerWidgetClient=Object.freeze(api);
})(typeof globalThis!=='undefined'?globalThis:this);
