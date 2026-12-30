'use strict';
// Browser rehearsal with fictional data only. Simulates FUB's sandbox, not actual FUB auth.
const assert=require('node:assert/strict'),http=require('node:http'),fs=require('node:fs'),path=require('node:path');
const {chromium}=require('playwright');
const root=path.join(__dirname,'..');
const fixture={id:44,property:'123 Fiction Avenue',status:'Pending',side:'Buyer',price:510000,closing:'2027-01-08',progress:50,deadlines:[{label:'Closing',date:'2027-01-08',state:'later'}],sections:[{label:'Earnest money',done:2,total:2}]};
const local=path=>fs.readFileSync(path,'utf8');
const server=http.createServer((req,res)=>{
 const port=server.address().port,p=new URL(req.url,'http://localhost').pathname;
 let body,script=false;
 if(p==='/parent')body='<html><title>Fictional frame simulation</title><iframe id="widget" sandbox="allow-scripts allow-forms allow-same-origin allow-popups allow-popups-to-escape-sandbox allow-downloads" src="http://localhost:'+port+'/embed"></iframe></html>';
 else if(p==='/embed')body='<html><button id="open">Open secure sign-in</button><p id="status"></p><main id="result"></main><script src="/summary.js"></script><script src="/client.js"></script><script src="/embed-init.js"></script></html>';
 else if(p==='/summary.js'){script=true;body='const module={exports:{}};\n'+local(path.join(root,'v074/widget-summary.js'))+'\nwindow.TrackerWidgetSummary=module.exports;'}
 else if(p==='/client.js'){script=true;body='(function(){const module=undefined;\n'+local(path.join(root,'v074/widget-client.js'))+'\n})();'}
 else if(p==='/embed-init.js'){script=true;body="const ctl=TrackerWidgetClient.controller({win:window,doc:document,container:document.getElementById('result'),status:document.getElementById('status'),accept:TrackerWidgetSummary.acceptMessage,makeNonce:()=>{const b=new Uint8Array(32);crypto.getRandomValues(b);return btoa(String.fromCharCode(...b)).replaceAll('+','-').replaceAll('/','_').replaceAll('=','')},openPopup:n=>window.open('/popup#'+n,'tracker-fiction','popup,width=500,height=600')});document.getElementById('open').onclick=()=>ctl.start();";}
 else if(p==='/popup')body='<html><p>Synthetic auth adapter; no actual passkeys.</p><button id="send">Send fictional summary</button><script src="/client.js"></script><script src="/popup-init.js"></script></html>';
 else if(p==='/popup-init.js'){script=true;body="document.getElementById('send').onclick=()=>{const result={expiresAt:Date.now()+3000,records:"+JSON.stringify([fixture])+"};document.body.dataset.relay=String(TrackerWidgetClient.relay(window,location.hash.slice(1),result));window.close()};"}
 else {res.writeHead(404);return res.end()}
 const headers={'Content-Type':script?'application/javascript':'text/html;charset=utf-8','Cache-Control':'no-store','Referrer-Policy':'no-referrer','X-Content-Type-Options':'nosniff'};
 if(p==='/embed')headers['Content-Security-Policy']="default-src 'none'; script-src 'self'; frame-ancestors http://127.0.0.1:"+port+"; connect-src 'self'; base-uri 'none'; form-action 'none'; object-src 'none'";
 res.writeHead(200,headers);res.end(body);
});
(async()=>{
 let browser;
 try{
  await new Promise((resolve,reject)=>{server.once('error',reject);server.listen(0,'127.0.0.1',resolve)});
  browser=await chromium.launch({headless:true,args:['--no-sandbox']});
  const context=await browser.newContext();
  // Restrict every browser request to the local rehearsal.
  await context.route('**/*',route=>{const u=new URL(route.request().url());return ['127.0.0.1','localhost'].includes(u.hostname)&&u.port===String(server.address().port)?route.continue():route.abort()});
  const parent=await context.newPage(),errors=[];parent.on('pageerror',e=>errors.push(e.message));
  await parent.goto('http://127.0.0.1:'+server.address().port+'/parent');
  const frame=parent.frameLocator('#widget');
  assert.equal(await frame.locator('#result').innerText(),'');
  const pp=context.waitForEvent('page');await frame.locator('#open').click();const popup=await pp;
  await popup.waitForLoadState();await popup.locator('#send').click();
  await frame.locator('#result').getByText('123 Fiction Avenue').waitFor({timeout:5000});
  assert.match(await frame.locator('#result').innerText(),/50% complete/);
  assert.match(await frame.locator('#result').innerText(),/Earnest money/);
  await frame.locator('#status').getByText('Summary expired. Sign in again.').waitFor({timeout:6000});
  assert.equal(await frame.locator('#result').innerText(),'');
  assert.deepEqual(errors,[]);
  console.log('FICTIONAL_FUB_SANDBOX_BROWSER_REHEARSAL_PASS');
 }finally{if(browser)await browser.close();server.close()}
})().catch(e=>{console.error(e.message);process.exitCode=1});
