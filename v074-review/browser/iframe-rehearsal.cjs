'use strict';
// Browser rehearsal with fictional data only. Simulates FUB's sandbox, not actual FUB auth.
const assert=require('node:assert/strict'),http=require('node:http'),fs=require('node:fs'),path=require('node:path');
const {chromium}=require('playwright');
const crypto=require('node:crypto'),webauthn=require('@simplewebauthn/server');
const root=path.join(__dirname,'..');
const fixture={id:44,property:'123 Fiction Avenue',status:'Pending',side:'Buyer',price:510000,closing:'2027-01-08',progress:50,deadlines:[{label:'Closing',date:'2027-01-08',state:'later'}],sections:[{label:'Earnest money',done:2,total:2}]};
const local=path=>fs.readFileSync(path,'utf8');
// Generated virtual authenticator and synthetic server adapter. Never a real credential.
const keypair=crypto.generateKeyPairSync('ec',{namedCurve:'prime256v1'}),jwk=keypair.publicKey.export({format:'jwk'});
const credentialId=crypto.randomBytes(32),credentialB64=credentialId.toString('base64url'),publicKey=Buffer.concat([Buffer.from('a5010203262001215820','hex'),Buffer.from(jwk.x,'base64url'),Buffer.from('225820','hex'),Buffer.from(jwk.y,'base64url')]);
const contextRaw=Buffer.from(JSON.stringify({context:'person',account:{id:11},user:{id:22},person:{id:33}})).toString('base64url'),signature=crypto.createHmac('sha256','fictional-browser-only').update(contextRaw).digest('hex'),launch={context:contextRaw,signature};
let binding=null,challenge=null,session=null,accepted=0,posts=[];
const cookie=(name,value,age)=>name+'='+value+'; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age='+age;
const read=(req,name)=>(req.headers.cookie||'').split(';').map(x=>x.trim()).filter(x=>x.startsWith(name+'=')).map(x=>x.slice(name.length+1));
async function handlePost(req,res,p,origin){
 const reply=(status,body,cookies=[])=>{res.writeHead(status,{'Content-Type':'application/json','Cache-Control':'no-store','Set-Cookie':cookies});res.end(JSON.stringify(body))};
 try{
  if(req.headers.origin!==origin||req.headers['sec-fetch-site']!=='same-origin'||req.headers['content-type']!=='application/json'||req.headers['x-tracker-request']!=='1')return reply(403,{error:'Unavailable'});
  let bytes=0,parts=[];for await(const c of req){bytes+=c.length;if(bytes>16384)return reply(413,{error:'Unavailable'});parts.push(c)}
  const b=JSON.parse(Buffer.concat(parts).toString('utf8'));posts.push(p);
  if(p==='/logout'){binding=null;challenge=null;session=null;return reply(200,{ok:true},[cookie('fixture-binding','',0),cookie('fixture-session','',0)])}
  if(b.context!==launch.context||b.signature!==launch.signature)return reply(403,{error:'Unavailable'});
  if(p==='/passkey/start'){
   binding=crypto.randomBytes(32).toString('base64url');challenge=crypto.randomBytes(32).toString('base64url');
   const options=await webauthn.generateAuthenticationOptions({rpID:'localhost',challenge:Buffer.from(challenge,'base64url'),allowCredentials:[{id:credentialB64}],userVerification:'required',timeout:60000});
   return reply(200,{options},[cookie('fixture-binding',binding,60)]);
  }
  if(p==='/passkey/complete'){
   const c=read(req,'fixture-binding');if(!binding||c.length!==1||c[0]!==binding)return reply(403,{error:'Unavailable'});
   const proof=await webauthn.verifyAuthenticationResponse({response:b.response,expectedChallenge:challenge,expectedOrigin:origin,expectedRPID:'localhost',requireUserVerification:true,credential:{id:credentialB64,publicKey,counter:0}});
   if(!proof.verified||!proof.authenticationInfo.userVerified)return reply(403,{error:'Unavailable'});
   accepted++;binding=null;challenge=null;session=crypto.randomBytes(32).toString('base64url');return reply(200,{authenticated:true},[cookie('fixture-binding','',0),cookie('fixture-session',session,900)]);
  }
  if(p==='/widget/summary'){const c=read(req,'fixture-session');if(!session||c.length!==1||c[0]!==session)return reply(403,{error:'Unavailable'});return reply(200,{expiresAt:Date.now()+3000,records:[fixture]})}
  return reply(404,{error:'Unavailable'});
 }catch{return reply(403,{error:'Unavailable'})}
}
const server=http.createServer((req,res)=>{
 const port=server.address().port,p=new URL(req.url,'http://localhost').pathname;
 let body,script=false;
 if(req.method==='POST'){void handlePost(req,res,p,'http://localhost:'+port);return;}
 if(p==='/parent')body='<html><title>Fictional frame simulation</title><iframe id="widget" sandbox="allow-scripts allow-forms allow-same-origin allow-popups allow-popups-to-escape-sandbox allow-downloads" src="http://localhost:'+port+'/embed"></iframe></html>';
 else if(p==='/embed')body='<html><button id="open">Open secure sign-in</button><p id="status"></p><main id="result"></main><script src="/summary.js"></script><script src="/client.js"></script><script src="/embed-init.js"></script></html>';
 else if(p==='/parent-auth')body='<html><title>Fictional authenticated frame</title><iframe id="widget" sandbox="allow-scripts allow-forms allow-same-origin allow-popups allow-popups-to-escape-sandbox allow-downloads" src="http://localhost:'+port+'/embed-auth?'+new URLSearchParams(launch).toString()+'"></iframe></html>';
 else if(p==='/embed-auth')body='<html><button id="open" hidden>Open secure sign-in</button><p id="status"></p><main id="result"></main><script src="/summary.js"></script><script src="/client.js"></script><script src="/popup-client.js"></script><script src="/embed-auth-init.js"></script></html>';
 else if(p==='/widget/popup')body='<html><button id="verify" hidden>Verify passkey</button><p id="status"></p><script src="/summary.js"></script><script src="/client.js"></script><script src="/popup-client.js"></script><script src="/popup-auth-init.js"></script></html>';
 else if(p==='/popup-client.js'){script=true;body='(function(){const module=undefined;\n'+local(path.join(root,'v074/widget-popup-review.js'))+'\n})();'}
 else if(p==='/embed-auth-init.js'){script=true;body="TrackerWidgetPopup.createEmbed({win:window,doc:document,client:TrackerWidgetClient,summary:TrackerWidgetSummary,container:document.getElementById('result'),status:document.getElementById('status'),button:document.getElementById('open')});"}
 else if(p==='/popup-auth-init.js'){script=true;body="TrackerWidgetPopup.createPopup({win:window,client:TrackerWidgetClient,summary:TrackerWidgetSummary,button:document.getElementById('verify'),status:document.getElementById('status')});"}
 else if(p==='/summary.js'){script=true;body='const module={exports:{}};\n'+local(path.join(root,'v074/widget-summary.js'))+'\nwindow.TrackerWidgetSummary=module.exports;'}
 else if(p==='/client.js'){script=true;body='(function(){const module=undefined;\n'+local(path.join(root,'v074/widget-client.js'))+'\n})();'}
 else if(p==='/embed-init.js'){script=true;body="const ctl=TrackerWidgetClient.controller({win:window,doc:document,container:document.getElementById('result'),status:document.getElementById('status'),accept:TrackerWidgetSummary.acceptMessage,makeNonce:()=>{const b=new Uint8Array(32);crypto.getRandomValues(b);return btoa(String.fromCharCode(...b)).replaceAll('+','-').replaceAll('/','_').replaceAll('=','')},openPopup:n=>window.open('/popup#'+n,'tracker-fiction','popup,width=500,height=600')});document.getElementById('open').onclick=()=>ctl.start();";}
 else if(p==='/popup')body='<html><p>Synthetic auth adapter; no actual passkeys.</p><button id="send">Send fictional summary</button><script src="/client.js"></script><script src="/popup-init.js"></script></html>';
 else if(p==='/popup-init.js'){script=true;body="document.getElementById('send').onclick=()=>{const result={expiresAt:Date.now()+3000,records:"+JSON.stringify([fixture])+"};document.body.dataset.relay=String(TrackerWidgetClient.relay(window,location.hash.slice(1),result));window.close()};"}
 else {res.writeHead(404);return res.end()}
 const headers={'Content-Type':script?'application/javascript':'text/html;charset=utf-8','Cache-Control':'no-store','Referrer-Policy':'no-referrer','X-Content-Type-Options':'nosniff'};
 if(p==='/embed'||p==='/embed-auth')headers['Content-Security-Policy']="default-src 'none'; script-src 'self'; frame-ancestors http://127.0.0.1:"+port+"; connect-src 'self'; base-uri 'none'; form-action 'none'; object-src 'none'";
 if(p==='/widget/popup')headers['Content-Security-Policy']="default-src 'none'; script-src 'self'; frame-ancestors 'none'; connect-src 'self'; base-uri 'none'; form-action 'none'; object-src 'none'";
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
  // Real browser WebAuthn assertion from an escaped top-level popup, generated virtual
  // authenticator only. No production API or hosted app is contacted.
  await parent.goto('http://127.0.0.1:'+server.address().port+'/parent-auth');
  const realFrame=parent.frameLocator('#widget');
  await realFrame.locator('#open').waitFor({state:'visible'});
  const next=context.waitForEvent('page');await realFrame.locator('#open').click();const authPopup=await next;
  await authPopup.waitForLoadState();authPopup.on('pageerror',e=>errors.push(e.message));
  const cdp=await context.newCDPSession(authPopup);await cdp.send('WebAuthn.enable');
  const {authenticatorId}=await cdp.send('WebAuthn.addVirtualAuthenticator',{options:{protocol:'ctap2',transport:'internal',hasResidentKey:false,hasUserVerification:true,isUserVerified:true,automaticPresenceSimulation:true}});
  await cdp.send('WebAuthn.addCredential',{authenticatorId,credential:{credentialId:credentialId.toString('base64'),isResidentCredential:false,rpId:'localhost',privateKey:keypair.privateKey.export({type:'pkcs8',format:'der'}).toString('base64'),signCount:0}});
  await authPopup.locator('#verify').click();
  await realFrame.locator('#result').getByText('123 Fiction Avenue').waitFor({timeout:15000});
  assert.equal(accepted,1);assert.deepEqual(posts,['/logout','/passkey/start','/passkey/complete','/widget/summary']);
  assert.match(await realFrame.locator('#result').innerText(),/50% complete/);
  assert.equal(await realFrame.locator('#result').evaluate((e,raw)=>e.outerHTML.includes(raw),contextRaw),false);
  await realFrame.locator('#status').getByText('Summary expired. Sign in again.').waitFor({timeout:6000});
  assert.equal(await realFrame.locator('#result').innerText(),'');assert.deepEqual(errors,[]);
  console.log('FICTIONAL_TOP_LEVEL_VIRTUAL_PASSKEY_WIDGET_REHEARSAL_PASS');
 }finally{if(browser)await browser.close();server.close()}
})().catch(e=>{console.error(e.message);process.exitCode=1});
