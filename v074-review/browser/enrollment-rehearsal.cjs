'use strict';
// Local-only virtual authenticator; no live FUB, credentials or database.
const a=require('node:assert/strict'),http=require('node:http'),crypto=require('node:crypto');
const {chromium}=require('playwright'),lib=require('@simplewebauthn/server');
const {markup,csp,bundle}=require('../v074/enrollment-pages-review');
const raw=Buffer.from(JSON.stringify({context:'person',account:{id:11},user:{id:22},person:{id:33}})).toString('base64url'),sig=crypto.createHmac('sha256','synthetic-enrollment-fixture').update(raw).digest('hex'),launch={context:raw,signature:sig};
const cap=crypto.randomBytes(32).toString('base64url'),handle=crypto.randomBytes(32),fingerprint='a'.repeat(64);
let stage=0,challenge,credential,posts=[],requests=[],origin;
const reply=(res,status,body)=>{res.writeHead(status,{'Content-Type':'application/json','Cache-Control':'no-store','Referrer-Policy':'no-referrer'});res.end(JSON.stringify(body))};
async function post(req,res,p){
 try{
  a.equal(req.headers.origin,origin);a.equal(req.headers['sec-fetch-site'],'same-origin');a.equal(req.headers['x-tracker-request'],'1');a.equal(req.headers.cookie,undefined);
  let n=0,chunks=[];for await(const c of req){n+=c.length;if(n>16384)return reply(res,413,{error:'Unavailable'});chunks.push(c)}
  const b=JSON.parse(Buffer.concat(chunks));a.equal(b.cap,cap);a.equal(b.context,raw);a.equal(b.signature,sig);posts.push(p);
  if(p==='/enrollment/start'&&stage===0){
   const options=await lib.generateRegistrationOptions({rpID:'localhost',rpName:'Fictional Deal Tracker',userName:'fixture-owner',userID:handle,attestationType:'none',supportedAlgorithmIDs:[-7],authenticatorSelection:{residentKey:'required',userVerification:'required'},timeout:60000});
   challenge=options.challenge;stage=1;return reply(res,200,{options});
  }
  if(p==='/enrollment/register'&&stage===1){
   const v=await lib.verifyRegistrationResponse({response:b.response,expectedChallenge:challenge,expectedOrigin:origin,expectedRPID:'localhost',requireUserVerification:true,supportedAlgorithmIDs:[-7]});
   a.equal(v.verified,true);a.equal(v.registrationInfo.userVerified,true);credential=v.registrationInfo.credential;
   const options=await lib.generateAuthenticationOptions({rpID:'localhost',allowCredentials:[{id:credential.id}],userVerification:'required',timeout:60000});challenge=options.challenge;stage=2;return reply(res,200,{options});
  }
  if(p==='/enrollment/possess'&&stage===2){
   const v=await lib.verifyAuthenticationResponse({response:b.response,expectedChallenge:challenge,expectedOrigin:origin,expectedRPID:'localhost',requireUserVerification:true,credential});a.equal(v.verified,true);a.equal(v.authenticationInfo.userVerified,true);stage=3;return reply(res,200,{pending:true,fingerprint});
  }
  return reply(res,403,{error:'Unavailable'});
 }catch{return reply(res,403,{error:'Unavailable'})}
}
const server=http.createServer((req,res)=>{
 const url=new URL(req.url,'http://localhost'),p=url.pathname;
 requests.push(req.url);if(req.method==='POST'){void post(req,res,p);return}
 const base={'Cache-Control':'no-store','Referrer-Policy':'no-referrer','X-Content-Type-Options':'nosniff'};
 if(p==='/parent'){res.writeHead(200,{'Content-Type':'text/html',...base});return res.end('<iframe id="widget" sandbox="allow-scripts allow-same-origin allow-popups allow-popups-to-escape-sandbox" src="'+origin+'/embedded?'+new URLSearchParams(launch)+'"></iframe>')}
 if(p==='/embedded'||p==='/enrollment/popup'){const k=p==='/embedded'?'embedded':'popup';res.writeHead(200,{'Content-Type':'text/html',...base,'Content-Security-Policy':csp(k,'http://127.0.0.1:'+server.address().port)});return res.end(markup(k))}
 if(p==='/enrollment/client.js'){res.writeHead(200,{'Content-Type':'application/javascript',...base});return res.end(bundle())}
 return reply(res,404,{error:'Unavailable'});
});
(async()=>{
 let browser;
 try{
  await new Promise((resolve,reject)=>{server.once('error',reject);server.listen(0,'127.0.0.1',resolve)});origin='http://localhost:'+server.address().port;
  browser=await chromium.launch({headless:true,args:['--no-sandbox']});const ctx=await browser.newContext(),page=await ctx.newPage(),errors=[];
  await ctx.route('**/*',r=>{const u=new URL(r.request().url());return ['127.0.0.1','localhost'].includes(u.hostname)&&u.port===String(server.address().port)?r.continue():r.abort()});
  await page.goto('http://127.0.0.1:'+server.address().port+'/parent');const frame=page.frameLocator('#widget');
  await frame.locator('#open').waitFor({state:'visible'});a.match(await frame.locator('body').innerText(),/Transaction details remain unavailable/);
  const next=ctx.waitForEvent('page');await frame.locator('#open').click();const popup=await next;await popup.waitForLoadState();popup.on('pageerror',e=>errors.push(e.message));
  await popup.locator('#open').waitFor({state:'visible'});a.equal(await popup.evaluate(()=>window.opener===null&&window.top===window&&location.hash===''),true);
  const cdp=await ctx.newCDPSession(popup);await cdp.send('WebAuthn.enable');
  await cdp.send('WebAuthn.addVirtualAuthenticator',{options:{protocol:'ctap2',transport:'internal',hasResidentKey:true,hasUserVerification:true,isUserVerified:true,automaticPresenceSimulation:true}});
  await popup.locator('#cap').fill(cap);await popup.locator('#open').click();
  await popup.locator('#status').getByText('Passkey verified. Independent approval is still required. No business access granted.').waitFor({timeout:20000});
  a.equal(await popup.locator('#receipt').innerText(),fingerprint);a.equal(await popup.locator('#cap').inputValue(),'');a.equal(await popup.locator('#open').isDisabled(),true);
  a.deepEqual(posts,['/enrollment/start','/enrollment/register','/enrollment/possess']);a.equal(stage,3);a.ok(requests.every(u=>!u.includes(cap)));a.equal(await popup.evaluate(()=>localStorage.length+sessionStorage.length),0);a.deepEqual(await ctx.cookies(),[]);a.deepEqual(errors,[]);
  a.ok(!(await frame.locator('body').innerText()).includes(fingerprint));
  console.log('V074_FICTIONAL_BROWSER_ENROLLMENT_POSSESSION_PENDING_APPROVAL_PASS');
 }finally{if(browser)await browser.close();server.close()}
})().catch(()=>{console.error('V074_FICTIONAL_BROWSER_ENROLLMENT_FAILED');process.exitCode=1});
