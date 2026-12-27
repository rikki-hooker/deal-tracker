const assert=require('node:assert/strict'),fs=require('node:fs'),crypto=require('node:crypto'),https=require('node:https');
const {Pool}=require('pg'),{chromium}=require('playwright'),{browserSession,sweepBrowser}=require('../v049/browser-session'),{candidate}=require('../v049/vercel-adapter'),{stop}=require('../v049/barrier');
const {readinessCandidate}=require('../v050/candidate'),{renderAdapter}=require('../v051/render-adapter');
const {compose}=require('./pilot');
const {atomic}=require('../v047/atomic'),{authorization}=require('../v047/authorization'),{credentials}=require('../v047/credentials'),{vault}=require('../v046/vault'),{createStorage}=require('../v043/storage'),{fields}=require('../demo-data.json');
(async()=>{
 assert.equal(process.env.GITHUB_ACTIONS,'true');const u=new URL(process.env.TEST_DATABASE_URL);assert.equal(u.hostname,'localhost');assert.equal(u.pathname,'/tracker_test');
 const admin=new Pool({connectionString:u.href});const login=(name,password,max=5)=>{const x=new URL(u);x.username=name;x.password=password;return new Pool({connectionString:x.href,max,connectionTimeoutMillis:1500})};
 const a=login('fixture_auth','fictional-auth-only'),r=login('fixture_runtime','fictional-runtime-only'),gate=login('fixture_runtime','fictional-runtime-only');let browser,server;
 try{
 for(const p of ['v049/gate.sql','v049/operator.sql','v049/browser.sql'])await admin.query(fs.readFileSync(p,'utf8'));
 if(process.env.V050_CANDIDATE==='1'){await admin.query(fs.readFileSync('v050/gate.sql','utf8'));await admin.query('UPDATE tracker_release_gate SET enabled=true,draining=false')}else await admin.query('UPDATE tracker_release_gate SET enabled=true');await assert.rejects(r.query('SELECT * FROM tracker_browser_handoffs'),/permission denied/);
 const secret=crypto.randomBytes(32).toString('hex'),key=vault(crypto.randomBytes(32)),launchVault=vault(crypto.randomBytes(32));let calls=0,who=2,now=Date.now(),active=true,linked=true,partial=false,dealReads=0;
 const clock=()=>now,member=async c=>active&&c.accountId===1&&c.userId===2&&c.personId===3,transport=async (url,req)=>{assert.equal(req.redirect,'error');if(url==='https://api.followupboss.com/v1/deals?personId=3'){assert.equal(req.method,'GET');assert.equal(req.redirect,'error');dealReads++;return {ok:true,json:async()=>({deals:linked?[{id:4},{id:999}]:[{id:999}],...(partial?{_metadata:{next:'fixture-next'}}:{})})}}assert(['https://app.followupboss.com/oauth/token','https://api.followupboss.com/v1/identity','https://api.followupboss.com/v1/people/3'].includes(url));if(url.endsWith('/token')){calls++;assert.equal(req.method,'POST');assert.equal(req.body.get('grant_type'),'authorization_code');return {ok:true,json:async()=>({access_token:'fixture-access',refresh_token:'fixture-refresh',expires_in:3600})}}return {ok:true,json:async()=>url.endsWith('/identity')?{account:{id:1},user:{id:who}}:{id:3}}};
 const repo=atomic(a,key,clock),cred=credentials({pool:a,vault:key,transport,clientId:'fictional',clientSecret:'fictional',clock});
 server=https.createServer({key:fs.readFileSync('/tmp/tracker-test-key.pem'),cert:fs.readFileSync('/tmp/tracker-test-cert.pem')});await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));const origin='https://127.0.0.1:'+server.address().port;
 const authFactory=(stateStore,checkedMember=member)=>authorization({repo,credentials:cred,transport,system:'fictional',systemKey:'fictional',member:checkedMember,secret,clock,clientId:'fictional',clientSecret:'fictional',redirectUri:origin+'/oauth/callback',stateStore});
 const handler=browserSession({origin,pool:a,launchVault,authFactory,storageFactory:auth=>createStorage(r,auth),ids:async()=>[4],repo,fields,clock});
 const options={origin,frameOrigin:'https://app.followupboss.com',rateKey:crypto.randomBytes(32),browser:handler,enabled:true};const make=process.env.V050_CANDIDATE==='1'?flags=>readinessCandidate({...options,gatePool:gate,authPool:a,runtimePool:r,maxActive:2,...flags}):flags=>candidate({...options,pool:r,...flags});const app=make({verifiedIngress:true});let pilotMode=false,embedForFixture=null;const parentOrigin='https://localhost:'+server.address().port;const pilotApp=compose({mode:'isolated-fixture',origin,frameOrigin:parentOrigin,pilot:{accountId:1,userId:2,personId:3,dealId:4},credentials:cred,transport,system:'fictional',systemKey:'fictional',secret,authFactory,authPool:a,runtimePool:r,gatePool:gate,rateKey:crypto.randomBytes(32),launchVault,repo,clock,verifiedIngress:true,enabled:true});const render=process.env.V051_RENDER==='1'?renderAdapter({origin,dispatch:app,maxActive:2,verify:q=>q.socket.remoteAddress==='127.0.0.1'?'192.0.2.7':null}):null;
 server.on('request',async(q,s)=>{try{
 if(pilotMode&&q.headers.host===new URL(parentOrigin).host&&q.url==='/fixture'&&embedForFixture){const src=embedForFixture.replaceAll('&','&amp;');s.writeHead(200,{'Content-Type':'text/html'});return s.end('<iframe title="Fixture contact" sandbox="allow-scripts allow-forms allow-same-origin allow-popups allow-popups-to-escape-sandbox" src="'+src+'"></iframe>')}
 if(q.url==='/'){s.writeHead(200,{'Content-Type':'text/html','Content-Security-Policy':"default-src 'none'; connect-src 'self'; frame-ancestors 'none'"});return s.end('<title>Isolated fixture</title>')}
 if(render&&!pilotMode)return render.handle(q,s);const chunks=[];for await(const c of q)chunks.push(c);
 const headers={...q.headers,'x-forwarded-proto':'https','x-vercel-forwarded-for':'192.0.2.7'};
 const response=await (pilotMode?pilotApp:app)(new Request(origin+q.url,{method:q.method,headers,body:q.method==='GET'?undefined:Buffer.concat(chunks)}));for(const [k,v] of response.headers)if(k!=='set-cookie')s.setHeader(k,v);const cookies=response.headers.getSetCookie();if(cookies.length)s.setHeader('Set-Cookie',cookies);s.writeHead(response.status);s.end(Buffer.from(await response.arrayBuffer()));
 }catch{s.writeHead(500);s.end()}});
 browser=await chromium.launch();const ctx=await browser.newContext({ignoreHTTPSErrors:true});let providerResponse='approved';
 await ctx.route('**/*',async route=>{const url=new URL(route.request().url());if(url.origin===origin)return route.continue();if(url.origin==='https://app.followupboss.com'&&url.pathname==='/oauth/authorize'){const callback=new URL(url.searchParams.get('redirect_uri'));assert.equal(callback.origin,origin);callback.searchParams.set('state',url.searchParams.get('state'));callback.searchParams.set('response',providerResponse);if(providerResponse==='approved')callback.searchParams.set('code','fictional-code');return route.fulfill({status:302,headers:{location:callback.href},body:''})}return route.abort()});
 const page=await ctx.newPage();const open=()=>page.goto(origin+'/');await open();
 const request=(path,method='GET',body={})=>page.evaluate(async({path,method,body})=>{const r=await fetch(path,{method,headers:method==='GET'?{}:{'Content-Type':'application/json','X-Tracker-Request':'1'},body:method==='GET'?undefined:JSON.stringify(body)});return {status:r.status,data:await r.json()}},{path,method,body});
 const launch=()=>{const context=Buffer.from(JSON.stringify({context:'person',account:{id:1},user:{id:2},person:{id:3},nonce:crypto.randomUUID()})).toString('base64url');return {context,signature:crypto.createHmac('sha256',secret).update(context).digest('hex')}};
 // Additional real Chromium launch/dashboard acceptance using only intercepted FUB and ephemeral PostgreSQL.
 pilotMode=true;
 const pc=await browser.newContext({ignoreHTTPSErrors:true});
 try{
 const signedPilot=launch(),embed=new URL(origin+'/embedded');embed.search=new URLSearchParams(signedPilot).toString();embedForFixture=embed.href;
 await pc.route('**/*',async route=>{
  const u=new URL(route.request().url());
  if(u.origin===origin)return route.continue();
  if(u.href==='https://eia.followupboss.com/embeddedApps-v1.0.0.js')return route.fulfill({status:200,contentType:'application/javascript',body:'/* offline SDK fixture */'});
  if(u.origin===parentOrigin&&u.pathname==='/fixture')return route.continue();
  if(u.origin==='https://app.followupboss.com'&&u.pathname==='/oauth/authorize'){
   const cb=new URL(u.searchParams.get('redirect_uri'));assert.equal(cb.origin,origin);cb.searchParams.set('state',u.searchParams.get('state'));cb.searchParams.set('response','approved');cb.searchParams.set('code','fictional-code');return route.fulfill({status:302,headers:{location:cb.href},body:''});
  }
  return route.abort();
 });
 const pp=await pc.newPage();const errors=[];const evidence=[];pc.on('response',r=>{try{const u=new URL(r.url());if(u.origin===origin&&['/embedded','/embed.js','/launch','/launch.js','/workspace','/pilot.js','/pilot.css','/records','/session/ready','/oauth/callback','/oauth/start','/logout'].includes(u.pathname))evidence.push(u.pathname+':'+r.status())}catch{}});pc.on('requestfailed',r=>{try{const u=new URL(r.url());if(u.origin===origin&&['/embedded','/embed.js','/launch','/launch.js','/workspace','/pilot.js','/pilot.css','/records','/session/ready','/oauth/callback','/oauth/start','/logout'].includes(u.pathname))evidence.push(u.pathname+':'+(r.failure()?.errorText||'request-failed'))}catch{}});pp.on('pageerror',e=>errors.push(e.message));
 await pp.goto(origin+'/workspace');assert.equal(await pp.getByRole('button',{name:'Open checklist'}).count(),0);
 const direct=(p,method='GET',body={})=>pp.evaluate(async({p,method,body})=>{const r=await fetch(p,{method,headers:method==='GET'?{}:{'Content-Type':'application/json','X-Tracker-Request':'1'},body:method==='GET'?undefined:JSON.stringify(body)});return {status:r.status,data:await r.json()}},{p,method,body});
 assert.equal((await direct('/records')).status,401);
 assert.equal((await pp.goto(origin+'/embedded?context=bad&signature=bad')).status(),403);
 assert.equal((await pp.goto(embed.href)).status(),200);await pp.getByRole('link',{name:'Open Deal Tracker'}).waitFor({timeout:5000});await pp.goto(parentOrigin+'/fixture');
 const frame=pp.frameLocator('iframe');const link=frame.getByRole('link',{name:'Open Deal Tracker'});
 try{await link.waitFor({timeout:10000})}catch(e){console.log('Fixture route status only:',evidence.join(','));throw e}const [dashboard]=await Promise.all([pc.waitForEvent('page'),link.click()]);dashboard.on('pageerror',e=>errors.push(e.message));
 await dashboard.getByRole('button',{name:'Authorize this contact'}).click();
 try{await dashboard.getByText('Authenticated pilot session',{exact:true}).waitFor({timeout:10000})}catch{
 console.log('Pilot route status only:',evidence.join(','));
 console.log('Pilot browser errors:',errors.map(e=>e.includes('is not defined')?'undefined binding':e.includes('null')?'null access':e.includes('JSON')?'JSON parse':'other').join(','));
 const probe=await dashboard.evaluate(async()=>{const r=await fetch('/records');return {status:r.status,keys:Object.keys(await r.json())}}).catch(()=>({status:'unavailable'}));console.log('Pilot records probe:',JSON.stringify(probe));throw Error('Pilot dashboard authentication/render check failed');
 }
 assert.equal(new URL(dashboard.url()).pathname,'/workspace');assert.equal(new URL(dashboard.url()).hash,'');
 await dashboard.getByRole('button',{name:'Open checklist'}).click();
 await dashboard.getByLabel('Show all 64 fields').check();assert.equal(await dashboard.locator('#detail [id^="field-"]').count(),64);
 assert(await dashboard.getByLabel('Closing Date',{exact:true}).isDisabled());
 const req=(p,method='GET',body={})=>dashboard.evaluate(async({p,method,body})=>{const r=await fetch(p,{method,headers:method==='GET'?{}:{'Content-Type':'application/json','X-Tracker-Request':'1'},body:method==='GET'?undefined:JSON.stringify(body)});return {status:r.status,data:await r.json()}},{p,method,body});
 const before=(await req('/records/4')).data;assert.equal(before.values.length,64);assert.equal((await req('/records/999')).status,403);
 assert.equal((await req('/records/4','PATCH',{revision:before.revision,fieldId:'f05',value:'2027-01-01'})).status,403);
 const due=before.values[26]==='2027-06-15'?'2027-06-16':'2027-06-15';
 const displayed=due.slice(5,7)+'/'+due.slice(8,10)+'/'+due.slice(2,4);
 await dashboard.getByLabel('Earnest Money Due',{exact:true}).fill(displayed);
 await dashboard.getByLabel('Earnest Money Due',{exact:true}).press('Tab');
 await dashboard.getByText('Saved in Deal Tracker',{exact:true}).waitFor();
 const after=(await req('/records/4')).data;assert.equal(after.values[26],due);assert.equal(after.revision,before.revision+1);
 assert.equal((await req('/records/4','PATCH',{revision:before.revision,fieldId:'f27',value:'2027-07-01'})).status,409);
 await dashboard.getByRole('button',{name:'View audit history'}).click();await dashboard.locator('#audit-panel').getByText('Earnest Money Due',{exact:true}).waitFor();
 await dashboard.reload();await dashboard.getByText('Authenticated pilot session',{exact:true}).waitFor();await dashboard.getByRole('button',{name:'Open checklist'}).click();assert.equal(await dashboard.getByLabel('Earnest Money Due',{exact:true}).inputValue(),displayed);
 assert.notEqual((await req('/records','POST',{fictional:true})).status,200);
 linked=false;assert.equal((await req('/records/4')).status,403);assert.equal((await req('/records')).data.records.length,0);linked=true;
 partial=true;assert.equal((await req('/records')).status,503);partial=false;
 await dashboard.getByRole('button',{name:'Sign out'}).click();await dashboard.getByText('Signed out. Reopen from Follow Up Boss.',{exact:true}).waitFor();assert.equal((await req('/records')).status,401);
 assert(dealReads>0);assert.deepEqual(errors,[]);
 console.log('V0.7.0 isolated actual Chromium iframe-to-first-party consent, 64-field dashboard, scoped FUB GET-only link, read-only native fields, checklist edit/conflict/audit/persistence, revoked link and logout passed');
 }finally{await pc.close();pilotMode=false;calls=0}
 const start=async(body=launch())=>{const x=await request('/oauth/start','POST',body);assert.equal(x.status,200);assert.deepEqual(Object.keys(x.data),['url']);return x.data.url};
 const cb=url=>origin+'/oauth/callback?state='+new URL(url).searchParams.get('state')+'&code=fictional-code&response=approved';
 assert.equal((await request('/records')).status,401);assert.equal((await request('/oauth/complete','POST',{})).status,404);
 assert.equal((await request('/oauth/start','POST',{...launch(),binding:'injected'})).status,403);
 const signed=launch(),url=await start(signed);const cookies=await ctx.cookies();const binding=cookies.find(c=>c.name==='__Host-tracker-oauth');assert(binding?.httpOnly&&binding.secure&&binding.sameSite==='Lax');assert.equal(await page.evaluate(()=>document.cookie),'');
 const other=await browser.newContext({ignoreHTTPSErrors:true});const outsider=await other.newPage();assert.equal((await outsider.goto(cb(url))).status(),403);await other.close();assert.equal(calls,0);
 assert.equal((await page.goto(cb(url)+'&state='+new URL(url).searchParams.get('state'))).status(),403);assert.equal(calls,0);
 assert.equal((await page.goto(url)).status(),200);assert.equal(new URL(page.url()).pathname,'/session/ready');assert.equal(calls,1);
 const session=(await ctx.cookies()).find(c=>c.name==='__Host-tracker-session');assert(session?.secure&&session.httpOnly&&session.sameSite==='Lax');assert.equal(await page.evaluate(()=>document.cookie),'');
 await open();assert.equal((await request('/session/resume','POST',signed)).status,200);assert.equal((await request('/records/4')).status,200);assert.equal((await request('/records/999')).status,403);
 const record=(await request('/records/4')).data;const newDate=record.values[4]==='2027-05-01'?'2027-05-02':'2027-05-01';assert.equal((await request('/records/4','PATCH',{revision:record.revision,fieldId:'f05',value:newDate})).status,200);assert.equal((await request('/records/4/history')).status,200);
 assert.equal((await request('/logout','POST')).status,200);assert.equal((await request('/records')).status,401);assert.equal((await page.goto(cb(url))).status(),403);await open();
 const pending=await start();const pendingCookie=(await ctx.cookies()).find(c=>c.name==='__Host-tracker-oauth');assert(pendingCookie);const h={host:new URL(origin).host,'x-forwarded-proto':'https','x-vercel-forwarded-for':'192.0.2.7','sec-fetch-mode':'navigate','sec-fetch-dest':'document',cookie:pendingCookie.name+'='+pendingCookie.value};const beforeCalls=calls;const results=await Promise.all([app(new Request(cb(pending),{headers:h})),app(new Request(cb(pending),{headers:h}))]);assert.deepEqual(results.map(x=>x.status).sort(),[303,403]);assert.equal(calls,beforeCalls+1);const delivered=results.find(x=>x.status===303).headers.getSetCookie().find(x=>x.startsWith('__Host-tracker-session='));assert(delivered);const cancelled=await request('/logout','POST');assert.equal(cancelled.status,200);const sessionHeader=delivered.split(';')[0];const deniedRead=await app(new Request(origin+'/records',{headers:{...h,'sec-fetch-site':'same-origin',cookie:sessionHeader}}));assert.equal(deniedRead.status,401);const afterRace=calls;
 providerResponse='denied';const denial=await start();assert.equal((await page.goto(denial)).status(),403);assert.equal(new URL(page.url()).pathname,'/session/denied');assert.equal(calls,afterRace);await open();providerResponse='approved';
 const expired=await start();now+=121000;assert.equal((await page.goto(cb(expired))).status(),403);assert.equal(calls,afterRace);await open();await request('/logout','POST');
 who=99;const wrong=await start();assert.equal((await page.goto(wrong)).status(),403);assert.equal(new URL(page.url()).pathname,'/session/denied');await open();assert.equal((await request('/records')).status,401);who=2;
 const final=await start();assert.equal((await page.goto(final)).status(),200);await open();active=false;assert.equal((await request('/records')).status,401);active=true;
 await repo.disconnect({accountId:1,userId:2,personId:3});assert.equal((await request('/records')).status,401);await request('/logout','POST');
 assert.equal(await sweepBrowser(a,now),0);assert((await sweepBrowser(a,now+3600000))>0);await start();await admin.query('UPDATE tracker_release_gate SET enabled=false');assert.equal((await request('/oauth/start','POST',launch())).status,503);
 const ingress={host:new URL(origin).host,'x-forwarded-proto':'https','x-vercel-forwarded-for':'192.0.2.7'};assert.equal((await make({})(new Request(origin+'/records',{headers:ingress}))).status,503);
 if(render)console.log('V0.5.1 Render-style Node HTTP adapter Chromium integration (isolated TLS fixture) passed');console.log('V0.4.9 Chromium first-party OAuth callback, isolated transport, HttpOnly session, concurrent callback and pending logout cancellation, replay and binding rejection, denied consent, expiry, identity mismatch, records/audit, logout, membership and disconnect, shutdown passed');
 }finally{if(browser)await browser.close();if(server)await new Promise(resolve=>server.close(resolve));await Promise.all([admin.end(),a.end(),r.end(),gate.end()])}
})().catch(e=>{console.error(e.name+': '+e.message);process.exitCode=1});


