const assert=require('node:assert/strict'),fs=require('node:fs'),crypto=require('node:crypto'),https=require('node:https');
const {Pool}=require('pg'),{chromium}=require('playwright'),{browserSession}=require('./browser-session'),{candidate}=require('./vercel-adapter'),{stop}=require('./barrier');
const {atomic}=require('../v047/atomic'),{authorization}=require('../v047/authorization'),{credentials}=require('../v047/credentials'),{vault}=require('../v046/vault'),{createStorage}=require('../v043/storage'),{fields}=require('../demo-data.json');
(async()=>{
 assert.equal(process.env.GITHUB_ACTIONS,'true');const u=new URL(process.env.TEST_DATABASE_URL);assert.equal(u.hostname,'localhost');assert.equal(u.pathname,'/tracker_test');
 const admin=new Pool({connectionString:u.href});const login=(name,password)=>{const x=new URL(u);x.username=name;x.password=password;return new Pool({connectionString:x.href})};
 const a=login('fixture_auth','fictional-auth-only'),r=login('fixture_runtime','fictional-runtime-only');let browser,server;
 try{
 for(const p of ['v049/gate.sql','v049/operator.sql','v049/browser.sql'])await admin.query(fs.readFileSync(p,'utf8'));
 await admin.query('UPDATE tracker_release_gate SET enabled=true');await assert.rejects(r.query('SELECT * FROM tracker_browser_handoffs'),/permission denied/);
 const secret=crypto.randomBytes(32).toString('hex'),key=vault(crypto.randomBytes(32)),launchVault=vault(crypto.randomBytes(32));let calls=0,who=2,now=Date.now(),active=true;
 const clock=()=>now,member=async c=>active&&c.accountId===1&&c.userId===2&&c.personId===3,transport=async (url,req)=>{assert.equal(req.redirect,'error');assert(['https://app.followupboss.com/oauth/token','https://api.followupboss.com/v1/identity','https://api.followupboss.com/v1/people/3'].includes(url));if(url.endsWith('/token')){calls++;assert.equal(req.method,'POST');assert.equal(req.body.get('grant_type'),'authorization_code');return {ok:true,json:async()=>({access_token:'fixture-access',refresh_token:'fixture-refresh',expires_in:3600})}}return {ok:true,json:async()=>url.endsWith('/identity')?{account:{id:1},user:{id:who}}:{id:3}}};
 const repo=atomic(a,key,clock),cred=credentials({pool:a,vault:key,transport,clientId:'fictional',clientSecret:'fictional',clock});
 server=https.createServer({key:fs.readFileSync('/tmp/tracker-test-key.pem'),cert:fs.readFileSync('/tmp/tracker-test-cert.pem')});await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));const origin='https://127.0.0.1:'+server.address().port;
 const authFactory=stateStore=>authorization({repo,credentials:cred,transport,system:'fictional',systemKey:'fictional',member,secret,clock,clientId:'fictional',clientSecret:'fictional',redirectUri:origin+'/oauth/callback',stateStore});
 const handler=browserSession({origin,pool:a,launchVault,authFactory,storageFactory:auth=>createStorage(r,auth),ids:async()=>[4],repo,fields,clock});
 const options={origin,frameOrigin:'https://app.followupboss.com',rateKey:crypto.randomBytes(32),browser:handler,pool:r,enabled:true};const app=candidate({...options,verifiedIngress:true});
 server.on('request',async(q,s)=>{try{
 if(q.url==='/'){s.writeHead(200,{'Content-Type':'text/html','Content-Security-Policy':"default-src 'none'; connect-src 'self'; frame-ancestors 'none'"});return s.end('<title>Isolated fixture</title>')}
 const chunks=[];for await(const c of q)chunks.push(c);
 const headers={...q.headers,'x-forwarded-proto':'https','x-vercel-forwarded-for':'192.0.2.7'};
 const response=await app(new Request(origin+q.url,{method:q.method,headers,body:q.method==='GET'?undefined:Buffer.concat(chunks)}));for(const [k,v] of response.headers)if(k!=='set-cookie')s.setHeader(k,v);const cookies=response.headers.getSetCookie();if(cookies.length)s.setHeader('Set-Cookie',cookies);s.writeHead(response.status);s.end(Buffer.from(await response.arrayBuffer()));
 }catch{s.writeHead(500);s.end()}});
 browser=await chromium.launch();const ctx=await browser.newContext({ignoreHTTPSErrors:true});let providerResponse='approved';
 await ctx.route('**/*',async route=>{const url=new URL(route.request().url());if(url.origin===origin)return route.continue();if(url.origin==='https://app.followupboss.com'&&url.pathname==='/oauth/authorize'){const callback=new URL(url.searchParams.get('redirect_uri'));assert.equal(callback.origin,origin);callback.searchParams.set('state',url.searchParams.get('state'));callback.searchParams.set('response',providerResponse);if(providerResponse==='approved')callback.searchParams.set('code','fictional-code');return route.fulfill({status:302,headers:{location:callback.href},body:''})}return route.abort()});
 const page=await ctx.newPage();const open=()=>page.goto(origin+'/');await open();
 const request=(path,method='GET',body={})=>page.evaluate(async({path,method,body})=>{const r=await fetch(path,{method,headers:method==='GET'?{}:{'Content-Type':'application/json','X-Tracker-Request':'1'},body:method==='GET'?undefined:JSON.stringify(body)});return {status:r.status,data:await r.json()}},{path,method,body});
 const launch=()=>{const context=Buffer.from(JSON.stringify({context:'person',account:{id:1},user:{id:2},person:{id:3},nonce:crypto.randomUUID()})).toString('base64url');return {context,signature:crypto.createHmac('sha256',secret).update(context).digest('hex')}};
 const start=async(body=launch())=>{const x=await request('/oauth/start','POST',body);assert.equal(x.status,200);assert.deepEqual(Object.keys(x.data),['url']);return x.data.url};
 const cb=url=>origin+'/oauth/callback?state='+new URL(url).searchParams.get('state')+'&code=fictional-code&response=approved';
 assert.equal((await request('/records')).status,401);assert.equal((await request('/oauth/complete','POST',{})).status,404);
 assert.equal((await request('/oauth/start','POST',{...launch(),binding:'injected'})).status,403);
 const signed=launch(),url=await start(signed);const cookies=await ctx.cookies();const binding=cookies.find(c=>c.name==='__Host-tracker-oauth');assert(binding?.httpOnly&&binding.secure&&binding.sameSite==='Lax');assert.equal(await page.evaluate(()=>document.cookie),'');
 const other=await browser.newContext({ignoreHTTPSErrors:true});const outsider=await other.newPage();assert.equal((await outsider.goto(cb(url))).status(),403);await other.close();assert.equal(calls,0);
 assert.equal((await page.goto(cb(url)+'&state='+new URL(url).searchParams.get('state'))).status(),403);assert.equal(calls,0);
 assert.equal((await page.goto(url)).status(),200);assert.equal(page.url(),origin+'/session/ready');assert.equal(calls,1);
 const session=(await ctx.cookies()).find(c=>c.name==='__Host-tracker-session');assert(session?.secure&&session.httpOnly&&session.sameSite==='Lax');assert.equal(await page.evaluate(()=>document.cookie),'');
 await open();assert.equal((await request('/session/resume','POST',signed)).status,200);assert.equal((await request('/records/4')).status,200);assert.equal((await request('/records/999')).status,403);
 const record=(await request('/records/4')).data;const newDate=record.values[4]==='2027-05-01'?'2027-05-02':'2027-05-01';assert.equal((await request('/records/4','PATCH',{revision:record.revision,fieldId:'f05',value:newDate})).status,200);assert.equal((await request('/records/4/history')).status,200);
 assert.equal((await request('/logout','POST')).status,200);assert.equal((await request('/records')).status,401);assert.equal((await page.goto(cb(url))).status(),403);await open();
 providerResponse='denied';const denial=await start();assert.equal((await page.goto(denial)).status(),403);assert.equal(page.url(),origin+'/session/denied');assert.equal(calls,1);await open();providerResponse='approved';
 const expired=await start();now+=121000;assert.equal((await page.goto(cb(expired))).status(),403);assert.equal(calls,1);await open();await request('/logout','POST');
 who=99;const wrong=await start();assert.equal((await page.goto(wrong)).status(),403);assert.equal(page.url(),origin+'/session/denied');await open();assert.equal((await request('/records')).status,401);who=2;
 const final=await start();assert.equal((await page.goto(final)).status(),200);await open();active=false;assert.equal((await request('/records')).status,401);active=true;
 await repo.disconnect({accountId:1,userId:2,personId:3});assert.equal((await request('/records')).status,401);await request('/logout','POST');
 await admin.query('UPDATE tracker_release_gate SET enabled=false');assert.equal((await request('/oauth/start','POST',launch())).status,503);
 const ingress={host:new URL(origin).host,'x-forwarded-proto':'https','x-vercel-forwarded-for':'192.0.2.7'};assert.equal((await candidate(options)(new Request(origin+'/records',{headers:ingress}))).status,503);
 console.log('V0.4.9 Chromium first-party OAuth callback, isolated transport, HttpOnly session, replay and binding rejection, denied consent, expiry, identity mismatch, records/audit, logout, membership and disconnect, shutdown passed');
 }finally{if(browser)await browser.close();if(server)await new Promise(resolve=>server.close(resolve));await Promise.all([admin.end(),a.end(),r.end()])}
})().catch(e=>{console.error(e.name+': '+e.message);process.exitCode=1});
