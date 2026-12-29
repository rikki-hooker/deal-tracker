'use strict';
const assert=require('node:assert/strict'),test=require('node:test');
const {TARGET}=require('../v071/neon-approval');
const {ROLES,checkIdentity}=require('../v072/neon-runtime');
const {BRANCH,ROLE_LIMITS,MIN_BUDGET,inventory,parseConfig,checkReview,createPreviewHandler}=require('./preview');
const now=1700000000000,origin='https://tracker-preview.example.com',frameOrigin='https://app.followupboss.com';
const pilot={accountId:1,userId:2,personId:3,dealId:4};
const review={schema:1,scope:'single-fictional-hosted-preview',branch:BRANCH,origin,frameOrigin,pilot,issuedAt:now-1,expiresAt:now+1000,connectionBudget:MIN_BUDGET,
 evidence:Object.fromEntries(['credentialRotation','recovery','ingress','databaseRoles','schema','pilot','oauth','providerBudget'].map(k=>[k,'a'.repeat(64)]))};
const url=role=>'postgresql://'+ROLES[role]+':fixture-password-only-'+role+'@'+TARGET.host+'/'+TARGET.database+'?sslmode=verify-full&channel_binding=require';
const env={VERCEL:'1',VERCEL_ENV:'preview',VERCEL_GIT_COMMIT_REF:BRANCH,TRACKER_ORIGIN:origin,TRACKER_FRAME_ORIGIN:frameOrigin,FUB_ACCOUNT_ID:'1',FUB_PILOT_USER_ID:'2',FUB_PILOT_PERSON_ID:'3',FUB_PILOT_DEAL_ID:'4',
 FUB_EMBEDDED_APP_SECRET:'fixture-embedded',FUB_SYSTEM:'fixture-system',FUB_SYSTEM_KEY:'fixture-key',FUB_OAUTH_CLIENT_ID:'fixture-client',FUB_OAUTH_CLIENT_SECRET:'fixture-client-secret',
 TRACKER_TOKEN_KEY:'01'.repeat(32),TRACKER_RATE_KEY:'02'.repeat(32),TRACKER_LAUNCH_KEY:'03'.repeat(32),TRACKER_DB_GATE_URL:url('gate'),TRACKER_AUTH_DATABASE_URL:url('auth'),TRACKER_RUNTIME_DATABASE_URL:url('runtime')};
const request=(path='/workspace',extra={})=>new Request(origin+path,{headers:{host:'tracker-preview.example.com','x-forwarded-host':'tracker-preview.example.com','x-forwarded-proto':'https','x-vercel-forwarded-for':'192.0.2.7',...extra}});
test('reuses canonical names; inventory contains statuses, never secret values; legacy flags cannot activate',()=>{
 const cfg=parseConfig(env,review,now);assert.deepEqual(cfg.config.pilot,pilot);assert.equal(cfg.urls.auth,env.TRACKER_AUTH_DATABASE_URL);
 const report=inventory({...env,FUB_API_KEY:'must-not-leak',FUB_LIVE_READS:'true'});assert.ok(report.required.every(x=>x.present));assert.doesNotMatch(JSON.stringify(report),/fixture|must-not-leak/);
 assert.equal(parseConfig({...env,FUB_LIVE_READS:'true',FUB_API_KEY:'unused'},review,now).config.enabled,true);
 for(const patch of [{VERCEL_ENV:'production'},{VERCEL_GIT_COMMIT_REF:'main'},{TRACKER_ORIGIN:'https://alternate.example.com'},{FUB_OAUTH_CLIENT_SECRET:''},{FUB_PILOT_PERSON_ID:'9'},{TRACKER_TOKEN_KEY:env.TRACKER_LAUNCH_KEY},{TRACKER_RUNTIME_DATABASE_URL:env.TRACKER_AUTH_DATABASE_URL}]){
  assert.throws(()=>parseConfig({...env,...patch},review,now),/unavailable|rejected/);
 }
});
test('approval defaults held, exact evidence, budget and bounded expiry required',()=>{
 assert.equal(MIN_BUDGET,30);assert.deepEqual(ROLE_LIMITS,{gate:6,auth:10,runtime:6});
 for(const r of [null,{...review,connectionBudget:29},{...review,expiresAt:now},{...review,expiresAt:now+86400001},{...review,evidence:{}},{...review,branch:'main'}])assert.throws(()=>checkReview(r,now));
});
test('held tracked record and invalid ingress do not read env or create pools',async()=>{
 const forbidden=()=>assert.fail('Unexpected initialization');
 const handler=createPreviewHandler({review:require('./activation.json'),env:forbidden,Pool:forbidden,send:forbidden,clock:()=>now});
 for(const p of ['/','/index.html','/workspace','/oauth/callback','/api/tracker','/demo-data.json','/engine.js','/tracker-build-placeholder.txt','/unknown']){
  const response=await handler(request(p));assert.equal(response.status,503);assert.deepEqual(await response.json(),{error:'Unavailable'});
 }
 const candidate=createPreviewHandler({review,env:forbidden,Pool:forbidden,send:forbidden,clock:()=>now});
 assert.equal((await candidate(request('/workspace',{'x-forwarded-host':'wrong.example.com'}))).status,403);
 assert.equal((await candidate(request('/api/tracker'))).status,403);
});
test('role connection cap is checked on checkout; no unlimited or wrong limit accepted',()=>{
 const base={db:TARGET.database,login:ROLES.auth,session:ROLES.auth,version_num:180007,rolsuper:false,rolbypassrls:false,rolcreaterole:false,rolcreatedb:false,rolreplication:false,rolinherit:true,rolcanlogin:true,schema_create:false,schema_usage:true,neon_superuser:false};
 checkIdentity({...base,rolconnlimit:10},'auth',10);
 for(const n of [-1,0,11])assert.throws(()=>checkIdentity({...base,rolconnlimit:n},'auth',10));
});
test('cold initialization is single-flight; failed probe closes pools and rate-limits retries',async()=>{
 let created=0,closed=0,probed=0,t=now,release;
 class FakePool{constructor(){created++}on(){}async end(){closed++}}
 const wait=new Promise(r=>release=r);
 const handler=createPreviewHandler({review,env:()=>env,Pool:()=>FakePool,send:()=>assert.fail('Network'),clock:()=>t,
 probeRoles:async(_p,opts)=>{probed++;assert.deepEqual(opts,{state:'ready',connectionLimits:ROLE_LIMITS,connectionBudget:30});await wait;return false}});
 const a=handler(request()),b=handler(request());release();assert.equal((await a).status,503);assert.equal((await b).status,503);
 assert.deepEqual([created,closed,probed],[3,3,1]);assert.equal((await handler(request())).status,503);assert.equal(created,3);
 t=now+1001;assert.equal((await handler(request())).status,503);assert.equal(created,3);
});
test('approved simulated preview cold-start dispatches through existing gate; expiry holds immediately',async()=>{
 let created=0,checks=0,enabled=true,t=now,admitted=0;
 class FakePool{
  constructor(c){this.config=c;created++}
  on(){} async end(){}
  async connect(){
   const role=Object.keys(ROLES).find(r=>ROLES[r]===this.config.user);
   assert.equal(role,'gate');const stream={encrypted:true,authorized:true,getProtocol:()=> 'TLSv1.3',getPeerCertificate:()=>({subjectaltname:'DNS:'+TARGET.host})};
   return {connection:{stream},release(){},async query(q){
    if(q.includes('current_database()'))return {rows:[{db:TARGET.database,login:ROLES[role],session:ROLES[role],version_num:180007,rolsuper:false,rolbypassrls:false,rolcreaterole:false,rolcreatedb:false,rolreplication:false,rolinherit:true,rolcanlogin:true,schema_create:false,schema_usage:true,neon_superuser:false,rolconnlimit:ROLE_LIMITS[role]}]};
    if(q.includes('FROM tracker_release_gate'))return {rows:[{enabled,draining:!enabled}]};
    if(q.includes('pg_try_advisory_lock('))admitted++;
    if(q.includes('advisory_lock')||q.includes('advisory_unlock'))return {rows:[{ok:true}]};
    assert.fail('Unexpected SQL');
   }};
  }
 }
 const h=createPreviewHandler({review,env:()=>env,Pool:()=>FakePool,send:()=>assert.fail('Network'),clock:()=>t,probeRoles:async()=>{checks++;return true}});
 const res=await h(request());assert.equal(res.status,200);assert.equal(created,3);assert.equal(checks,1);assert.equal(admitted,1);
 enabled=false;assert.equal((await h(request())).status,503);assert.equal(admitted,1);
 t=review.expiresAt;assert.equal((await h(request())).status,503);assert.equal(created,3);assert.equal(admitted,1);
});

test('accepts observed provider-generated password format only on pinned Neon URLs; arbitrary short, wrong host and duplicate rejected',()=>{
 const gate=env.TRACKER_DB_GATE_URL.replace('fixture-password-only-gate','npg_AbCdEf012345');
 assert.equal(parseConfig({...env,TRACKER_DB_GATE_URL:gate},review,now).urls.gate,gate);
 for(const invalid of [gate.replace('npg_AbCdEf012345','arbitrary-short'),gate.replace(TARGET.host,'example.invalid'),gate.replace(ROLES.gate,ROLES.auth)])assert.throws(()=>parseConfig({...env,TRACKER_DB_GATE_URL:invalid},review,now));
 const auth=env.TRACKER_AUTH_DATABASE_URL.replace('fixture-password-only-auth','npg_AbCdEf012345');
 assert.throws(()=>parseConfig({...env,TRACKER_DB_GATE_URL:gate,TRACKER_AUTH_DATABASE_URL:auth},review,now));
});

test('Vercel build publishes only a fixed nonempty placeholder; its URL redirects before static routing',()=>{
 const fs=require('node:fs'),os=require('node:os'),path=require('node:path'),{spawnSync}=require('node:child_process');
 const cfg=require('../vercel.json');
 assert.equal(cfg.git.deploymentEnabled,false);
 // Hosted Vercel returned a platform 404 for '/' with only the wildcard.
 // Require an explicit root match first; keep all other routing unchanged.
 assert.deepEqual(cfg.rewrites,[{source:'/',destination:'/api/tracker'},{source:'/:path*',destination:'/api/tracker'}]);
 assert.deepEqual(cfg.redirects,[{source:'/tracker-build-placeholder.txt',destination:'/api/tracker',permanent:false}]);
 assert.equal(cfg.outputDirectory,'vercel-preview-static');
 assert.equal(cfg.buildCommand,'node v073/prepare-static-output.js');
 assert.equal(require('./activation.json'),null);
 const sandbox=fs.mkdtempSync(path.join(os.tmpdir(),'tracker-vercel-output-'));
 try{
  // Execute the real configured build script against a fictional checkout.
  fs.mkdirSync(path.join(sandbox,'v073'));
  fs.copyFileSync(path.join(__dirname,'prepare-static-output.js'),path.join(sandbox,'v073','prepare-static-output.js'));
  fs.writeFileSync(path.join(sandbox,'index.html'),'fictional legacy demo');
  fs.writeFileSync(path.join(sandbox,'demo-data.json'),'{}');
  const build=()=>spawnSync(cfg.buildCommand,{cwd:sandbox,shell:true,encoding:'utf8'});
  assert.equal(build().status,0);
  const output=path.join(sandbox,cfg.outputDirectory);
  const marker=path.join(output,'tracker-build-placeholder.txt');
  assert.deepEqual(fs.readdirSync(output),['tracker-build-placeholder.txt']);
  assert.ok(fs.lstatSync(marker).isFile());
  assert.equal(fs.readFileSync(marker,'utf8'),'Unavailable\n');
  assert.equal(fs.readFileSync(path.join(sandbox,'index.html'),'utf8'),'fictional legacy demo');
  assert.equal(build().status,0);
  fs.writeFileSync(path.join(output,'index.html'),'must not publish');
  assert.notEqual(build().status,0);
  fs.unlinkSync(path.join(output,'index.html'));
  fs.writeFileSync(marker,'unexpected content');
  assert.notEqual(build().status,0);
  fs.unlinkSync(marker);
  fs.symlinkSync(path.join(sandbox,'index.html'),marker);
  assert.notEqual(build().status,0);
  fs.unlinkSync(marker);
  fs.rmdirSync(output);
  fs.symlinkSync(sandbox,output,'dir');
  assert.notEqual(build().status,0);
 }finally{fs.rmSync(sandbox,{recursive:true,force:true})}
});
