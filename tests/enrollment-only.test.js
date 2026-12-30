'use strict';
const test=require('node:test'),a=require('node:assert/strict'),crypto=require('node:crypto');
const {SCOPE,permits,guardedClosedEnrollment}=require('../v073-passkey/enrollment-admission');
const {guardedCloud,KEY,NAMESPACE}=require('../v072/admission');
const {candidate}=require('../v049/vercel-adapter');
const {createPreview,reviewOK}=require('../v073-passkey/preview');
const {fnames,tables}=require('../v073-passkey/probe');
const origin='https://tracker.example.invalid',frameOrigin='https://pilot.followupboss.com',now=1798641000000;
const pilot={accountId:1,userId:2,personId:3,dealId:4};
const digest=s=>crypto.createHash('sha256').update(s).digest('hex');
const defs=fnames.map(n=>[n,'synthetic definition '+n]);
const E=['credentialRotation','recovery','ingress','databaseRoles','schema','pilot','passkey','providerIdentity','providerBudget','functionFingerprint'];
const record={schema:1,branch:'v0.7.3-passkey-preparation',scope:SCOPE,origin,frameOrigin,pilot,issuedAt:now-1000,expiresAt:now+3600000,evidence:Object.fromEntries(E.map(k=>[k,k==='functionFingerprint'?digest(JSON.stringify(defs)):'a'.repeat(64)])),connectionBudget:30,enrollmentAllowed:true};
const req=(p,method='GET',body={})=>new Request(origin+p,{method,headers:{host:new URL(origin).host,'x-forwarded-host':new URL(origin).host,'x-forwarded-proto':'https','x-vercel-forwarded-for':'192.0.2.1','sec-fetch-site':'same-origin',origin,'content-type':'application/json','x-tracker-request':'1'},...(method==='GET'||method==='HEAD'?{}:{body:JSON.stringify(body)})});
function fakePool({state={enabled:false,draining:true},shared=true,slots=[true,true],badUnlock=false,role='gate',enroll=false}={}){
 const log=[],releases=[];
 const pool={connect:async()=>({query:async(q,p)=>{
 log.push([q,p]);
 if(q.includes('pg_try_advisory_lock_shared'))return {rows:[{ok:shared}]};
 if(q.includes('pg_try_advisory_lock('))return {rows:[{ok:slots[p[1]-1]===true}]};
 if(q.includes('pg_advisory_unlock'))return {rows:[{ok:!badUnlock}]};
 if(q.includes('FROM tracker_release_gate'))return {rows:state?[state]:[]};
 if(q.includes('FROM pg_roles WHERE rolname'))return {rows:[{rolcanlogin:false,rolsuper:false,rolbypassrls:false,rolcreaterole:false,rolcreatedb:false,rolreplication:false,rolinherit:false}]};
 if(q.includes('FROM pg_namespace WHERE nspname'))return {rows:[{owner:'tracker_passkey_owner',usage:role==='auth',create:false,owns:false}]};
 if(q.includes('FROM pg_class c JOIN pg_namespace'))return {rows:tables.map(name=>({name,kind:'r',owner:'tracker_passkey_owner',access:false}))};
 if(q.includes('FROM pg_proc p JOIN pg_namespace'))return {rows:defs.map(([name,definition])=>({name,definition,owner:'tracker_passkey_owner',definer:!['scope_claims','scope_key'].includes(name),settings:['search_path=pg_catalog,pg_temp'],access:role==='auth'&&!['activate','approve','begin_enrollment','lock_scope','revoke_scope','scope_claims','scope_key'].includes(name)}))};
 if(enroll&&role==='auth'&&q==='SELECT tracker_passkey.begin_registration($1,$2,$3) AS value')return {rows:[{value:'A'.repeat(43)}]};
 throw Error('unexpected SQL');
 },release:discard=>releases.push(discard)})};
 pool.query=async(q,p)=>{const c=await pool.connect();try{return await c.query(q,p)}finally{c.release(false)}};
 return {pool,log,releases};
}
test('old business guard denies closed state before work',async()=>{const f=fakePool();let n=0;a.equal((await guardedCloud(f.pool,()=>{n++})).status,503);a.equal(n,0);a.deepEqual(f.releases,[false]);});
test('explicit enrollment-only scope requires a fresh distinct review; old scope is unchanged',()=>{
 a.equal(reviewOK(record,now),record);
 a.equal(reviewOK({...record,scope:'single-fictional-hosted-passkey-preview'},now).scope,'single-fictional-hosted-passkey-preview');
 for(const r of [{...record,enrollmentAllowed:false},{...record,connectionBudget:31},{...record,expiresAt:now+21600001},{...record,expiresAt:now},{...record,scope:'other'}])a.throws(()=>reviewOK(r,now));
});
test('minimal allowlist excludes business, sign-in, approval, activation, OAuth, query and method variants',()=>{
 for(const p of ['/launch','/launch.js','/pilot.css','/embed.js','/embedded?context=fixture&signature=fixture'])a.equal(permits(req(p)),true,p);
 for(const p of ['/logout','/passkey/enroll/start','/passkey/enroll/register','/passkey/enroll/possession'])a.equal(permits(req(p,'POST')),true,p);
 for(const [p,m] of [['/workspace','GET'],['/records','GET'],['/records/1','PATCH'],['/session/ready','GET'],['/session/resume','POST'],['/passkey/start','POST'],['/passkey/complete','POST'],['/passkey/approve','POST'],['/passkey/activate','POST'],['/oauth/start','GET'],['/embedded','GET'],['/embedded?context=a&context=b&signature=c','GET'],['/embedded?context=&signature=c','GET'],['/launch?x=1','GET'],['/passkey/enroll/start?x=1','POST'],['/passkey/enroll/start','GET'],['/launch','HEAD'],['/launch','POST'],['/api/tracker','GET']])a.equal(permits(req(p,m)),false,p);
});
test('closed enrollment uses same global lock namespace and releases in reverse order',async()=>{
 const f=fakePool({slots:[false,true]});a.equal(await guardedClosedEnrollment(f.pool,()=>42),42);
 a.deepEqual(f.log.map(x=>x[1]),[[KEY],undefined,[NAMESPACE,1],[NAMESPACE,2],[NAMESPACE,2],[KEY]]);
 a.deepEqual(f.releases,[false]);
});
test('closed enrollment denies open, inconsistent, absent states and busy locks without work',async()=>{
 for(const options of [{state:{enabled:true,draining:false}},{state:{enabled:true,draining:true}},{state:{enabled:false,draining:false}},{state:null},{shared:false},{slots:[false,false]}]){
  const f=fakePool(options);let n=0;a.equal((await guardedClosedEnrollment(f.pool,()=>{n++})).status,503);a.equal(n,0);a.equal(f.releases.length,1);
 }
});
test('work failure and unlock failure discard connection',async()=>{
 const f=fakePool();a.equal((await guardedClosedEnrollment(f.pool,()=>{throw Error('fixture')})).status,503);a.deepEqual(f.releases,[true]);
 const g=fakePool({badUnlock:true});a.equal(await guardedClosedEnrollment(g.pool,()=>42),42);a.deepEqual(g.releases,[true]);
});
test('actual adapter preserves ingress verification with enrollment guard',async()=>{
 const f=fakePool();let called=0;
 const dispatch=candidate({origin,frameOrigin,rateKey:Buffer.alloc(32,1),browser:async()=>{called++;return Response.json({fixture:true})},pool:f.pool,verifiedIngress:true,enabled:true,guard:guardedClosedEnrollment});
 a.equal((await dispatch(req('/passkey/enroll/start','POST'))).status,200);a.equal(called,1);
 const wrong=req('/passkey/enroll/start','POST');wrong.headers.set('x-forwarded-proto','http');
 a.equal((await dispatch(wrong)).status,403);a.equal(called,1);
});
function previewFixture(review=record,state={enabled:false,draining:true},enroll=false){
 const logs=[],poolFixtures=Object.fromEntries(['gate','auth','runtime'].map(role=>[role,fakePool({role,state,enroll})]));
 const env={VERCEL:'1',VERCEL_ENV:'preview',VERCEL_GIT_COMMIT_REF:record.branch,TRACKER_ORIGIN:origin,TRACKER_FRAME_ORIGIN:frameOrigin,FUB_API_KEY:'fixture',FUB_SYSTEM:'fixture',FUB_SYSTEM_KEY:'fixture',FUB_EMBEDDED_APP_SECRET:'fixture-'.repeat(5),FUB_ACCOUNT_ID:'1',FUB_PILOT_USER_ID:'2',FUB_PILOT_PERSON_ID:'3',FUB_PILOT_DEAL_ID:'4',TRACKER_DB_GATE_URL:'gate',TRACKER_AUTH_DATABASE_URL:'auth',TRACKER_RUNTIME_DATABASE_URL:'runtime',TRACKER_RATE_KEY:'1'.repeat(64),TRACKER_LAUNCH_KEY:'2'.repeat(64)};
 const deps={options:(u,r)=>({password:r}),approvedPasswordFormat:()=>true,createPools:()=>({pools:Object.fromEntries(Object.entries(poolFixtures).map(([k,v])=>[k,v.pool])),close:async()=>logs.push('close')}),probe:async(p,o)=>{logs.push(o.state);return true},guardedCloud,candidate,distributed:()=>({limit:async()=>true}),verify:(context,signature)=>enroll&&context==='fixture'&&signature==='valid'?{context:'person',account:{id:1},user:{id:2},person:{id:3}}:null,bootstrap:()=>{},vault:()=>({}),scopedStorage:()=>{logs.push('storage-init');return {}},endpoints:()=>{logs.push('business-init');return async()=>{logs.push('business');return {status:200,data:{}}}},fields:[],webauthn:()=>({generateRegistrationOptions:async o=>({challenge:Buffer.from(o.challenge).toString('base64url')}),...Object.fromEntries(['generateAuthenticationOptions','verifyRegistrationResponse','verifyAuthenticationResponse'].map(k=>[k,()=>{throw Error('fixture')}]))})};
 const run=createPreview({review,env:()=>{logs.push('env');return env},Pool:()=>null,send:async(u,r)=>{if(!enroll)throw Error('No live provider');a.equal(r.method,'GET');logs.push(u);return Response.json(u.endsWith('/identity')?{account:{id:1},user:{id:2}}:u.endsWith('/people/3')?{id:3}:{deals:[{id:4}]})},deps,clock:()=>now});
 return {run,logs,poolFixtures};
}
test('mounted enrollment-only preview denies all business paths before initialization',async()=>{
 const f=previewFixture();
 for(const [p,m] of [['/workspace','GET'],['/records','GET'],['/records/1','PATCH'],['/passkey/start','POST'],['/passkey/complete','POST'],['/session/ready','GET']])a.equal((await f.run(req(p,m))).status,403);
 a.deepEqual(f.logs,[]);
});
test('mounted candidate defaults to old gate behavior, alternate explicit review uses dark probe',async()=>{
 const normal=previewFixture({...record,scope:'single-fictional-hosted-passkey-preview'});
 a.equal((await normal.run(req('/logout','POST'))).status,503);a.ok(normal.logs.includes('ready'));
 const closed=previewFixture();
 a.equal((await closed.run(req('/logout','POST'))).status,200);a.ok(closed.logs.includes('dark'));a.ok(!closed.logs.includes('business'));a.ok(!closed.logs.includes('storage-init'));a.ok(!closed.logs.includes('business-init'));
 a.equal((await closed.run(req('/passkey/enroll/start','POST',{context:'fixture',signature:'fixture',cap:'fixture'}))).status,403);
 a.equal((await closed.run(req('/records','GET'))).status,403);
});
test('mounted enrollment-only candidate still denies open gate and expired review',async()=>{
 const f=previewFixture(record,{enabled:true,draining:false});a.equal((await f.run(req('/logout','POST'))).status,503);
 const expired=previewFixture({...record,expiresAt:now});a.equal((await expired.run(req('/logout','POST'))).status,503);a.deepEqual(expired.logs,[]);
});

test('valid signed fictional enrollment reaches only the registration function and exact mocked FUB GETs',async()=>{
 const f=previewFixture(record,{enabled:false,draining:true},true);
 const cap=Buffer.alloc(32,5).toString('base64url');
 const denied=await f.run(req('/passkey/enroll/start','POST',{context:'fixture',signature:'wrong',cap}));a.equal(denied.status,403);
 const ok=await f.run(req('/passkey/enroll/start','POST',{context:'fixture',signature:'valid',cap}));a.equal(ok.status,200);
 a.match((await ok.json()).challenge,/^[A-Za-z0-9_-]{43}$/);
 const invocations=f.poolFixtures.auth.log.filter(([q])=>q.includes('tracker_passkey.begin_registration'));
 a.equal(invocations.length,1);a.equal(invocations[0][1][0],digest(cap));
 a.deepEqual(f.logs.filter(x=>x.startsWith('https:')),['https://api.followupboss.com/v1/identity','https://api.followupboss.com/v1/people/3','https://api.followupboss.com/v1/deals?personId=3']);
 a.ok(!f.logs.includes('business'));
});
test('already initialized enrollment-only candidate stops on gate drift',async()=>{
 const state={enabled:false,draining:true},f=previewFixture(record,state);
 a.equal((await f.run(req('/logout','POST'))).status,200);
 state.enabled=true;state.draining=false;
 a.equal((await f.run(req('/logout','POST'))).status,503);
 a.equal((await f.run(req('/passkey/enroll/start','POST'))).status,503);
 a.equal((await f.run(req('/records','GET'))).status,403);
});
test('session handler independently denies non-enrollment operations before rate or auth',async()=>{
 const {sessionHandler}=require('../v073-passkey/http');
 let touched=0;const unexpected=async()=>{touched++;throw Error('unexpected')};
 const handle=sessionHandler({origin,auth:new Proxy({},{get:()=>unexpected}),route:unexpected,limit:unexpected,fields:[],enrollmentOnly:true,enrollmentAllowed:true});
 for(const [p,m] of [['/workspace','GET'],['/records','GET'],['/records/1','PATCH'],['/passkey/start','POST'],['/passkey/complete','POST'],['/session/ready','GET'],['/session/resume','POST']])a.equal((await handle(req(p,m),'a'.repeat(64))).status,403);
 a.equal(touched,0);
});
test('enrollment-only logout clears browser cookies without revoking server session',async()=>{
 const {sessionHandler,SESSION,BIND}=require('../v073-passkey/http');
 let revoked=0;const handle=sessionHandler({origin,auth:{revoke:async()=>{revoked++}},route:async()=>{throw Error('business')},limit:async()=>true,fields:[],enrollmentOnly:true,enrollmentAllowed:true});
 const cap=Buffer.alloc(32,5).toString('base64url'),r=req('/logout','POST');r.headers.set('cookie',SESSION+'='+cap+'; '+BIND+'='+cap);
 const out=await handle(r,'a'.repeat(64));a.equal(out.status,200);a.equal(revoked,0);a.ok(out.headers.get('set-cookie').includes('Max-Age=0'));
 const enroll=req('/passkey/enroll/start','POST',{context:'fixture',signature:'valid',cap});enroll.headers.set('cookie',SESSION+'='+cap);
 a.equal((await handle(enroll,'a'.repeat(64))).status,403);
});

test('enrollment routes use exact uncaptured Vercel rewrites ahead of legacy catch-all; allowlist remains strict',()=>{
 const v=require('../vercel.json');
 const expected=['/embedded','/launch','/launch.js','/pilot.css','/embed.js','/logout','/passkey/enroll/start','/passkey/enroll/register','/passkey/enroll/possession','/workspace','/pilot.js','/session/ready','/records','/passkey/start','/passkey/complete'];
 a.equal(v.git.deploymentEnabled,false);a.deepEqual(v.rewrites,[{source:'/',destination:'/api/tracker'},...expected.map(source=>({source,destination:'/api/tracker'})),{source:'/:path*',destination:'/api/tracker'}]);
 for(const [p,m] of [['/launch?path=launch','GET'],['/embedded?context=a&signature=b&path=embedded','GET'],['/passkey/enroll/start?path=passkey/enroll/start','POST']])a.equal(permits(req(p,m)),false);
});

test('mounted presentation uses closed gate and never constructs runtime storage or business handlers',async()=>{
 const review={...record,scope:require('../v073-passkey/presentation-admission').SCOPE,enrollmentAllowed:false};
 const state={enabled:false,draining:true},f=previewFixture(review,state);
 for(const [p,m] of [['/passkey/enroll/start','POST'],['/records/4','PATCH'],['/records/4/history','GET'],['/session/resume','POST']])a.equal((await f.run(req(p,m))).status,403);
 a.deepEqual(f.logs,[]);
 a.equal((await f.run(req('/logout','POST'))).status,200);
 a.ok(f.logs.includes('dark'));a.ok(!f.logs.includes('storage-init'));a.ok(!f.logs.includes('business-init'));
 a.equal((await f.run(req('/records','GET'))).status,401);
 state.enabled=true;state.draining=false;
 a.equal((await f.run(req('/logout','POST'))).status,503);
});
