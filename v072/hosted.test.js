'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),crypto=require('node:crypto');
const {TARGET}=require('../v071/neon-approval');
const {ROLES,LIMITS,options,checkIdentity,checkedConnect,createPools}=require('./neon-runtime');
const {guardedCloud}=require('./admission');
const {createHosted,prepareRuntime,boundedTransport,checkConfig}=require('./hosted');
const origin='https://tracker.example.com',frameOrigin='https://app.followupboss.com';
const pilot={accountId:1,userId:2,personId:3,dealId:4};
const config={mode:'hosted-candidate',origin,frameOrigin,pilot,secret:'fixture-secret',system:'fixture-system',systemKey:'fixture-system-key',clientId:'fixture-id',clientSecret:'fixture-oauth-secret',
 rateKey:Buffer.alloc(32,1),tokenKey:Buffer.alloc(32,2),launchKey:Buffer.alloc(32,3),verifiedIngress:true,connectionBudgetVerified:true,credentialRotationVerified:true,recoveryVerified:true,scopeReviewed:true,enabled:true};
const url=(role='gate',password='fixture-'+role)=>'postgresql://'+ROLES[role]+':'+password+'@'+TARGET.host+'/'+TARGET.database+'?sslmode=require&channel_binding=require';
const identity=role=>({db:TARGET.database,login:ROLES[role],session:ROLES[role],version_num:180007,rolsuper:false,rolbypassrls:false,rolcreaterole:false,rolcreatedb:false,rolreplication:false,rolinherit:true,rolcanlogin:true,schema_create:false,schema_usage:true,neon_superuser:false});
const tls=()=>({encrypted:true,authorized:true,getProtocol:()=> 'TLSv1.3',getPeerCertificate:()=>({subjectaltname:'DNS:'+TARGET.host})});
test('direct TLS-verified role URLs only, no owner, pooler or weak options',()=>{
 const o=options(url(),'gate');assert.equal(o.max,3);assert.equal(o.ssl.rejectUnauthorized,true);assert.equal(o.enableChannelBinding,true);assert.equal(o.maxUses,1);
 assert.equal(o.ssl.checkServerIdentity('wrong',{subjectaltname:'DNS:'+TARGET.host}),undefined);
 for(const u of [url().replace(ROLES.gate,'neondb_owner'),url().replace(TARGET.host,'other.neon.tech'),url().replace('.c-18','-pooler.c-18'),url().replace('/neondb','/wrong'),url().replace('sslmode=require','sslmode=disable'),url()+'&sslmode=require',url('gate','***'),url()+'&options=evil'])assert.throws(()=>options(u,'gate'),/unavailable/);
 let constructed=0;class Pool{constructor(){constructed++}}
 assert.throws(()=>createPools(Object.fromEntries(Object.keys(ROLES).map(r=>[r,url(r,'same')])),Pool));assert.equal(constructed,0);
});
test('PG18 and least privilege identity checked on each checkout; TLS failure discards connection',async()=>{
 checkIdentity(identity('gate'),'gate');
 for(const extra of [{version_num:160016},{db:'wrong'},{login:'neondb_owner'},{rolsuper:true},{rolcreaterole:true},{rolbypassrls:true},{schema_create:true},{neon_superuser:true}])assert.throws(()=>checkIdentity({...identity('gate'),...extra},'gate'));
 let released=[];const c={connection:{stream:tls()},query:async()=>({rows:[identity('gate')]}),release:x=>released.push(x)};
 assert.equal(await checkedConnect({connect:async()=>c},'gate'),c);
 c.connection.stream.authorized=false;await assert.rejects(checkedConnect({connect:async()=>c},'gate'));assert.deepEqual(released,[true]);
 c.connection.stream=tls();c.query=async()=>({rows:[identity('runtime')]});await assert.rejects(checkedConnect({connect:async()=>c},'gate'));assert.deepEqual(released,[true,true]);
});
test('config fails closed; no pool created for unapproved runtime',async()=>{
 for(const k of ['verifiedIngress','connectionBudgetVerified','credentialRotationVerified','recoveryVerified','scopeReviewed','enabled'])assert.throws(()=>checkConfig({...config,[k]:false}));
 for(const x of [{origin:'http://tracker.example.com'},{frameOrigin:'https://followupboss.com.evil.test'},{rateKey:config.tokenKey},{pilot:{...pilot,dealId:0}}])assert.throws(()=>checkConfig({...config,...x}));
 await assert.rejects(prepareRuntime({config:{...config,enabled:false},Pool:class {constructor(){assert.fail('pool constructed')}},send:()=>assert.fail('network')}));
});
test('FUB scope permits only exact read paths and OAuth token POST; no CRM writes or redirects',async()=>{
 const called=[];const send=boundedTransport(pilot,async(u,r)=>{called.push([u,r.method]);return {ok:true}});
 const get={method:'GET',redirect:'error'};
 for(const path of ['identity','people/3','deals?personId=3'])await send('https://api.followupboss.com/v1/'+path,get);
 await send('https://app.followupboss.com/oauth/token',{method:'POST',redirect:'error',body:new URLSearchParams({grant_type:'refresh_token',refresh_token:'fixture'})});
 for(const [u,r] of [['https://api.followupboss.com/v1/people/4',get],['https://api.followupboss.com/v1/deals?personId=4',get],['https://api.followupboss.com/v1/deals?personId=3&limit=100',get],['https://api.followupboss.com/v1/deals?personId=3',{...get,method:'PATCH'}],['https://api.followupboss.com/v1/people/3',{...get,method:'POST'}],['https://evil.test/v1/identity',get],['https://api.followupboss.com/v1/identity',{...get,redirect:'follow'}]])await assert.rejects(send(u,r));
 assert.equal(called.length,4);
});
function gateFixture({enabled=true,draining=false,failUnlock=false}={}){
 const held=new Set(),released=[];let shared=0,connections=0;
 const pool={options:{max:LIMITS.gate,connectionTimeoutMillis:1500},async connect(){connections++;let slot=null,hasShared=false;return {
  async query(sql,args){
   if(sql.includes('pg_try_advisory_lock_shared')){shared++;hasShared=true;return {rows:[{ok:true}]}}
   if(sql.includes('FROM tracker_release_gate'))return {rows:[{enabled,draining}]};
   if(sql.includes('pg_try_advisory_lock(')){const i=args[1];if(held.has(i))return {rows:[{ok:false}]};held.add(i);slot=i;return {rows:[{ok:true}]}}
   if(sql.includes('pg_advisory_unlock_shared')){shared--;hasShared=false;return {rows:[{ok:true}]}}
   if(sql.includes('pg_advisory_unlock(')){if(failUnlock)return {rows:[{ok:false}]};held.delete(slot);slot=null;return {rows:[{ok:true}]}}
   assert.fail('Unexpected SQL');
  },release(discard){released.push(discard);if(slot!==null)held.delete(slot);if(hasShared)shared--;}
 }}};
 return {pool,held,released,stats:()=>({shared,connections})};
}
test('disabled/draining gate has no side effects and releases shared lock',async()=>{
 for(const f of [gateFixture({enabled:false}),gateFixture({draining:true})]){
  assert.equal((await guardedCloud(f.pool,()=>assert.fail('route executed'))).status,503);
  assert.equal(f.stats().shared,0);assert.deepEqual(f.released,[false]);
 }
});
test('cross-instance slots bound admission to two; cleanup and error paths fail closed',async()=>{
 const f=gateFixture();let done;const wait=new Promise(r=>done=r);let started=0;
 const work=async()=>{started++;await wait;return {status:200}};
 const a=guardedCloud(f.pool,work),b=guardedCloud(f.pool,work);
 while(started<2)await new Promise(r=>setImmediate(r));
 assert.equal(f.held.size,2);assert.equal((await guardedCloud(f.pool,()=>assert.fail('third route entered'))).status,503);
 done();assert.equal((await a).status,200);assert.equal((await b).status,200);assert.equal(f.held.size,0);assert.equal(f.stats().shared,0);
 assert.equal((await guardedCloud(f.pool,()=>{throw Error('fixture')})).status,503);assert.equal(f.released.at(-1),true);
 const broken=gateFixture({failUnlock:true});await guardedCloud(broken.pool,()=>({status:200}));assert.equal(broken.released.at(-1),true);assert.equal(broken.held.size,0);
});
function fixture(gate=gateFixture()){
 const noConnect=async()=>assert.fail('Unexpected DB checkout');
 const auth={options:{max:LIMITS.auth,connectionTimeoutMillis:1500},connect:noConnect,query:async()=>({rows:[{hits:1}],rowCount:1})};
 const runtime={options:{max:LIMITS.runtime,connectionTimeoutMillis:1500},connect:noConnect};
 const dispatched=createHosted({config,pools:{gate:gate.pool,auth,runtime},send:async()=>assert.fail('Unexpected external request')});
 return {dispatched,gate};
}
function req(path,headers={}){
 return new Request(origin+path,{headers:{host:'tracker.example.com','x-forwarded-host':'tracker.example.com','x-forwarded-proto':'https','x-vercel-forwarded-for':'192.0.2.7',...headers}});
}
function signed(person=3){
 const raw=Buffer.from(JSON.stringify({context:'person',account:{id:1},user:{id:2},person:{id:person}})).toString('base64url');
 return '/embedded?context='+raw+'&signature='+crypto.createHmac('sha256',config.secret).update(raw).digest('hex');
}
test('hosted routes enforce exact ingress and signed pilot, never contact external providers for shell',async()=>{
 const {dispatched,gate}=fixture();
 for(const h of [{host:'evil.test'},{'x-forwarded-host':'evil.test'},{'x-forwarded-proto':'http'},{'x-vercel-forwarded-for':'not an IP'},{authorization:'Bearer fixture'}])assert.equal((await dispatched(req('/workspace',h))).status,403);
 assert.equal((await dispatched(req('/api/tracker'))).status,404);assert.equal(gate.stats().connections,0);
 const embedded=await dispatched(req(signed()));assert.equal(embedded.status,200);assert.match(embedded.headers.get('content-security-policy'),/frame-ancestors https:\/\/app.followupboss.com/);
 assert.equal((await dispatched(req(signed(99)))).status,403);
 assert.equal((await dispatched(req(signed().replace(/.$/,'z')))).status,403);
 const shell=await dispatched(req('/workspace'));assert.equal(shell.status,200);assert.match(shell.headers.get('content-security-policy'),/frame-ancestors 'none'/);
 assert.equal((await dispatched(req('/pilot.js'))).status,200);
 const records=await dispatched(req('/records',{'sec-fetch-site':'same-origin'}));assert.ok([401,403].includes(records.status),String(records.status));
 assert.equal(gate.stats().shared,0);
});
test('held public entry, disabled automatic deployment and legacy endpoint',async()=>{
 assert.equal(require('../vercel.json').git.deploymentEnabled,false);
 assert.equal(require('./activation.json'),null);
 const {default:entry}=await import('../api/tracker.mjs');assert.equal((await entry.fetch(req(signed()))).status,503);
 const response={headers:{},setHeader(k,v){this.headers[k]=v},status(n){this.code=n;return this},json(v){this.data=v}};
 require('../api/embedded')({},response);assert.equal(response.code,503);assert.deepEqual(response.data,{error:'Unavailable'});
});
