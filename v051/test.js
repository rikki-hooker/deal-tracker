const assert=require('node:assert/strict'),fs=require('node:fs'),http=require('node:http'),crypto=require('node:crypto');
const {renderConfig}=require('./render-config'),{renderAdapter,verifiedProxy}=require('./render-adapter'),{operationalMonitor}=require('./monitor');
(async()=>{
 const cert=fs.readFileSync('/tmp/tracker-test-cert.pem','utf8');
 const env={TRACKER_STAGE:'staging',TRACKER_MODE:'dark',TRACKER_LIVE_OAUTH:'false',TRACKER_INGRESS_APPROVED:'false',TRACKER_ORIGIN:'https://staging.fixture.example',PORT:'10000',TRACKER_MAX_ACTIVE:'2',TRACKER_DB_CONNECTION_BUDGET:'40',TRACKER_DB_DIRECT:'confirmed',TRACKER_DB_CA_PEM:cert};
 for(const role of ['gate','auth','runtime'])env['TRACKER_DB_'+role.toUpperCase()+'_URL']='postgresql://tracker_staging_'+role+':'+crypto.randomBytes(24).toString('hex')+'@db.fixture.example/tracker_staging';
 const config=renderConfig(env);assert.equal(config.pools.auth.max,5);assert.equal(config.pools.gate.max,3);assert.equal(config.pools.auth.ssl.rejectUnauthorized,true);assert.equal(config.mode,'dark');
 for(const extra of [{TRACKER_MODE:'live'},{TRACKER_STAGE:'production'},{TRACKER_LIVE_OAUTH:'true'},{TRACKER_INGRESS_APPROVED:'true'},{FUB_API_KEY:'fictional'},{TRACKER_DB_CONNECTION_BUDGET:'20'},{TRACKER_DB_AUTH_URL:env.TRACKER_DB_GATE_URL},{TRACKER_DB_AUTH_URL:env.TRACKER_DB_AUTH_URL+'?sslmode=disable'},{TRACKER_DB_AUTH_URL:env.TRACKER_DB_AUTH_URL.replace('db.fixture','db-pooler.fixture')},{TRACKER_ORIGIN:'https://alternate.onrender.com'},{TRACKER_DB_CA_PEM:'invalid'}])assert.throws(()=>renderConfig({...env,...extra}),/Invalid staging configuration/);
 if(process.env.GITHUB_ACTIONS==='true'){
  const {probePools}=require('./render-entry');let enabled=false;const probes=Object.fromEntries(['gate','auth','runtime'].map(role=>[role,{query:async sql=>sql.includes('tracker_release_gate')?{rowCount:1,rows:[{enabled,draining:true}]}:{rows:[{login:'tracker_staging_'+role,db:'tracker_staging',rolsuper:false,rolbypassrls:false}]}}]));assert.equal(await probePools(probes),true);enabled=true;assert.equal(await probePools(probes),false);
 }
 let now=1000;const logs=[],monitor=operationalMonitor({clock:()=>now,emit:e=>logs.push(e)});let healthy=true,enter,release,entered=new Promise(r=>enter=r),hold=new Promise(r=>release=r);
 const origin='https://staging.fixture.example',verify=verifiedProxy({approved:true,peers:['127.0.0.1']});
 const dispatch=async req=>{assert.equal(req.headers.get('x-vercel-forwarded-for'),'192.0.2.8');assert.equal(req.headers.get('x-forwarded-proto'),'https');assert.equal(req.headers.get('forwarded'),null);if(new URL(req.url).pathname==='/hold'){enter();await hold}return new Response('fixture',{status:200,headers:[['Set-Cookie','fixture-a=1; HttpOnly'],['Set-Cookie','fixture-b=2; HttpOnly']]})};
 const adapter=renderAdapter({origin,verify,dispatch,probe:async()=>healthy,monitor,clock:()=>now,maxActive:1});
 const dark=renderAdapter({origin,probe:async()=>true,monitor});
 const server=http.createServer(adapter.handle),darkServer=http.createServer(dark.handle);
 async function listen(s){await new Promise(r=>s.listen(0,'127.0.0.1',r))}
 await listen(server);await listen(darkServer);
 const call=(path,extra={},s=server)=>new Promise((resolve,reject)=>{const q=http.request({host:'127.0.0.1',port:s.address().port,path,headers:{host:'staging.fixture.example','x-forwarded-for':'192.0.2.8','x-forwarded-proto':'https','x-vercel-forwarded-for':'192.0.2.99',forwarded:'for=192.0.2.99',...extra}},r=>{let body='';r.on('data',b=>body+=b);r.on('end',()=>resolve({status:r.statusCode,body,headers:r.headers}))});q.on('error',reject);q.end()});
 try{
 assert.equal((await call('/healthz')).status,200);healthy=false;assert.equal((await call('/healthz')).status,503);assert(monitor.snapshot().alert);healthy=true;now+=300001;assert.equal(monitor.snapshot().alert,false);
 assert.equal((await call('/records',{},darkServer)).status,503);assert.equal((await call('/records',{host:'alternate.onrender.com'})).status,403);assert.equal((await call('/records',{'x-forwarded-for':'192.0.2.8, 192.0.2.99'})).status,503);assert.equal((await call('/records',{'x-forwarded-proto':'http'})).status,503);assert.equal(verifiedProxy({approved:false})({headers:{}}),null);
 const first=await call('/records');assert.equal(first.status,200);assert.equal(first.headers['set-cookie'].length,2);
 const active=call('/hold');await entered;assert.equal((await call('/records')).status,503);let drained=false;const stop=adapter.drain().then(()=>drained=true);assert.equal((await call('/healthz')).status,503);assert.equal(drained,false);release();assert.equal((await active).status,200);await stop;assert(drained);
 const events=JSON.stringify(logs);assert(!events.includes('192.0.2.8')&&!events.includes('/records')&&!events.includes('fixture-a'));assert(events.includes('alert_open')&&events.includes('alert_clear'));
 console.log('V0.5.1 dark configuration, TLS policy, proxy spoofing rejection, header normalization, health and redacted incident telemetry, saturation and graceful drain passed');
 }finally{await Promise.all([new Promise(r=>server.close(r)),new Promise(r=>darkServer.close(r))])}
})().catch(e=>{console.error(e.name+': '+e.message);process.exitCode=1});
