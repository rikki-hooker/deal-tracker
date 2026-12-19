const assert=require('node:assert/strict'),fs=require('node:fs'),{Pool}=require('pg');
const {guarded}=require('../v049/barrier'),{beginDrain,finishDrain,stopAndDrain}=require('./drain'),{readinessCandidate}=require('./candidate');
(async()=>{
 assert.equal(process.env.GITHUB_ACTIONS,'true');const u=new URL(process.env.TEST_DATABASE_URL);assert.equal(u.hostname,'localhost');assert.equal(u.pathname,'/tracker_test');
 const admin=new Pool({connectionString:u.href});const login=(name,password,max=3)=>{const x=new URL(u);x.username=name;x.password=password;return new Pool({connectionString:x.href,max,connectionTimeoutMillis:1500})};
 const a=login('fixture_approver','fictional-approver'),o=login('fixture_operator','fictional-operator'),gate=login('fixture_gate50','fictional-gate50'),runtime=login('fixture_runtime50','fictional-runtime50'),auth=login('fixture_auth50','fictional-auth50',5);
 try{
  await admin.query("CREATE ROLE fixture_gate50 LOGIN PASSWORD 'fictional-gate50'; CREATE ROLE fixture_runtime50 LOGIN PASSWORD 'fictional-runtime50'; CREATE ROLE fixture_auth50 LOGIN PASSWORD 'fictional-auth50'; GRANT tracker_runtime TO fixture_gate50,fixture_runtime50; GRANT tracker_auth TO fixture_auth50");
  const migration=fs.readFileSync('v050/gate.sql','utf8');
  await admin.query('UPDATE tracker_release_gate SET enabled=true');
  const missing=readinessCandidate({origin:'https://fixture.example',rateKey:Buffer.alloc(32),gatePool:gate,authPool:auth,runtimePool:runtime,maxActive:1,enabled:true,verifiedIngress:true,browser:()=>{throw Error('must not run')}});
  assert.equal((await missing(new Request('https://fixture.example/records',{headers:{host:'fixture.example','x-forwarded-proto':'https','x-vercel-forwarded-for':'192.0.2.1'}}))).status,503);
  const migrator=await admin.connect();try{await assert.rejects(migrator.query(migration),/Release must be disabled/);await migrator.query('ROLLBACK')}finally{migrator.release()}
  await admin.query('UPDATE tracker_release_gate SET enabled=false');await admin.query(migration);
  await assert.rejects(runtime.query('SELECT tracker_begin_drain()'),/permission denied/);await assert.rejects(a.query('SELECT tracker_finish_drain(0)'),/permission denied/);
  await assert.rejects(o.query('SELECT tracker_stop_release()'));
  const initial=await beginDrain(o);assert(await finishDrain(o,initial));
  await a.query("SELECT tracker_approve_release('TEST-50A')");await o.query("SELECT tracker_enable_release('TEST-50A')");
  let enter,release;const entered=new Promise(r=>enter=r),hold=new Promise(r=>release=r);
  const pending=guarded(gate,async()=>{enter();await hold;return {status:200}});await entered;
  const first=await beginDrain(o);assert.equal((await guarded(gate,()=>{throw Error('unexpected')})).status,503);
  await assert.rejects(a.query("SELECT tracker_approve_release('TEST-50B')"),/Denied/);
  await assert.rejects(finishDrain(o,first),e=>e.code==='55P03');
  assert.deepEqual((await admin.query('SELECT enabled,draining FROM tracker_release_gate')).rows[0],{enabled:false,draining:true});
  const second=await beginDrain(o);assert.notEqual(first,second);release();assert.equal((await pending).status,200);
  assert.equal(await finishDrain(o,first),false);assert.equal(await finishDrain(o,second),true);
  await assert.rejects(o.query("SELECT tracker_enable_release('TEST-50A')"),/Denied/);
  await a.query("SELECT tracker_approve_release('TEST-50C')");const third=await beginDrain(o);assert(await finishDrain(o,third));
  await assert.rejects(o.query("SELECT tracker_enable_release('TEST-50C')"),/Denied/);
  await a.query("SELECT tracker_approve_release('TEST-50D')");await o.query("SELECT tracker_enable_release('TEST-50D')");
  const origin='https://fixture.example',headers={host:'fixture.example','x-forwarded-proto':'https','x-vercel-forwarded-for':'192.0.2.1'};
  let started,unblock;const startedSignal=new Promise(r=>started=r),blocked=new Promise(r=>unblock=r);
  const opts={origin,rateKey:Buffer.alloc(32),gatePool:gate,authPool:auth,runtimePool:runtime,maxActive:1,bodyTimeoutMs:50,enabled:true,verifiedIngress:true,browser:async req=>{if(new URL(req.url).pathname==='/hold'){started();await blocked}return Response.json({ok:true})}};
  assert.throws(()=>readinessCandidate({...opts,gatePool:runtime}),/Configuration/);
  assert.throws(()=>readinessCandidate({...opts,maxActive:3}),/Configuration/);
  assert.throws(()=>readinessCandidate({...opts,route:async()=>{}}),/Configuration/);
  const app=readinessCandidate(opts),req=(path='/records')=>new Request(origin+path,{headers});
  assert.equal((await readinessCandidate({...opts,verifiedIngress:false})(req())).status,503);
  const slow=app(req('/hold'));await startedSignal;assert.equal((await app(req())).status,503);
  const stop=await beginDrain(o);unblock();assert.equal((await slow).status,200);assert(await finishDrain(o,stop));assert.equal((await app(req())).status,503);
  await a.query("SELECT tracker_approve_release('TEST-50E')");await o.query("SELECT tracker_enable_release('TEST-50E')");
  const stream=new ReadableStream({start(){},cancel(){}});assert.equal((await app(new Request(origin+'/records',{method:'POST',headers,body:stream,duplex:'half'}))).status,408);
  assert.equal((await app(req())).status,200);assert.equal((await stopAndDrain(o)).drained,true);assert.equal((await app(req())).status,503);
  console.log('V0.5.0 fail-closed migration, durable stop/drain, stale generation, blocked approval, lock timeout, separate bounded pools, admission saturation and stalled body acceptance passed');
 }finally{await Promise.all([admin.end(),a.end(),o.end(),gate.end(),runtime.end(),auth.end()])}
})().catch(e=>{console.error(e.name+': '+e.message);process.exitCode=1});
