const assert=require('node:assert/strict'),{Pool}=require('pg'),crypto=require('node:crypto'),fs=require('node:fs'),http=require('node:http');
const {renderConfig}=require('../v051/render-config'),{roleProbe,probe}=require('../v053/privileges'),{createDarkServer}=require('../v053/dark-entry');
(async()=>{
 assert.equal(process.env.GITHUB_ACTIONS,'true');const u=new URL(process.env.TEST_DATABASE_URL);assert.equal(u.hostname,'localhost');assert.equal(u.pathname,'/tracker_test');u.pathname='/tracker_staging';
 const admin=new Pool({connectionString:u.href});let pools={},app,local;const env={TRACKER_STAGE:'staging',TRACKER_MODE:'dark',TRACKER_LIVE_OAUTH:'false',TRACKER_INGRESS_APPROVED:'false',TRACKER_ORIGIN:'https://staging.fixture.example',PORT:'10000',TRACKER_MAX_ACTIVE:'2',TRACKER_DB_CONNECTION_BUDGET:'40',TRACKER_DB_DIRECT:'confirmed',TRACKER_DB_CA_PEM:fs.readFileSync(process.env.TEST_TLS_CERT,'utf8')};
 try{
 await admin.query('UPDATE tracker_release_gate SET enabled=false,draining=true');
 for(const role of ['gate','auth','runtime']){
 const name='tracker_staging_'+role,password=crypto.randomBytes(24).toString('hex');
 await admin.query('CREATE ROLE '+name+" LOGIN PASSWORD '"+password+"'");
 env['TRACKER_DB_'+role.toUpperCase()+'_URL']='postgresql://'+name+':'+password+'@db.fixture.example/tracker_staging';
 }
 await admin.query('GRANT SELECT ON tracker_release_gate TO tracker_staging_gate; GRANT tracker_auth TO tracker_staging_auth; GRANT tracker_runtime TO tracker_staging_runtime');
 const config=renderConfig(env);pools=Object.fromEntries(Object.entries(config.pools).map(([k,v])=>[k,new Pool(v)]));for(const role of Object.keys(pools))assert.equal(await roleProbe(pools[role],role),true,'initial '+role+' privilege matrix');
 assert.equal(await probe(pools),true);
 for(const ssl of [{rejectUnauthorized:true,ca:fs.readFileSync(process.env.TEST_WRONG_CERT,'utf8')},false]){
 const bad=new Pool({...config.pools.gate,ssl});try{assert.equal(await roleProbe(bad,'gate'),false)}finally{await bad.end()}
 }
 const wrongHost=new Pool({...config.pools.gate,host:'wrong.fixture.example'});try{assert.equal(await roleProbe(wrongHost,'gate'),false)}finally{await wrongHost.end()}
 await assert.rejects(pools.gate.query('SELECT * FROM tracker_oauth_tokens'),e=>e.code==='42501');
 await assert.rejects(pools.gate.query('UPDATE tracker_release_gate SET enabled=true'),e=>e.code==='42501');
 await assert.rejects(pools.runtime.query('SELECT * FROM tracker_oauth_tokens'),e=>e.code==='42501');
 await assert.rejects(pools.auth.query('SELECT * FROM transaction_records'),e=>e.code==='42501');
 assert.equal((await pools.runtime.query('SELECT count(*)::int AS n FROM transaction_records')).rows[0].n,0);
 app=createDarkServer({origin:config.origin,probeReady:()=>probe(pools)});await new Promise(r=>app.server.listen(0,'127.0.0.1',r));
 const health=()=>new Promise((resolve,reject)=>{const q=http.get({host:'127.0.0.1',port:app.server.address().port,path:'/healthz',headers:{host:'staging.fixture.example'}},r=>{r.resume();r.on('end',()=>resolve(r.statusCode))});q.on('error',reject)});
 assert.equal(await health(),200);
 await admin.query('GRANT SELECT ON tracker_oauth_tokens TO tracker_staging_gate');assert.equal(await health(),503);await admin.query('REVOKE SELECT ON tracker_oauth_tokens FROM tracker_staging_gate');assert.equal(await health(),200);
 await admin.query('GRANT tracker_release_operator TO tracker_staging_auth');assert.equal(await health(),503);await admin.query('REVOKE tracker_release_operator FROM tracker_staging_auth');assert.equal(await health(),200);
 await admin.query('UPDATE tracker_release_gate SET enabled=true,draining=false');assert.equal(await health(),503);await admin.query('UPDATE tracker_release_gate SET enabled=false,draining=true');assert.equal(await health(),200);
 console.log('V0.5.2 real TLS PostgreSQL, wrong CA/name/plaintext rejection, independent login matrix, RLS, privilege drift and dark HTTP readiness passed');
 const drift=async(change,undo)=>{await admin.query(change);assert.equal(await health(),503,change);await admin.query(undo);assert.equal(await health(),200,undo)};
 await drift('GRANT SELECT(ciphertext) ON tracker_oauth_tokens TO tracker_staging_gate','REVOKE SELECT(ciphertext) ON tracker_oauth_tokens FROM tracker_staging_gate');
 await drift('ALTER TABLE transaction_access NO FORCE ROW LEVEL SECURITY','ALTER TABLE transaction_access FORCE ROW LEVEL SECURITY');
 await drift('ALTER TABLE transaction_records DISABLE ROW LEVEL SECURITY','ALTER TABLE transaction_records ENABLE ROW LEVEL SECURITY');
 await drift('CREATE POLICY fictional_extra ON transaction_records FOR SELECT USING (true)','DROP POLICY fictional_extra ON transaction_records');
 await drift('ALTER TABLE transaction_records DISABLE TRIGGER tracker_audit','ALTER TABLE transaction_records ENABLE TRIGGER tracker_audit');
 await drift('GRANT EXECUTE ON FUNCTION tracker_audit_change() TO tracker_staging_runtime','REVOKE EXECUTE ON FUNCTION tracker_audit_change() FROM tracker_staging_runtime');
 await drift('CREATE TABLE fictional_extra(id int)','DROP TABLE fictional_extra');
 console.log('V0.5.3 real TLS schema, column-level privilege, RLS policy, audit trigger, routine execution and unexpected table drift rejection passed');
 const {localConfig}=require('../v061/local-config'),{startLocal}=require('../v061/local-entry'),net=require('node:net');
 const pick=net.createServer();await new Promise(r=>pick.listen(0,'127.0.0.1',r));const port=pick.address().port;await new Promise(r=>pick.close(r));
 const localEnv={TRACKER_STAGE:'local-fictional',TRACKER_MODE:'dark',TRACKER_LIVE_OAUTH:'false',TRACKER_INGRESS_APPROVED:'false',TRACKER_DB_DIRECT:'confirmed',TRACKER_LOCAL_PORT:String(port),TRACKER_LOCAL_DB_PORT:'5432',TRACKER_DB_CA_PEM:env.TRACKER_DB_CA_PEM};
 for(const role of ['gate','auth','runtime'])localEnv['TRACKER_DB_'+role.toUpperCase()+'_URL']=env['TRACKER_DB_'+role.toUpperCase()+'_URL'].replace('@db.fixture.example/','@127.0.0.1:5432/');
 const conf=localConfig(localEnv);assert.equal(conf.host,'127.0.0.1');assert.equal(conf.pools.gate.ssl.rejectUnauthorized,true);assert.equal(Object.values(conf.pools).reduce((t,p)=>t+p.max,0),7);
 for(const extra of [{TRACKER_STAGE:'production'},{TRACKER_MODE:'live'},{TRACKER_LIVE_OAUTH:'true'},{TRACKER_INGRESS_APPROVED:'true'},{TRACKER_ORIGIN:'https://remote.fixture.example'},{FUB_API_KEY:'fictional'},{DATABASE_URL:'fictional'},{PGSSLMODE:'disable'},{TRACKER_DB_CA_PEM:'invalid'},{TRACKER_DB_GATE_URL:localEnv.TRACKER_DB_GATE_URL.replace('127.0.0.1','db.fixture.example')},{TRACKER_DB_GATE_URL:localEnv.TRACKER_DB_GATE_URL+'?sslmode=disable'},{TRACKER_DB_GATE_URL:localEnv.TRACKER_DB_GATE_URL.replace('/tracker_staging','/other')}]) {
  assert.throws(()=>localConfig({...localEnv,...extra}),/Invalid local/);
 }
 const loginBad=new Pool({...conf.pools.gate,ssl:{...conf.pools.gate.ssl,ca:fs.readFileSync(process.env.TEST_WRONG_CERT,'utf8')}});try{assert.equal(await roleProbe(loginBad,'gate'),false)}finally{await loginBad.end()}
 const events=[];local=await startLocal(localEnv,{emit:e=>events.push(e)});assert.equal(local.server.address().address,'127.0.0.1');
 const localCall=(path='/healthz',headers={})=>new Promise((resolve,reject)=>{const q=http.get({host:'127.0.0.1',port,path,headers},r=>{r.resume();r.on('end',()=>resolve(r.statusCode))});q.on('error',reject)});
 assert.equal(await localCall(),200);
 assert.equal(await localCall('/records'),503);assert.equal(await localCall('/oauth/callback?code=fictional'),503);assert.equal(await localCall('/healthz',{host:'public.fixture.example'}),403);
 await admin.query('GRANT SELECT(ciphertext) ON tracker_oauth_tokens TO tracker_staging_gate');assert.equal(await localCall(),503);await admin.query('REVOKE SELECT(ciphertext) ON tracker_oauth_tokens FROM tracker_staging_gate');assert.equal(await localCall(),200);
 await admin.query('UPDATE tracker_release_gate SET enabled=true,draining=false');assert.equal(await localCall(),503);await admin.query('UPDATE tracker_release_gate SET enabled=false,draining=true');assert.equal(await localCall(),200);
 assert(!JSON.stringify(events).includes('fictional'));assert.deepEqual(await local.stop(),{forced:false});local=null;
 console.log('V0.6.1 loopback-only local dark server with real TLS, independent restricted roles, forbidden public/production configuration, route denial, drift and shutdown passed');
 await require('../v062/browser-test').runStandalone(localEnv,admin);
 // The prior regression template contains unrelated fictional test accounts.
 // Clean only the ephemeral CI clone (never the original test DB or a user's database).
 assert.equal((await admin.query('SELECT current_database() AS name')).rows[0].name,'tracker_staging');
 assert.equal(process.env.TEST_DATABASE_URL,'postgresql://postgres:fictional-test-only@localhost:5432/tracker_test');
 await admin.query('BEGIN; DELETE FROM transaction_audit WHERE account_id<>621; DELETE FROM transaction_access WHERE account_id<>621; DELETE FROM transaction_records WHERE account_id<>621; COMMIT;');
 await admin.query(fs.readFileSync('v063/lifecycle.sql','utf8'));
 await require('./browser-test').runLifecycle(localEnv,admin);
 }finally{if(local)await local.stop();if(app)await app.stop();await Promise.all(Object.values(pools).map(p=>p.end()));await admin.end()}
})().catch(e=>{console.error(e.name+': '+e.message);process.exitCode=1});
