const assert=require('node:assert/strict'),crypto=require('node:crypto'),{Pool}=require('pg'),{atomic}=require('../v047/atomic'),{vault}=require('../v046/vault'),{hash}=require('../v045/auth'),{browserSession}=require('../v049/browser-session');
(async()=>{
 assert.equal(process.env.GITHUB_ACTIONS,'true');const u=new URL(process.env.TEST_DATABASE_URL);assert.equal(u.hostname,'localhost');assert.equal(u.pathname,'/tracker_test');
 const admin=new Pool({connectionString:u.href}),x=new URL(u);x.username='fixture_auth';x.password='fictional-auth-only';const pool=new Pool({connectionString:x.href,max:5,connectionTimeoutMillis:1500});
 try{
 const now=Date.now(),clock=()=>now,repo=atomic(pool,vault(crypto.randomBytes(32)),clock),c={accountId:101,userId:202,personId:303},binding=crypto.randomBytes(32).toString('base64url'),d=hash(binding),session=hash('fictional-session50'),proof=hash('fictional-proof50'),replay=hash('fictional-replay50'),grant={access_token:'fictional-access',refresh_token:'fictional-refresh',expires_in:3600};
 const issue=()=>repo.issueGrant(proof,replay,session,c,now+900000,grant,d);
 const absent=async()=>{for(const [table,column,value] of [['tracker_sessions','digest',session],['tracker_bootstrap_proofs','digest',proof],['tracker_replays','digest',replay],['tracker_oauth_tokens','scope','101:202']])assert.equal((await admin.query('SELECT count(*)::int AS n FROM '+table+' WHERE '+column+'=$1',[value])).rows[0].n,0)};
 await assert.rejects(issue(),/Denied/);await absent();
 await pool.query('INSERT INTO tracker_browser_handoffs VALUES($1,$2,NULL)',[d,now-1]);await assert.rejects(issue(),/Denied/);await absent();
 await pool.query('UPDATE tracker_browser_handoffs SET expires=$2 WHERE binding=$1',[d,now+120000]);assert(await issue());
 // Simulate losing the caller immediately after DB commit, before session delivery.
 assert.equal((await pool.query('SELECT session_digest FROM tracker_browser_handoffs WHERE binding=$1',[d])).rows[0].session_digest,session);
 assert((await repo.lookup(session,now)));assert.equal((await pool.query('SELECT count(*)::int AS n FROM tracker_oauth_tokens WHERE scope=$1',['101:202'])).rows[0].n,1);
 const origin='https://fixture.example',handler=browserSession({origin,pool,launchVault:vault(crypto.randomBytes(32)),authFactory:()=>({authenticate:async()=>null}),storageFactory:()=>({}),ids:async()=>[],repo,clock});
 const response=await handler(new Request(origin+'/logout',{method:'POST',headers:{origin,'content-type':'application/json','x-tracker-request':'1','sec-fetch-site':'same-origin',cookie:'__Host-tracker-oauth='+binding},body:'{}'}),'fixture');
 assert.equal(response.status,200);assert.equal(await repo.lookup(session,now),null);assert.equal((await pool.query('SELECT count(*)::int AS n FROM tracker_browser_handoffs WHERE binding=$1',[d])).rows[0].n,0);
 await repo.disconnect(c);assert.equal((await pool.query('SELECT count(*)::int AS n FROM tracker_oauth_tokens WHERE scope=$1',['101:202'])).rows[0].n,0);
 console.log('V0.5.0 atomic browser handoff publication: absent/expired handoff rollback, post-commit delivery loss cancellation and local disconnect passed');
 }finally{await Promise.all([admin.end(),pool.end()])}
})().catch(e=>{console.error(e.name+': '+e.message);process.exitCode=1});
