'use strict';
const {test}=require('node:test'),a=require('node:assert/strict');
const {generateKeyPairSync,randomBytes,createHash,sign}=require('node:crypto');
const {Client}=require('pg'),lib=require('@simplewebauthn/server');
const {createAssertionReview,hash}=require('../v074/multi-contact-passkey-review');
const {createMultiContactReview,createPolicy}=require('../v074/multi-contact-review');
const {createPgReviewRepository}=require('../v074/pg-repository-review');
const origin='https://fixture.example',rpID='fixture.example',b64=x=>Buffer.from(x).toString('base64url'),sha=x=>createHash('sha256').update(x).digest();
const one={context:'synthetic-one',signature:'synthetic-signature'},two={context:'synthetic-two',signature:'synthetic-signature'};
const socket=process.env.V074_LAB_SOCKET;
a.match(socket,/^\/tmp\/tracker-v074-integrated\.[A-Za-z0-9]+\/socket$/);
async function connect(user){
 const c=new Client({host:socket,user,database:'postgres',connectionTimeoutMillis:5000,query_timeout:10000});
 await c.connect();
 const r=(await c.query("SELECT current_user AS role, current_setting('listen_addresses') AS listen, inet_client_addr() IS NULL AS local, current_setting('server_version_num')::int AS version")).rows[0];
 a.equal(r.role,user);a.equal(r.listen,'');a.equal(r.local,true);a.ok(r.version>=180000&&r.version<190000);
 return c;
}
async function fixture(t,providerFactory){
 const admin=await connect('postgres');t.after(()=>admin.end());
 const clients=await Promise.all([connect('review074_auth_login'),connect('review074_auth_login'),connect('review074_runtime_login')]);t.after(()=>Promise.all(clients.map(c=>c.end())));
 const [auth1,auth2,runtime]=clients;
 const extra=(await admin.query("SELECT to_regclass('review074.enrollment') IS NOT NULL AS ok")).rows[0].ok?',review074.enrollment':'';
 await admin.query('TRUNCATE review074.challenge,review074.proof,review074.session,review074.credential,review074.contact_grant,review074.principal'+extra);
 const {publicKey,privateKey}=generateKeyPairSync('ec',{namedCurve:'prime256v1'}),jwk=publicKey.export({format:'jwk'});
 const key=Buffer.concat([Buffer.from('a5010203262001215820','hex'),Buffer.from(jwk.x,'base64url'),Buffer.from('225820','hex'),Buffer.from(jwk.y,'base64url')]);
 const id=b64(randomBytes(32)),handle=b64(randomBytes(32)),issuedAt=Date.now()-1000;
 const input={targetClass:'isolated-fictional-rehearsal',accountId:11,userId:22,issuedAt,expiresAt:issuedAt+3600000,grants:[{personId:33,dealId:44,generation:1,canEdit:false},{personId:34,dealId:45,generation:2,canEdit:false}]},policy=createPolicy(input);
 await admin.query('INSERT INTO review074.principal VALUES($1,$2,$3,$4,true)',[11,22,policy.digest,new Date(policy.expiresAt)]);
 for(const g of policy.grants)await admin.query('INSERT INTO review074.contact_grant VALUES($1,$2,$3,$4,$5,$6,true,false)',[11,22,g.personId,g.dealId,g.generation,policy.digest]);
 await admin.query('INSERT INTO review074.credential VALUES($1,$2,$3,$4,$5,$6,0,false)',[11,22,policy.digest,id,key,handle]);
 const provider=providerFactory?.(input);
 const make=pool=>{
  const repo=createPgReviewRepository({pool,targetClass:'isolated-fictional-rehearsal'});
  const authorization=createMultiContactReview({input,verifyContext:async x=>{const n=x.signature==='synthetic-signature'&&(x.context===one.context?33:x.context===two.context?34:null);return n?{context:'person',account:{id:11},user:{id:22},person:{id:n}}:null},lookupSession:repo.lookupSession,loadGrant:repo.loadGrant,readMembership:async c=>({accountId:c.accountId,userId:c.userId,personId:c.personId,relationshipDealIds:[c.dealId],complete:true}),...provider});
  return {repo,authorization,svc:createAssertionReview({origin,authorization,repo,lib})};
 };
 const f=make(auth1),other=make(auth2);
 function response(options,{counter=1,flags=5,actualRP=rpID,corrupt=false}={}){
  const client=Buffer.from(JSON.stringify({type:'webauthn.get',challenge:options.challenge,origin,crossOrigin:false})),data=Buffer.alloc(37);sha(actualRP).copy(data);data[32]=flags;data.writeUInt32BE(counter,33);
  const sig=sign('sha256',Buffer.concat([data,sha(client)]),privateKey);if(corrupt)sig[sig.length-1]^=1;
  return {type:'public-key',id,rawId:id,response:{clientDataJSON:b64(client),authenticatorData:b64(data),signature:b64(sig),userHandle:handle}};
 }
 function registration(options){
  const client=Buffer.from(JSON.stringify({type:'webauthn.create',challenge:options.challenge,origin,crossOrigin:false}));
  const hdr=Buffer.alloc(55);sha(rpID).copy(hdr);hdr[32]=0x45;hdr.writeUInt16BE(Buffer.from(id,'base64url').length,53);
  const data=Buffer.concat([hdr,Buffer.from(id,'base64url'),key]);
  // CBOR attestation object: fmt=none, empty attStmt, authData bytes.
  const att=Buffer.concat([Buffer.from('a363666d74646e6f6e656761747453746d74a068617574684461746158','hex'),Buffer.from([data.length]),data]);
  return {id,rawId:id,type:'public-key',response:{clientDataJSON:b64(client),attestationObject:b64(att),transports:['internal']},clientExtensionResults:{},authenticatorAttachment:'platform'};
 }
 return {admin,auth1,runtime,f,other,response,registration,handle,input,provider};
}
test('actual PostgreSQL repository and pinned WebAuthn issue distinct contact-bound sessions, store hashed tokens and reject raw role access',async t=>{
 const z=await fixture(t),{svc,authorization}=z.f;
 const x=await svc.begin(one),s=await svc.complete(x.binding,one,z.response(x.options));a.deepEqual(await authorization.permittedDeals(await authorization.authenticate(s)),[44]);
 const y=await svc.begin(two),p=await svc.complete(y.binding,two,z.response(y.options,{counter:2}));a.deepEqual(await authorization.permittedDeals(await authorization.authenticate(p)),[45]);
 a.equal((await z.admin.query('SELECT count(*)::int AS n FROM review074.session WHERE digest=$1',[hash(s)])).rows[0].n,1);
 a.equal((await z.admin.query('SELECT count(*)::int AS n FROM review074.session WHERE digest=$1',[s])).rows[0].n,0);
 await a.rejects(()=>svc.complete(x.binding,one,z.response(x.options)));
 await a.rejects(()=>z.auth1.query('SELECT * FROM review074.credential'),e=>e.code==='42501');
 await a.rejects(()=>z.runtime.query('SELECT review074.lookup($1)',[hash(s)]),e=>e.code==='42501');
 await z.admin.query('UPDATE review074.contact_grant SET enabled=false WHERE person_id=33');
 a.equal(await authorization.authenticate(s),null);a.deepEqual(await authorization.permittedDeals(await authorization.authenticate(p)),[45]);
});
test('concurrent replay across actual database connections admits exactly one assertion',async t=>{
 const z=await fixture(t),x=await z.f.svc.begin(one),r=z.response(x.options);
 const results=await Promise.allSettled([z.f.svc.complete(x.binding,one,r),z.other.svc.complete(x.binding,one,r)]);
 a.equal(results.filter(x=>x.status==='fulfilled').length,1);
 a.equal((await z.admin.query('SELECT count(*)::int AS n FROM review074.session')).rows[0].n,1);
 a.equal((await z.admin.query('SELECT count(*)::int AS n FROM review074.proof')).rows[0].n,0);
 a.equal(Number((await z.admin.query('SELECT sign_count FROM review074.credential')).rows[0].sign_count),1);
});
test('wrong signed contact, invalid cryptographic assertion and revocation before completion create no sessions',async t=>{
 const z=await fixture(t),x=await z.f.svc.begin(one);
 await a.rejects(()=>z.f.svc.complete(x.binding,two,z.response(x.options)));
 await a.rejects(()=>z.f.svc.complete(x.binding,one,z.response(x.options,{corrupt:true})));
 await z.admin.query('UPDATE review074.contact_grant SET enabled=false WHERE person_id=33');
 await a.rejects(()=>z.f.svc.complete(x.binding,one,z.response(x.options)));
 a.equal((await z.admin.query('SELECT count(*)::int AS n FROM review074.session')).rows[0].n,0);
 a.equal(Number((await z.admin.query('SELECT sign_count FROM review074.credential')).rows[0].sign_count),0);
});
const {Pool}=require('pg'),{fields,records}=require('../../demo-data.json'),{valid}=require('../../v04/store');
const {reviewStorage}=require('../v074/storage-review');
const {createRecordLoader}=require('../v074/record-loader-review');
const {createProjector}=require('../v074/widget-project');
const {createWidgetEndpoint}=require('../v074/widget-endpoint');
const {readCookie,SESSION,BIND}=require('../../v073-passkey/http');
test('signed passkey session reads the exact existing RLS-protected 64-field transaction and returns only the allowed contact summary',async t=>{
 const z=await fixture(t),{svc,authorization}=z.f;
 await z.admin.query('TRUNCATE public.transaction_audit,public.transaction_access,public.transaction_records');
 // Reuse the original fictional records and the pure prospective importer. No real data.
 const source={readyForReview:true,readyForImport:false,issues:[],records:[{dealId:44,personId:33,values:records[0].values},{dealId:45,personId:34,values:records[1].values}]};
 const plan=reviewStorage({source,fields,valid,accountId:11,userId:22,existingRecords:[],existingAccess:[],targetClass:'isolated-fictional-rehearsal'});
 a.equal(plan.writeAuthorization,false);a.equal(plan.records.length,2);a.equal(plan.access.length,2);
 for(const r of plan.records)await z.admin.query('INSERT INTO public.transaction_records(account_id,deal_id,revision,field_values) VALUES($1,$2,$3,$4)',[r.account_id,r.deal_id,r.revision,JSON.stringify(r.field_values)]);
 for(const g of plan.access)await z.admin.query('INSERT INTO public.transaction_access(account_id,deal_id,user_id,person_id,can_edit) VALUES($1,$2,$3,$4,$5)',[g.account_id,g.deal_id,g.user_id,g.person_id,g.can_edit]);
 const p=new Pool({host:socket,user:'review074_runtime_login',database:'postgres',max:1,connectionTimeoutMillis:5000,query_timeout:10000});t.after(()=>p.end());
 const cfg={pool:p,authenticate:authorization.authenticate,permittedDeals:authorization.permittedDeals,targetClass:'isolated-fictional-rehearsal'};
 const loader=createRecordLoader(cfg);
 const verifyContext=async x=>x.signature==='synthetic-signature'?{context:'person',account:{id:11},user:{id:22},person:{id:x.context===one.context?33:x.context===two.context?34:0}}:null;
 const makeEndpoint=(overrides={})=>createWidgetEndpoint({origin,authenticate:authorization.authenticate,permittedDeals:authorization.permittedDeals,verifyContext,...loader,project:createProjector({timeZone:'America/Los_Angeles'}),limit:async()=>true,readSession:req=>readCookie(req,SESSION),...overrides});
 const call=(endpoint,session,launch)=>endpoint(new Request(origin+'/widget/summary',{method:'POST',headers:{origin,'sec-fetch-site':'same-origin','content-type':'application/json','x-tracker-request':'1',cookie:SESSION+'='+session},body:JSON.stringify(launch)}),'a'.repeat(64));
 const first=await svc.begin(one),s=await svc.complete(first.binding,one,z.response(first.options));
 const second=await svc.begin(two),q=await svc.complete(second.binding,two,z.response(second.options,{counter:2}));
 const endpoint=makeEndpoint();
 const r=await call(endpoint,s,one);a.equal(r.status,200);a.equal(r.headers.get('cache-control'),'no-store');const b=await r.json();a.deepEqual(b.records.map(x=>x.id),[44]);a.equal(b.records[0].property,records[0].values[0]);a.ok(b.records[0].sections.length>0);a.ok(!JSON.stringify(b).includes(records[0].values[1]));a.ok(!('values' in b.records[0]));a.ok(!('personId' in b.records[0]));
 const closed=await (await call(endpoint,q,two)).json();a.deepEqual(closed.records.map(x=>x.id),[45]);a.equal(closed.records[0].status,'Closed');a.deepEqual(closed.records[0].deadlines,[]);
 a.equal((await call(endpoint,s,two)).status,403);
 const auth=await authorization.authenticate(s);await a.rejects(()=>loader.loadRecord(auth,45,s));await a.rejects(()=>loader.loadRecord({...auth,personId:34},44,s));
 // GUC scope is transaction-local and never leaks through the reused pool connection.
 a.equal((await p.query('SELECT count(*)::int AS n FROM public.transaction_records')).rows[0].n,0);
 await z.runtime.query('BEGIN');
 try{
  await z.runtime.query("SELECT set_config('tracker.account','11',true),set_config('tracker.user','22',true),set_config('tracker.person','33',true)");
  a.deepEqual((await z.runtime.query('SELECT deal_id::int AS id FROM public.transaction_records ORDER BY deal_id')).rows,[{id:44}]);
  a.equal((await z.runtime.query("UPDATE public.transaction_records SET revision=revision+1 WHERE deal_id=44")).rowCount,0);
 }finally{await z.runtime.query('ROLLBACK')}
 // A separately revoked storage ACL must fail even though the auth scope remains enabled.
 const revoked=makeEndpoint({loadRecord:async(...args)=>{const value=await loader.loadRecord(...args);await z.admin.query('DELETE FROM public.transaction_access WHERE person_id=33');return value}});
 a.equal((await call(revoked,s,one)).status,403);a.equal((await call(endpoint,s,one)).status,403);
 a.equal((await call(endpoint,q,two)).status,200);
 a.equal((await z.admin.query('SELECT count(*)::int AS n FROM public.transaction_audit')).rows[0].n,0);
 a.deepEqual((await z.admin.query('SELECT revision::int AS revision FROM public.transaction_records ORDER BY deal_id')).rows,[{revision:0},{revision:0}]);
});
const {createProviderReview}=require('../v074/provider-review');
const {createGuardedWidgetReview}=require('../v074/guarded-widget-review');
const {distributed}=require('../../v045/repository');
const {createHmac}=require('node:crypto');
test('held guarded widget uses real two-party release gate, distributed limiter, signed FUB verifier and restricted storage in isolated PostgreSQL',async t=>{
 const secret='fictional-provider-fixture',ctx={context:'person',account:{id:11},user:{id:22},person:{id:33}};
 const context=Buffer.from(JSON.stringify(ctx)).toString('base64url'),launch={context,signature:createHmac('sha256',secret).update(context).digest('hex')};
 let providerCalls=0;
 const z=await fixture(t,input=>createProviderReview({input,key:'fake-key',system:'fake-system',systemKey:'fake-system-key',secret,send:async(url,opts)=>{
  providerCalls++;const u=new URL(url);a.equal(u.origin,'https://api.followupboss.com');a.equal(opts.method,'GET');a.equal(opts.redirect,'error');
  if(u.pathname==='/v1/identity')return Response.json({account:{id:11},user:{id:22}});
  if(u.pathname==='/v1/people/33')return Response.json({id:33});
  a.equal(u.pathname,'/v1/deals');a.equal(u.searchParams.get('personId'),'33');
  return Response.json({_metadata:{collection:'deals',offset:0,total:1,next:null,nextLink:null},deals:[{id:44,status:'Active'}]});
 }}));
 const {authorization,svc}=z.f;
 await z.admin.query('TRUNCATE public.transaction_audit,public.transaction_access,public.transaction_records,public.tracker_rate_windows');
 const source={readyForReview:true,readyForImport:false,issues:[],records:[{dealId:44,personId:33,values:records[0].values}]};
 const plan=reviewStorage({source,fields,valid,accountId:11,userId:22,existingRecords:[],existingAccess:[],targetClass:'isolated-fictional-rehearsal'});
 const r=plan.records[0],g=plan.access[0];
 await z.admin.query('INSERT INTO public.transaction_records(account_id,deal_id,revision,field_values) VALUES($1,$2,$3,$4)',[r.account_id,r.deal_id,r.revision,JSON.stringify(r.field_values)]);
 await z.admin.query('INSERT INTO public.transaction_access(account_id,deal_id,user_id,person_id,can_edit) VALUES($1,$2,$3,$4,$5)',[g.account_id,g.deal_id,g.user_id,g.person_id,g.can_edit]);
 const makePool=user=>new Pool({host:socket,user,database:'postgres',max:2,connectionTimeoutMillis:5000,query_timeout:10000});
 const runtime=makePool('review074_runtime_login'),gate=makePool('review074_gate_login');t.after(()=>Promise.all([runtime.end(),gate.end()]));
 const [operator,approver,blocker]=await Promise.all([connect('review074_operator_login'),connect('review074_approver_login'),connect('postgres')]);t.after(()=>Promise.all([operator.end(),approver.end(),blocker.end()]));
 const readGate=async()=> (await gate.query('SELECT enabled,draining FROM tracker_release_gate WHERE id=1')).rows[0];
 a.deepEqual(await readGate(),{enabled:false,draining:true});await a.rejects(()=>gate.query('UPDATE tracker_release_gate SET enabled=true WHERE id=1'),e=>e.code==='42501');
 const loader=createRecordLoader({pool:runtime,authenticate:authorization.authenticate,permittedDeals:authorization.permittedDeals,targetClass:'isolated-fictional-rehearsal'});
 const rate=distributed(z.auth1),fixedBucket=Date.now(),rateKey=Buffer.alloc(32,17);
 const run=createGuardedWidgetReview({input:z.input,origin,frameOrigin:'https://fub.example',rateKey,pool:gate,endpointDependencies:{authenticate:authorization.authenticate,permittedDeals:authorization.permittedDeals,verifyContext:z.provider.verifyContext,...loader,project:createProjector({timeZone:'America/Los_Angeles'}),limit:(k,max)=>rate.limit(k,fixedBucket,max),readSession:req=>readCookie(req,SESSION)},assertionDependencies:{service:svc,revoke:z.f.repo.revoke},pagesEnabled:true});
 const request=(path,body,cookie)=>run(new Request(origin+path,{method:'POST',headers:{origin,host:'fixture.example','x-forwarded-host':'fixture.example','x-forwarded-proto':'https','x-vercel-forwarded-for':'192.0.2.1','sec-fetch-site':'same-origin','content-type':'application/json','x-tracker-request':'1',...(cookie?{cookie}:{})},body:JSON.stringify(body)}));
 const call=token=>request('/widget/summary',launch,SESSION+'='+token);
 const page=(path,dest='document',site='same-origin')=>run(new Request(origin+path,{headers:{host:'fixture.example','x-forwarded-host':'fixture.example','x-forwarded-proto':'https','x-vercel-forwarded-for':'192.0.2.1','sec-fetch-site':site,'sec-fetch-dest':dest}}));
 const embed='/embedded?'+new URLSearchParams(launch);
 const before=providerCalls;
 a.equal((await page(embed,'iframe','cross-site')).status,503);a.equal((await request('/passkey/start',launch)).status,503);a.equal((await call(Buffer.alloc(32).toString('base64url'))).status,503);a.equal(providerCalls,before);
 a.equal((await z.admin.query('SELECT count(*)::int AS n FROM tracker_rate_windows')).rows[0].n,0);
 // Use the existing two-party procedure; no owner override or gate update.
 const generation=(await z.admin.query('SELECT generation FROM tracker_release_gate')).rows[0].generation;
 a.equal((await operator.query('SELECT tracker_finish_drain($1) AS ok',[generation])).rows[0].ok,true);
 const ticket='fictional-reviewed-ticket';await a.rejects(()=>operator.query('SELECT tracker_approve_release($1)',[ticket]));
 await approver.query('SELECT tracker_approve_release($1)',[ticket]);await operator.query('SELECT tracker_enable_release($1)',[ticket]);a.deepEqual(await readGate(),{enabled:true,draining:false});
 const frame=await page(embed,'iframe','cross-site');a.equal(frame.status,200);a.match(frame.headers.get('content-security-policy'),/frame-ancestors https:\/\/fub\.example/);a.ok(!(await frame.text()).includes(launch.context));
 const popup=await page('/widget/popup');a.equal(popup.status,200);a.match(popup.headers.get('content-security-policy'),/frame-ancestors 'none'/);
 a.equal((await page('/widget/client.js','script')).status,200);a.equal(providerCalls,before);
 // Real signed assertion through the actual held HTTP handler, not direct issuance.
 const start=await request('/passkey/start',launch);a.equal(start.status,200);
 const startBody=await start.json();a.deepEqual(Object.keys(startBody),['options']);
 const bind=start.headers.getSetCookie();a.equal(bind.length,1);a.match(bind[0],/; Path=\/; Secure; HttpOnly; SameSite=Lax; Max-Age=/);
 const binding=bind[0].split(';')[0];a.ok(binding.startsWith(BIND+'='));
 const proof={...launch,response:z.response(startBody.options)};
 const complete=await request('/passkey/complete',proof,binding);a.equal(complete.status,200);a.deepEqual(await complete.json(),{authenticated:true});
 const cookies=complete.headers.getSetCookie();a.equal(cookies.length,2);a.match(cookies[0],/Max-Age=0$/);
 const session=cookies[1].split(';')[0];a.ok(session.startsWith(SESSION+'='));const s=session.slice(SESSION.length+1);
 a.equal((await z.admin.query('SELECT count(*)::int AS n FROM review074.session WHERE digest=$1',[hash(s)])).rows[0].n,1);
 a.equal((await request('/passkey/complete',proof,binding)).status,403);
 a.equal((await z.admin.query('SELECT count(*)::int AS n FROM review074.session')).rows[0].n,1);
 const out=await call(s);a.equal(out.status,200);a.deepEqual((await out.json()).records.map(x=>x.id),[44]);a.equal((await z.admin.query('SELECT count(*)::int AS n FROM tracker_rate_windows')).rows[0].n,6);
 // Both global slots held by a separate backend: fail before provider access.
 await blocker.query('SELECT pg_advisory_lock(490072,1),pg_advisory_lock(490072,2)');
 const after=providerCalls;try{a.equal((await call(s)).status,503);a.equal(providerCalls,after)}finally{await blocker.query('SELECT pg_advisory_unlock_all()')}
 // Hit the actual per-IP bucket boundary without changing business records.
 const ipKey=createHmac('sha256',rateKey).update('192.0.2.1').digest('hex');
 for(let i=0;i<29;i++)a.equal(await rate.limit('widget:'+ipKey,fixedBucket,30),true);
 a.equal((await call(s)).status,429);a.equal(providerCalls,after);
 const logout=await request('/logout',{},session);a.equal(logout.status,200);a.ok(logout.headers.getSetCookie().every(x=>x.endsWith('Max-Age=0')));
 a.equal(await authorization.authenticate(s),null);a.equal((await z.admin.query('SELECT count(*)::int AS n FROM review074.session')).rows[0].n,0);
 const drain=(await operator.query('SELECT tracker_begin_drain() AS g')).rows[0].g;
 a.deepEqual(await readGate(),{enabled:false,draining:true});a.equal((await call(s)).status,503);
 a.equal((await operator.query('SELECT tracker_finish_drain($1) AS ok',[drain])).rows[0].ok,true);
 a.deepEqual(await readGate(),{enabled:false,draining:false});
 a.equal((await z.admin.query('SELECT count(*)::int AS n FROM public.transaction_audit')).rows[0].n,0);
 a.equal((await z.admin.query('SELECT revision::int AS n FROM public.transaction_records')).rows[0].n,0);
});
const {createPgEnrollmentReview,createEnrollmentReview}=require('../v074/multi-contact-enrollment-review');
const {createEnrollmentHttpReview}=require('../v074/enrollment-http-review');
test('real isolated WebAuthn registration and possession require distinct approval, activate one owner credential, and recover by irreversible revocation',async t=>{
 const z=await fixture(t),{svc,authorization}=z.f;
 const [operator,approver]=await Promise.all([connect('review074_operator_login'),connect('review074_approver_login')]);t.after(()=>Promise.all([operator.end(),approver.end()]));
 const policy=createPolicy(z.input),tuple=[11,22,33,44,1,policy.digest],cap=b64(randomBytes(32)),args=[...tuple,hash(cap),z.handle];
 const oneVal=async(c,sql,params)=>(await c.query(sql,params)).rows[0].v;
 const start=(c=operator)=>oneVal(c,'SELECT review074.enrollment_approve_start($1,$2,$3,$4,$5,$6,$7,$8) AS v',args);
 const activate=(f,c=operator)=>oneVal(c,'SELECT review074.enrollment_activate($1,$2,$3,$4,$5,$6,$7) AS v',[...tuple,f]);
 const review=(f,c=approver)=>oneVal(c,'SELECT review074.enrollment_review($1,$2,$3,$4,$5,$6,$7) AS v',[...tuple,f]);
 const revoke=(c=operator)=>oneVal(c,'SELECT review074.enrollment_revoke($1,$2,$3) AS v',[11,22,policy.digest]);
 const gate=(await z.admin.query('SELECT enabled,draining,generation FROM public.tracker_release_gate')).rows[0];a.equal(gate.enabled,false);
 if(gate.draining)a.equal(await oneVal(operator,'SELECT tracker_finish_drain($1) AS v',[gate.generation]),true);
 a.equal(await start(),false); // existing owner credential cannot be overwritten
 await z.admin.query('DELETE FROM review074.credential');
 await a.rejects(()=>start(z.auth1),e=>e.code==='42501');
 await a.rejects(()=>z.auth1.query('SELECT * FROM review074.enrollment'),e=>e.code==='42501');
 await a.rejects(()=>operator.query('SELECT * FROM review074.enrollment'),e=>e.code==='42501');
 a.equal(await start(),true);a.equal(await start(),false);
 const repo=createPgEnrollmentReview({pool:z.auth1,targetClass:'isolated-fictional-rehearsal'});
 const enrollment=createEnrollmentReview({origin,authorization,repo,lib,targetClass:'isolated-fictional-rehearsal'});
 await a.rejects(()=>enrollment.begin({...two,cap}));await a.rejects(()=>enrollment.begin({...one,cap:b64(randomBytes(32))}));
 const gatePool=new Pool({host:socket,user:'review074_gate_login',database:'postgres',max:2,connectionTimeoutMillis:5000,query_timeout:10000});t.after(()=>gatePool.end());
 const limiter=distributed(z.auth1),bucket=Date.now();
 const http=createEnrollmentHttpReview({input:z.input,origin,frameOrigin:'https://fub.example',pagesEnabled:true,verifyContext:async x=>x.context===one.context&&x.signature===one.signature?{context:'person',account:{id:11},user:{id:22},person:{id:33}}:null,rateKey:Buffer.alloc(32,31),pool:gatePool,service:enrollment,limit:(k,n)=>limiter.limit(k,bucket,n)});
 const page=await http(new Request(origin+'/embedded?'+new URLSearchParams(one),{headers:{host:rpID,'x-forwarded-host':rpID,'x-forwarded-proto':'https','x-vercel-forwarded-for':'192.0.2.12','sec-fetch-site':'cross-site','sec-fetch-dest':'iframe'}}));
 a.equal(page.status,200);a.match(await page.text(),/Enrollment only. Transaction details remain unavailable/);a.equal(page.headers.get('set-cookie'),null);
 const request=(path,body,extra={})=>http(new Request(origin+path,{method:'POST',headers:{host:rpID,'x-forwarded-host':rpID,'x-forwarded-proto':'https','x-vercel-forwarded-for':'192.0.2.12',origin,'sec-fetch-site':'same-origin','content-type':'application/json','x-tracker-request':'1',...extra},body:JSON.stringify(body)}));
 const begin={...one,cap};
 for(const path of ['/widget/summary','/passkey/start','/enrollment/activate','/enrollment/start?cap=bad'])a.equal((await request(path,begin)).status,403);
 for(const h of [{cookie:'anything=1'},{authorization:'Bearer fake'},{origin:'https://evil.example'},{'sec-fetch-site':'cross-site'}])a.equal((await request('/enrollment/start',begin,h)).status,403);
 await z.admin.query('SELECT pg_advisory_lock(490072,1),pg_advisory_lock(490072,2)');
 try{a.equal((await request('/enrollment/start',begin)).status,503)}finally{await z.admin.query('SELECT pg_advisory_unlock_all()')}
 const started=await request('/enrollment/start',begin);a.equal(started.status,200);a.equal(started.headers.get('set-cookie'),null);a.equal(started.headers.get('cache-control'),'no-store');
 const {options:opts}=await started.json();a.equal(opts.rp.id,rpID);a.equal(opts.authenticatorSelection.userVerification,'required');
 await a.rejects(()=>enrollment.begin({...one,cap}));
 await a.rejects(()=>svc.begin(one)); // no active credential yet
 const response=z.registration(opts);
 await a.rejects(()=>enrollment.register({...two,cap,response}));
 const registered=await request('/enrollment/register',{...one,cap,response});a.equal(registered.status,200);a.equal(registered.headers.get('set-cookie'),null);const {options:possession}=await registered.json();a.equal(possession.userVerification,'required');
 await a.rejects(()=>enrollment.register({...one,cap,response}));
 await a.rejects(()=>enrollment.possess({...one,cap,response:z.response(possession,{corrupt:true})}));
 const possessed=await request('/enrollment/possess',{...one,cap,response:z.response(possession)});a.equal(possessed.status,200);a.equal(possessed.headers.get('set-cookie'),null);const receipt=await possessed.json();a.deepEqual(Object.keys(receipt).sort(),['fingerprint','pending']);a.equal(receipt.pending,true);a.match(receipt.fingerprint,/^[a-f0-9]{64}$/);
 await a.rejects(()=>enrollment.possess({...one,cap,response:z.response(possession)}));
 a.equal(await activate(receipt.fingerprint),false);a.equal(await review('f'.repeat(64)),false);
 await a.rejects(()=>review(receipt.fingerprint,operator),e=>e.code==='42501');
 await a.rejects(()=>activate(receipt.fingerprint,approver),e=>e.code==='42501');
 a.equal(await review(receipt.fingerprint),true);a.equal(await review(receipt.fingerprint),false);
 a.equal(await activate(receipt.fingerprint),true);a.equal(await activate(receipt.fingerprint),false);
 const x=await svc.begin(one),s=await svc.complete(x.binding,one,z.response(x.options,{counter:2}));
 const y=await svc.begin(two),q=await svc.complete(y.binding,two,z.response(y.options,{counter:3}));
 a.deepEqual(await authorization.permittedDeals(await authorization.authenticate(s)),[44]);
 a.deepEqual(await authorization.permittedDeals(await authorization.authenticate(q)),[45]);
 await svc.begin(one); // a pending challenge must also disappear
 await a.rejects(()=>revoke(approver),e=>e.code==='42501');
 a.equal(await revoke(),true);a.equal(await revoke(),false);
 a.equal(await authorization.authenticate(s),null);a.equal(await authorization.authenticate(q),null);
 for(const table of ['credential','session','proof','challenge','enrollment'])a.equal((await z.admin.query('SELECT count(*)::int AS n FROM review074.'+table)).rows[0].n,0);
 a.equal(await start(),false);await a.rejects(()=>svc.begin(one));
 a.deepEqual((await z.admin.query('SELECT enabled,draining FROM public.tracker_release_gate')).rows[0],{enabled:false,draining:false});
});
