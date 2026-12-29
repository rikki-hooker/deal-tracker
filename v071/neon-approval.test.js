'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const A=require('./neon-approval'),{spawnSync}=require('node:child_process'),path=require('node:path');
const h='a'.repeat(64),now=100000;
const hashes=A.sourceHashes();
const args={digest:h,hashes,now,approvalId:h};
const good={scope:A.scope,target:{...A.TARGET},approval_id:h,explicit_user_approval:true,migration_digest:h,baseline_fingerprint:h,bootstrap_grantor:'postgres',reviewed_commit:'b'.repeat(40),source_hashes:hashes,issued_at:now-1,expires_at:now+1000,attestations:{free_plan:true,no_connected_vercel_projects:true,auth_disabled:true,data_api_disabled:true,rotated_credential:true,recovery_verified:true,fictional_only:true}};
test('separately activated release requires all bindings; CI stays disabled',()=>{
 if(A.RELEASE!==null){
  const I=require('./initialization');
  assert.equal(A.validateRelease(A.RELEASE,{digest:I.digest(),hashes,now:A.RELEASE.issued_at,approvalId:A.RELEASE.approval_id}),A.RELEASE);
 }
 if(process.platform!=='darwin'||process.env.GITHUB_ACTIONS!==undefined)assert.equal(require('./initialization').LIVE_EXECUTION_ENABLED,false);
 assert.equal(A.validateRelease(good,args),good);
 for(const r of [null,{...good,scope:'production'},{...good,explicit_user_approval:false},{...good,target:{...A.TARGET,host:'other.neon.tech'}},{...good,target:{...A.TARGET,branch:'other'}},{...good,migration_digest:'0'.repeat(64)},{...good,baseline_fingerprint:'wrong'},{...good,source_hashes:{}},{...good,reviewed_commit:''},{...good,expires_at:now},{...good,expires_at:now+7*3600000},{...good,attestations:{...good.attestations,auth_disabled:false}}])assert.throws(()=>A.validateRelease(r,args));
 assert.throws(()=>A.validateRelease(good,{...args,approvalId:'0'.repeat(64)}));
});
test('exact direct hostname, owner, database, TLS options',()=>{
 const url='postgresql://neondb_owner:fictional@'+A.TARGET.host+'/neondb?sslmode=require&channel_binding=require';
 assert.equal(A.directOptions(url).host,A.TARGET.host);
 for(const v of [url.replace('.c-18.','.c-19.'),url.replace('.c-18.','-pooler.c-18.'),url.replace('neondb_owner','other'),url.replace('/neondb?','/other?'),url.replace('sslmode=require','sslmode=disable')])assert.throws(()=>A.directOptions(v));
});
test('live CLI fails before reading input, even with approval id',()=>{
 const s=spawnSync(process.execPath,[path.join(__dirname,'initialization.js'),'--approval',h],{input:'fictional-secret',encoding:'utf8'});
 assert.equal(s.status,1);const r=JSON.parse(s.stdout);assert.equal(r.result,'HOLD');assert.equal(r.transaction_attempted,false);assert.equal(r.commit_attempted,false);assert.equal(r.permanent_initialization_authorized,false);assert.ok(!s.stdout.includes('fictional-secret'));
});
test('readiness refuses CI or non-Mac without connection',async()=>{
 const {readiness}=require('./initialization');
 if(process.platform!=='darwin'||process.env.GITHUB_ACTIONS){const r=await readiness('fictional-secret');assert.equal(r.result,'HOLD');assert.equal(r.permanent_initialization_authorized,false);assert.equal(r.transaction_attempted,false)}
});
test('safe clipboard diagnostics distinguish empty, non-URI, pooled and masked input',()=>{
 const v='postgresql://neondb_owner:fictional@'+A.TARGET.host+'/neondb?sslmode=require&channel_binding=require';
 assert.equal(A.directInputProblem(v),null);
 assert.equal(A.directInputProblem(''), 'clipboard empty; copy the direct connection string');
 assert.equal(A.directInputProblem('not-a-uri'), 'clipboard is not a bare PostgreSQL connection string');
 assert.equal(A.directInputProblem(v.replace('.c-18.','-pooler.c-18.')),'direct endpoint mismatch (check pooling and project)');
 assert.equal(A.directInputProblem(v.replace('fictional','****')),'missing or masked password');
 assert.equal(A.directInputProblem(v.replace('fictional','%2A%2A')),'missing or masked password');
 assert.equal(A.directInputProblem(v.replace('sslmode=require','sslmode=disable')),'unsupported or duplicate connection options');
});
test('inventory diagnostics preserve all safety blockers and do not expose object names',()=>{
 const {inventoryReport,inventoryBlockers}=require('./initialization');
 const b={relations:[],functions:[],types:[],roles:[],schemas:[],defaults:[],owner_memberships:[],schema_owner:'pg_database_owner'};
 const yes=inventoryReport(b,0,{rolsuper:true,name:'provider'});
 assert.deepEqual(inventoryBlockers(yes),[]);
 const no=inventoryReport({...b,relations:['private-table'],defaults:[{secret:'private-acl'}],schema_owner:'unexpected-name'},2,{rolsuper:false,name:'private-role'});
 assert.deepEqual(inventoryBlockers(no),['other database client sessions present','public_relations not empty','default_privileges not empty','unexpected public schema owner','bootstrap superuser not verified']);
 assert.ok(!JSON.stringify(no).includes('private-'));assert.ok(!JSON.stringify(no).includes('unexpected-name'));
});
test('only the exact observed provider default ACLs are accepted',()=>{
 const {defaultPrivilegesAllowed}=require('./initialization');
 const make=(object_type,privs)=>({object_type,scope:'public',owner:'cloud_admin',owner_superuser:true,raw_acl:'fictional',
 entries:privs.map(privilege_type=>({grantor:'cloud_admin',grantee:'neon_superuser',privilege_type,is_grantable:true}))});
 const rows=[make('S',['SELECT','UPDATE','USAGE']),make('r',['DELETE','INSERT','MAINTAIN','SELECT','TRUNCATE','UPDATE'])];
 assert.equal(defaultPrivilegesAllowed([]),true);assert.equal(defaultPrivilegesAllowed(rows),true);
 for(const mutate of [a=>a[0].owner='neondb_owner',a=>a[0].owner_superuser=false,a=>a[0].scope='global',a=>a[0].entries[0].grantee='PUBLIC',a=>a[0].entries[0].grantor='neondb_owner',a=>a[0].entries[0].is_grantable=false,a=>a[1].entries.push({...a[1].entries[0],privilege_type:'REFERENCES'}),a=>a.pop(),a=>a.push(make('f',['EXECUTE']))]){
  const a=structuredClone(rows);mutate(a);assert.equal(defaultPrivilegesAllowed(a),false);
 }
});

test('Mac launcher refuses before clipboard or network when release absent or CI',()=>{
 const s=spawnSync(process.execPath,[path.join(__dirname,'mac-initialize.js')],{input:'fictional-secret',encoding:'utf8'});
 assert.equal(s.status,1);const r=JSON.parse(s.stdout);assert.equal(r.result,'HOLD');assert.equal(r.transaction_attempted,false);assert.equal(r.permanent_initialization_authorized,false);assert.ok(!s.stdout.includes('fictional-secret'));
});
test('checkout proof rejects locally altered approval and candidate source mismatch',()=>{
 const fs=require('node:fs'),os=require('node:os'),{execFileSync}=require('node:child_process');
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'tracker-release-proof-'));
 const git=(...args)=>execFileSync('git',args,{cwd:root,stdio:['ignore','pipe','ignore']}).toString().trim();
 try{
  git('init','-q');git('config','user.name','Fixture');git('config','user.email','fixture@example.test');
  fs.mkdirSync(path.join(root,'v071'));
  const source=path.join(root,'v071','initialization.js'),release=path.join(root,'v071','neon-release.json');
  fs.writeFileSync(source,'fixture-source\n');fs.writeFileSync(release,'null\n');
  git('add','.');git('commit','-qm','candidate');
  const r={reviewed_commit:git('rev-parse','HEAD'),source_hashes:{'initialization.js':A.sha(fs.readFileSync(source))}};
  fs.writeFileSync(release,JSON.stringify(r));git('add','.');git('commit','-qm','release');
  A.verifyCheckout(r,root);
  fs.writeFileSync(release,'null');assert.throws(()=>A.verifyCheckout(r,root));
  fs.writeFileSync(release,JSON.stringify(r));
  assert.throws(()=>A.verifyCheckout({...r,source_hashes:{'initialization.js':'0'.repeat(64)}},root));
 }finally{fs.rmSync(root,{recursive:true,force:true})}
});

test('real spawned private stdin pipe accepted; TTY, regular file and character device rejected',()=>{
 const script="require('./v071/neon-approval').assertPrivateStdin();process.stdin.resume();process.stdin.on('end',()=>console.log('PIPE_OK'))";
 const child=spawnSync(process.execPath,['-e',script],{cwd:path.resolve(__dirname,'..'),input:'fictional-input',encoding:'utf8',stdio:['pipe','pipe','pipe']});
 assert.equal(child.status,0);assert.equal(child.stdout.trim(),'PIPE_OK');assert.equal(child.stdout.includes('fictional-input'),false);
 const fake=(fifo,socket)=>({isFIFO:()=>fifo,isSocket:()=>socket});
 assert.throws(()=>A.assertPrivateStdin({isTTY:true},fake(true,false)));
 assert.throws(()=>A.assertPrivateStdin({isTTY:undefined},fake(false,false)));
 assert.doesNotThrow(()=>A.assertPrivateStdin({isTTY:undefined},fake(true,false)));
 assert.doesNotThrow(()=>A.assertPrivateStdin({isTTY:false},fake(false,true)));
});

test('fresh independent baseline proof binds the original release and cannot replace it',()=>{
 const r={...good,bootstrap_grantor:'cloud_admin'};
 const p={result:'READ_ONLY_READY',transaction_attempted:false,independent_inventory_verified:true,read_only_transactions_completed:2,baseline_fingerprint:r.baseline_fingerprint,migration_digest:r.migration_digest,bootstrap_grantor:r.bootstrap_grantor,source_hashes:r.source_hashes};
 A.assertReadinessMatches(p,r);
 for(const change of [{result:'HOLD'},{transaction_attempted:true},{independent_inventory_verified:false},{read_only_transactions_completed:1},{baseline_fingerprint:'0'.repeat(64)},{migration_digest:'0'.repeat(64)},{bootstrap_grantor:'postgres'},{source_hashes:{}}]) assert.throws(()=>A.assertReadinessMatches({...p,...change},r));
});
test('receipt precheck refuses previous receipt and unsafe directory without modifying it',()=>{
 const fs=require('node:fs'),os=require('node:os');const dir=fs.mkdtempSync(path.join(os.tmpdir(),'tracker-receipt-'));
 try{fs.chmodSync(dir,0o700);A.assertUnusedReceipt(h,dir);const receipt=path.join(dir,h+'.attempt');fs.writeFileSync(receipt,'fixture');assert.throws(()=>A.assertUnusedReceipt(h,dir));assert.equal(fs.readFileSync(receipt,'utf8'),'fixture');fs.chmodSync(dir,0o755);assert.throws(()=>A.assertUnusedReceipt(h,dir));}finally{fs.rmSync(dir,{recursive:true,force:true})}
});

test('local confirmation opens a fresh bounded window only for reviewed exact scope and receipt',()=>{
 const review={...good,activation_mode:A.LOCAL_MODE,reviewed_at:now-500,review_not_after:now+7*24*60*60*1000-500};
 const later={...args,now:now+2*3600000};
 const active=A.activateLocalRelease(review,later,A.CONFIRM_PHRASE);
 assert.equal(active.approval_id,review.approval_id);assert.equal(active.baseline_fingerprint,review.baseline_fingerprint);assert.equal(active.issued_at,later.now);assert.equal(active.expires_at,later.now+6*3600000);
 assert.throws(()=>A.activateLocalRelease(review,later,'yes'));
 assert.throws(()=>A.activateLocalRelease(good,later,A.CONFIRM_PHRASE));
 assert.throws(()=>A.activateLocalRelease(review,{...later,now:review.review_not_after},A.CONFIRM_PHRASE));
 assert.throws(()=>A.activateLocalRelease({...review,target:{...review.target,host:'elsewhere'}},later,A.CONFIRM_PHRASE));
 assert.throws(()=>A.readLocalConfirmation(0,1));
});

test('spawned child receives real separate interactive terminal confirmation, never credential stdin', {skip:process.platform!=='linux'},()=>{
 const runner="const s=require('node:child_process').spawnSync(process.execPath,['-e',\"const A=require('./v071/neon-approval');console.log(A.readLocalConfirmation()===A.CONFIRM_PHRASE?'CONFIRM_OK':'CONFIRM_REJECTED')\"],{input:'fictional-credential',stdio:['pipe','pipe','pipe',0,1],encoding:'utf8',timeout:5000});process.stdout.write(s.stdout);process.exitCode=s.status||0";
 const shellQuote=v=>"'"+v.replaceAll("'","'\\''")+"'";
 const child=spawnSync('script',['-q','-e','-c',shellQuote(process.execPath)+' -e '+shellQuote(runner),'/dev/null'],{cwd:path.resolve(__dirname,'..'),input:A.CONFIRM_PHRASE+'\n',encoding:'utf8',timeout:10000});
 assert.equal(child.status,0);assert.ok(child.stdout.includes('CONFIRM_OK'));assert.ok(!child.stdout.includes('fictional-credential'));
});

test('nonblocking Mac confirmation waits for input, rejects EOF and times out safely',()=>{
 const bytes=Buffer.from(A.CONFIRM_PHRASE+'\n');let index=0,calls=0,t=0;
 const read=b=>{if(calls++<3)throw Object.assign(Error('fixture'),{code:['EAGAIN','EWOULDBLOCK','EINTR'][calls-1]});b[0]=bytes[index++];return 1};
 assert.equal(A.readConfirmationLine(read,{now:()=>t,wait:ms=>{t+=ms},timeout:500}),A.CONFIRM_PHRASE);assert.equal(t,150);
 t=0;assert.throws(()=>A.readConfirmationLine(()=>{throw Object.assign(Error('fixture'),{code:'EAGAIN'})},{now:()=>t,wait:ms=>{t+=ms},timeout:125}),/confirmation timed out/);assert.equal(t,125);
 assert.throws(()=>A.readConfirmationLine(()=>0),{code:'ERR_ASSERTION'});
 assert.throws(()=>A.readConfirmationLine(()=>{throw Object.assign(Error('fixture'),{code:'EIO'})}),{code:'EIO'});
});
