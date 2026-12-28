'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const A=require('./neon-approval'),{spawnSync}=require('node:child_process'),path=require('node:path');
const h='a'.repeat(64),now=100000;
const hashes=A.sourceHashes();
const args={digest:h,hashes,now,approvalId:h};
const good={scope:A.scope,target:{...A.TARGET},approval_id:h,explicit_user_approval:true,migration_digest:h,baseline_fingerprint:h,bootstrap_grantor:'postgres',reviewed_commit:'b'.repeat(40),source_hashes:hashes,issued_at:now-1,expires_at:now+1000,attestations:{free_plan:true,no_connected_vercel_projects:true,auth_disabled:true,data_api_disabled:true,rotated_credential:true,recovery_verified:true,fictional_only:true}};
test('release absent, separately activated only, all bindings required',()=>{
 assert.equal(A.RELEASE,null);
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
