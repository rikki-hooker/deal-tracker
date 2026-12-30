'use strict';
const test=require('node:test'),a=require('node:assert/strict'),crypto=require('node:crypto'),C=require('./control-role-core.cjs');
const canon=x=>Array.isArray(x)?x.map(canon):x&&typeof x==='object'?Object.fromEntries(Object.keys(x).sort().map(k=>[k,canon(x[k])])):x;
const fp=x=>crypto.createHash('sha256').update(JSON.stringify(canon(x))).digest('hex');
function baseline(){return {public:{roles:Object.values(C.ROLES).map(name=>({name,rolcanlogin:false})),members:[],acl:C.LEGACY_PRIVILEGES.map(x=>({kind:'table',obj:x.name,sub:'',grantee:'tracker_release_operator',privilege:x.privilege,grantable:false})),structure:{fixture:true},counts:Object.fromEntries([...['tracker_release_gate','transaction_records','transaction_access'].map(k=>[k,1]),...Array.from({length:13},(_,i)=>['fixture'+i,0])]),gate:[{enabled:false,draining:true}],records:[{fictional:true}],access:[{fictional:true}]},passkey:{relations:C.PASSKEY_TABLES.map(name=>({name,relkind:'r'})),acl:[]}}}
const publicTemp={kind:'database',obj:'neondb',sub:'',grantor:'neondb_owner',grantee:'PUBLIC',privilege:'TEMPORARY',grantable:false};
function changed(b,login){const s=structuredClone(C.correctedBaseline(b));s.public.roles.push(...C.roleRows(login));s.public.members.push(...C.members());return s}
function receipt(b){const h=fp(b);return {result:'PASSKEY_MIGRATION_RECOVERY_PASS',neon_write_attempted:true,commit_attempted:true,commit_acknowledged:true,independent_post_migration_verified:true,expanded_backup_authenticated:true,expanded_restore_verified:true,temporary_clusters_removed:true,release_gate_closed:true,release_activation_attempted:false,passkey_scope_empty:true,public_tables:16,passkey_tables:7,expected_expanded_fingerprint:h,expanded_catalog_fingerprint:h}}
test('exact prior authenticated metadata and complete receipt required',()=>{const b=baseline(),r=receipt(b),archive={format:'tracker-v073-empty-passkey-reconstruction-1',expanded:b};a.equal(C.checkBaseline(fp,b,r,archive),fp(b));for(const patch of [{expanded_restore_verified:false},{expanded_catalog_fingerprint:'0'.repeat(64)},{release_activation_attempted:true}])a.throws(()=>C.checkBaseline(fp,b,{...r,...patch},archive));a.throws(()=>C.checkBaseline(fp,changed(b,false),r,archive));});
test('exact staged and final role/membership delta; no existing objects changed',()=>{const b=baseline();for(const login of [false,true])C.verifyDelta(fp,b,changed(b,login),login);for(const mutate of [s=>s.public.roles.at(-1).rolconnlimit=2,s=>s.public.roles.at(-1).rolsuper=true,s=>s.public.members.at(-1).can_set=true,s=>s.public.members.push({role:'tracker_runtime',member:C.NAMES[0]}),s=>s.public.acl.push({grantee:C.NAMES[0]}),s=>s.public.gate[0].enabled=true,s=>s.passkey.relations.push({relkind:'r'}),s=>s.public.records[0].fictional=false,s=>s.public.roles[0].rolcanlogin=true]){const s=changed(b,false);mutate(s);a.throws(()=>C.verifyDelta(fp,b,s,false));}});
test('only four NOLOGIN role statements and two LOGIN statements; no credentials or gate writes',()=>{const p=C.stageQueries('roles'),f=C.stageQueries('login');a.equal(p.length,4);a.equal(f.length,2);a.ok(p.filter(q=>q.startsWith('CREATE ROLE')).every(q=>q.includes('NOLOGIN')&&q.includes('CONNECTION LIMIT 1')&&q.endsWith('PASSWORD NULL')));a.ok(p.filter(q=>q.startsWith('GRANT')).every(q=>q.endsWith('ADMIN FALSE, INHERIT TRUE, SET FALSE')));a.ok(f.every(q=>/^ALTER ROLE tracker_staging_(operator|approver) LOGIN$/.test(q)));a.throws(()=>C.stageQueries('enable'));});
test('effective role separation rejects privilege and function drift',()=>{const groups=Object.fromEntries(Object.values(C.ROLES).map(g=>[g,[{schema:'public',name:g,args:''}]]));const good=Object.fromEntries(C.NAMES.map(n=>[n,{members:[C.ROLES[n]],elevated:false,rawPrivileges:C.expectedRaw(C.ROLES[n]),ownership:false,schemaCreate:false,databaseCreate:false,temp:false,ownerSet:false,crossSet:false,groupSet:false,connect:true,passkeyUsage:true,publicUsage:true,functions:groups[C.ROLES[n]]}]));C.verifyEffectiveRows(fp,good,groups);for(const k of ['elevated','ownership','schemaCreate','databaseCreate','temp','ownerSet','crossSet','groupSet']){const bad=structuredClone(good);bad[C.NAMES[0]][k]=true;a.throws(()=>C.verifyEffectiveRows(fp,bad,groups));}const unexpected=structuredClone(good);unexpected[C.NAMES[0]].rawPrivileges.push({schema:'tracker_passkey',name:'scope',kind:'table',privilege:'SELECT'});a.throws(()=>C.verifyEffectiveRows(fp,unexpected,groups));const bad=structuredClone(good);bad[C.NAMES[0]].functions=groups[C.ROLES[C.NAMES[1]]];a.throws(()=>C.verifyEffectiveRows(fp,bad,groups));});
function fixture({phase='roles',fail='',drift=false,temp=false}={}){const b=baseline();if(temp)b.public.acl.push({...publicTemp});const initial=phase==='roles'?b:changed(b,false);let current=initial,pid=0,writes=0,commitCalls=0,post=0,seal=0;const statements=[];const options={phase,fp,baseline:b,receipt:receipt(b),archive:{format:'tracker-v073-empty-passkey-reconstruction-1',expanded:b},expectedBefore:initial,authorize:async()=>fail!=='authorization',journal:async()=>{if(fail==='journal')throw Error('journal')},checkOwner:async()=>{},alone:async()=>{},observe:async c=>c.txState??current,verifyGroups:async(c,b,{preCorrection})=>{if(fail==='groups'||fail==='postCorrection'&&!preCorrection)throw Error('groups')},verify:async()=>{if(fail==='verify')throw Error('verify')},sealRecovery:async()=>{seal++;return fail!=='seal'},postCommitVerify:async()=>{post++;return fail!=='recovery'},connectOwner:async()=>{const id=++pid;return {async end(){},async query(q){if(q==='SELECT pg_backend_pid() AS pid')return {rows:[{pid:id}]};if(q.includes('pg_try_advisory'))return {rows:[{locked:fail!=='lock'}]};if(q.startsWith('LOCK TABLE'))return {command:'LOCK'};if(q.startsWith('BEGIN')){this.txState=structuredClone(current);if(id===2&&drift)this.txState.public.gate[0].enabled=true;return {command:'BEGIN'}}if(q===C.TEMP_SQL){writes++;statements.push(q);if(fail!=='revokeNoop')this.txState=structuredClone(C.correctedBaseline(b));if(fail==='extraAcl')this.txState.public.acl.pop();return {command:'REVOKE'}}if(q.startsWith('CREATE ROLE')||q.startsWith('GRANT ')||q.startsWith('ALTER ROLE')){writes++;statements.push(q);this.txState=changed(b,phase==='login');return {command:'OK'}}if(q==='COMMIT'){commitCalls++;if(fail==='commit')throw Error('lost commit');current=this.txState;return {command:'COMMIT'}}if(q==='ROLLBACK')return {command:'ROLLBACK'};throw Error('unexpected statement')}}}};return {options,statements,stats:()=>({pid,writes,commitCalls,post,seal})}}
test('successful phases require independent read/write/read and recovery',async()=>{for(const phase of ['roles','login']){const f=fixture({phase});const r=await C.executeStage(f.options);a.equal(r.result,phase==='roles'?'CONTROL_NOLOGIN_STAGE_PASS':'CONTROL_LOGIN_STAGE_PASS');a.equal(r.independent_post_stage_verified,true);a.equal(r.release_gate_closed,true);a.deepEqual(f.stats(),{pid:3,writes:phase==='roles'?4:2,commitCalls:1,post:1,seal:1});}});
test('authorization, changed baseline, lock and journal failure refuse writes',async()=>{for(const spec of [{fail:'authorization'},{fail:'groups'},{drift:true},{fail:'lock'},{fail:'journal'}]){const f=fixture(spec);const r=await C.executeStage(f.options);a.equal(r.result,'HOLD');a.equal(f.stats().writes,0);a.equal(f.stats().commitCalls,0);}});
test('privilege or backup failure aborts prior to commit',async()=>{for(const fail of ['verify','seal']){const f=fixture({fail});const r=await C.executeStage(f.options);a.equal(r.result,'HOLD');a.equal(r.rollback_acknowledged,true);a.equal(f.stats().commitCalls,0);}});
test('ambiguous commit is HOLD with no retry or compensation',async()=>{const f=fixture({fail:'commit'}),r=await C.executeStage(f.options);a.equal(r.result,'HOLD');a.equal(r.commit_outcome_unknown,true);a.equal(r.rollback_acknowledged,false);a.equal(f.stats().commitCalls,1);a.equal(f.stats().post,0);});
test('post-commit restoration failure cannot issue a PASS',async()=>{const f=fixture({fail:'recovery'}),r=await C.executeStage(f.options);a.equal(r.result,'HOLD');a.equal(r.commit_acknowledged,true);a.equal(r.independent_post_stage_verified,true);a.equal(f.stats().commitCalls,1);});

test('only the three inherited legacy release table grants are allowed; missing, extra, grantable or passkey ACLs hold',()=>{const b=baseline();C.validateLegacyAcl(fp,b);for(const mutate of [x=>x.public.acl.pop(),x=>x.public.acl.push({kind:'table',obj:'transaction_records',sub:'',grantee:'tracker_release_operator',privilege:'SELECT',grantable:false}),x=>x.public.acl[0].grantable=true,x=>x.passkey.acl.push({kind:'relation',obj:'scope',sub:'',grantee:'tracker_release_operator',privilege:'SELECT'})]){const x=structuredClone(b);mutate(x);a.throws(()=>C.validateLegacyAcl(fp,x));}});

test('archived PUBLIC TEMPORARY alone is removed, any additional ACL or role delta is rejected',()=>{
 const b=baseline();b.public.acl.push({...publicTemp},{...publicTemp,privilege:'CONNECT'});
 a.deepEqual(C.publicTempGrant(b),publicTemp);a.equal(C.correctedBaseline(b).public.acl.length,b.public.acl.length-1);
 for(const login of [false,true])C.verifyDelta(fp,b,changed(b,login),login);
 for(const mutate of [s=>s.public.acl.push({...publicTemp}),s=>s.public.acl.pop(),s=>s.public.acl.push({...publicTemp,grantee:C.NAMES[0]})]){
  const s=changed(b,false);mutate(s);a.throws(()=>C.verifyDelta(fp,b,s,false));
 }
 for(const patch of [{obj:'wrong'},{grantor:'unexpected'},{grantable:true},{sub:'wrong'}]){
  const x=baseline();x.public.acl.push({...publicTemp,...patch});a.throws(()=>C.publicTempGrant(x));
 }
 const x=baseline();x.public.acl.push(publicTemp,publicTemp);a.throws(()=>C.publicTempGrant(x));
});
test('correction is transactional, exactly one revoke before role writes, no revoke in LOGIN',async()=>{
 const f=fixture({temp:true}),r=await C.executeStage(f.options);
 a.equal(r.result,'CONTROL_NOLOGIN_STAGE_PASS');a.equal(r.public_temporary_revocation_attempted,true);a.equal(r.public_temporary_revoked,true);
 a.deepEqual(f.statements,[C.TEMP_SQL,...C.stageQueries('roles')]);a.equal(f.stats().commitCalls,1);
 const g=fixture({temp:true,phase:'login'}),l=await C.executeStage(g.options);a.equal(l.result,'CONTROL_LOGIN_STAGE_PASS');a.equal(l.public_temporary_revocation_attempted,false);a.equal(l.public_temporary_revoked,true);a.deepEqual(g.statements,C.stageQueries('login'));
});
test('other mismatch before correction refuses all writes; no-op, extra ACL or failed strict recheck roll back before role creation',async()=>{
 for(const fail of ['groups','revokeNoop','extraAcl','postCorrection']){
  const f=fixture({temp:true,fail}),r=await C.executeStage(f.options);
  a.equal(r.result,'HOLD');a.equal(f.stats().commitCalls,0);
  a.deepEqual(f.statements,fail==='groups'?[]:[C.TEMP_SQL]);
  if(fail!=='groups')a.equal(r.rollback_acknowledged,true);
 }
});

test('actual group verifier permits only authenticated PUBLIC TEMP before correction, rejects every other permission mismatch',async()=>{
 const b=baseline();b.public.acl.push({...publicTemp});
 const op=C.ROLES[C.NAMES[0]],ap=C.ROLES[C.NAMES[1]];
 for(const [group,names] of [[op,['activate','begin_enrollment','revoke_scope']],[ap,['approve']]])for(const obj of names)b.passkey.acl.push({kind:'function',obj,sub:'',grantee:group,privilege:'EXECUTE',grantable:false});
 const groupAccess={connect:true,create:false,temp:true,public_usage:true,public_create:false,passkey_usage:true,passkey_create:false};
 function client(access={},origins={}){return {async query(q,[group]){
  let rows;if(q.startsWith('SELECT schema,name,kind,privilege FROM'))rows=C.expectedRaw(group);
  else if(q.startsWith('SELECT n.nspname::text AS schema'))rows=b.passkey.acl.filter(x=>x.grantee===group).map(x=>({schema:'tracker_passkey',name:x.obj,args:x.sub}));
  else if(q.includes(' AS public_usage'))rows=[{...groupAccess,...access}];
  else if(q.includes(' AS public_temp'))rows=[{public_temp:true,other_temp:false,...origins}];
  else throw Error('unexpected query');return {rows};
 }}}
 await C.inspectEffective(client(),fp,b,{groupsOnly:true,preCorrection:true});
 for(const [k,v] of Object.entries(groupAccess))await a.rejects(C.inspectEffective(client({[k]:!v}),fp,b,{groupsOnly:true,preCorrection:true}),e=>e.safe_check==='group_'+k);
 await a.rejects(C.inspectEffective(client({},{other_temp:true}),fp,b,{groupsOnly:true,preCorrection:true}),e=>e.safe_check==='non_public_temp_origin');
 await a.rejects(C.inspectEffective(client(),fp,b,{groupsOnly:true}),e=>e.safe_check==='group_temp');
 await C.inspectEffective(client({temp:false}),fp,b,{groupsOnly:true});
 const noGrant=C.correctedBaseline(b);
 await a.rejects(C.inspectEffective(client(),fp,noGrant,{groupsOnly:true,preCorrection:true}),e=>e.safe_check==='group_temp');
});
