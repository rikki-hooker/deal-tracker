'use strict';
// V0.7.3 restricted control identities. No provider calls or direct connections.
// The Mac-only caller must supply pinned owner/TLS and independent observations.
// Password generation/reset and custodian login verification are separate from this module.
const a=require('node:assert/strict');
const ROLES=Object.freeze({tracker_staging_operator:'tracker_release_operator',tracker_staging_approver:'tracker_release_approver'});
const NAMES=Object.keys(ROLES);
const PASSKEY_TABLES=['challenge','credential','enrollment','event','proof','scope','session_binding'];
const checkHash=x=>a.match(x,/^[a-f0-9]{64}$/);
const equal=(fp,x,y)=>a.equal(fp(x),fp(y));
function checkGate(s){
 a.equal(s.public.gate.length,1);a.equal(s.public.gate[0].enabled,false);a.equal(s.public.gate[0].draining,true);
 for(const [k,n] of Object.entries(s.public.counts))a.equal(n,['tracker_release_gate','transaction_records','transaction_access'].includes(k)?1:0);
 a.equal(Object.keys(s.public.counts).length,16);
 a.equal(s.passkey.relations.filter(r=>r.relkind==='r').length,7);
}
function receiptFingerprint(r){
 a.equal(r.result,'PASSKEY_MIGRATION_RECOVERY_PASS');
 for(const k of ['neon_write_attempted','commit_attempted','commit_acknowledged','independent_post_migration_verified','expanded_backup_authenticated','expanded_restore_verified','temporary_clusters_removed','release_gate_closed'])a.equal(r[k],true);
 a.equal(r.release_activation_attempted,false);a.equal(r.passkey_scope_empty,true);a.equal(r.public_tables,16);a.equal(r.passkey_tables,7);
 checkHash(r.expanded_catalog_fingerprint);a.equal(r.expected_expanded_fingerprint,r.expanded_catalog_fingerprint);return r.expanded_catalog_fingerprint;
}
function checkBaseline(fp,s,receipt,archive){
 const hash=receiptFingerprint(receipt);a.equal(archive.format,'tracker-v073-empty-passkey-reconstruction-1');
 a.equal(fp(archive.expanded),hash);a.equal(fp(s),hash);checkGate(s);
 for(const n of NAMES){a.ok(!s.public.roles.some(r=>r.name===n));a.ok(!s.public.members.some(m=>m.member===n||m.role===n))}
 for(const g of Object.values(ROLES)){const r=s.public.roles.find(x=>x.name===g);a.ok(r);a.equal(r.rolcanlogin,false);}
 return hash;
}
function roleRows(login){return NAMES.map(name=>({name,rolsuper:false,rolinherit:true,rolcreaterole:false,rolcreatedb:false,rolcanlogin:login,rolreplication:false,rolconnlimit:1,rolvaliduntil:null,rolbypassrls:false,rolconfig:null}));}
function members(){return NAMES.flatMap(role=>[{role,member:'neondb_owner',grantor:'cloud_admin',admin:true,inh:false,can_set:false},{role:ROLES[role],member:role,grantor:'neondb_owner',admin:false,inh:true,can_set:false}]);}
const sortRows=xs=>xs.slice().sort((x,y)=>JSON.stringify(x).localeCompare(JSON.stringify(y),'en'));
function verifyDelta(fp,before,after,login){
 checkGate(before);checkGate(after);a.equal(typeof login,'boolean');
 const p=after.public,prior=before.public;
 equal(fp,after.passkey,before.passkey);
 equal(fp,p.roles.filter(x=>!NAMES.includes(x.name)),prior.roles);
 equal(fp,sortRows(p.roles.filter(x=>NAMES.includes(x.name))),sortRows(roleRows(login)));
 // The provider's creator edges are inbound ADMIN-only, never inherit or SET.
 equal(fp,p.members.filter(x=>!NAMES.includes(x.role)&&!NAMES.includes(x.member)),prior.members);
 const additions=p.members.filter(x=>NAMES.includes(x.role)||NAMES.includes(x.member));
 const expected=members();a.equal(additions.length,expected.length);
 for(const e of expected)a.equal(additions.filter(x=>fp(x)===fp(e)).length,1);
 equal(fp,{...p,roles:prior.roles,members:prior.members},prior); // all ACLs, objects, data, gate and counts unchanged
}
function verifyEffectiveRows(fp,observed,groupFunctions){
 for(const role of NAMES){const r=observed[role];a.ok(r);a.deepEqual(r.members,[ROLES[role]]);
  for(const k of ['elevated','rawAccess','ownership','schemaCreate','databaseCreate','temp','ownerSet','crossSet','groupSet'])a.equal(r[k],false,k);
  a.equal(r.connect,true);a.equal(r.passkeyUsage,true);a.equal(r.publicUsage,true);
  equal(fp,r.functions,groupFunctions[ROLES[role]]);
 }
}
async function one(c,q,v){const r=await c.query(q,v);a.equal(r.rows.length,1);return r.rows[0];}
// This query deliberately covers both schemas, column ACLs and sequences;
// type guards avoid asking for table privileges on indexes (PG18).
async function inspectEffective(c,fp,baseline){
 const observed={},groups={};
 const functionList=async role=>(await c.query(`SELECT n.nspname::text AS schema,p.proname::text AS name,pg_get_function_identity_arguments(p.oid) AS args FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname IN ('public','tracker_passkey') AND has_function_privilege($1::name,p.oid,'EXECUTE') ORDER BY schema,name,args`,[role])).rows;
 for(const group of Object.values(ROLES)){
  const allowed=[...baseline.public.acl.filter(x=>x.kind==='function'&&x.grantee===group).map(x=>({schema:'public',name:x.obj,args:x.sub})),...baseline.passkey.acl.filter(x=>x.kind==='function'&&x.grantee===group).map(x=>({schema:'tracker_passkey',name:x.obj,args:x.sub}))];
  groups[group]=await functionList(group);equal(fp,sortRows(groups[group]),sortRows(allowed));
  const names=groups[group].filter(x=>x.schema==='tracker_passkey').map(x=>x.name).sort();
  a.deepEqual(names,group==='tracker_release_operator'?['activate','begin_enrollment','revoke_scope']:['approve']);
 }
 for(const role of NAMES){
  const group=ROLES[role],other=NAMES.find(n=>n!==role);
  const facts=await one(c,`SELECT
   (pg_has_role($1::name,'neon_superuser','MEMBER') OR pg_has_role($1::name,'pg_read_all_data','MEMBER') OR pg_has_role($1::name,'pg_write_all_data','MEMBER')) AS elevated,
   EXISTS(SELECT 1 FROM pg_namespace n WHERE n.nspname IN ('public','tracker_passkey') AND has_schema_privilege($1::name,n.oid,'CREATE')) AS "schemaCreate",
   has_database_privilege($1::name,current_database(),'CREATE') AS "databaseCreate",
   has_database_privilege($1::name,current_database(),'TEMP') AS temp,
   has_database_privilege($1::name,current_database(),'CONNECT') AS connect,
   has_schema_privilege($1::name,'public','USAGE') AS "publicUsage",
   has_schema_privilege($1::name,'tracker_passkey','USAGE') AS "passkeyUsage",
   (pg_has_role($1::name,'neondb_owner','SET') OR pg_has_role($1::name,'tracker_passkey_owner','SET')) AS "ownerSet",
   (pg_has_role($1::name,$2::name,'SET') OR pg_has_role($1::name,$3::name,'SET')) AS "crossSet",
   pg_has_role($1::name,$4::name,'SET') AS "groupSet",
   EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('public','tracker_passkey') AND CASE WHEN c.relkind IN ('r','p','v','m','f') THEN has_table_privilege($1::name,c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN') OR has_any_column_privilege($1::name,c.oid,'SELECT,INSERT,UPDATE,REFERENCES') WHEN c.relkind='S' THEN has_sequence_privilege($1::name,c.oid,'SELECT,USAGE,UPDATE') ELSE false END) AS "rawAccess",
   (EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('public','tracker_passkey') AND pg_has_role($1::name,c.relowner,'MEMBER')) OR EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname IN ('public','tracker_passkey') AND pg_has_role($1::name,p.proowner,'MEMBER'))) AS ownership`,[role,other,ROLES[other],group]);
  const memberships=(await c.query("SELECT rolname::text AS role FROM pg_roles WHERE rolname<>$1 AND pg_has_role($1::name,oid,'MEMBER') ORDER BY rolname",[role])).rows.map(x=>x.role);
  observed[role]={...facts,members:memberships,functions:await functionList(role)};
 }
 verifyEffectiveRows(fp,observed,groups);return observed;
}
async function capture(c,C,M){
 const s={public:await C.catalog(c),passkey:await M.capture(c)};await C.verifyEffective(c);checkGate(s);
 for(const t of PASSKEY_TABLES)a.equal((await one(c,'SELECT count(*)::int AS n FROM tracker_passkey.'+t)).n,0);
 return s;
}
function stageQueries(phase){
 a.ok(['roles','login'].includes(phase));
 if(phase==='roles')return NAMES.flatMap(n=>['CREATE ROLE '+n+' NOLOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 1 PASSWORD NULL','GRANT '+ROLES[n]+' TO '+n+' WITH ADMIN FALSE, INHERIT TRUE, SET FALSE']);
 return NAMES.map(n=>'ALTER ROLE '+n+' LOGIN');
}
// The caller has to authenticate the recovery archive and enforce independent
// custody before passing explicit authorization. This core is not a live CLI.
// Every stage requires a separate new journal entry and independent read-only observation.
async function executeStage({phase,fp,baseline,receipt,archive,expectedBefore,connectOwner,observe,verify,checkOwner,alone,authorize,journal,sealRecovery,postCommitVerify}){
 const result={result:'HOLD',phase,failed_stage:null,write_attempted:false,commit_attempted:false,commit_acknowledged:false,rollback_acknowledged:false,independent_post_stage_verified:false,release_activation_attempted:false};
 let c,stage='authorization',tx=false,pre,pid,after;
 const read=async(fn)=>{const r=await connectOwner();try{await checkOwner(r);await r.query("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY; SET LOCAL statement_timeout='15s'; SET LOCAL lock_timeout='2s'");await alone(r);return await fn(r)}finally{try{await r.query('ROLLBACK')}finally{await r.end()}}};
 function verifyBefore(s){equal(fp,s,expectedBefore);if(phase==='roles')equal(fp,s,baseline);else verifyDelta(fp,baseline,s,false);}
 try{
  a.ok(['roles','login'].includes(phase));checkBaseline(fp,baseline,receipt,archive);a.equal(await authorize(phase),true);a.equal(typeof journal,'function');a.equal(typeof sealRecovery,'function');a.equal(typeof postCommitVerify,'function');
  stage='read-only baseline';pre=await read(async r=>{const s=await observe(r);verifyBefore(s);if(phase==='login')await verify(r,baseline);return s});
  stage='exclusive baseline';c=await connectOwner();await checkOwner(c);pid=(await one(c,'SELECT pg_backend_pid() AS pid')).pid;
  await c.query("BEGIN ISOLATION LEVEL SERIALIZABLE READ WRITE; SET LOCAL statement_timeout='15s'; SET LOCAL lock_timeout='2s'; SET LOCAL idle_in_transaction_session_timeout='60s'");tx=true;
  a.equal((await one(c,'SELECT pg_try_advisory_xact_lock(490049) AS locked')).locked,true);
  await alone(c);
  // Lock only the exact public/empty passkey tables captured in the pinned archive.
  const publicTables=Object.keys(baseline.public.counts).sort();a.ok(publicTables.every(x=>/^[a-z][a-z_0-9]*$/.test(x)));
  await c.query('LOCK TABLE '+[...publicTables.map(t=>'public.'+t),...PASSKEY_TABLES.map(t=>'tracker_passkey.'+t)].join(',')+' IN ACCESS EXCLUSIVE MODE NOWAIT');
  verifyBefore(await observe(c));
  // No real password or verifier ever enters this module or SQL.
  stage='attempt journal';await journal({phase,prior:fp(pre)});
  stage='authorized role statements';result.write_attempted=true;for(const q of stageQueries(phase))await c.query(q);
  stage='exact precommit delta';after=await observe(c);verifyDelta(fp,baseline,after,phase==='login');await verify(c,baseline);await alone(c);
  stage='authenticate updated recovery';a.equal(await sealRecovery({phase,baseline,before:pre,after}),true);
  stage='commit';result.commit_attempted=true;const ack=await c.query('COMMIT');a.equal(ack.command,'COMMIT');result.commit_acknowledged=true;tx=false;
 }catch(e){result.failed_stage=stage;result.diagnostic_code=typeof e?.code==='string'&&/^[A-Z0-9_]{1,32}$/.test(e.code)?e.code:'check_failed';if(tx&&!result.commit_attempted&&c){try{result.rollback_acknowledged=(await c.query('ROLLBACK')).command==='ROLLBACK'}catch{}}if(result.commit_attempted&&!result.commit_acknowledged)result.commit_outcome_unknown=true;}
 finally{if(c)await c.end().catch(()=>{})}
 if(result.write_attempted&&!result.commit_acknowledged&&pre){try{await read(async r=>{a.notEqual((await one(r,'SELECT pg_backend_pid() AS pid')).pid,pid);const s=await observe(r);if(fp(s)===fp(pre)){result.independent_prior_state_verified=true;result.release_gate_closed=true}else if(after&&fp(s)===fp(after)){verifyDelta(fp,baseline,s,phase==='login');await verify(r,baseline);result.independent_staged_state_observed=true;result.release_gate_closed=true}})}catch{/* HOLD, no retry or compensation */}}
 if(result.commit_acknowledged&&!result.failed_stage){try{await read(async r=>{a.notEqual((await one(r,'SELECT pg_backend_pid() AS pid')).pid,pid);const s=await observe(r);equal(fp,s,after);verifyDelta(fp,baseline,s,phase==='login');await verify(r,baseline)});result.independent_post_stage_verified=true;result.release_gate_closed=true;result.post_stage_fingerprint=fp(after);a.equal(await postCommitVerify({phase,after}),true);result.result=phase==='roles'?'CONTROL_NOLOGIN_STAGE_PASS':'CONTROL_LOGIN_STAGE_PASS';}catch{result.failed_stage='independent verification or recovery';}}
 return result;
}
module.exports={ROLES,NAMES,PASSKEY_TABLES,receiptFingerprint,checkBaseline,roleRows,members,verifyDelta,verifyEffectiveRows,inspectEffective,capture,stageQueries,executeStage};
