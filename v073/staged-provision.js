'use strict';
// Neon-compatible staged transaction coordinator. No direct connections.
// Stage one has NOLOGIN throwaway passwords only; stage two never sends
// permanent credentials in SQL. Failed stages are never auto-retried.
const a=require('node:assert/strict'),crypto=require('node:crypto');
const I=require('../v071/initialization'),R=require('../v071/schema-recovery'),P=require('./provision-plan'),C=require('./provision-core');
const {ROLES,options,approvedPasswordFormat}=require('../v072/neon-runtime'),{ROLE_LIMITS}=require('./preview');
const same=(x,y)=>a.equal(R.fingerprint(x),R.fingerprint(y));
const sha=s=>crypto.createHash('sha256').update(s).digest('hex');
const keys=Object.keys(ROLES);
function disposable(){return Object.fromEntries(keys.map(k=>[k,crypto.randomBytes(32).toString('base64url')+'aA9!']))}
function noLoginQueries(passwords){
 a.deepEqual(Object.keys(passwords).sort(),keys.slice().sort());a.equal(new Set(Object.values(passwords)).size,3);
 const q=keys.map(k=>{a.match(passwords[k],/^[A-Za-z0-9_-]{43}aA9!$/);return {text:'CREATE ROLE '+ROLES[k]+' NOLOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT '+ROLE_LIMITS[k]+" PASSWORD '"+passwords[k]+"'"}});return [...q,{text:'GRANT USAGE ON SCHEMA public TO tracker_staging_gate'},{text:'GRANT SELECT ON public.tracker_release_gate TO tracker_staging_gate'},{text:'GRANT tracker_auth TO tracker_staging_auth WITH ADMIN FALSE, INHERIT TRUE, SET FALSE'},{text:'GRANT tracker_runtime TO tracker_staging_runtime WITH ADMIN FALSE, INHERIT TRUE, SET FALSE'}];
}
function finalQueries(){return [...keys.map(k=>({text:'ALTER ROLE '+ROLES[k]+' LOGIN'})),
 {text:'INSERT INTO public.transaction_records(account_id,deal_id,field_values) VALUES($1,$2,$3)',values:[P.PILOT.accountId,P.PILOT.dealId,JSON.stringify(P.fixture())]},
 {text:'INSERT INTO public.transaction_access(account_id,deal_id,user_id,person_id,can_edit) VALUES($1,$2,$3,$4,true)',values:[P.PILOT.accountId,P.PILOT.dealId,P.PILOT.userId,P.PILOT.personId]}]}
// Accept a bare URI or the exact psql single/double-quoted URI copied by
// the Console; never execute a shell command or allow arguments/options.
function clipboardUri(raw){
 a.equal(typeof raw,'string');a.ok(raw.length<=4096);const trimmed=raw.trim();
 const wrapper=trimmed.match(/^psql\s+(['"])(postgres(?:ql)?:\/\/[^\s'"]+)\1$/);
 const uri=wrapper?wrapper[2]:trimmed;a.match(uri,/^postgres(?:ql)?:\/\/[^\s'"]+$/);return uri;
}
function checkFinalUrls(urls,digests){
 a.deepEqual(Object.keys(urls).sort(),keys.slice().sort());a.deepEqual(Object.keys(digests).sort(),keys.slice().sort());
 const passwords=keys.map(k=>{a.match(digests[k],/^[a-f0-9]{64}$/);const p=options(urls[k],k).password;a.ok(approvedPasswordFormat(p));a.ok(!Object.values(digests).includes(sha(p)));return p});a.equal(new Set(passwords).size,3);
}
// Original catalog and independently observed immutable NOLOGIN catalog are
// saved in owner-only local evidence. Only the three role password resets may
// occur between stages; password material is intentionally absent from catalog.
function checkEvidence(e,expected){
 a.ok(e&&e.version===1&&e.originalFingerprint===expected);
 a.equal(R.fingerprint(e.original),e.originalCatalogFingerprint);a.equal(R.fingerprint(e.staged),e.stagedCatalogFingerprint);
 C.verifyDelta(e.original,e.staged,'no-login');a.deepEqual(Object.keys(e.disposableDigests).sort(),keys.slice().sort());for(const h of Object.values(e.disposableDigests))a.match(h,/^[a-f0-9]{64}$/);
}
async function execute({phase,connectOwner,expectedFingerprint,evidence,attempt,saveVerified,verifyLogins,urls,isolatedFailure=false}){
 const result={result:'HOLD',phase,failed_stage:null,baseline_verified:false,neon_write_attempted:false,commit_attempted:false,commit_acknowledged:false,rollback_acknowledged:false,independent_pre_stage_verified:false,independent_post_stage_verified:false,restricted_logins_verified:false,release_gate_closed:false,release_activation_attempted:false};
 let c,original,pre,post,writerPid,txStarted=false,stage='read-only baseline',digests,queries;
 const one=async(c,q)=>(await c.query(q)).rows[0];
 const checkBefore=async(c,write=false)=>{
  if(phase==='roles'){
   const x=write?await I.inspectProvisioningBaseline(c):await I.inspectInitializedSchema(c);
   a.equal(R.fingerprint(x),expectedFingerprint);
  }else{checkEvidence(evidence,expectedFingerprint)}
  const current=await C.catalog(c);
  if(phase==='finish'){same(current,evidence.staged);C.verifyDelta(evidence.original,current,'no-login');await C.verifyEffective(c)}
  return current;
 };
 try{
  a.ok(['roles','finish'].includes(phase));a.match(expectedFingerprint,/^[a-f0-9]{64}$/);a.equal(typeof attempt,'function');
  if(phase==='roles')a.equal(typeof saveVerified,'function');
  else{a.equal(typeof verifyLogins,'function');checkEvidence(evidence,expectedFingerprint);checkFinalUrls(urls,evidence.disposableDigests)}
  pre=await C.readonly(connectOwner,async c=>{await C.alone(c);return checkBefore(c)});
  original=phase==='roles'?pre:evidence.original;result.baseline_verified=true;
  stage='exclusive baseline';c=await connectOwner();writerPid=(await one(c,'SELECT pg_backend_pid() AS pid')).pid;
  await c.query("BEGIN ISOLATION LEVEL SERIALIZABLE READ WRITE; SET LOCAL statement_timeout='15s'; SET LOCAL lock_timeout='2s'; SET LOCAL idle_in_transaction_session_timeout='60s'");txStarted=true;
  a.equal((await one(c,'SELECT pg_try_advisory_xact_lock(490049) AS locked')).locked,true);
  await c.query('LOCK TABLE '+C.tableNames.map(n=>'public.'+n).join(',')+' IN ACCESS EXCLUSIVE MODE NOWAIT');
  await C.alone(c);same(await checkBefore(c,true),pre);
  stage='exclusive local attempt evidence';
  if(phase==='roles'){const passwords=disposable();digests=Object.fromEntries(keys.map(k=>[k,sha(passwords[k])]));queries=noLoginQueries(passwords);await attempt({phase,expectedFingerprint,originalCatalogFingerprint:R.fingerprint(original),disposableDigests:digests})}
  else{queries=finalQueries();await attempt({phase,expectedFingerprint,stagedCatalogFingerprint:evidence.stagedCatalogFingerprint})}
  stage='authorized statements';result.neon_write_attempted=true;
  for(const q of queries){const r=await c.query(q);if(q.text.startsWith('INSERT'))a.equal(r.rowCount,1)}
  queries=null;stage='precommit exact delta';post=await C.catalog(c);C.verifyDelta(original,post,phase==='roles'?'no-login':'complete');await C.verifyEffective(c);await C.alone(c);
  if(isolatedFailure)throw Error('isolated interruption');
  stage='commit';result.commit_attempted=true;const x=await c.query('COMMIT');a.equal(x.command,'COMMIT');result.commit_acknowledged=true;txStarted=false;
 }catch(e){
  result.failed_stage=stage;result.diagnostic_code=typeof e?.code==='string'&&/^[A-Z0-9_]{1,32}$/.test(e.code)?e.code:'check_failed';
  // Never print message, statement or detail (may contain a throwaway secret).
  if(txStarted&&!result.commit_attempted&&c){try{result.rollback_acknowledged=(await c.query('ROLLBACK')).command==='ROLLBACK'}catch{}}
 }finally{queries=null;if(c)await c.end().catch(()=>{})}
 if((result.baseline_verified&&txStarted)||result.commit_attempted){
  try{
   await C.readonly(connectOwner,async c=>{
    a.notEqual((await one(c,'SELECT pg_backend_pid() AS pid')).pid,writerPid);await C.alone(c);const actual=await C.catalog(c);
    if(R.fingerprint(actual)===R.fingerprint(pre)){same(await checkBefore(c),pre);result.independent_pre_stage_verified=true;result.release_gate_closed=true}
    else if(result.commit_attempted&&post){C.verifyDelta(original,actual,phase==='roles'?'no-login':'complete');same(actual,post);await C.verifyEffective(c);result.independent_post_stage_verified=true;result.release_gate_closed=true}
    else throw Error('unexpected observed state');
   });
  }catch{if(!result.failed_stage)result.failed_stage='independent owner verification'}
 }
 if(!result.failed_stage&&result.commit_acknowledged&&result.independent_post_stage_verified){
  if(phase==='roles'){
   try{await saveVerified({version:1,originalFingerprint:expectedFingerprint,originalCatalogFingerprint:R.fingerprint(original),stagedCatalogFingerprint:R.fingerprint(post),original,staged:post,disposableDigests:digests});result.result='NOLOGIN_ROLES_PASS'}catch{result.failed_stage='private verified evidence persistence'}
  }else{
   try{a.equal(await verifyLogins(),true);result.restricted_logins_verified=true;result.result='RUNTIME_PROVISION_PASS'}catch{result.failed_stage='independent restricted login verification'}
  }
 }
 if(result.result==='HOLD'&&!result.failed_stage)result.failed_stage='independent observation';
 return result;
}
module.exports={execute,checkEvidence,disposable,noLoginQueries,finalQueries,checkFinalUrls,clipboardUri};
