'use strict';
// Explicit Mac-only TESTING workflow; single authorized administrator.
// Final verification accepts each distinct restricted credential privately and sequentially.
// Live mutations: optional exact PUBLIC TEMPORARY revoke, four NOLOGIN statements, or two LOGIN toggles.
const a=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto');
const K=require('./control-role-core.cjs'),D=require('./control-role-recovery.cjs'),L=require('./control-role-mac-common.cjs'),H=require('./mac-provisioned-recovery.cjs'),Admin=require('./control-role-admin.cjs'),Login=require('./control-role-custodian.cjs');
async function main(){
 const result={result:'HOLD',approval_model:K.APPROVAL_MODEL,second_person_approval_required:false,failed_stage:null,neon_write_attempted:false,release_activation_attempted:false,updated_backup_authenticated:false,updated_restore_verified:false,temporary_cluster_removed:false};let stage='local prerequisites',prior,previous,opts;
 try{
  const [, ,phase,pin,receiptFile,archiveName,flag,...extra]=process.argv;a.ok(['roles','login','finalize'].includes(phase));L.guards(pin);
  Admin.checkIntent(phase,flag,extra);
  // PG18 tools already installed on the existing Mac. Do not initiate installs.
  for(const b of ['pg_dump','pg_restore','postgres','initdb','pg_ctl','psql'])a.match(H.run(b,['--version']).toString(),/PostgreSQL\)?\s+18\./);
  stage='authenticate prior expanded archive';prior=L.loadPrior(receiptFile,archiveName);const baseline=prior.meta.expanded,dir=L.stateDirectory(prior),receiptPath=k=>path.join(dir,k+'.receipt.json'),manifestPath=path.join(dir,'role-verification-manifest.json');
  let before=baseline;
  if(phase!=='roles'){
   stage='authenticate prior control stage';const prevPhase=phase==='login'?'roles':'login',r=L.json(receiptPath(prevPhase));a.equal(r.commit,pin);previous=L.loadStage(prior,r.archive_name);D.checkStageReceipt(L.fp,r,previous.meta,prevPhase);before=previous.meta.after;
  }
  if(phase==='finalize'){
   stage='sequential restricted role acceptance';const m=L.json(manifestPath);D.checkManifest(m,pin,Date.now());a.equal(m.after_fingerprint,L.fp(before));a.equal(L.fp(m.expected_acl),L.fp(D.minimalAcl(baseline)));a.equal(fs.existsSync(receiptPath('finalize')),false);
   const verified=await Admin.verifyBoth({manifest:m,pin,readOptions:Login.clipboard,verifyLogin:Login.verifyLogin});
   stage='read-only owner recheck';opts=await H.clipboard();const observed=await L.ownerRead(opts,baseline);a.equal(L.fp(observed),L.fp(before));K.verifyDelta(L.fp,baseline,observed,true);
   Object.assign(result,{result:'CONTROL_ROLE_PROVISION_RECOVERY_PASS',phase:'finalize',commit:pin,operator_login_verified:verified.operator_login_verified,approver_login_verified:verified.approver_login_verified,distinct_passwords_verified:verified.distinct_passwords_verified,updated_backup_authenticated:true,updated_restore_verified:true,temporary_cluster_removed:true,release_gate_closed:true,public_temporary_revoked:!!K.publicTempGrant(baseline),updated_catalog_fingerprint:L.fp(observed)});
   L.writeJSON(receiptPath('finalize'),{...result,restricted_login_receipts:verified.receipts});return;
  }
  stage='exclusive stage journal boundary';const attemptPath=path.join(dir,phase+'.attempt.json');a.equal(fs.existsSync(attemptPath),false);a.equal(fs.existsSync(receiptPath(phase)),false);
  const name=L.stageName(phase);result.phase=phase;result.commit=pin;
  stage='direct TESTING owner clipboard';opts=await H.clipboard();stage='guarded transaction';
  const s=await K.executeStage({phase,fp:L.fp,baseline,receipt:prior.receipt,archive:prior.meta,expectedBefore:before,connectOwner:()=>H.connect(opts,true),observe:L.observe,verify:c=>K.inspectEffective(c,L.fp,baseline),verifyGroups:(c,b,options)=>K.inspectEffective(c,L.fp,b,{groupsOnly:true,...options}),checkOwner:L.owner,alone:L.alone,
   authorize:async p=>p===phase,
   journal:async info=>L.writeJSON(attemptPath,{...info,approval_model:K.APPROVAL_MODEL,commit:pin,archive_name:name,created_at:Date.now()}),
   sealRecovery:async ({before,after})=>{result.updated_backup_authenticated=L.seal(prior,phase,name,before,after);return result.updated_backup_authenticated},
   postCommitVerify:async ({after})=>{result.updated_restore_verified=await L.restore(prior,name,after);result.temporary_cluster_removed=result.updated_restore_verified;return result.updated_restore_verified}});
  Object.assign(result,s,{neon_write_attempted:s.write_attempted,archive_name:name});a.equal(result.release_activation_attempted,false);
  if(result.result==='HOLD')return;
  // Stage receipt must be durable; if any write fails, HOLD, no automatic retry.
  stage='persist independently verified stage evidence';const st=L.loadStage(prior,name);try{D.checkStageReceipt(L.fp,result,st.meta,phase);
   if(phase==='login'){
    const nonces=Object.fromEntries(K.NAMES.map(n=>[n,crypto.randomBytes(32).toString('hex')]));const m=D.manifest(L.fp,prior.meta,st.meta.after,pin,nonces,Date.now());L.writeJSON(manifestPath,m);result.role_verification_manifest_ready=true;result.restricted_login_verification_pending=true;
   }
   L.writeJSON(receiptPath(phase),result);
  }finally{L.dispose(st.opened)}
 }catch(e){result.result='HOLD';result.failed_stage=stage;result.diagnostic_code=typeof e?.code==='string'&&/^[A-Z0-9_]{1,32}$/.test(e.code)?e.code:'check_failed'}finally{if(opts)opts.password='';if(prior)L.dispose(prior.opened);if(previous)L.dispose(previous.opened);console.log(JSON.stringify(result,null,2));process.exitCode=result.result==='HOLD'?1:0}
}
if(require.main===module)main();
