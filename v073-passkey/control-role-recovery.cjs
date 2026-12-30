'use strict';
// Pure recovery metadata and credential acceptance binding. No connections.
const a=require('node:assert/strict'),K=require('./control-role-core.cjs');
const FORMAT='tracker-v073-control-role-reconstruction-3';
const equal=(fp,x,y)=>a.equal(fp(x),fp(y));
function metadata(fp,prior,receipt,phase,before,after){
 a.ok(['roles','login'].includes(phase));const original=K.checkBaseline(fp,prior.expanded,receipt,prior);
 if(phase==='roles')equal(fp,before,prior.expanded);else K.verifyDelta(fp,prior.expanded,before,false);
 K.verifyDelta(fp,prior.expanded,after,phase==='login');
 return {format:FORMAT,approval_model:K.APPROVAL_MODEL,baseline:prior.baseline,expanded:prior.expanded,reviewed_migration:prior.reviewed_migration,migration_sha:prior.migration_sha,prior_expanded_fingerprint:original,phase,public_temporary_revoked:!!K.publicTempGrant(prior.expanded),before,after,before_fingerprint:fp(before),after_fingerprint:fp(after)};
}
function verifyMetadata(fp,prior,receipt,v){a.equal(v.format,FORMAT);equal(fp,metadata(fp,prior,receipt,v.phase,v.before,v.after),v);return v;}
function checkStageReceipt(fp,r,m,phase){
 a.equal(r.result,phase==='roles'?'CONTROL_NOLOGIN_STAGE_PASS':'CONTROL_LOGIN_STAGE_PASS');a.equal(r.phase,phase);a.equal(m.phase,phase);a.equal(r.approval_model,K.APPROVAL_MODEL);a.equal(m.approval_model,K.APPROVAL_MODEL);
 for(const k of ['write_attempted','commit_attempted','commit_acknowledged','independent_post_stage_verified','release_gate_closed','updated_backup_authenticated','updated_restore_verified','temporary_cluster_removed'])a.equal(r[k],true);
 a.equal(r.release_activation_attempted,false);a.equal(r.public_temporary_revoked,m.public_temporary_revoked);a.equal(r.public_temporary_revocation_attempted,phase==='roles'&&m.public_temporary_revoked);a.equal(r.post_stage_fingerprint,m.after_fingerprint);a.equal(fp(m.after),m.after_fingerprint);
}
function minimalAcl(baseline){const select=s=>s.acl.filter(x=>['function','table'].includes(x.kind)&&Object.values(K.ROLES).includes(x.grantee)).map(({kind,obj,sub,grantee,privilege,grantable})=>({kind,obj,sub,grantee,privilege,grantable}));return {public:{acl:select(baseline.public)},passkey:{acl:select(baseline.passkey)}};}
function manifest(fp,prior,after,commit,nonces,issued){
 K.verifyDelta(fp,prior.expanded,after,true);a.match(commit,/^[a-f0-9]{40}$/);a.ok(Number.isSafeInteger(issued));
 a.deepEqual(Object.keys(nonces).sort(),K.NAMES.slice().sort());for(const n of Object.values(nonces))a.match(n,/^[a-f0-9]{64}$/);a.equal(new Set(Object.values(nonces)).size,2);
 K.validateLegacyAcl(fp,prior.expanded);return {version:2,approval_model:K.APPROVAL_MODEL,commit,after_fingerprint:fp(after),expected_acl:minimalAcl(prior.expanded),nonces,issued};
}
function checkManifest(m,commit,now){a.equal(m.version,2);a.equal(m.approval_model,K.APPROVAL_MODEL);a.equal(m.commit,commit);a.match(m.after_fingerprint,/^[a-f0-9]{64}$/);a.ok(Number.isSafeInteger(now)&&Number.isSafeInteger(m.issued)&&m.issued<=now&&now-m.issued<=7*24*3600*1000);a.deepEqual(Object.keys(m.nonces).sort(),K.NAMES.slice().sort());a.equal(new Set(Object.values(m.nonces)).size,2);for(const n of Object.values(m.nonces))a.match(n,/^[a-f0-9]{64}$/);for(const s of [m.expected_acl.public,m.expected_acl.passkey])for(const x of s.acl){a.ok(['function','table'].includes(x.kind));a.ok(Object.values(K.ROLES).includes(x.grantee));a.equal(x.grantable,false);a.ok(x.kind==='function'?x.privilege==='EXECUTE':x.privilege==='SELECT'||x.privilege==='DELETE'||x.privilege==='INSERT');a.match(x.obj,/^[a-z][a-z_0-9]*$/);a.equal(typeof x.sub,'string');}}
function checkRoleReceipt(m,r,role,now){a.equal(r.result,'CONTROL_ROLE_LOGIN_READONLY_PASS');a.equal(r.approval_model,K.APPROVAL_MODEL);a.equal(r.role,role);a.equal(r.commit,m.commit);a.equal(r.after_fingerprint,m.after_fingerprint);a.equal(r.challenge,m.nonces[role]);a.ok(Number.isSafeInteger(r.checked_at)&&r.checked_at>=m.issued&&r.checked_at<=now&&now-r.checked_at<=24*3600*1000);for(const k of ['identity_verified','effective_privileges_verified','connection_limit_verified','read_only','release_activation_attempted'])a.equal(r[k],k!=='release_activation_attempted');a.ok(['TLSv1.2','TLSv1.3'].includes(r.client_tls));}
module.exports={FORMAT,metadata,verifyMetadata,checkStageReceipt,minimalAcl,manifest,checkManifest,checkRoleReceipt};
