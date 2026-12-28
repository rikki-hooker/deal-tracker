'use strict';
// A release record is deliberately absent. A separate reviewed activation must
// record explicit operator consent; neither stdin nor environment can authorize.
const assert=require('node:assert/strict'),fs=require('node:fs'),crypto=require('node:crypto'),path=require('node:path');
const TARGET=Object.freeze({project:'purple-sound-48266083',branch:'br-patient-queen-bm56w2wy',host:'ep-polished-forest-bmt7a13f.c-18.us-east-1.aws.neon.tech',database:'neondb',owner:'neondb_owner'});
const RELEASE=require('./neon-release.json');
const scope='isolated-fictional-neon-schema-only';
const sha=x=>crypto.createHash('sha256').update(x).digest('hex');
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
function sourceHashes(){return Object.fromEntries(['initialization.js','neon-approval.js','preflight.js','rehearsal.js','readiness.js','mac-readiness.js','mac-initialize.js','../package-lock.json'].map(p=>[p,sha(fs.readFileSync(path.join(__dirname,p)))]))}
function validateRelease(r,{digest,hashes,now=Date.now(),approvalId}){
 assert.ok(r&&typeof r==='object');assert.equal(r.scope,scope);assert.deepEqual(r.target,TARGET);
 assert.ok(hex(r.approval_id));assert.equal(r.approval_id,approvalId);assert.equal(r.explicit_user_approval,true);
 assert.ok(hex(r.migration_digest));assert.equal(r.migration_digest,digest);
 assert.ok(hex(r.baseline_fingerprint));assert.match(r.bootstrap_grantor,/^[a-zA-Z_][a-zA-Z_0-9]{0,62}$/);
 assert.match(r.reviewed_commit,/^[a-f0-9]{40}$/);
 assert.deepEqual(r.source_hashes,hashes);
 assert.ok(Number.isSafeInteger(r.issued_at)&&Number.isSafeInteger(r.expires_at));
 assert.ok(r.issued_at<=now&&now<r.expires_at&&r.expires_at-r.issued_at<=6*60*60*1000);
 assert.deepEqual(r.attestations,{free_plan:true,no_connected_vercel_projects:true,auth_disabled:true,data_api_disabled:true,rotated_credential:true,recovery_verified:true,fictional_only:true});
 return r;
}
// Only fixed diagnostic labels; never return clipboard values or exception text.
function directInputProblem(raw){
 if(typeof raw==='string'&&!raw.trim())return 'clipboard empty; copy the direct connection string';
 const problem=require('./rehearsal').inputProblem(raw);if(problem)return problem;
 try{const opts=require('./preflight').connectionOptions(raw);if(/^\*+$/.test(opts.password))return 'missing or masked password';if(opts.host!==TARGET.host)return 'direct endpoint mismatch (check pooling and project)'}catch{return 'connection options rejected'}
 return null;
}
function directOptions(raw){
 assert.equal(directInputProblem(raw),null);
 const opts=require('./preflight').connectionOptions(raw);
 assert.equal(opts.host,TARGET.host);
 return opts;
}
function privateAttempt(id){
 // One local attempt per approval; never recreate or delete a receipt on failure.
 const dir=path.join(require('node:os').homedir(),'.deal-tracker-neon-attempts');
 try{fs.mkdirSync(dir,{mode:0o700})}catch(e){if(e.code!=='EEXIST')throw e}
 const s=fs.lstatSync(dir);assert.ok(s.isDirectory()&&!s.isSymbolicLink());assert.equal(s.uid,process.getuid());assert.equal(s.mode&0o777,0o700);
 const fd=fs.openSync(path.join(dir,id+'.attempt'),'wx',0o600);
 try{fs.writeFileSync(fd,new Date().toISOString()+'\n');fs.fsyncSync(fd)}finally{fs.closeSync(fd)}
}
module.exports={TARGET,RELEASE,scope,sha,sourceHashes,validateRelease,directInputProblem,directOptions,privateAttempt};
