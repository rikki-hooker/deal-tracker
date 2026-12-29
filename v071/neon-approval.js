'use strict';
// A separate reviewed release record must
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
// The reviewed record is permission to request fresh explicit local confirmation,
// not a permanent write authorization. The original receipt is never replaced.
const LOCAL_MODE='interactive-local-confirmation-v1',CONFIRM_PHRASE='INITIALIZE TEST SCHEMA';
function validateLocalReview(r,args){
 const now=args.now??Date.now();
 validateRelease(r,{...args,now:r?.issued_at});
 assert.equal(r.activation_mode,LOCAL_MODE);
 assert.ok(Number.isSafeInteger(r.reviewed_at)&&Number.isSafeInteger(r.review_not_after));
 assert.ok(r.reviewed_at<=now&&now<r.review_not_after&&r.review_not_after-r.reviewed_at<=7*24*60*60*1000);
 return r;
}
function activateLocalRelease(r,args,phrase){
 const now=args.now??Date.now();validateLocalReview(r,{...args,now});
 assert.equal(phrase,CONFIRM_PHRASE);
 return validateRelease({...r,issued_at:now,expires_at:Math.min(now+6*60*60*1000,r.review_not_after)},{...args,now});
}
// The child's credential stdin is a private pipe. Separate inherited terminal
// descriptors require a real interactive operator, not credential text or env.
function readLocalConfirmation(inputFd=3,outputFd=4){
 const tty=require('node:tty');assert.ok(tty.isatty(inputFd)&&tty.isatty(outputFd));
 fs.writeSync(outputFd,"\nConfirm the isolated Neon Free testing project is unchanged: no Vercel connection, Auth/Data API off, rotated credential and recovery available. No client data.\nType "+CONFIRM_PHRASE+" and press Return (do not paste credentials): ");
 return readConfirmationLine(b=>fs.readSync(inputFd,b,0,1,null));
}
// macOS can mark inherited terminal descriptors nonblocking. Wait for input
// instead of treating temporary EAGAIN/EWOULDBLOCK/EINTR as rejection.
// Use a monotonic deadline; no unbounded spin, no connection before consent.
function readConfirmationLine(read,{now=()=>performance.now(),wait=ms=>Atomics.wait(new Int32Array(new SharedArrayBuffer(4)),0,0,ms),timeout=120000}={}){
 const deadline=now()+timeout,b=Buffer.alloc(1);let line='';
 while(now()<deadline&&line.length<80){
  let n;
  try{n=read(b)}catch(e){
   if(!['EAGAIN','EWOULDBLOCK','EINTR'].includes(e?.code))throw e;
   const left=deadline-now();if(left>0)wait(Math.min(50,left));continue;
  }
  assert.equal(n,1);if(b[0]===10||b[0]===13)return line;
  line+=String.fromCharCode(b[0]);
 }
 assert.fail(now()>=deadline?'confirmation timed out':'confirmation too long');
}
// A local record alone cannot authorize. Confirm it is tracked at HEAD, and
// every bound source is exactly the reviewed Git candidate (no mutable branch lookup).
function verifyCheckout(r,root=path.resolve(__dirname,'..')){
 const {execFileSync}=require('node:child_process');
 const git=(args)=>execFileSync('git',args,{cwd:root,env:{PATH:process.env.PATH||'/usr/bin:/bin',HOME:require('node:os').homedir(),GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:'/dev/null',GIT_NO_REPLACE_OBJECTS:'1'},timeout:10000,stdio:['ignore','pipe','ignore'],maxBuffer:1024*1024});
 git(['merge-base','--is-ancestor',r.reviewed_commit,'HEAD']);
 const record=git(['show','HEAD:v071/neon-release.json']);
 assert.deepEqual(record,fs.readFileSync(path.join(root,'v071','neon-release.json')));
 assert.deepEqual(JSON.parse(record.toString('utf8')),r);
 for(const [p,h] of Object.entries(r.source_hashes)){
  const rel=path.posix.normalize('v071/'+p);
  assert.equal(sha(git(['show',r.reviewed_commit+':'+rel])),h);
 }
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
// Node's non-TTY pipe often has isTTY === undefined, not false. Require a
// real pipe/socket, not an interactive terminal or a regular input file.
function assertPrivateStdin(stream=process.stdin,stat=fs.fstatSync(0)){
 assert.notEqual(stream.isTTY,true);assert.ok(stat.isFIFO()||stat.isSocket());
}
function receiptDir(){return path.join(require('node:os').homedir(),'.deal-tracker-neon-attempts')}
function validateReceiptDir(dir){
 const s=fs.lstatSync(dir);assert.ok(s.isDirectory()&&!s.isSymbolicLink());assert.equal(s.uid,process.getuid());assert.equal(s.mode&0o777,0o700);
}
// Read-only check before requesting credentials or opening a connection.
// Still use exclusive creation later, so concurrent attempts cannot both proceed.
function assertUnusedReceipt(id,dir=receiptDir()){
 assert.ok(hex(id));
 try{validateReceiptDir(dir)}catch(e){if(e.code==='ENOENT')return;throw e}
 try{fs.lstatSync(path.join(dir,id+'.attempt'))}catch(e){if(e.code==='ENOENT')return;throw e}
 assert.fail('attempt receipt already exists');
}
function assertReadinessMatches(result,release){
 assert.equal(result.result,'READ_ONLY_READY');assert.equal(result.transaction_attempted,false);
 assert.equal(result.independent_inventory_verified,true);assert.equal(result.read_only_transactions_completed,2);
 for(const k of ['baseline_fingerprint','migration_digest','bootstrap_grantor'])assert.equal(result[k],release[k]);
 assert.deepEqual(result.source_hashes,release.source_hashes);
}
function privateAttempt(id){
 // One local attempt per approval; never recreate or delete a receipt on failure.
 assert.ok(hex(id));const dir=receiptDir();
 try{fs.mkdirSync(dir,{mode:0o700})}catch(e){if(e.code!=='EEXIST')throw e}
 validateReceiptDir(dir);
 const fd=fs.openSync(path.join(dir,id+'.attempt'),'wx',0o600);
 try{fs.writeFileSync(fd,new Date().toISOString()+'\n');fs.fsyncSync(fd)}finally{fs.closeSync(fd)}
}
module.exports={TARGET,RELEASE,scope,sha,sourceHashes,validateRelease,validateLocalReview,activateLocalRelease,readLocalConfirmation,readConfirmationLine,LOCAL_MODE,CONFIRM_PHRASE,verifyCheckout,assertPrivateStdin,directInputProblem,directOptions,assertUnusedReceipt,assertReadinessMatches,privateAttempt};
