'use strict';
// Human governance: a single authorized administrator. SQL identities remain
// separated. No credentials or digests appear in receipts, disk, argv, or logs.
const a=require('node:assert/strict'),crypto=require('node:crypto');
const K=require('./control-role-core.cjs'),D=require('./control-role-recovery.cjs');
const FLAGS=Object.freeze({roles:'--authorize-testing-roles-and-public-temp-correction',login:'--authorize-testing-login-after-distinct-password-resets',finalize:'--verify-both-testing-logins-single-admin'});
function checkIntent(phase,flag,extra){a.ok(Object.hasOwn(FLAGS,phase));a.equal(flag,FLAGS[phase]);a.equal(extra.length,0)}
async function verifyBoth({manifest,pin,readOptions,verifyLogin,now=Date.now}){
 D.checkManifest(manifest,pin,now());const key=crypto.randomBytes(32),digests=[],receipts=[];
 try{
  for(const role of K.NAMES){let opts;try{
   opts=await readOptions(role);a.equal(opts.user,role);a.ok(typeof opts.password==='string'&&opts.password.length>0);
   // Compare temporary keyed digests in memory, never store/print either secret or digest.
   const digest=crypto.createHmac('sha256',key).update(opts.password).digest();digests.push(digest);a.ok(digests.slice(0,-1).every(x=>!crypto.timingSafeEqual(x,digest)),'distinct passwords required');
   const r=await verifyLogin({opts,role,manifest,pin});D.checkRoleReceipt(manifest,r,role,now());receipts.push(r);
  }finally{if(opts)opts.password=''}}
  a.notEqual(receipts[0].challenge,receipts[1].challenge);return {approval_model:K.APPROVAL_MODEL,second_person_approval_required:false,distinct_passwords_verified:true,operator_login_verified:true,approver_login_verified:true,receipts};
 }finally{key.fill(0);digests.forEach(x=>x.fill(0))}
}
module.exports={FLAGS,checkIntent,verifyBoth};
