'use strict';
// Read-only restricted identity check, one direct TESTING role at a time.
// The sole authorized administrator controls both distinct credentials.
// This module never accepts an owner credential or activates a release.
const a=require('node:assert/strict'),{execFileSync}=require('node:child_process');
const K=require('./control-role-core.cjs'),D=require('./control-role-recovery.cjs'),L=require('./control-role-mac-common.cjs'),A=require('../v071/neon-approval'),P=require('../v071/preflight'),S=require('../v073/staged-provision'),N=require('../v072/neon-runtime');
const clear=()=>execFileSync('/usr/bin/pbcopy',[],{input:'',timeout:5000,stdio:['pipe','ignore','ignore']});
function directOptions(raw,role){
 a.ok(K.NAMES.includes(role));const u=new URL(S.clipboardUri(raw));a.equal(u.hostname,A.TARGET.host);a.equal(u.username,role);const password=decodeURIComponent(u.password);a.ok(N.approvedPasswordFormat(password)&&password.length<=1024&&!/[\r\n\0]/.test(password)&&!/^\*+$/.test(password));
 // Reuse the already-reviewed TLS/parser restrictions, then restore only the
 // pinned restricted role. The synthetic owner URI is never connected or printed.
 u.username=A.TARGET.owner;const o=P.connectionOptions(u.toString());a.equal(o.host,A.TARGET.host);a.equal(o.database,A.TARGET.database);o.user=role;o.application_name='tracker-control-custodian';o.options='-c default_transaction_read_only=on -c search_path=pg_catalog,public';return o;
}
async function clipboard(role){clear();console.log('Copy the direct TESTING '+role+' connection string, pooling OFF. Do not paste. Waiting up to two minutes.');try{const end=Date.now()+120000;while(Date.now()<end){const s=execFileSync('/usr/bin/pbpaste',[],{encoding:'utf8',maxBuffer:8192,timeout:5000,stdio:['ignore','pipe','ignore']});if(s.trim()){try{return directOptions(s,role)}catch{clear();console.log('Wrong role or endpoint. Copy again.')}}await new Promise(r=>setTimeout(r,1000))}throw Error('clipboard deadline')}finally{clear()}}
async function verifyIdentity(c,role){const x=(await c.query(N.identitySQL)).rows[0];a.equal(x.db,A.TARGET.database);a.equal(x.login,role);a.equal(x.session,role);a.ok(x.version_num>=180000&&x.version_num<190000);for(const k of ['rolsuper','rolbypassrls','rolcreaterole','rolcreatedb','rolreplication','schema_create','neon_superuser'])a.equal(x[k],false);for(const k of ['rolinherit','rolcanlogin','schema_usage'])a.equal(x[k],true);a.equal(x.rolconnlimit,1)}
async function verifyLogin({opts,role,manifest:m,pin}){let c,second;const r={result:'HOLD',approval_model:K.APPROVAL_MODEL,release_activation_attempted:false,identity_verified:false,effective_privileges_verified:false,connection_limit_verified:false,read_only:false,role,commit:pin,after_fingerprint:m.after_fingerprint,challenge:m.nonces[role]};
 try{
  D.checkManifest(m,pin,Date.now());a.ok(K.NAMES.includes(role));a.equal(opts.user,role);a.equal(opts.host,A.TARGET.host);const {Client}=require('pg');
  c=new Client(opts);c.on('error',()=>{});await c.connect();r.client_tls=P.checkClientTLS(c,A.TARGET.host);await c.query("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY; SET LOCAL statement_timeout='10s'; SET LOCAL lock_timeout='2s'");a.equal((await c.query('SHOW transaction_read_only')).rows[0].transaction_read_only,'on');r.read_only=true;await verifyIdentity(c,role);r.identity_verified=true;
  await K.inspectEffective(c,L.fp,m.expected_acl);r.effective_privileges_verified=true;
  second=new Client(opts);second.on('error',()=>{});let rejected=false;try{await second.connect();P.checkClientTLS(second,A.TARGET.host)}catch(e){a.equal(e.code,'53300');rejected=true}finally{await second.end().catch(()=>{});second=null}a.equal(rejected,true);r.connection_limit_verified=true;
  await c.query('ROLLBACK');await c.end();c=null;r.checked_at=Date.now();r.result='CONTROL_ROLE_LOGIN_READONLY_PASS';D.checkRoleReceipt(m,r,role,Date.now());return r;
 }finally{if(second)await second.end().catch(()=>{});if(c){await c.query('ROLLBACK').catch(()=>{});await c.end().catch(()=>{})}}
}
module.exports={directOptions,verifyIdentity,clipboard,verifyLogin};
