'use strict';
// Each actual custodian runs this independently on their own Mac, with ONLY
// their own direct TESTING connection URI. Never takes the owner credential.
// A receipt proves the local checker observed these facts; the reviewer must
// verify that separate authorized humans supplied the receipts (no self-approval).
const a=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path'),{execFileSync}=require('node:child_process');
const K=require('./control-role-core.cjs'),D=require('./control-role-recovery.cjs'),L=require('./control-role-mac-common.cjs'),A=require('../v071/neon-approval'),P=require('../v071/preflight'),S=require('../v073/staged-provision'),N=require('../v072/neon-runtime');
const clear=()=>execFileSync('/usr/bin/pbcopy',[],{input:'',timeout:5000,stdio:['pipe','ignore','ignore']});
function directOptions(raw,role){
 a.ok(K.NAMES.includes(role));const u=new URL(S.clipboardUri(raw));a.equal(u.hostname,A.TARGET.host);a.equal(u.username,role);const password=decodeURIComponent(u.password);a.ok(N.approvedPasswordFormat(password)&&password.length<=1024&&!/[\r\n\0]/.test(password)&&!/^\*+$/.test(password));
 // Reuse the already-reviewed TLS/parser restrictions, then restore only the
 // pinned restricted role. The synthetic owner URI is never connected or printed.
 u.username=A.TARGET.owner;const o=P.connectionOptions(u.toString());a.equal(o.host,A.TARGET.host);a.equal(o.database,A.TARGET.database);o.user=role;o.application_name='tracker-control-custodian';o.options='-c default_transaction_read_only=on -c search_path=pg_catalog,public';return o;
}
async function clipboard(role){clear();console.log('Copy ONLY your own direct TESTING '+role+' connection string, pooling OFF. Do not paste. Waiting up to two minutes.');try{const end=Date.now()+120000;while(Date.now()<end){const s=execFileSync('/usr/bin/pbpaste',[],{encoding:'utf8',maxBuffer:8192,timeout:5000,stdio:['ignore','pipe','ignore']});if(s.trim()){try{return directOptions(s,role)}catch{clear();console.log('Wrong role or endpoint. Copy again.')}}await new Promise(r=>setTimeout(r,1000))}throw Error('clipboard deadline')}finally{clear()}}
async function verifyIdentity(c,role){const x=(await c.query(N.identitySQL)).rows[0];a.equal(x.db,A.TARGET.database);a.equal(x.login,role);a.equal(x.session,role);a.ok(x.version_num>=180000&&x.version_num<190000);for(const k of ['rolsuper','rolbypassrls','rolcreaterole','rolcreatedb','rolreplication','schema_create','neon_superuser'])a.equal(x[k],false);for(const k of ['rolinherit','rolcanlogin','schema_usage'])a.equal(x[k],true);a.equal(x.rolconnlimit,1)}
async function main(){let stage='local prerequisites',opts,c,second;const r={result:'HOLD',failed_stage:null,release_activation_attempted:false,identity_verified:false,effective_privileges_verified:false,connection_limit_verified:false,read_only:false};
 try{
  const [, ,role,pin,manifestFile,outputFile]=process.argv;a.equal(process.argv.length,6);a.ok(K.NAMES.includes(role));L.guards(pin);a.ok(path.isAbsolute(outputFile));a.equal(fs.existsSync(outputFile),false);const m=L.json(manifestFile);D.checkManifest(m,pin,Date.now());r.role=role;r.commit=pin;r.after_fingerprint=m.after_fingerprint;r.challenge=m.nonces[role];
  stage='independent restricted clipboard';opts=await clipboard(role);const {Client}=require('pg');
  stage='direct restricted identity';c=new Client(opts);c.on('error',()=>{});await c.connect();r.client_tls=P.checkClientTLS(c,A.TARGET.host);await c.query("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY; SET LOCAL statement_timeout='10s'; SET LOCAL lock_timeout='2s'");a.equal((await c.query('SHOW transaction_read_only')).rows[0].transaction_read_only,'on');r.read_only=true;await verifyIdentity(c,role);r.identity_verified=true;
  stage='exact read-only effective grants';await K.inspectEffective(c,L.fp,m.expected_acl);r.effective_privileges_verified=true;
  stage='direct connection limit';second=new Client(opts);second.on('error',()=>{});let rejected=false;try{await second.connect();P.checkClientTLS(second,A.TARGET.host)}catch(e){a.equal(e.code,'53300');rejected=true}finally{await second.end().catch(()=>{});second=null}a.equal(rejected,true);r.connection_limit_verified=true;
  await c.query('ROLLBACK');await c.end();c=null;stage='private sanitized receipt';r.checked_at=Date.now();r.result='CONTROL_CUSTODIAN_LOGIN_PASS';D.checkCustodianReceipt(m,r,role,Date.now());L.writeJSON(outputFile,r);
 }catch(e){r.result='HOLD';r.failed_stage=stage;r.diagnostic_code=typeof e?.code==='string'&&/^[A-Z0-9_]{1,32}$/.test(e.code)?e.code:'check_failed'}finally{if(opts)opts.password='';if(second)await second.end().catch(()=>{});if(c){await c.query('ROLLBACK').catch(()=>{});await c.end().catch(()=>{})}console.log(JSON.stringify(r,null,2));process.exitCode=r.result==='CONTROL_CUSTODIAN_LOGIN_PASS'?0:1}}
if(require.main===module)main();
module.exports={directOptions,verifyIdentity};
