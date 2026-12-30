'use strict';
// Mac-only READ ONLY acceptance, never invokes executeStage or creates roles.
// Reuses authenticated expanded recovery metadata; does not repeat empty migration.
const a=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto');
const K=require('./control-role-core.cjs'),H=require('./mac-provisioned-recovery.cjs'),C=require('../v073/provision-core'),M=require('./migration-plan'),R=require('../v071/schema-recovery'),A=require('../v071/neon-approval'),P=require('../v071/preflight'),B=require('../v063/backup');
const fp=R.fingerprint;
async function main(){
 const r={result:'HOLD',failed_stage:null,live_database_contacted:false,neon_write_attempted:false,release_activation_attempted:false,archive_authenticated:false,independent_baseline_verified:false,release_gate_closed:false};let stage='local prerequisites',opts,opened;
 try{
  a.equal(process.platform,'darwin');a.equal(Number(process.versions.node.split('.')[0]),22);a.equal(process.stdin.isTTY,true);a.equal(process.stdout.isTTY,true);a.equal(process.env.GITHUB_ACTIONS,undefined);a.equal(process.argv.length,5);
  const [, ,pin,receiptFile,archiveName]=process.argv;a.match(pin,/^[a-f0-9]{40}$/);a.equal(H.git('rev-parse','HEAD'),pin);H.git('merge-base','--is-ancestor','07706e127b82dc945276885065f8a98957daafb0','HEAD');a.equal(H.git('status','--porcelain','--untracked-files=normal'),'');a.equal(A.RELEASE,null);a.equal(require('../v073/activation.json'),null);a.equal(require('./activation.json'),null);a.equal(require('../vercel.json').git.deploymentEnabled,false);
  stage='prior migration evidence';a.ok(path.isAbsolute(receiptFile));H.secure(receiptFile);const receipt=JSON.parse(B.privateFile(receiptFile,65536).toString('utf8'));const expected=K.receiptFingerprint(receipt);
  a.match(archiveName,/^passkey-empty-v073-\d{4}-\d{2}-\d{2}T\d{2}-\d{2}-\d{2}-\d{3}Z-[a-f0-9]{10}\.tracker$/);
  const dir=path.join(H.home,'.deal-tracker-neon-backups'),keys=path.join(H.home,'.deal-tracker-neon-recovery-keys');H.secure(dir,true);H.secure(keys,true);const archive=path.join(dir,archiveName),key=path.join(keys,archiveName.replace(/\.tracker$/,'.key'));H.secure(archive);H.secure(key);opened=B.open(archive,key);const meta=JSON.parse(opened.roles.toString('utf8'));a.equal(meta.migration_sha,M.SQL_SHA);a.equal(crypto.createHash('sha256').update(meta.reviewed_migration).digest('hex'),M.SQL_SHA);M.baseline(meta.baseline);M.delta(meta.baseline,meta.expanded.public);K.checkBaseline(fp,meta.expanded,receipt,meta);r.archive_authenticated=true;
  stage='direct owner clipboard';opts=await H.clipboard();stage='independent read-only catalog checks';let priorPid;
  for(let i=0;i<2;i++)await C.readonly(async()=>{r.live_database_contacted=true;return H.connect(opts,true)},async c=>{
   r.client_tls=P.checkClientTLS(c,A.TARGET.host);a.equal((await c.query('SHOW transaction_read_only')).rows[0].transaction_read_only,'on');const pid=(await c.query('SELECT pg_backend_pid() AS pid')).rows[0].pid;a.notEqual(pid,priorPid);priorPid=pid;await C.alone(c);
   const value=await K.capture(c,C,M);K.checkBaseline(fp,value,receipt,meta);await K.inspectEffective(c,fp,value,{groupsOnly:true,preCorrection:true});r.public_temporary_correction_required=!!K.publicTempGrant(value);const budget=(await c.query("SELECT current_setting('max_connections')::int-current_setting('superuser_reserved_connections')::int-current_setting('reserved_connections')::int AS available")).rows[0].available;a.ok(budget>=32);await C.alone(c);
  });r.independent_baseline_verified=true;r.expanded_catalog_fingerprint=expected;r.release_gate_closed=true;r.result='CONTROL_ROLE_READONLY_PREFLIGHT_PASS';
 }catch(e){r.failed_stage=stage;Object.assign(r,K.diagnostic(e))}finally{if(opts)opts.password='';if(opened){opened.dump.fill(0);opened.roles.fill(0)}console.log(JSON.stringify(r,null,2));process.exitCode=r.result==='CONTROL_ROLE_READONLY_PREFLIGHT_PASS'?0:1}
}
if(require.main===module)main();
