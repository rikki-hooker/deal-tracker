'use strict';
// Shared Mac-only archive/owner helpers. No live statements other than caller-provided read-only checks.
const a=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto');
const K=require('./control-role-core.cjs'),D=require('./control-role-recovery.cjs'),H=require('./mac-provisioned-recovery.cjs'),C=require('../v073/provision-core'),M=require('./migration-plan'),R=require('../v071/schema-recovery'),A=require('../v071/neon-approval'),P=require('../v071/preflight'),B=require('../v063/backup');
const fp=R.fingerprint;
const one=async(c,q)=>(await c.query(q)).rows[0];
function guards(pin){a.equal(process.platform,'darwin');a.equal(Number(process.versions.node.split('.')[0]),22);a.equal(process.stdin.isTTY,true);a.equal(process.stdout.isTTY,true);a.equal(process.env.GITHUB_ACTIONS,undefined);a.match(pin,/^[a-f0-9]{40}$/);a.equal(H.git('rev-parse','HEAD'),pin);H.git('merge-base','--is-ancestor','07706e127b82dc945276885065f8a98957daafb0','HEAD');a.equal(H.git('status','--porcelain','--untracked-files=normal'),'');a.equal(A.RELEASE,null);a.equal(require('../v072/activation.json'),null);a.equal(require('../v073/activation.json'),null);a.equal(require('./activation.json'),null);a.equal(require('../vercel.json').git.deploymentEnabled,false)}
function json(file,max=65536){a.ok(path.isAbsolute(file));H.secure(file);return JSON.parse(B.privateFile(file,max).toString('utf8'))}
function writeJSON(file,x){B.writeNew(file,Buffer.from(JSON.stringify(x,null,2)+'\n'))}
const archives=path.join(H.home,'.deal-tracker-neon-backups'),keys=path.join(H.home,'.deal-tracker-neon-recovery-keys');
function openNamed(name,kind){
 a.match(name,kind==='prior'?/^passkey-empty-v073-\d{4}-\d{2}-\d{2}T\d{2}-\d{2}-\d{2}-\d{3}Z-[a-f0-9]{10}\.tracker$/:/^control-role-v073-(roles|login)-\d{4}-\d{2}-\d{2}T\d{2}-\d{2}-\d{2}-\d{3}Z-[a-f0-9]{10}\.tracker$/);
 H.secure(archives,true);H.secure(keys,true);const archive=path.join(archives,name),key=path.join(keys,name.replace(/\.tracker$/,'.key'));H.secure(archive);H.secure(key);const opened=B.open(archive,key);try{return {archive,key,opened,meta:JSON.parse(opened.roles.toString('utf8'))}}catch(e){dispose(opened);throw e}
}
function dispose(x){if(x){x.dump.fill(0);x.roles.fill(0)}}
function loadPrior(receiptFile,name){const receipt=json(receiptFile);K.receiptFingerprint(receipt);const p=openNamed(name,'prior');try{const m=p.meta;a.equal(m.migration_sha,M.SQL_SHA);a.equal(crypto.createHash('sha256').update(m.reviewed_migration).digest('hex'),M.SQL_SHA);M.baseline(m.baseline);M.delta(m.baseline,m.expanded.public);K.checkBaseline(fp,m.expanded,receipt,m);return {...p,receipt}}catch(e){dispose(p.opened);throw e}}
function loadStage(prior,name){const p=openNamed(name,'control');try{a.deepEqual(p.opened.dump,prior.opened.dump);D.verifyMetadata(fp,prior.meta,prior.receipt,p.meta);return p}catch(e){dispose(p.opened);throw e}}
function stageName(phase){a.ok(['roles','login'].includes(phase));return 'control-role-v073-'+phase+'-'+new Date().toISOString().replace(/[:.]/g,'-')+'-'+crypto.randomBytes(5).toString('hex')+'.tracker'}
function stateDirectory(prior){const root=path.join(H.home,'.deal-tracker-neon-runtime');H.secure(root,true);const base=H.dir(path.join(root,'staged-control-v073'));return H.dir(path.join(base,K.receiptFingerprint(prior.receipt)))}
function seal(prior,phase,name,before,after){const meta=D.metadata(fp,prior.meta,prior.receipt,phase,before,after);const archive=path.join(archives,name),key=path.join(keys,name.replace(/\.tracker$/,'.key'));B.writeNew(key,crypto.randomBytes(32));B.seal(archive,key,prior.opened.dump,Buffer.from(JSON.stringify(meta)));const saved=loadStage(prior,name);try{a.equal(fp(saved.meta),fp(meta));return true}finally{dispose(saved.opened)}}
async function owner(c){const id=await one(c,P.identitySQL);P.checkIdentity(id);a.equal(id.rolbypassrls,true);a.equal(id.neon_superuser,true);P.checkClientTLS(c,A.TARGET.host)}
async function alone(c){await C.alone(c);const budget=await one(c,"SELECT current_setting('max_connections')::int-current_setting('superuser_reserved_connections')::int-current_setting('reserved_connections')::int AS available");a.ok(budget.available>=32)}
async function observe(c){return K.capture(c,C,M)}
async function ownerRead(opts,baseline){return C.readonly(()=>H.connect(opts,true),async c=>{await owner(c);await alone(c);a.equal((await one(c,'SHOW transaction_read_only')).transaction_read_only,'on');const value=await observe(c);if(baseline)await K.inspectEffective(c,fp,baseline);await alone(c);return value})}
function checkLocalSocket(socket){a.match(socket,/^\/(?:private\/)?tmp\/dtr-[a-zA-Z0-9]+\/sock$/)}
const localOpts=(socket,user='neondb_owner')=>({host:socket,port:5432,user,database:'neondb',ssl:false,connectionTimeoutMillis:5000});
async function localIdentity(c,user){const id=await one(c,"SELECT current_database() AS db,current_user AS owner,session_user AS session,inet_client_addr() IS NULL AS local,current_setting('listen_addresses') AS listen,(SELECT rolsuper FROM pg_roles WHERE rolname=current_user) AS superuser");a.deepEqual(id,{db:'neondb',owner:user,session:user,local:true,listen:'',superuser:user==='cloud_admin'})}
async function localApply(socket,meta){
 checkLocalSocket(socket);let c=await H.connect(localOpts(socket,'cloud_admin'),false);
 try{await localIdentity(c,'cloud_admin');await c.query('BEGIN READ WRITE; GRANT pg_read_all_data,pg_write_all_data TO neon_superuser WITH ADMIN FALSE, INHERIT TRUE, SET FALSE; COMMIT')}finally{await c.end()}
 c=await H.connect(localOpts(socket),false);let pid;
 try{await localIdentity(c,'neondb_owner');pid=(await one(c,'SELECT pg_backend_pid() AS pid')).pid;await c.query("BEGIN ISOLATION LEVEL SERIALIZABLE READ WRITE; SET LOCAL statement_timeout='15s'; SET LOCAL lock_timeout='2s'");
  // Reconstruct the authenticated prior migration only inside this disposable socket cluster; never on Neon.
  await c.query(M.body(meta.reviewed_migration));const prior=await observe(c);a.equal(fp(prior),meta.prior_expanded_fingerprint);
  await K.inspectEffective(c,fp,meta.expanded,{groupsOnly:true,preCorrection:true});
  if(K.publicTempGrant(meta.expanded)){await c.query(K.TEMP_SQL);a.equal(fp(await observe(c)),fp(K.correctedBaseline(meta.expanded)));await K.inspectEffective(c,fp,meta.expanded,{groupsOnly:true});}
  for(const q of K.stageQueries('roles'))await c.query(q);const staged=await observe(c);K.verifyDelta(fp,meta.expanded,staged,false);await K.inspectEffective(c,fp,meta.expanded);
  if(meta.phase==='login'){a.equal(fp(staged),meta.before_fingerprint);for(const q of K.stageQueries('login'))await c.query(q)}
  const restored=await observe(c);K.verifyDelta(fp,meta.expanded,restored,meta.phase==='login');await K.inspectEffective(c,fp,meta.expanded);a.equal(fp(restored),meta.after_fingerprint);a.equal((await c.query('COMMIT')).command,'COMMIT');
 }catch(e){await c.query('ROLLBACK').catch(()=>{});throw e}finally{await c.end()}
 c=await H.connect(localOpts(socket),false);try{await localIdentity(c,'neondb_owner');a.notEqual((await one(c,'SELECT pg_backend_pid() AS pid')).pid,pid);await c.query('BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY');const restored=await observe(c);a.equal(fp(restored),meta.after_fingerprint);await K.inspectEffective(c,fp,meta.expanded);await c.query('ROLLBACK')}finally{await c.end()}
}
async function restore(prior,name,after){const staged=loadStage(prior,name);let lab;try{a.equal(fp(after),staged.meta.after_fingerprint);for(const b of ['pg_dump','pg_restore','postgres','initdb','pg_ctl','psql'])a.match(H.run(b,['--version']).toString(),/PostgreSQL\)?\s+18\./);lab=fs.mkdtempSync(path.join(fs.realpathSync('/tmp'),'dtr-'));fs.chmodSync(lab,0o700);await H.restore(lab,staged.archive,staged.key,staged.meta.baseline,{},socket=>localApply(socket,staged.meta),true);return true}finally{dispose(staged.opened);if(lab){a.equal(fs.existsSync(path.join(lab,'data','postmaster.pid')),false);fs.rmSync(lab,{recursive:true,force:true});a.equal(fs.existsSync(lab),false)}}}
module.exports={guards,json,writeJSON,loadPrior,loadStage,dispose,stageName,stateDirectory,seal,owner,alone,observe,ownerRead,restore,fp};
