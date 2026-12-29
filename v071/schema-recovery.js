'use strict';
// Read-only backup of the approved empty Neon application schema. Restore is
// exclusively to a new private Unix-socket PostgreSQL 18 cluster, never Neon.
const a=require('node:assert/strict'),fs=require('node:fs'),os=require('node:os'),path=require('node:path'),crypto=require('node:crypto');
const {execFileSync}=require('node:child_process');
const A=require('./neon-approval'),I=require('./initialization'),P=require('./preflight'),B=require('../v063/backup');
const roles=['tracker_auditor','tracker_auth','tracker_release_approver','tracker_release_operator','tracker_runtime'];
const db='tracker_recovery_only',owner='neondb_owner',admin='cloud_admin';
const bins='/opt/homebrew/opt/postgresql@18/bin';
const baseEnv={PATH:'/usr/bin:/bin:/opt/homebrew/bin',LC_ALL:'en_US.UTF-8',HOME:os.homedir()};
function run(bin,args,env=baseEnv,input){return execFileSync(path.join(bins,bin),args,{env,input,timeout:90000,maxBuffer:32*1024*1024,stdio:['pipe','pipe','pipe']})}
function checkBins(){for(const b of ['pg_dump','pg_restore','postgres','initdb','pg_ctl','psql'])a.match(run(b,['--version']).toString(),/PostgreSQL\)?\s+18\./)}
function privateDir(p){try{fs.mkdirSync(p,{mode:0o700})}catch(e){if(e.code!=='EEXIST')throw e}const s=fs.lstatSync(p);a(s.isDirectory()&&!s.isSymbolicLink());a.equal(s.uid,process.getuid());a.equal(s.mode&0o777,0o700);return p}
function escapePass(s){a(typeof s==='string'&&!/[\r\n\0]/.test(s));return s.replace(/\\/g,'\\\\').replace(/:/g,'\\:')}
function dumpEnvironment(opts,passfile){a.equal(opts.host,A.TARGET.host);a.equal(opts.database,A.TARGET.database);a.equal(opts.user,A.TARGET.owner);a(path.isAbsolute(passfile));return {...baseEnv,PGHOST:opts.host,PGPORT:'5432',PGDATABASE:opts.database,PGUSER:opts.user,PGPASSFILE:passfile,PGSSLMODE:'verify-full',PGSSLROOTCERT:'system',PGCHANNELBINDING:'require',PGCONNECT_TIMEOUT:'12',PGOPTIONS:'-c default_transaction_read_only=on -c statement_timeout=60000 -c lock_timeout=2000'}}
function localEnvironment(socket,user=admin,database=db){a.match(socket,/^\/(?:private\/)?tmp\/dtr-[a-zA-Z0-9]+\/sock$/);a([admin,owner].includes(user));a([db,'postgres'].includes(database));return {...baseEnv,PGHOST:socket,PGPORT:'5432',PGDATABASE:database,PGUSER:user,PGSSLMODE:'disable',PGCONNECT_TIMEOUT:'5'}}
function createRoles(st){
 const membership=st.inv.owner_memberships;a.equal(membership.length,6);
 a.deepEqual(membership.map(x=>x.role).sort(),['neon_superuser',...roles].sort());
 for(const x of membership){a.equal(x.grantor,admin);for(const k of ['admin_option','inherit_option','set_option'])a.equal(typeof x[k],'boolean')}
 const flags=x=>['ADMIN '+String(x.admin_option).toUpperCase(),'INHERIT '+String(x.inherit_option).toUpperCase(),'SET '+String(x.set_option).toUpperCase()].join(', ');
 return `CREATE ROLE neon_superuser NOLOGIN; CREATE ROLE ${owner} LOGIN NOSUPERUSER CREATEROLE BYPASSRLS;\n`+roles.map(r=>`CREATE ROLE ${r} NOLOGIN NOSUPERUSER NOBYPASSRLS;`).join('\n')+'\n'+membership.map(x=>`GRANT ${x.role} TO ${owner} WITH ${flags(x)};`).join('\n')+`\nCREATE DATABASE ${db} OWNER ${owner} TEMPLATE template0;`;
}
function restoreList(list){let hits=0;const lines=list.split('\n').map(line=>{if(/^\d+;\s+\d+\s+\d+\s+SCHEMA - public(?:\s|$)/.test(line)){hits++;return ';'+line}return line});a.equal(hits,1);return lines.join('\n')}
function canonical(x,key){if(Array.isArray(x))return x.map(v=>canonical(v));if(x instanceof Date)return x.toISOString();if(x&&typeof x==='object')return Object.fromEntries(Object.keys(x).sort().map(k=>[k,canonical(x[k],k)]));
 // ACL array order is not a privilege. Sort complete entries only for the
 // validated simple identifiers; preserve every grantor, grantee and option.
 if(['acl','raw_acl','public_acl'].includes(key)&&typeof x==='string'&&/^\{(?:[a-zA-Z0-9_*=\/]+(?:,[a-zA-Z0-9_*=\/]+)*)?\}$/.test(x))return '{'+x.slice(1,-1).split(',').sort().join(',')+'}';return x}
function fingerprint(x){return A.sha(JSON.stringify(canonical(x)))}
async function observer(opts){const {Client}=require('pg'),c=new Client(opts);c.on('error',()=>{});try{await c.connect();await c.query('SET default_transaction_read_only=on; SET search_path=pg_catalog,public');return c}catch(e){await c.end().catch(()=>{});throw e}}
async function capture(c){await c.query("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY; SET LOCAL idle_in_transaction_session_timeout='120s'; SET LOCAL statement_timeout='15s'; SET LOCAL lock_timeout='2s'");return I.inspectInitializedSchema(c)}
function psql(socket,sql,database='postgres'){return run('psql',['-XAt','-w','-v','ON_ERROR_STOP=1'],localEnvironment(socket,admin,database),sql).toString().trim()}
async function restore(root,archive,key,source){
 const socket=path.join(root,'sock'),data=path.join(root,'data');fs.mkdirSync(socket,{mode:0o700});let started=false,c;
 try{
  run('initdb',['-D',data,'-U',admin,'--auth-local=trust','--auth-host=reject','--locale=C','-E','UTF8','--no-sync']);
  // The only trust boundary is the owner-only temp directory, with no TCP.
  run('pg_ctl',['-D',data,'-l',path.join(root,'local.log'),'-o',`-c listen_addresses='' -c unix_socket_directories='${socket}' -c unix_socket_permissions=0700 -p 5432`,'-w','start']);started=true;
  a.equal(psql(socket,"SELECT inet_client_addr() IS NULL AND current_user='cloud_admin' AND current_setting('listen_addresses')=''"),'t');
  psql(socket,createRoles(source));
  a.equal(psql(socket,"SELECT count(*) FROM pg_class WHERE relnamespace='public'::regnamespace",db),'0');
  // Keep PostgreSQL's predefined public schema and its baseline ACL. The
  // archive explicitly includes CREATE SCHEMA public; omit only that TOC
  // entry, retaining its ACL, comments and every application object.
  a.equal(psql(socket,"SELECT pg_get_userbyid(nspowner) FROM pg_namespace WHERE nspname='public'",db),'pg_database_owner');
  const recovered=B.open(archive,key);a.equal(fingerprint(JSON.parse(recovered.roles.toString())),fingerprint(source));
  try{const list=restoreList(run('pg_restore',['--list'],baseEnv,recovered.dump).toString());const toc=path.join(root,'restore.list');fs.writeFileSync(toc,list,{flag:'wx',mode:0o600});run('pg_restore',['-w','--exit-on-error','--single-transaction','--use-list='+toc,'--dbname='+db],localEnvironment(socket),recovered.dump)}finally{recovered.dump.fill(0);recovered.roles.fill(0)}
  c=await observer({host:socket,port:5432,user:owner,database:db,ssl:false,connectionTimeoutMillis:5000,query_timeout:15000});
  const id=(await c.query("SELECT current_database() AS db, current_user AS owner, inet_client_addr() IS NULL AS local, current_setting('listen_addresses') AS listen")).rows[0];a.deepEqual(id,{db,owner,local:true,listen:''});
  const restored=await capture(c);a.equal(fingerprint(restored),fingerprint(source));await c.query('ROLLBACK');
 }finally{if(c)await c.end().catch(()=>{});if(started){run('pg_ctl',['-D',data,'-m','fast','-w','stop']);started=false}}
}
async function main(){let stage='local prerequisites',root,c,opts,raw='',archive,key,cleanup=false;const result={result:'HOLD',failed_stage:null,neon_write_attempted:false,backup_authenticated:false,isolated_restore_verified:false,temporary_cluster_removed:false};
 try{
  a.equal(process.platform,'darwin');a.equal(Number(process.versions.node.split('.')[0]),22);a.equal(process.argv.length,2);a.equal(A.RELEASE,null);a.equal(process.env.GITHUB_ACTIONS,undefined);a.equal(process.stdin.isTTY,true);I.digest();checkBins();
  const home=os.homedir();const archives=privateDir(path.join(home,'.deal-tracker-neon-backups')),keys=privateDir(path.join(home,'.deal-tracker-neon-recovery-keys'));
  const tag=new Date().toISOString().replace(/[:.]/g,'-')+'-'+crypto.randomBytes(5).toString('hex');archive=path.join(archives,tag+'.tracker');key=path.join(keys,tag+'.key');
  stage='private clipboard';const clear=()=>execFileSync('/usr/bin/pbcopy',[],{input:'',timeout:5000,stdio:['pipe','ignore','ignore']});clear();
  console.log('READ-ONLY BACKUP: copy the NEW direct Neon Connection string, pooling OFF. Do not paste. Waiting up to 2 minutes. Keep the testing project disconnected.');
  const deadline=Date.now()+120000;while(Date.now()<deadline){raw=execFileSync('/usr/bin/pbpaste',[],{encoding:'utf8',maxBuffer:4096,timeout:5000,stdio:['ignore','pipe','ignore']});if(raw.trim())break;await new Promise(r=>setTimeout(r,1000))}clear();opts=A.directOptions(raw);raw='';
  stage='verified read-only Neon snapshot';c=await observer(opts);result.client_tls=P.checkClientTLS(c,opts.host);const id=(await c.query(P.identitySQL)).rows[0];P.checkIdentity(id);a.equal(id.rolbypassrls,true);a.equal(id.neon_superuser,true);
  const others=(await c.query("SELECT count(*)::int AS n FROM pg_stat_activity WHERE datname=current_database() AND backend_type='client backend' AND pid<>pg_backend_pid()")).rows[0].n;a.equal(others,0);
  const source=await capture(c);createRoles(source);const snap=(await c.query('SELECT pg_export_snapshot() AS snap')).rows[0].snap;a.match(snap,/^[0-9A-Fa-f-]+$/);
  stage='snapshot-bound verified TLS dump';root=fs.mkdtempSync(path.join(fs.realpathSync('/tmp'),'dtr-'));fs.chmodSync(root,0o700);const passfile=path.join(root,'pass');
  const line=[opts.host,'5432',opts.database,opts.user,opts.password].map(escapePass).join(':')+'\n';fs.writeFileSync(passfile,line,{flag:'wx',mode:0o600});
  let dump;try{dump=run('pg_dump',['-w','--format=custom','--schema=public','--snapshot='+snap],dumpEnvironment(opts,passfile))}finally{fs.unlinkSync(passfile);opts.password='';await c.query('ROLLBACK');await c.end();c=null}
  stage='encrypted archive';try{B.writeNew(key,crypto.randomBytes(32));B.seal(archive,key,dump,Buffer.from(JSON.stringify(source)));const opened=B.open(archive,key);a.deepEqual(opened.dump,dump);a.equal(fingerprint(JSON.parse(opened.roles.toString())),fingerprint(source));opened.dump.fill(0);opened.roles.fill(0);result.backup_authenticated=true}finally{dump.fill(0)}
  stage='independent local restore';await restore(root,archive,key,source);result.isolated_restore_verified=true;result.schema_fingerprint=fingerprint(source);result.tables_verified=Object.keys(source.counts).length;result.application_rows=Object.entries(source.counts).filter(([n])=>n!=='tracker_release_gate').reduce((n,[,count])=>n+count,0);
  stage='temporary cluster cleanup';fs.rmSync(root,{recursive:true,force:true});a.equal(fs.existsSync(root),false);cleanup=true;result.temporary_cluster_removed=true;result.result='BACKUP_RESTORE_PASS';result.backup_directory=archives;result.key_directory=keys;
 }catch(e){result.failed_stage=stage;result.diagnostic_code=typeof e?.code==='string'&&/^[A-Z0-9_]{1,32}$/.test(e.code)?e.code:'check_failed'}finally{raw='';if(opts)opts.password='';if(c)await c.end().catch(()=>{});if(root&&!cleanup){try{const pid=path.join(root,'data','postmaster.pid');if(!fs.existsSync(pid)){fs.rmSync(root,{recursive:true,force:true});result.temporary_cluster_removed=true}}catch{}}console.log(JSON.stringify(result,null,2));process.exitCode=result.result==='BACKUP_RESTORE_PASS'?0:1}
}
if(require.main===module)main().catch(()=>{console.log('{"result":"HOLD","failed_stage":"unexpected local error"}');process.exitCode=1});
module.exports={restoreList,createRoles,dumpEnvironment,localEnvironment,escapePass,fingerprint};
