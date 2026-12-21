// Run manually only on a dedicated, independently verified fictional local cluster.
// Role definitions are included for review; never automatically executed during restore.
const {execFileSync}=require('node:child_process'),fs=require('node:fs'),crypto=require('node:crypto'),path=require('node:path'),{seal,open,writeNew,privateFile}=require('./backup');
const [command,file,key,confirmation]=process.argv.slice(2);
function config(database){const e=process.env;if(e.TRACKER_BACKUP_CONFIRM!=='isolated-fictional-cluster'||!/^\d{4,5}$/.test(e.TRACKER_LOCAL_DB_PORT||'')||+e.TRACKER_LOCAL_DB_PORT>65535||!/^tracker_backup_admin$/.test(e.TRACKER_BACKUP_USER||'')||!e.TRACKER_BACKUP_CA_FILE||!e.TRACKER_BACKUP_PASSFILE)throw Error('Invalid configuration');privateFile(e.TRACKER_BACKUP_PASSFILE,8192);if(!path.isAbsolute(e.TRACKER_BACKUP_CA_FILE)||!path.isAbsolute(e.TRACKER_BACKUP_PASSFILE))throw Error('Absolute credential paths required');return {PATH:e.PATH,HOME:e.HOME,PGHOST:'127.0.0.1',PGPORT:e.TRACKER_LOCAL_DB_PORT,PGDATABASE:database,PGUSER:e.TRACKER_BACKUP_USER,PGSSLMODE:'verify-full',PGSSLROOTCERT:e.TRACKER_BACKUP_CA_FILE,PGPASSFILE:e.TRACKER_BACKUP_PASSFILE,PGCONNECT_TIMEOUT:'5'}}
function run(bin,args,env,input){return execFileSync(bin,args,{env,input,timeout:120000,maxBuffer:32*1024*1024,stdio:['pipe','pipe','pipe']})}
function check(env){const db=run('psql',['-XAt','-w','-v','ON_ERROR_STOP=1','-c',"SELECT current_database()||':'||ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()"],env).toString().trim();if(db!==env.PGDATABASE+':true')throw Error('Wrong database or unverified transport')}
try{
 if(command==='keygen'&&file&&!key){writeNew(file,crypto.randomBytes(32));console.log('Private key created; store separately.')}
 else if(command==='verify'&&file&&key&&!confirmation){open(file,key);console.log('Authenticated backup verified.')}
 else if(command==='backup'&&file&&key&&confirmation==='--confirm-isolated-fictional'){const env=config('tracker_staging');check(env);
 const checkState=run('psql',['-XAt','-w','-v','ON_ERROR_STOP=1','-c',"SELECT (NOT enabled AND draining AND NOT EXISTS(SELECT 1 FROM transaction_records WHERE account_id<>621)) FROM tracker_release_gate WHERE id=1"],env).toString().trim();if(checkState!=='t')throw Error('Source guard failed');
 const dump=run('pg_dump',['-w','-Fc'],env),roles=run('pg_dumpall',['-w','--roles-only','--no-role-passwords'],env);seal(file,key,dump,roles);open(file,key);console.log('Encrypted backup created and authenticated.')}
 else if(command==='restore'&&file&&key&&confirmation==='--confirm-empty-independent-restore'){const env=config('tracker_staging_restore');check(env);const {dump}=open(file,key);
 const empty=run('psql',['-XAt','-w','-v','ON_ERROR_STOP=1','-c',"SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND c.relkind IN ('r','p','v','m','S','f')"],env).toString().trim();if(empty!=='0')throw Error('Target not empty');
 run('pg_restore',['-w','--exit-on-error','--single-transaction','-d','tracker_staging_restore'],env,dump);
 run('psql',['-X','-w','-v','ON_ERROR_STOP=1'],env,fs.readFileSync(path.join(__dirname,'../v051/recovery.sql')));
 console.log('Isolated restore completed; keep disconnected pending role/data validation.')}
 else throw Error('Invalid invocation');
}catch{console.error('Backup operation refused or failed; inspect isolated setup without exposing credentials.');process.exitCode=1}
