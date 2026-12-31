'use strict';
// Actual PG18 fixture, only in network-disabled disposable GitHub CI.
const a=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto'),{execFileSync}=require('node:child_process');
const B=require('../v063/backup'),R=require('./mac-live-baseline.cjs');
a.equal(process.platform,'linux');a.equal(process.env.GITHUB_ACTIONS,'true');a.equal(process.env.V074_BASELINE_FIXTURE,'socket-only');a.notEqual(process.getuid(),0);
const base={PATH:'/usr/bin:/bin',LC_ALL:'C',HOME:'/tmp'},bins='/usr/lib/postgresql/18/bin';
const run=(name,args,env=base,input)=>execFileSync(path.join(bins,name),args,{env,input,timeout:120000,maxBuffer:32*1024*1024,stdio:['pipe','pipe','pipe']});
const make=()=>{const p=fs.mkdtempSync('/tmp/dtr-v074-');fs.chmodSync(p,0o700);return p};
async function main(){
 const src=make(),dest=make(),arc=make(),keys=make(),sock=path.join(src,'sock'),data=path.join(src,'data');let c,dump;
 const env=(u='cloud_admin',db='neondb')=>({...base,PGHOST:sock,PGPORT:'5432',PGDATABASE:db,PGUSER:u,PGSSLMODE:'disable'});
 const sql=(x,db='neondb')=>run('psql',['-XAt','-w','-v','ON_ERROR_STOP=1'],env('cloud_admin',db),x).toString().trim();
 try{
  R.selfTest();fs.mkdirSync(sock,{mode:0o700});run('initdb',['-D',data,'-U','cloud_admin','--auth-local=trust','--auth-host=reject','--locale=C','-E','UTF8','--no-sync']);
  run('pg_ctl',['-D',data,'-l',path.join(src,'local.log'),'-o',`-c listen_addresses='' -c unix_socket_directories='${sock}' -c unix_socket_permissions=0700 -p 5432`,'-w','start']);
  a.equal(sql("SELECT inet_client_addr() IS NULL AND current_setting('listen_addresses')='' AND current_user='cloud_admin' AND current_setting('server_version_num')::int=180007",'postgres'),'t');
  sql(`CREATE ROLE neon_superuser NOLOGIN CREATEDB CREATEROLE BYPASSRLS REPLICATION;
CREATE ROLE neon_service LOGIN CREATEDB CREATEROLE BYPASSRLS REPLICATION;
CREATE ROLE neondb_owner LOGIN CREATEDB CREATEROLE BYPASSRLS REPLICATION;
CREATE ROLE neon_extension_manager NOLOGIN;
CREATE ROLE token_roles NOLOGIN;
GRANT pg_monitor,pg_signal_backend,pg_read_all_data,pg_write_all_data,pg_create_subscription,neon_extension_manager TO neon_superuser WITH ADMIN TRUE, INHERIT TRUE, SET TRUE;
GRANT pg_maintain,pg_signal_autovacuum_worker TO neon_superuser WITH ADMIN TRUE, INHERIT TRUE, SET FALSE;
GRANT neon_superuser TO neondb_owner,neon_service WITH ADMIN FALSE, INHERIT TRUE, SET TRUE;
CREATE DATABASE neondb OWNER neondb_owner;`,'postgres');
  sql(`SET ROLE neondb_owner;
GRANT CONNECT,CREATE,TEMPORARY ON DATABASE neondb TO neon_superuser;
RESET ROLE;
ALTER DEFAULT PRIVILEGES FOR ROLE cloud_admin IN SCHEMA public GRANT SELECT,UPDATE,USAGE ON SEQUENCES TO neon_superuser WITH GRANT OPTION;
ALTER DEFAULT PRIVILEGES FOR ROLE cloud_admin IN SCHEMA public GRANT SELECT,INSERT,UPDATE,DELETE,TRUNCATE,MAINTAIN ON TABLES TO neon_superuser WITH GRANT OPTION;`);
  const {Client}=require('pg');c=new Client({host:sock,port:5432,database:'neondb',user:'neondb_owner',ssl:false,connectionTimeoutMillis:5000});c.on('error',()=>{});await c.connect();
  await c.query('BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY');const source=R.catalog((await c.query(R.catalogSQL)).rows);R.validate(source);const snap=(await c.query('SELECT pg_export_snapshot() AS snap')).rows[0].snap;a.match(snap,/^[0-9A-Fa-f-]+$/);
  dump=run('pg_dump',['-w','--format=custom','--schema=public','--snapshot='+snap],env('neondb_owner'));await c.query('ROLLBACK');await c.end();c=null;
  a.throws(()=>R.validate({...source,roles:[...source.roles,{name:'unexpected'}]}));a.throws(()=>R.validate({...source,relations:[{name:'unexpected'}]}));a.throws(()=>R.validate({...source,default_acl:[]}));
  const archive=path.join(arc,'fixture.tracker'),key=path.join(keys,'fixture.key');B.writeNew(key,crypto.randomBytes(32));B.seal(archive,key,dump,Buffer.from(JSON.stringify({format:'fixture',catalog:source,catalog_fingerprint:R.fingerprint(source)})));
  dump.fill(0);dump=null;const tamper=path.join(arc,'tampered.tracker'),bytes=fs.readFileSync(archive);bytes[bytes.length-1]^=1;B.writeNew(tamper,bytes);a.throws(()=>B.open(tamper,key));bytes.fill(0);
  await R.restore(dest,archive,key,source);a.equal(fs.existsSync(path.join(dest,'data','postmaster.pid')),false);console.log('V074_LIVE_BASELINE_FICTIONAL_PG18_LOCAL_RESTORE_PASS');
 }finally{
  if(c)await c.end().catch(()=>{});if(dump)dump.fill(0);if(fs.existsSync(path.join(data,'postmaster.pid')))run('pg_ctl',['-D',data,'-m','fast','-w','stop']);for(const p of [src,dest,arc,keys]){a.equal(fs.existsSync(path.join(p,'data','postmaster.pid')),false);fs.rmSync(p,{recursive:true,force:true})}
 }
}
main().catch(e=>{console.error(e?.stack||'fixture failed');process.exitCode=1});
