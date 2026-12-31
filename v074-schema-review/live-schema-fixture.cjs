'use strict';
const a=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto');
const C=require('./live-schema-core.cjs'),base=require('./mac-live-baseline.cjs'),{plan}=require('./live-schema-plan.cjs'),B=require('../v063/backup');
a.equal(process.platform,'linux');a.equal(process.env.GITHUB_ACTIONS,'true');a.equal(process.env.V074_SCHEMA_FIXTURE,'socket-only');a.notEqual(process.getuid(),0);
async function main(){const p=plan(),source=C.labDir(),archives=C.labDir(),keys=C.labDir();let client,dump;try{
 const s=C.createLocal(source);C.sql(s,`ALTER DEFAULT PRIVILEGES FOR ROLE cloud_admin IN SCHEMA public GRANT SELECT,UPDATE,USAGE ON SEQUENCES TO neon_superuser WITH GRANT OPTION;
ALTER DEFAULT PRIVILEGES FOR ROLE cloud_admin IN SCHEMA public GRANT SELECT,INSERT,UPDATE,DELETE,TRUNCATE,MAINTAIN ON TABLES TO neon_superuser WITH GRANT OPTION;`);
 client=await C.localClient(s);await C.begin(client.c,true);const baseline=await C.readCatalog(client.c);base.validate(baseline);const snap=(await client.c.query('SELECT pg_export_snapshot() AS snap')).rows[0].snap;a.match(snap,/^[0-9A-Fa-f-]+$/);
 dump=C.run('pg_dump',['-w','--format=custom','--schema=public','--snapshot='+snap],C.socketEnv(s,'neondb_owner'));await client.c.query('ROLLBACK');await client.c.end();client=null;
 const archive=path.join(archives,'fixture.tracker'),key=path.join(keys,'fixture.key');B.writeNew(key,crypto.randomBytes(32));B.seal(archive,key,dump,Buffer.from(JSON.stringify({format:'tracker-v074-live-empty-schema-reconstruction-1',baseline,baseline_fingerprint:base.fingerprint(baseline),body_sha:p.body_sha,post_sha:p.post_sha,reviewed_ddl:p.ddl})));dump.fill(0);dump=null;
 const tamper=path.join(archives,'tamper.tracker'),bytes=fs.readFileSync(archive);bytes[bytes.length-1]^=1;B.writeNew(tamper,bytes);a.throws(()=>B.open(tamper,key));bytes.fill(0);
 const rolled=await C.rehearseArchive(archive,key,p,{forceRollback:true});a.deepEqual(rolled,{rollback_verified:true});console.log('V074_LIVE_SCHEMA_FICTIONAL_ROLLBACK_INDEPENDENT_PASS');
 const exact=await C.rehearseArchive(archive,key,p);a.match(exact.application_fingerprint,/^[a-f0-9]{64}$/);a.match(exact.full_catalog_fingerprint,/^[a-f0-9]{64}$/);a.equal(exact.application.roles.length,11);a.deepEqual(exact.application.gate,[{id:1,enabled:false,draining:true,generation:'1'}]);console.log('V074_LIVE_SCHEMA_FICTIONAL_COMMIT_RECOVERY_INDEPENDENT_PASS');console.log('Fictional app catalog fingerprint: '+exact.application_fingerprint);
 }finally{if(dump)dump.fill(0);if(client)await client.c.end().catch(()=>{});C.stopLocal(source);C.stopLocal(archives);C.stopLocal(keys)}}
main().catch(e=>{console.error(e?.stack||'fixture failed');process.exitCode=1});
