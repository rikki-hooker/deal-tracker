'use strict';
// Phase 1 only. No LOGIN enablement, passwords retained, activation, or application DML.
const a=require('node:assert/strict'),crypto=require('node:crypto'),C=require('./live-schema-core.cjs'),base=require('./mac-live-baseline.cjs'),{hash,review}=require('./live-schema-plan.cjs');
const roles=Object.freeze([
 {name:'review074_gate_login',limit:6,parents:[]},
 {name:'review074_auth_login',limit:10,parents:['tracker_auth','review074_auth']},
 {name:'review074_runtime_login',limit:6,parents:['tracker_runtime','review074_runtime']}
]);
const names=roles.map(r=>r.name),scope='v074-live-runtime-disabled-roles-only',schemaCommit='b2e4876fa3e53ce1525e476392a1e8475f94ea5e';
const spec={scope,target:review.target,schemaCommit,roles,gateGrant:'SELECT public.tracker_release_gate',passwordMode:'ephemeral-discarded-provider-reset-required',login:false};
const specHash=hash(JSON.stringify(spec)),attemptId=hash(JSON.stringify([scope,review.target,schemaCommit,specHash]));
const one=async(c,q,args)=>(await c.query(q,args)).rows[0];
const appMember=m=>names.includes(m.role)||names.includes(m.member);
const appNs="n.nspname IN ('public','review074')";
const privilegeSQL=`SELECT 'relation' AS kind,n.nspname AS schema,c.relname AS object,'' AS sub,p AS privilege,has_table_privilege($1::name,c.oid,p) AS allowed FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace CROSS JOIN unnest(ARRAY['SELECT','INSERT','UPDATE','DELETE','TRUNCATE','REFERENCES','TRIGGER','MAINTAIN']) p WHERE ${appNs} AND c.relkind IN ('r','v','m','p','f')
UNION ALL SELECT 'column',n.nspname,c.relname,a.attname,p,has_column_privilege($1::name,c.oid,a.attnum,p) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace JOIN pg_attribute a ON a.attrelid=c.oid CROSS JOIN unnest(ARRAY['SELECT','INSERT','UPDATE','REFERENCES']) p WHERE ${appNs} AND c.relkind IN ('r','v','m','p','f') AND a.attnum>0 AND NOT a.attisdropped
UNION ALL SELECT 'sequence',n.nspname,c.relname,'',p,has_sequence_privilege($1::name,c.oid,p) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace CROSS JOIN unnest(ARRAY['SELECT','UPDATE','USAGE']) p WHERE ${appNs} AND c.relkind='S'
UNION ALL SELECT 'function',n.nspname,p.proname,pg_get_function_identity_arguments(p.oid),'EXECUTE',has_function_privilege($1::name,p.oid,'EXECUTE') FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE ${appNs}
ORDER BY kind,schema,object,sub,privilege`;
async function privileges(c,name){return (await c.query(privilegeSQL,[name])).rows}
const keyOf=r=>JSON.stringify([r.kind,r.schema,r.object,r.sub,r.privilege]);
async function readSchema(c,baseline,p){
 const captured=await C.captureExpanded(c,baseline,p),catalog=await C.readCatalog(c),grants={};
 for(const n of [...new Set(roles.flatMap(r=>r.parents)),'public']) {
  if(n==='public')continue;
  grants[n]=await privileges(c,n);
 }
 return {...captured,catalog,grants};
}
async function stageCapture(c,source,p){
 await c.query(p.post);
 const after=await C.readCatalog(c);const normalized=structuredClone(after);
 const found=after.roles.filter(r=>names.includes(r.name));a.equal(found.length,3);
 for(const d of roles){const r=found.find(r=>r.name===d.name);a.deepEqual(r,{name:d.name,login:false,super:false,inherit:true,create_db:false,bypass_rls:false,create_role:false,replication:false,connection_limit:d.limit})}
 const memberships=after.memberships.filter(appMember),expected=[];
 for(const d of roles){
  // PostgreSQL grants the non-superuser creator admin-only membership. Its
  // grantor can be the cluster's bootstrap superuser; the source catalog pins it.
  const creator=source.catalog.memberships.find(m=>m.role==='tracker_auth'&&m.member==='neondb_owner');a.ok(creator);
  expected.push({...creator,role:d.name});
  for(const r of d.parents)expected.push({role:r,member:d.name,grantor:'neondb_owner',admin:false,inherit:true,set:false});
 }
 const sort=m=>m.slice().sort((x,y)=>JSON.stringify([x.role,x.member,x.grantor]).localeCompare(JSON.stringify([y.role,y.member,y.grantor])));
 C.same(sort(memberships),sort(expected));
 normalized.roles=normalized.roles.filter(r=>!names.includes(r.name));normalized.memberships=normalized.memberships.filter(m=>!appMember(m));
 const gateRelation=normalized.relations.find(r=>r.schema==='public'&&r.name==='tracker_release_gate'&&r.kind==='r');
 const original=source.catalog.relations.find(r=>r.schema==='public'&&r.name==='tracker_release_gate'&&r.kind==='r');
 a.ok(gateRelation&&original&&typeof gateRelation.acl==='string'&&typeof original.acl==='string');
 const acl=gateRelation.acl.slice(1,-1).split(','),added='review074_gate_login=r/neondb_owner';
 a.equal(acl.filter(x=>x===added).length,1);gateRelation.acl='{'+acl.filter(x=>x!==added).join(',')+'}';
 C.same(normalized,source.catalog);
 const detail=await C.captureDetails(c);C.same(detail,source.application.detail);
 const gate=(await c.query('SELECT id,enabled,draining,generation::text AS generation FROM public.tracker_release_gate')).rows;C.same(gate,source.application.gate);
 const matrix={};
 for(const d of roles){
  const actual=await privileges(c,d.name),parentKeys=new Set(d.parents.flatMap(n=>source.grants[n].filter(x=>x.allowed).map(keyOf)));
  for(const r of actual){
   const direct=d.name==='review074_gate_login'&&r.schema==='public'&&r.object==='tracker_release_gate'&&['relation','column'].includes(r.kind)&&r.privilege==='SELECT';
   a.equal(r.allowed,parentKeys.has(keyOf(r))||direct);
   if(r.schema==='review074'&&r.kind!=='function')a.equal(r.allowed,false);
   if(r.schema==='public'&&r.object.startsWith('transaction_')&&r.privilege!=='SELECT')a.equal(r.allowed,false);
  }
  const flags=await one(c,`SELECT has_database_privilege($1::name,current_database(),'CONNECT') AS connect,has_database_privilege($1::name,current_database(),'CREATE') AS db_create,has_database_privilege($1::name,current_database(),'TEMP') AS temp,has_schema_privilege($1::name,'public','CREATE') AS public_create,has_schema_privilege($1::name,'review074','CREATE') AS review_create,has_schema_privilege($1::name,'public','USAGE') AS public_usage,has_schema_privilege($1::name,'review074','USAGE') AS review_usage`,[d.name]);
  a.deepEqual(flags,{connect:true,db_create:false,temp:false,public_create:false,review_create:false,public_usage:true,review_usage:d.parents.length>0});
  const membershipsEffective=(await c.query("SELECT rolname AS name,pg_has_role($1::name,oid,'MEMBER') AS member,pg_has_role($1::name,oid,'USAGE') AS usage,pg_has_role($1::name,oid,'SET') AS can_set FROM pg_roles WHERE rolname<>$1::name ORDER BY rolname",[d.name])).rows;
  for(const m of membershipsEffective){a.equal(m.member,d.parents.includes(m.name));a.equal(m.usage,d.parents.includes(m.name));a.equal(m.can_set,false)}
  matrix[d.name]={flags,privileges:actual.filter(x=>x.allowed),memberships:membershipsEffective.filter(x=>x.member)};
 }
 const app={schema:source.application_fingerprint,roles:found,memberships:sort(memberships),gate_acl:after.relations.find(r=>r.schema==='public'&&r.name==='tracker_release_gate').acl,matrix};
 // Raw gate ACL is string normalized separately for stable ordering.
 app.gate_acl=app.gate_acl.slice(1,-1).split(',').sort().join(',');
 return {application:app,application_fingerprint:base.fingerprint(app),full_catalog_fingerprint:base.fingerprint({after,detail,gate,matrix})};
}
async function createDisabled(c){
 for(const d of roles){
  // PostgreSQL/Neon CREATE ROLE password grammar does not accept a bind
  // parameter. The generated password is disposable and never exported.
  const disposable=crypto.randomBytes(32).toString('hex');
  await c.query(`CREATE ROLE ${d.name} NOLOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT ${d.limit} PASSWORD '${disposable}'`);
  for(const group of d.parents)await c.query(`GRANT ${group} TO ${d.name} WITH ADMIN FALSE, INHERIT TRUE, SET FALSE`);
 }
 await c.query('GRANT SELECT ON TABLE public.tracker_release_gate TO review074_gate_login');
}
async function apply(c,baseline,p,{source,live=false,expectedFingerprint,onBeforeWrite,onBeforeCommit}={}){
 const status={write_attempted:false,commit_attempted:false,commit_acknowledged:false,rollback_acknowledged:false,commit_outcome_unknown:false};
 try{
  await C.begin(c,false);a.equal((await one(c,'SELECT pg_try_advisory_xact_lock(490049) AS locked')).locked,true);if(live)await C.checkAlone(c);
  const observed=await readSchema(c,baseline,p);if(source)C.same(observed,source);
  if(onBeforeWrite)await onBeforeWrite();status.write_attempted=true;await createDisabled(c);
  const initial=await stageCapture(c,observed,p);if(expectedFingerprint)a.equal(initial.application_fingerprint,expectedFingerprint);
  if(live)await C.checkAlone(c);if(onBeforeCommit)await onBeforeCommit(initial);
  status.commit_attempted=true;a.equal((await c.query('COMMIT')).command,'COMMIT');status.commit_acknowledged=true;return {status,initial};
 }catch(e){if(!status.commit_attempted){try{a.equal((await c.query('ROLLBACK')).command,'ROLLBACK');status.rollback_acknowledged=true}catch{}}else if(!status.commit_acknowledged)status.commit_outcome_unknown=true;e.safe_status=status;throw e}
}
async function rehearse(archive,key,p,{forceRollback=false}={}){
 const B=require('../v063/backup'),opened=B.open(archive,key);let lab,client;
 try{
  const meta=JSON.parse(opened.roles.toString('utf8'));a.equal(meta.format,'tracker-v074-live-runtime-reconstruction-1');C.same(meta.runtime_spec,spec);a.equal(meta.runtime_spec_hash,specHash);a.equal(meta.schema.body_sha,p.body_sha);a.equal(meta.schema.reviewed_ddl,p.ddl);a.equal(meta.schema.post_sha,p.post_sha);base.validate(meta.schema.baseline);
  lab=C.labDir();const sock=C.createLocal(lab);C.restoreDump(lab,sock,opened.dump);opened.dump.fill(0);opened.roles.fill(0);
  client=await C.localClient(sock);await C.begin(client.c,true);const baseline=await C.readCatalog(client.c);base.validate(baseline);C.same(base.localPart(baseline),base.localPart(meta.schema.baseline));await client.c.query('ROLLBACK');
  const schema=await C.apply(client.c,p,baseline);a.equal(schema.status.commit_acknowledged,true);a.equal(schema.initial.application_fingerprint,meta.schema_application_fingerprint);
  await C.begin(client.c,true);const source=await readSchema(client.c,baseline,p);await client.c.query('ROLLBACK');
  if(forceRollback){let status;try{await apply(client.c,baseline,p,{source,expectedFingerprint:'0'.repeat(64)})}catch(e){status=e.safe_status}a.equal(status?.write_attempted,true);a.equal(status?.commit_attempted,false);a.equal(status?.rollback_acknowledged,true);await client.c.end();client=await C.localClient(sock);await C.begin(client.c,true);C.same(await readSchema(client.c,baseline,p),source);await client.c.query('ROLLBACK');return {rollback_verified:true}}
  const done=await apply(client.c,baseline,p,{source});a.equal(done.status.commit_acknowledged,true);const pid=client.pid;await client.c.end();client=await C.localClient(sock);a.notEqual(client.pid,pid);await C.begin(client.c,true);const result=await stageCapture(client.c,source,p);C.same(result,done.initial);await client.c.query('ROLLBACK');
  // All three staged roles must actually be rejected, even in the trust-only
  // local socket lab. Permanent provider resets are a separate future phase.
  for(const d of roles){const {Client}=require('pg');const restricted=new Client({host:sock,port:5432,user:d.name,database:'neondb',ssl:false,connectionTimeoutMillis:5000});restricted.on('error',()=>{});try{await a.rejects(()=>restricted.connect(),e=>e.code==='28000')}finally{await restricted.end().catch(()=>{})}}
  return result;
 }finally{opened.dump.fill(0);opened.roles.fill(0);if(client)await client.c.end().catch(()=>{});if(lab)C.stopLocal(lab)}
}
module.exports={roles,names,spec,specHash,attemptId,schemaCommit,scope,readSchema,stageCapture,apply,rehearse};
