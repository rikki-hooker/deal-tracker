'use strict';
const crypto=require('node:crypto');
const OWNER='tracker_passkey_owner',SCHEMA='tracker_passkey';
const tables=['challenge','credential','enrollment','event','proof','scope','session_binding'];
const allowed={
 auth:['begin_assertion','begin_registration','confirm_possession','consume_assertion','get_assertion','get_enrollment','issue','lookup','revoke_session','stage_registration','sweep'],
 gate:[],runtime:[]
};
const fnames=[...allowed.auth,'activate','approve','begin_enrollment','lock_scope','revoke_scope','scope_claims','scope_key'].sort();
const eq=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
async function probeRole(pool,role,expectedFingerprint,onHold){
 let c,stage='CONNECT';const fail=()=>{try{onHold?.(role,stage)}catch{}return false};try{
  c=await pool.connect();
  stage='OWNER';const owner=(await c.query("SELECT rolcanlogin,rolsuper,rolbypassrls,rolcreaterole,rolcreatedb,rolreplication,rolinherit FROM pg_roles WHERE rolname=$1",[OWNER])).rows[0];
  if(!owner||Object.values(owner).some(v=>v!==false))return fail();
  stage='SCHEMA';const ns=(await c.query("SELECT pg_get_userbyid(nspowner) AS owner,has_schema_privilege(current_user,oid,'USAGE') AS usage,has_schema_privilege(current_user,oid,'CREATE') AS create,pg_has_role(current_user,nspowner,'MEMBER') AS owns FROM pg_namespace WHERE nspname=$1",[SCHEMA])).rows[0];
  if(!ns||ns.owner!==OWNER||ns.usage!==(role==='auth')||ns.create!==false||ns.owns!==false)return fail();
  stage='TABLES';const t=(await c.query("SELECT c.relname AS name,c.relkind AS kind,pg_get_userbyid(c.relowner) AS owner,has_table_privilege(current_user,c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN') AS access FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=$1 AND c.relkind='r' ORDER BY c.relname",[SCHEMA])).rows;
  if(!eq(t.map(x=>x.name),tables)||t.some(x=>x.kind!=='r'||x.owner!==OWNER||x.access!==false))return fail();
  stage='FUNCTIONS';const f=(await c.query("SELECT p.proname AS name,pg_get_userbyid(p.proowner) AS owner,p.prosecdef AS definer,p.proconfig AS settings,has_function_privilege(current_user,p.oid,'EXECUTE') AS access,pg_get_functiondef(p.oid) AS definition FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname=$1 ORDER BY p.proname",[SCHEMA])).rows;
  if(!eq(f.map(x=>x.name),fnames)||f.some(x=>x.owner!==OWNER||x.definer!==!['scope_claims','scope_key'].includes(x.name)||!x.settings?.some(v=>v.replace(/\s/g,'')==='search_path=pg_catalog,pg_temp')||x.access!==allowed[role].includes(x.name)))return fail();
  // Exact reviewed function definitions; the migration/role audit separately pins constraints,
  // owner public grants, column ACLs, operator memberships and catalog fingerprints.
  stage='FINGERPRINT';const digest=crypto.createHash('sha256').update(JSON.stringify(f.map(x=>[x.name,x.definition]))).digest('hex');
  return (/^[a-f0-9]{64}$/.test(expectedFingerprint)&&digest===expectedFingerprint)||fail();
 }catch{return fail()}finally{if(c)c.release()}
}
async function probePasskey(pools,fingerprint,onHold){return (await Promise.all(Object.keys(allowed).map(r=>probeRole(pools[r],r,fingerprint,onHold)))).every(Boolean)}
module.exports={probePasskey,probeRole,fnames,tables};
