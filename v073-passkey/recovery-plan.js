'use strict';
// Pure catalog-to-local-role rehearsal plan. No connections or credentials.
const a=require('node:assert/strict');
const GROUPS=['tracker_auditor','tracker_auth','tracker_release_approver','tracker_release_operator','tracker_runtime'];
const LOGINS=['tracker_staging_gate','tracker_staging_auth','tracker_staging_runtime'];
const OWNER='neondb_owner',ADMIN='cloud_admin';
const EXPECTED=[...GROUPS,...LOGINS,OWNER].sort();
const NAMES=new Set([...EXPECTED,ADMIN,'neon_superuser','pg_database_owner']);
const quote=n=>{a.ok(NAMES.has(n));return '"'+n+'"'};
const b=(x,on,off)=>{a.equal(typeof x,'boolean');return x?on:off};
const flag=(x,k)=>{a.equal(typeof x[k],'boolean');return String(x[k]).toUpperCase()};
function localRoleSQL(source){
 a.deepEqual(source.roles.map(r=>r.name).sort(),EXPECTED);
 const lines=['CREATE ROLE neon_superuser NOLOGIN NOSUPERUSER NOBYPASSRLS;'];
 for(const r of source.roles){
  a.equal(r.rolconfig,null);a.equal(r.rolvaliduntil,null);
  a.equal(r.rolsuper,false);a.equal(typeof r.rolreplication,'boolean');
  a.equal(r.rolcanlogin,GROUPS.includes(r.name)?false:true);
  if(r.name!==OWNER){a.equal(r.rolreplication,false);a.equal(r.rolcreaterole,false);a.equal(r.rolcreatedb,false);a.equal(r.rolbypassrls,false)}
  a.ok(Number.isSafeInteger(r.rolconnlimit)&&r.rolconnlimit>=-1&&r.rolconnlimit<=2147483647);
  if(r.name!==OWNER)a.equal(r.rolconnlimit,GROUPS.includes(r.name)?-1:r.name==='tracker_staging_auth'?10:6);
  lines.push('CREATE ROLE '+quote(r.name)+' '+[
    b(r.rolcanlogin,'LOGIN','NOLOGIN'),b(r.rolinherit,'INHERIT','NOINHERIT'),
    b(r.rolcreaterole,'CREATEROLE','NOCREATEROLE'),b(r.rolcreatedb,'CREATEDB','NOCREATEDB'),
    b(r.rolbypassrls,'BYPASSRLS','NOBYPASSRLS'),b(r.rolreplication,'REPLICATION','NOREPLICATION'),'NOSUPERUSER CONNECTION LIMIT '+r.rolconnlimit].join(' ')+';');
 }
 a.ok(Array.isArray(source.members)&&source.members.length<=32);
 for(const m of source.members)a.ok([ADMIN,OWNER].includes(m.grantor)&&NAMES.has(m.role)&&NAMES.has(m.member)&&m.role!==m.member);
 for(const m of source.members.slice().sort((x,y)=>Number(x.grantor!==ADMIN)-Number(y.grantor!==ADMIN))){
  // Actual recorded grantor is reproduced in the socket-only cluster.
  if(m.grantor===OWNER)lines.push('SET SESSION AUTHORIZATION '+quote(OWNER)+';');
  lines.push('GRANT '+quote(m.role)+' TO '+quote(m.member)+' WITH ADMIN '+flag(m,'admin')+', INHERIT '+flag(m,'inh')+', SET '+flag(m,'can_set')+';');
  if(m.grantor===OWNER)lines.push('RESET SESSION AUTHORIZATION;');
 }
 lines.push('CREATE DATABASE neondb OWNER neondb_owner TEMPLATE template0;');
 return lines.join('\n')+'\n';
}
function recoveryDbACL(source){
 const expected=source.acl.filter(x=>x.kind==='database');
 a.ok(expected.length>0&&expected.length<=64);
 // Use only approved database, known identities and the finite DB privileges.
 for(const x of expected){a.equal(x.obj,'neondb');a.equal(x.sub,'');a.ok([OWNER,ADMIN].includes(x.grantor));a.ok(x.grantee==='PUBLIC'||NAMES.has(x.grantee));a.ok(['CONNECT','CREATE','TEMPORARY'].includes(x.privilege));a.equal(typeof x.grantable,'boolean')}
 return expected;
}

// Only apply a finite delta on the disposable local database. Never normalize
// away a grantor, grant option or privilege difference.
const aclKey=x=>JSON.stringify([x.kind,x.obj,x.sub,x.grantor,x.grantee,x.privilege,x.grantable]);
function aclDifference(expected,actual){
 const e=new Set(expected.map(aclKey)),v=new Set(actual.map(aclKey));
 a.equal(e.size,expected.length);a.equal(v.size,actual.length);
 return {missing:expected.filter(x=>!v.has(aclKey(x))),unexpected:actual.filter(x=>!e.has(aclKey(x)))};
}
function dbAclRepairSQL(expected,actual){
 const e=recoveryDbACL({acl:expected}),v=recoveryDbACL({acl:actual});
 const key=x=>JSON.stringify([x.grantor,x.grantee,x.privilege]);
 const em=new Map(e.map(x=>[key(x),x])),vm=new Map(v.map(x=>[key(x),x]));
 a.equal(em.size,e.length);a.equal(vm.size,v.length);
 const principal=x=>x==='PUBLIC'?'PUBLIC':quote(x);
 const lines=['BEGIN;'];
 const as=(row,sql)=>{lines.push('SET SESSION AUTHORIZATION '+quote(row.grantor)+';',sql,'RESET SESSION AUTHORIZATION;')};
 for(const row of v){
  const desired=em.get(key(row));
  if(!desired)as(row,'REVOKE '+row.privilege+' ON DATABASE neondb FROM '+principal(row.grantee)+' RESTRICT;');
  else if(row.grantable&&!desired.grantable)as(row,'REVOKE GRANT OPTION FOR '+row.privilege+' ON DATABASE neondb FROM '+principal(row.grantee)+' RESTRICT;');
 }
 for(const row of e){
  const existing=vm.get(key(row));
  if(!existing||row.grantable&&!existing.grantable){
   a.ok(row.grantee!=='PUBLIC'||!row.grantable);
   as(row,'GRANT '+row.privilege+' ON DATABASE neondb TO '+principal(row.grantee)+(row.grantable?' WITH GRANT OPTION':'')+';');
  }
 }
 lines.push('COMMIT;');return lines.join('\n')+'\n';
}
module.exports={localRoleSQL,recoveryDbACL,aclDifference,dbAclRepairSQL};

