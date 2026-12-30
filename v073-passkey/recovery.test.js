'use strict';
const test=require('node:test'),a=require('node:assert/strict');
const {localRoleSQL,recoveryDbACL,aclDifference,dbAclRepairSQL}=require('./recovery-plan');
function fixtures(){const roles=['neondb_owner','tracker_auth','tracker_auditor','tracker_release_operator','tracker_release_approver','tracker_runtime','tracker_staging_gate','tracker_staging_auth','tracker_staging_runtime'].map(name=>({name,rolconfig:null,rolvaliduntil:null,rolsuper:false,rolreplication:false,rolcanlogin:name==='neondb_owner'||name.startsWith('tracker_staging_'),rolcreaterole:name==='neondb_owner',rolcreatedb:false,rolbypassrls:name==='neondb_owner',rolinherit:true,rolconnlimit:name==='tracker_staging_auth'?10:name.startsWith('tracker_staging_')?6:-1}));
const members=[{role:'tracker_auth',member:'neondb_owner',grantor:'cloud_admin',admin:true,inh:false,can_set:true},{role:'tracker_auth',member:'tracker_staging_auth',grantor:'neondb_owner',admin:false,inh:true,can_set:false}];
const acl=[{kind:'database',obj:'neondb',sub:'',grantor:'neondb_owner',grantee:'PUBLIC',privilege:'CONNECT',grantable:false}];return {roles,members,acl}}
test('local role reconstruction exact named roles with no passwords and preserved grantor semantics',()=>{const s=localRoleSQL(fixtures());a.match(s,/CREATE DATABASE neondb OWNER neondb_owner TEMPLATE template0;/);a.match(s,/SET SESSION AUTHORIZATION "neondb_owner";\nGRANT "tracker_auth" TO "tracker_staging_auth" WITH ADMIN FALSE, INHERIT TRUE, SET FALSE;\nRESET SESSION AUTHORIZATION;/);a.ok(!/PASSWORD|CREATE ROLE "cloud_admin"/i.test(s));a.match(s,/CREATE ROLE "tracker_staging_auth" LOGIN[^\n]*CONNECTION LIMIT 10/)});
test('unexpected role, grantor, superuser or configuration fails closed',()=>{for(const change of [x=>x.roles[0].name='unapproved',x=>x.members[0].grantor='unapproved',x=>x.roles[1].rolsuper=true,x=>x.roles[1].rolconfig=['x=y']]){const x=fixtures();change(x);a.throws(()=>localRoleSQL(x))}});
test('database ACL evidence limited to exact database and known principals',()=>{const x=fixtures();a.deepEqual(recoveryDbACL(x),x.acl);x.acl[0].obj='production';a.throws(()=>recoveryDbACL(x))});

test('managed owner replication and connection limit are reproduced only in local restoration plan',()=>{const x=fixtures(),owner=x.roles.find(r=>r.name==='neondb_owner');owner.rolreplication=true;owner.rolconnlimit=100;a.match(localRoleSQL(x),/CREATE ROLE "neondb_owner" LOGIN[^\n]*\bREPLICATION NOSUPERUSER CONNECTION LIMIT 100/);x.roles.find(r=>r.name==='tracker_staging_auth').rolreplication=true;a.throws(()=>localRoleSQL(x))});

test('database ACL repair preserves exact grantor and privilege and rejects unknown identities',()=>{
 const base=fixtures().acl[0], expected=[base,{...base,grantee:'tracker_staging_auth',grantable:true}],actual=[{...base,privilege:'TEMPORARY'},{...base,grantee:'tracker_staging_auth'}];
 const d=aclDifference(expected,actual);a.equal(d.missing.length,2);a.equal(d.unexpected.length,2);
 const sql=dbAclRepairSQL(expected,actual);
 a.match(sql,/REVOKE TEMPORARY ON DATABASE neondb FROM PUBLIC RESTRICT;/);
 a.match(sql,/GRANT CONNECT ON DATABASE neondb TO PUBLIC;/);
 a.match(sql,/GRANT CONNECT ON DATABASE neondb TO "tracker_staging_auth" WITH GRANT OPTION;/);
 a.match(sql,/SET SESSION AUTHORIZATION "neondb_owner";/);
 a.throws(()=>dbAclRepairSQL([{...base,grantee:'unapproved'}],actual));
});
test('grant option downgrade is restricted and non-database ACL mismatches remain detectable',()=>{
 const base=fixtures().acl[0],expected=[{...base,grantee:'tracker_staging_auth'}],actual=[{...expected[0],grantable:true}];
 a.match(dbAclRepairSQL(expected,actual),/REVOKE GRANT OPTION FOR CONNECT ON DATABASE neondb FROM "tracker_staging_auth" RESTRICT;/);
 const other={...base,kind:'table',obj:'transaction_records',privilege:'SELECT'};
 a.deepEqual(aclDifference([...expected,other],expected).missing,[other]);
 a.throws(()=>dbAclRepairSQL([other],actual));
});
