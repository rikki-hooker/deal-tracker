'use strict';
const a=require('node:assert/strict'),crypto=require('node:crypto'),{fingerprint}=require('../v071/schema-recovery');
const OWNER='tracker_passkey_owner',SCHEMA='tracker_passkey';
const FP='1df992acd1a4b9cf8cba54eeb49ef0fddbbc4f6e1554ad6b590b3481bf879639';
const SQL_SHA='c5597118c77bbbaf8615f4a6987b160fc3ba3a0016f612e6f825e540ba939ef2';
const FUNC_SHA='1f40b00e1e239c374ef66a6179e3f9f8e429a2770d3c7db9c82ce0fe925a3f0d';
const TABLES=['challenge','credential','enrollment','event','proof','scope','session_binding'];
const sha=x=>crypto.createHash('sha256').update(x).digest('hex');
const same=(a1,b)=>a.equal(fingerprint(a1),fingerprint(b));
function body(sql){
 a.equal(sha(sql),SQL_SHA);
 a.ok(sql.includes('\\set ON_ERROR_STOP on\nBEGIN;\n'));a.ok(/ROLLBACK;\s*$/.test(sql));
 const check="DO $$ BEGIN IF EXISTS(SELECT 1 FROM tracker_passkey.scope) OR EXISTS(SELECT 1 FROM tracker_passkey.enrollment) OR EXISTS(SELECT 1 FROM tracker_passkey.credential) OR EXISTS(SELECT 1 FROM tracker_passkey.challenge) OR EXISTS(SELECT 1 FROM tracker_passkey.proof) OR EXISTS(SELECT 1 FROM tracker_passkey.session_binding) OR EXISTS(SELECT 1 FROM tracker_passkey.event) THEN RAISE EXCEPTION 'Nonempty passkey schema'; END IF; END $$;";
 a.equal(sql.split('\nRESET ROLE;\n').length,2);
 return sql.slice(sql.indexOf('\nBEGIN;\n')+8).replace(/\nROLLBACK;\s*$/,'').replace('\nRESET ROLE;\n',()=> '\n'+check+'\nRESET ROLE;\n');
}
function baseline(s){
 a.equal(fingerprint(s),FP);
 for(const [k,n] of Object.entries(s.counts))a.equal(n,['transaction_records','transaction_access','tracker_release_gate'].includes(k)?1:0);
 a.equal(s.gate.length,1);a.equal(s.gate[0].enabled,false);a.equal(s.gate[0].draining,true);
}
function delta(before,after){
 baseline(before);
 const modified={...after,structure:{...after.structure,schemas:after.structure.schemas.filter(x=>x.nspname!==SCHEMA)},roles:after.roles.filter(x=>x.name!==OWNER),members:after.members.filter(x=>x.role!==OWNER&&x.member!==OWNER),acl:after.acl.filter(x=>x.grantee!==OWNER&&x.grantor!==OWNER)};
 same(modified,before);
 same(after.structure.schemas.filter(x=>x.nspname===SCHEMA),[{nspname:SCHEMA,owner:OWNER}]);
 const role=after.roles.filter(x=>x.name===OWNER);a.equal(role.length,1);
 const r=role[0];for(const k of ['rolsuper','rolinherit','rolcreaterole','rolcreatedb','rolcanlogin','rolreplication','rolbypassrls'])a.equal(r[k],false);
 a.equal(r.rolconnlimit,-1);a.equal(r.rolconfig,null);a.equal(r.rolvaliduntil,null);
 same(after.members.filter(x=>x.role===OWNER||x.member===OWNER),[{role:OWNER,member:'neondb_owner',grantor:'cloud_admin',admin:true,inh:false,can_set:false}]);
 const expected=['schema:public:USAGE','table:tracker_sessions:SELECT','table:tracker_sessions:INSERT','table:tracker_sessions:DELETE','table:tracker_replays:SELECT','table:tracker_replays:INSERT','table:tracker_disabled_grants:SELECT','table:tracker_disabled_grants:INSERT','table:tracker_bootstrap_proofs:INSERT'].sort();
 const acl=after.acl.filter(x=>x.grantee===OWNER||x.grantor===OWNER);
 for(const x of acl){a.equal(x.grantee,OWNER);a.equal(x.sub,'');a.equal(x.grantable,false);a.ok(['neondb_owner','pg_database_owner'].includes(x.grantor))}
 same(acl.map(x=>[x.kind,x.obj,x.privilege].join(':')).sort(),expected);
}

const CONTROL_ROLES=['neondb_owner','tracker_auth','tracker_runtime','tracker_auditor','tracker_release_operator','tracker_release_approver','tracker_staging_gate','tracker_staging_auth','tracker_staging_runtime'].sort();
const SCHEMA_USERS=['neondb_owner','tracker_auth','tracker_staging_auth','tracker_release_operator','tracker_release_approver'];
function checked(actual,expected,label,role){
 if(actual!==expected){const e=Error('effective privilege mismatch');e.code='ERR_ASSERTION';e.safe_check=label;e.safe_role=role;throw e}
}
function verifyProviderRows(rows){
 same(rows.map(r=>r.role).sort(),CONTROL_ROLES);
 for(const r of rows)for(const k of ['managed','read_all','write_all'])checked(r[k],r.role==='neondb_owner','provider_'+k,r.role);
 return rows;
}
async function provider(c){
 const rows=(await c.query("SELECT r.rolname::text AS role,pg_has_role(r.oid,'neon_superuser','USAGE') AS managed,pg_has_role(r.oid,'pg_read_all_data','USAGE') AS read_all,pg_has_role(r.oid,'pg_write_all_data','USAGE') AS write_all FROM pg_roles r WHERE r.rolname IN ('neondb_owner','tracker_auth','tracker_runtime','tracker_auditor','tracker_release_operator','tracker_release_approver','tracker_staging_gate','tracker_staging_auth','tracker_staging_runtime') ORDER BY role")).rows;
 return verifyProviderRows(rows);
}
function verifyEffectiveRows(rows){
 same(rows.map(r=>r.role).sort(),CONTROL_ROLES);
 for(const r of rows){for(const k of ['create','owner_usage','owner_set'])checked(r[k],false,k,r.role);checked(r.usage,SCHEMA_USERS.includes(r.role),'schema_usage',r.role)}
 return rows;
}
function verifyRawRows(rows){
 same(rows.map(r=>r.role).sort(),CONTROL_ROLES.filter(r=>r!=='neondb_owner'));
 for(const r of rows){checked(r.table_access,false,'raw_table_access',r.role);checked(r.sequence_access,false,'raw_sequence_access',r.role)}
 return rows;
}

const RAW_PRIVILEGE_SQL="SELECT r.rolname::text AS role,EXISTS(SELECT 1 FROM pg_class c WHERE c.relnamespace='tracker_passkey'::regnamespace AND CASE WHEN c.relkind='r' THEN has_table_privilege(r.oid,c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN') ELSE false END) AS table_access,EXISTS(SELECT 1 FROM pg_class c WHERE c.relnamespace='tracker_passkey'::regnamespace AND CASE WHEN c.relkind='S' THEN has_sequence_privilege(r.oid,c.oid,'USAGE,SELECT,UPDATE') ELSE false END) AS sequence_access FROM pg_roles r WHERE r.rolname IN ('tracker_auth','tracker_runtime','tracker_auditor','tracker_release_operator','tracker_release_approver','tracker_staging_gate','tracker_staging_auth','tracker_staging_runtime') ORDER BY role";
async function capture(c){
 const q=async (label,s)=>{try{return (await c.query(s)).rows}catch(e){e.safe_check=label;throw e}};
 const schema=await q('schema',"SELECT nspname::text AS name,pg_get_userbyid(nspowner)::text AS owner,nspacl::text AS acl FROM pg_namespace WHERE nspname='tracker_passkey'");
 const relations=await q('relations',"SELECT c.relname::text AS name,relkind,pg_get_userbyid(relowner)::text AS owner,relacl::text AS acl,relrowsecurity,relforcerowsecurity,relpersistence,reloptions,CASE WHEN relkind='i' THEN pg_get_indexdef(c.oid) END AS indexdef FROM pg_class c WHERE relnamespace='tracker_passkey'::regnamespace ORDER BY relname");
 const columns=await q('columns',"SELECT c.relname::text AS name,a.attname::text AS col,format_type(a.atttypid,a.atttypmod) AS type,a.attnotnull,a.attidentity,a.attgenerated,a.attacl::text AS acl,pg_get_expr(d.adbin,d.adrelid) AS default_expr FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid LEFT JOIN pg_attrdef d ON d.adrelid=a.attrelid AND d.adnum=a.attnum WHERE c.relnamespace='tracker_passkey'::regnamespace AND c.relkind='r' AND a.attnum>0 AND NOT a.attisdropped ORDER BY c.relname,a.attnum");
 const functions=await q('functions',"SELECT proname::text AS name,pg_get_function_identity_arguments(oid) AS args,pg_get_functiondef(oid) AS definition,pg_get_userbyid(proowner)::text AS owner,proacl::text AS acl,prosecdef,proconfig FROM pg_proc WHERE pronamespace='tracker_passkey'::regnamespace ORDER BY proname,args");
 const constraints=await q('constraints',"SELECT conrelid::regclass::text AS relation,conname::text,pg_get_constraintdef(oid) AS definition,convalidated FROM pg_constraint WHERE connamespace='tracker_passkey'::regnamespace ORDER BY relation,conname");
 const sequences=await q('sequences',"SELECT c.relname::text AS name,s.seqstart::text,s.seqincrement::text,s.seqmax::text,s.seqmin::text,s.seqcache::text,s.seqcycle FROM pg_sequence s JOIN pg_class c ON c.oid=s.seqrelid WHERE c.relnamespace='tracker_passkey'::regnamespace ORDER BY c.relname");
 const policies=await q('policies',"SELECT * FROM pg_policies WHERE schemaname='tracker_passkey' ORDER BY tablename,policyname");
 const triggers=await q('triggers',"SELECT c.relname::text AS relation,tgname::text,tgenabled,pg_get_triggerdef(t.oid) AS definition FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid WHERE c.relnamespace='tracker_passkey'::regnamespace AND NOT tgisinternal ORDER BY relation,tgname");
 const acl=await q('acl',"SELECT kind,obj,sub,grantor,grantee,privilege,grantable FROM (SELECT 'schema' AS kind,nspname::text AS obj,'' AS sub,pg_get_userbyid(x.grantor)::text AS grantor,CASE WHEN x.grantee=0 THEN 'PUBLIC' ELSE pg_get_userbyid(x.grantee)::text END AS grantee,x.privilege_type AS privilege,x.is_grantable AS grantable FROM pg_namespace n CROSS JOIN LATERAL aclexplode(coalesce(nspacl,acldefault('n',nspowner))) x WHERE nspname='tracker_passkey' UNION ALL SELECT 'relation',c.relname::text,'',pg_get_userbyid(x.grantor)::text,CASE WHEN x.grantee=0 THEN 'PUBLIC' ELSE pg_get_userbyid(x.grantee)::text END,x.privilege_type,x.is_grantable FROM pg_class c CROSS JOIN LATERAL aclexplode(coalesce(relacl,acldefault(CASE WHEN relkind='S' THEN 's'::\"char\" ELSE 'r'::\"char\" END,relowner))) x WHERE relnamespace='tracker_passkey'::regnamespace AND relkind IN ('r','S') UNION ALL SELECT 'function',p.proname::text,pg_get_function_identity_arguments(p.oid),pg_get_userbyid(x.grantor)::text,CASE WHEN x.grantee=0 THEN 'PUBLIC' ELSE pg_get_userbyid(x.grantee)::text END,x.privilege_type,x.is_grantable FROM pg_proc p CROSS JOIN LATERAL aclexplode(coalesce(proacl,acldefault('f',proowner))) x WHERE pronamespace='tracker_passkey'::regnamespace) z ORDER BY kind,obj,sub,grantor,grantee,privilege,grantable");
 a.equal(schema.length,1);a.equal(schema[0].owner,OWNER);
 same(relations.filter(x=>x.relkind==='r').map(x=>x.name),TABLES);a.ok(relations.every(x=>x.owner===OWNER));
 a.equal(sha(JSON.stringify(functions.map(x=>[x.name,x.definition]))),FUNC_SHA);
 a.ok(functions.every(x=>x.owner===OWNER));a.ok(columns.every(x=>x.acl===null));a.equal(sequences.length,1);a.equal(policies.length,0);a.equal(triggers.length,0);
 const auth=['begin_registration','stage_registration','confirm_possession','begin_assertion','consume_assertion','issue','lookup','get_enrollment','get_assertion','revoke_session','sweep'];
 const op=['begin_enrollment','activate','revoke_scope'];
 const allowed=[...auth.map(obj=>['function',obj,'tracker_auth','EXECUTE']),...op.map(obj=>['function',obj,'tracker_release_operator','EXECUTE']),['function','approve','tracker_release_approver','EXECUTE'],...['tracker_auth','tracker_release_operator','tracker_release_approver'].map(r=>['schema',SCHEMA,r,'USAGE'])];
 const extern=acl.filter(x=>x.grantee!==OWNER);a.ok(extern.every(x=>x.grantor===OWNER&&!x.grantable));same(extern.map(x=>[x.kind,x.obj,x.grantee,x.privilege].join(':')).sort(),allowed.map(x=>x.join(':')).sort());
 const effective=await q('effective',"SELECT r.rolname::text AS role,has_schema_privilege(r.oid,'tracker_passkey','USAGE') AS usage,has_schema_privilege(r.oid,'tracker_passkey','CREATE') AS create,pg_has_role(r.oid,'tracker_passkey_owner','USAGE') AS owner_usage,pg_has_role(r.oid,'tracker_passkey_owner','SET') AS owner_set FROM pg_roles r WHERE r.rolname IN ('neondb_owner','tracker_auth','tracker_runtime','tracker_auditor','tracker_release_operator','tracker_release_approver','tracker_staging_gate','tracker_staging_auth','tracker_staging_runtime') ORDER BY role");
 verifyEffectiveRows(effective);
 const managedProfile=await provider(c);
 const raw=await q('raw_privileges',RAW_PRIVILEGE_SQL);
 verifyRawRows(raw);
 const ownerProfile=await q('owner_profile',"SELECT pg_has_role('tracker_passkey_owner','neon_superuser','MEMBER') AS managed,pg_has_role('tracker_passkey_owner','pg_read_all_data','MEMBER') AS read_all,pg_has_role('tracker_passkey_owner','pg_write_all_data','MEMBER') AS write_all");
 a.deepEqual(ownerProfile,[{managed:false,read_all:false,write_all:false}]);
 return {schema,relations,columns,functions,constraints,sequences,policies,triggers,acl,effective,managedProfile,raw,ownerProfile};
}
module.exports={FP,SQL_SHA,FUNC_SHA,body,baseline,delta,capture,same,provider,verifyProviderRows,verifyEffectiveRows,verifyRawRows,RAW_PRIVILEGE_SQL};
