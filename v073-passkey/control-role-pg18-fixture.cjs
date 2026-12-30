'use strict';
// Generates a disposable PG18 validation script from the exact coordinator queries.
// No credentials or network I/O. Executed by the network-disabled CI container.
const a=require('node:assert/strict'),K=require('./control-role-core.cjs'),crypto=require('node:crypto');
const canon=x=>Array.isArray(x)?x.map(canon):x&&typeof x==='object'?Object.fromEntries(Object.keys(x).sort().map(k=>[k,canon(x[k])])):x;
const fp=x=>crypto.createHash('sha256').update(JSON.stringify(canon(x))).digest('hex');
const op='tracker_release_operator',ap='tracker_release_approver';
const make=(schema,name)=>({schema,name,args:''});
const functions={[op]:[make('public','tracker_begin_drain'),make('tracker_passkey','activate'),make('tracker_passkey','begin_enrollment'),make('tracker_passkey','revoke_scope')],[ap]:[make('public','tracker_approve_release'),make('tracker_passkey','approve')]};
const baseline={public:{acl:K.LEGACY_PRIVILEGES.map(x=>({kind:'table',obj:x.name,sub:'',grantee:op,privilege:x.privilege,grantable:false}))},passkey:{acl:[]}};for(const [g,fs] of Object.entries(functions))for(const f of fs)baseline[f.schema==='public'?'public':'passkey'].acl.push({kind:'function',obj:f.name,sub:'',grantee:g,privilege:'EXECUTE',grantable:false});
baseline.public.acl.push({kind:'database',obj:'neondb',sub:'',grantor:'neondb_owner',grantee:'PUBLIC',privilege:'TEMPORARY',grantable:false});
const lit=s=>"'"+s.replace(/'/g,"''")+"'";
const good={elevated:false,schemaCreate:false,databaseCreate:false,temp:false,connect:true,publicUsage:true,passkeyUsage:true,ownerSet:false,crossSet:false,groupSet:false,ownership:false};
const assertions=[],preAssertions=[],raw=[];let pre=false;
const c={async query(q,v){const role=v[0],g=K.ROLES[role]||role;let rows;
 if(q.startsWith('SELECT schema,name,kind,privilege FROM'))rows=K.expectedRaw(g);else if(q.startsWith('SELECT n.nspname::text AS schema'))rows=functions[g];else if(q.includes(' AS public_usage'))rows=[{connect:true,create:false,temp:pre,public_usage:true,public_create:false,passkey_usage:true,passkey_create:false}];else if(q.includes(' AS public_temp'))rows=[{public_temp:true,other_temp:false}];else if(q.includes(' AS ownership'))rows=[good];else if(q.includes('SELECT rolname::text AS role'))rows=[{role:g}];else throw Error('unexpected query');
 const sql=q.replace(/\$(\d+)/g,(_,i)=>lit(v[Number(i)-1]));(pre?preAssertions:assertions).push({sql,rows});if(q.includes('SELECT schema,name,kind,privilege FROM')&&K.NAMES.includes(role))raw.push({sql,rows});return {rows};}};
async function main(){pre=true;await K.inspectEffective(c,fp,baseline,{groupsOnly:true,preCorrection:true});pre=false;await K.inspectEffective(c,fp,baseline);
 console.log(`DO $$ BEGIN IF current_setting('listen_addresses')<>'' OR inet_client_addr() IS NOT NULL OR current_setting('server_version_num')::int NOT BETWEEN 180000 AND 189999 THEN RAISE EXCEPTION 'wrong isolated cluster'; END IF; END $$;
 CREATE ROLE neondb_owner LOGIN CREATEROLE;
 CREATE ROLE neon_superuser NOLOGIN;
 CREATE ROLE tracker_passkey_owner NOLOGIN;
 CREATE ROLE tracker_release_operator NOLOGIN;
 CREATE ROLE tracker_release_approver NOLOGIN;
 GRANT tracker_release_operator,tracker_release_approver TO neondb_owner WITH ADMIN TRUE, INHERIT FALSE, SET FALSE;
 CREATE DATABASE neondb OWNER neondb_owner;
 \\connect neondb
 GRANT CONNECT ON DATABASE neondb TO tracker_release_operator,tracker_release_approver;
 REVOKE ALL ON SCHEMA public FROM PUBLIC;
 GRANT USAGE ON SCHEMA public TO tracker_release_operator,tracker_release_approver;
 CREATE SCHEMA tracker_passkey AUTHORIZATION tracker_passkey_owner;
 GRANT USAGE ON SCHEMA tracker_passkey TO tracker_release_operator,tracker_release_approver;
 CREATE TABLE public.fixture(id int PRIMARY KEY);
 CREATE TABLE public.tracker_disabled_grants(id int PRIMARY KEY);
 CREATE TABLE public.tracker_reenable_audit(id int PRIMARY KEY);
 GRANT SELECT,DELETE ON public.tracker_disabled_grants TO tracker_release_operator;
 GRANT INSERT ON public.tracker_reenable_audit TO tracker_release_operator;
 CREATE TABLE tracker_passkey.fixture(id int PRIMARY KEY);
 CREATE SEQUENCE tracker_passkey.fixture_seq;
 `);
 for(const [g,fs] of Object.entries(functions))for(const f of fs){const qualified=f.schema+'.'+f.name+'()';console.log(`CREATE FUNCTION ${qualified} RETURNS int LANGUAGE sql AS 'SELECT 1'; REVOKE ALL ON FUNCTION ${qualified} FROM PUBLIC; GRANT EXECUTE ON FUNCTION ${qualified} TO ${g};`)}
 // Reproduce the original PostgreSQL PUBLIC CONNECT/TEMP defaults, rather than
 // testing on an already-hardened ACL. Validate the real pre-correction queries.
 const emit=({sql,rows},message)=>console.log(`DO $$ BEGIN IF (SELECT coalesce(jsonb_agg(to_jsonb(z)), '[]'::jsonb) FROM (${sql}) z) IS DISTINCT FROM ${lit(JSON.stringify(rows))}::jsonb THEN RAISE EXCEPTION '${message}'; END IF; END $$;`);
 for(const q of preAssertions)emit(q,'pre-correction group privilege mismatch');
 const origin=preAssertions.find(x=>x.sql.includes(' AS public_temp')&&x.sql.includes(op));
 a.ok(origin);
 console.log(`GRANT TEMPORARY ON DATABASE neondb TO ${op};`);
 emit({sql:origin.sql,rows:[{public_temp:true,other_temp:true}]},'missed additional direct TEMP origin');
 console.log(`REVOKE TEMPORARY ON DATABASE neondb FROM ${op};`);
 const access=preAssertions.find(x=>x.sql.includes(' AS public_usage')&&x.sql.includes(op));a.ok(access);
 console.log(`GRANT CREATE ON DATABASE neondb TO ${op};`);
 emit({sql:access.sql,rows:access.rows.map(x=>({...x,create:true}))},'missed additional database CREATE');
 console.log(`REVOKE CREATE ON DATABASE neondb FROM ${op};`);
 // Exact ACL comparison includes every grantor, grantee, privilege and option.
 const dbAcl=`SELECT x.grantor,x.grantee,x.privilege_type,x.is_grantable FROM pg_database d CROSS JOIN LATERAL aclexplode(coalesce(d.datacl,acldefault('d',d.datdba))) x WHERE d.datname=current_database()`;
 console.log('CREATE TEMP TABLE fixture_database_acl AS '+dbAcl+';');
 console.log('SET SESSION AUTHORIZATION neondb_owner; BEGIN; '+K.TEMP_SQL+'; COMMIT; RESET SESSION AUTHORIZATION;');
 console.log(`DO $$ BEGIN IF EXISTS((SELECT * FROM fixture_database_acl WHERE NOT (grantee=0 AND privilege_type='TEMPORARY') EXCEPT ${dbAcl}) UNION ALL (${dbAcl} EXCEPT SELECT * FROM fixture_database_acl WHERE NOT (grantee=0 AND privilege_type='TEMPORARY'))) THEN RAISE EXCEPTION 'unexpected database ACL change'; END IF; IF (SELECT count(*) FROM fixture_database_acl WHERE grantee=0 AND privilege_type='TEMPORARY')<>1 THEN RAISE EXCEPTION 'missing original PUBLIC TEMPORARY'; END IF; END $$;`);
 for(const q of assertions.filter(q=>!K.NAMES.some(n=>q.sql.includes(n))))emit(q,'post-correction group privilege mismatch');
 console.log('SET SESSION AUTHORIZATION neondb_owner;\n'+K.stageQueries('roles').join(';\n')+';\nRESET SESSION AUTHORIZATION;');
 const memberQuery=`SELECT r.rolname::text AS role,m.rolname::text AS member,g.rolname::text AS grantor,am.admin_option AS admin,am.inherit_option AS inh,am.set_option AS can_set FROM pg_auth_members am JOIN pg_roles r ON r.oid=am.roleid JOIN pg_roles m ON m.oid=am.member JOIN pg_roles g ON g.oid=am.grantor WHERE r.rolname IN ('${K.NAMES.join("','")}') OR m.rolname IN ('${K.NAMES.join("','")}')`;
 console.log(`DO $$ BEGIN IF (SELECT count(*) FROM (${memberQuery}) z)<>4 OR EXISTS(SELECT 1 FROM (${memberQuery}) z WHERE NOT to_jsonb(z) <@ ANY(ARRAY[${K.members().map(x=>lit(JSON.stringify(x))+'::jsonb').join(',')}])) THEN RAISE EXCEPTION 'creator or membership grantor mismatch'; END IF; END $$;`);
 console.log(`DO $$ BEGIN IF (SELECT count(*) FROM pg_roles WHERE rolname IN ('${K.NAMES.join("','")}') AND NOT rolcanlogin AND NOT rolsuper AND NOT rolcreaterole AND NOT rolcreatedb AND NOT rolreplication AND NOT rolbypassrls AND rolinherit AND rolconnlimit=1)<>2 THEN RAISE EXCEPTION 'NOLOGIN profile'; END IF; END $$;`);
 for(const {sql,rows} of assertions)console.log(`DO $$ BEGIN IF (SELECT coalesce(jsonb_agg(to_jsonb(z)), '[]'::jsonb) FROM (${sql}) z) IS DISTINCT FROM ${lit(JSON.stringify(rows))}::jsonb THEN RAISE EXCEPTION 'effective role fixture mismatch'; END IF; END $$;`);
 // Confirm that exact allowed legacy permissions are present, and the same
 // matrix detects column-only, sequence, cross-group, additional and missing grants.
 for(const [i,grant,revoke] of [[0,'GRANT SELECT(id) ON tracker_passkey.fixture TO tracker_staging_operator','REVOKE SELECT(id) ON tracker_passkey.fixture FROM tracker_staging_operator'],[1,'GRANT USAGE ON SEQUENCE tracker_passkey.fixture_seq TO tracker_staging_approver','REVOKE USAGE ON SEQUENCE tracker_passkey.fixture_seq FROM tracker_staging_approver'],[1,'GRANT SELECT ON public.fixture TO tracker_staging_approver','REVOKE SELECT ON public.fixture FROM tracker_staging_approver'],[0,'GRANT UPDATE(id) ON public.tracker_disabled_grants TO tracker_staging_operator','REVOKE UPDATE(id) ON public.tracker_disabled_grants FROM tracker_staging_operator'],[1,'GRANT SELECT ON public.tracker_disabled_grants TO tracker_staging_approver','REVOKE SELECT ON public.tracker_disabled_grants FROM tracker_staging_approver'],[0,'REVOKE DELETE ON public.tracker_disabled_grants FROM tracker_release_operator','GRANT DELETE ON public.tracker_disabled_grants TO tracker_release_operator']]){
  console.log(grant+';');console.log(`DO $$ BEGIN IF (SELECT coalesce(jsonb_agg(to_jsonb(z)), '[]'::jsonb) FROM (${raw[i].sql}) z) IS NOT DISTINCT FROM ${lit(JSON.stringify(raw[i].rows))}::jsonb THEN RAISE EXCEPTION 'missed legacy or prohibited raw privilege'; END IF; END $$;`);console.log(revoke+';');
 }
 console.log('SET SESSION AUTHORIZATION neondb_owner;\n'+K.stageQueries('login').join(';\n')+';\nRESET SESSION AUTHORIZATION;');
 for(const role of K.NAMES){console.log('SET SESSION AUTHORIZATION '+role+'; BEGIN READ ONLY;');for(const {sql,rows} of assertions)console.log(`DO $$ BEGIN IF (SELECT coalesce(jsonb_agg(to_jsonb(z)), '[]'::jsonb) FROM (${sql}) z) IS DISTINCT FROM ${lit(JSON.stringify(rows))}::jsonb THEN RAISE EXCEPTION 'restricted session privilege mismatch'; END IF; END $$;`);console.log('ROLLBACK; RESET SESSION AUTHORIZATION;');}
 console.log(`DO $$ BEGIN IF (SELECT count(*) FROM pg_roles WHERE rolname IN ('${K.NAMES.join("','")}') AND rolcanlogin AND rolconnlimit=1)<>2 THEN RAISE EXCEPTION 'LOGIN profile'; END IF; END $$; SELECT 'PG18_CONTROL_ROLE_FIXTURE_PASS';`);
}
main().catch(()=>{process.exitCode=1});
