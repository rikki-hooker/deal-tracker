'use strict';
const test=require('node:test'),a=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path');
const M=require('./migration-plan');
test('exact reviewed rollback-only migration transforms only transaction envelope and empty-schema check',()=>{
 const sql=fs.readFileSync(path.join(__dirname,'migration.review.sql'),'utf8'),body=M.body(sql);
 a.ok(!/^\\set|^BEGIN;|^ROLLBACK;|^COMMIT;/m.test(body));
 a.match(body,/pg_advisory_xact_lock\(490049\)/);a.match(body,/Nonempty passkey schema/);
 a.match(body,/REVOKE tracker_passkey_owner FROM CURRENT_USER;/);
 a.throws(()=>M.body(sql+'\n'));a.throws(()=>M.body(sql.replace('ROLLBACK;','COMMIT;')));
});
test('migration runner is explicit and archive rehearsal precedes clipboard, commit and separate expanded recovery',()=>{
 const s=fs.readFileSync(path.join(__dirname,'mac-passkey-migration.cjs'),'utf8');
 a.ok(s.indexOf('exact archive socket-only migration rehearsal')<s.indexOf('owner clipboard'));
 a.ok(s.indexOf('beforeCommit(value)')<s.indexOf("query('COMMIT')"));
 a.ok(s.includes('commit_outcome_unknown=true'));a.ok(s.includes('independent_post_migration_verified=true'));a.ok(s.includes('expanded encrypted archive isolated restore'));
});

test('generated SQL preserves PostgreSQL dollar delimiters and every reviewed statement',()=>{
 const sql=fs.readFileSync(path.join(__dirname,'migration.review.sql'),'utf8'),generated=M.body(sql);
 const reviewed=sql.slice(sql.indexOf('\nBEGIN;\n')+8).replace(/\nROLLBACK;\s*$/,'');
 const check=generated.match(/\nDO \$\$ BEGIN IF EXISTS\(SELECT 1 FROM tracker_passkey\.scope\)[^\n]+END \$\$;\nRESET ROLE;\n/);
 a.ok(check,'injected DO block must retain literal double-dollar delimiters');
 a.equal(generated.replace(check[0],'\nRESET ROLE;\n'),reviewed);
 a.equal((generated.match(/\$\$/g)||[]).length,(reviewed.match(/\$\$/g)||[]).length+2);
});

const roleList=['neondb_owner','tracker_auth','tracker_runtime','tracker_auditor','tracker_release_operator','tracker_release_approver','tracker_staging_gate','tracker_staging_auth','tracker_staging_runtime'].sort();
test('managed provider capabilities are required solely for the administrative owner, never application roles',()=>{
 const profile=roleList.map(role=>({role,managed:role==='neondb_owner',read_all:role==='neondb_owner',write_all:role==='neondb_owner'}));
 a.deepEqual(M.verifyProviderRows(profile),profile);
 for(const key of ['managed','read_all','write_all']){
  const denied=profile.map(x=>({...x}));denied.find(x=>x.role==='tracker_staging_auth')[key]=true;
  a.throws(()=>M.verifyProviderRows(denied),e=>e.safe_role==='tracker_staging_auth');
  const notModeled=profile.map(x=>({...x}));notModeled.find(x=>x.role==='neondb_owner')[key]=false;
  a.throws(()=>M.verifyProviderRows(notModeled),e=>e.safe_role==='neondb_owner');
 }
});
test('effective schema usage matches provider model but never grants ownership or raw application access',()=>{
 const allowed=['neondb_owner','tracker_auth','tracker_staging_auth','tracker_release_operator','tracker_release_approver'];
 const rows=roleList.map(role=>({role,usage:allowed.includes(role),create:false,owner_usage:false,owner_set:false}));
 a.deepEqual(M.verifyEffectiveRows(rows),rows);
 for(const key of ['create','owner_usage','owner_set']){const v=rows.map(x=>({...x}));v.find(x=>x.role==='neondb_owner')[key]=true;a.throws(()=>M.verifyEffectiveRows(v))}
 const extra=rows.map(x=>({...x}));extra.find(x=>x.role==='tracker_staging_runtime').usage=true;a.throws(()=>M.verifyEffectiveRows(extra),e=>e.safe_check==='schema_usage');
 const raw=roleList.filter(role=>role!=='neondb_owner').map(role=>({role,table_access:false,sequence_access:false}));a.deepEqual(M.verifyRawRows(raw),raw);
 for(const key of ['table_access','sequence_access']){const v=raw.map(x=>({...x}));v[0][key]=true;a.throws(()=>M.verifyRawRows(v))}
});
test('provider simulation occurs only in the two verified socket restoration callbacks',()=>{
 const s=fs.readFileSync(path.join(__dirname,'mac-passkey-migration.cjs'),'utf8');
 a.equal((s.match(/await simulateManagedProvider\(socket\)/g)||[]).length,2);
 a.match(s,/a\.match\(socket,\/\^\\\/\(\?:private/);
 a.match(s,/superuser:true/);a.match(s,/await M\.provider\(c\)/);
});

test('raw privilege SQL uses type-guarded CASE before calling type-specific PostgreSQL functions',()=>{
 a.match(M.RAW_PRIVILEGE_SQL,/CASE WHEN c\.relkind='r' THEN has_table_privilege\([^)]*\) ELSE false END/);
 a.match(M.RAW_PRIVILEGE_SQL,/CASE WHEN c\.relkind='S' THEN has_sequence_privilege\([^)]*\) ELSE false END/);
 a.ok(!/relkind='[rS]' AND has_(?:sequence|table)_privilege/.test(M.RAW_PRIVILEGE_SQL));
});
