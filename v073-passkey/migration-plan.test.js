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
