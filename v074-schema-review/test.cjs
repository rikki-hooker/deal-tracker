'use strict';
const {test}=require('node:test'),a=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path');
const {build,manifest,target}=require('./build.cjs');
const root=process.argv[2]||path.resolve(__dirname,'../..');
const read=p=>fs.readFileSync(path.join(root,p),'utf8');
test('all 15 original files match pinned exact hashes; deterministic rollback assembly',()=>{
 const x=build(read),y=build(read);a.deepEqual(x,y);a.equal(x.sourceCount,15);a.equal(x.target.project,'round-shadow-26969002');a.equal(x.target.branch,'br-crimson-forest-bmc5srkd');
 a.match(x.sql,/^-- REVIEW ONLY/);a.match(x.sql,/ROLLBACK;\n$/);a.doesNotMatch(x.sql,/^COMMIT;/m);
});
test('every changed original source fails closed',()=>{
 for(const [p] of manifest)a.throws(()=>build(q=>read(q)+(q===p?'\n-- mutation':'')),/Pinned source changed/);
});
test('no fixture credentials, login creation, direct data rows, or release activation',()=>{
 const {sql}=build(read);a.doesNotMatch(sql,/CREATE ROLE[^;]*\bLOGIN\b/i);a.doesNotMatch(sql,/INSERT INTO review074\.(?:principal|contact_grant|proof)\s+VALUES\s*\(\s*(?:11,|repeat\()/i);
 a.doesNotMatch(sql,/^INSERT INTO (?:public\.)?transaction_(records|access|audit)\b/im);
 a.match(sql,/REVOKE UPDATE\(field_values,revision,updated_at\)/);
 a.match(sql,/wrong disposable target/);a.match(sql,/inet_client_addr\(\) IS NOT NULL/);a.doesNotMatch(sql,/^SELECT\s+(?:public\.)?tracker_enable_release\(/im);
 a.equal(target.version,180007);
});
