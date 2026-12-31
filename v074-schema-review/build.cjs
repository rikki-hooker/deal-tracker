'use strict';
// OFFLINE GENERATOR ONLY. No credentials, subprocesses or database connections.
// Output is a rollback-only review candidate, not authorization to run live.
const assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto');
const hash=b=>crypto.createHash('sha256').update(b).digest('hex');
const target=Object.freeze({project:'round-shadow-26969002',branch:'br-crimson-forest-bmc5srkd',endpoint:'ep-square-unit-bmznodlw',database:'neondb',owner:'neondb_owner',version:180007});
const manifest=[
 ['v04/schema.sql','8b4263196d8a3fe4a44441d9d1211da1f3860df0e39cec13608e14d4b042b104'],
 ['v042/policies.sql','cbc443e25177f13da2de06526ebde61b218a9aab648dce99d023b71523422a49'],
 ['v043/security.sql','d4bd1278a8bcc6820cfb770e5a3acc46eeaac7c00956ce86ace28458d42b4a26'],
 ['v045/distributed.sql','e0af02326d83fe940723e0770d273f56f50b8a29db1cf4ebce26cad182b54d28'],
 ['v045/oauth-state.sql','62568cd221b3857920a07d8d3af1408538256fa74c4006c4999a9f472772c8b4'],
 ['v046/migration.sql','0a0cc7d43c7a60bdb182191ce9acb89cb05ad7e1d0f4c6d03ff93c986b0c203c'],
 ['v047/atomic.sql','9cd470ededfdad6b87f82decd60c6b7bb6bc2162f3bf64b77e8aa80ea938f788'],
 ['v048/reenable.sql','337863091c73efc0d08b1386e808839be0b1aa4ac53ea258bd0ab54a57af9bdd'],
 ['v049/gate.sql','8c2d68ffcda649e5eb7b08d03ff118e33a906ba590cd0fe9bcf70c341faad454'],
 ['v049/operator.sql','5fa1391fd89d9d0f89d12b56b9e3a8fcc7afefb26f10ae4455bd10d754215ec1'],
 ['v049/browser.sql','651e4edd01cfb0ea47c09034a47ec5b3b42b959353ed58a624f30b9876286e86'],
 ['v050/gate.sql','560f16ac38bbfbe774f4c51cdfdbf8cf893879314ebfb347ef61eea714b38390'],
 ['v074-review/database/pg18-rehearsal.sh','fc8f6b8545eecd07208fac7d2aaa36fc6d3c1352169ab2837b04eb57b9af4ff0'],
 ['v074-review/database/pg18-integrated-schema.sql','4940379ddec8c771c8e79e10fc15fd97a1ab1e13b5052ec14bb3b65919a06fbb'],
 ['v074-review/database/pg18-enrollment-schema.sql','78e80cd7d42958d5a951c9938402b5fce399293cfb2eac912e85957580a0fc16']
];
function build(read){
 const c=Object.fromEntries(manifest.map(([p,h])=>{let s=read(p);assert.equal(hash(s),h,'Pinned source changed: '+p);return [p,s]}));
 const base=manifest.slice(0,12).map(([p])=>{
  let s=c[p];
  if(['v046/migration.sql','v050/gate.sql'].includes(p)){
   assert.equal((s.match(/^BEGIN;$/gm)||[]).length,1);assert.equal((s.match(/^COMMIT;$/gm)||[]).length,1);
   s=s.replace(/^BEGIN;$/m,'').replace(/^COMMIT;$/m,'');
  }
  if(p==='v043/security.sql'){
   const m='ALTER FUNCTION public.tracker_audit_change() OWNER TO tracker_auditor;';
   assert.equal(s.split(m).length,2);
   s=s.replace(m,'GRANT tracker_auditor TO neondb_owner WITH SET TRUE, INHERIT TRUE;\nGRANT USAGE, CREATE ON SCHEMA public TO tracker_auditor;\n'+m)+'\nREVOKE CREATE ON SCHEMA public FROM tracker_auditor;\n';
  }
  return s;
 });
 const r=c['v074-review/database/pg18-rehearsal.sh'];
 const start='CREATE ROLE review074_owner NOLOGIN',stop='-- No runtime or approver function grants';
 assert.equal(r.split(start).length,2);assert.equal(r.split(stop).length,2);
 let b=start+r.split(start)[1].split(stop)[0];
 // Managed Neon owner needs explicit temporary SET membership; remove after all DDL.
 b=b.replace('CREATE SCHEMA review074 AUTHORIZATION review074_owner;', 'GRANT review074_owner TO neondb_owner WITH SET TRUE, INHERIT TRUE;\nCREATE SCHEMA review074 AUTHORIZATION review074_owner;');
 assert.ok(b.includes('GRANT review074_owner TO neondb_owner'));
 assert.equal(/INSERT INTO review074\.(?:principal|contact_grant|proof) VALUES/i.test(b),false);
 const chunks=[...base,b,c['v074-review/database/pg18-integrated-schema.sql'],c['v074-review/database/pg18-enrollment-schema.sql']];
 assert.ok(chunks.every(s=>!(/^(?:COMMIT|ROLLBACK|END|ABORT|PREPARE TRANSACTION|START TRANSACTION|BEGIN)\s*;/im.test(s))));
 const pre=fs.readFileSync(path.join(__dirname,'precondition.sql'),'utf8');
 const post=fs.readFileSync(path.join(__dirname,'postcondition.sql'),'utf8');
 const sql=['-- REVIEW ONLY. ROLLBACK REQUIRED. DO NOT RUN ON NEON OR OTHER LIVE DATABASE.', 'BEGIN;',pre,'REVOKE CREATE ON SCHEMA public FROM PUBLIC;\nCREATE ROLE tracker_runtime NOLOGIN NOSUPERUSER NOBYPASSRLS;',...base,
 'GRANT USAGE ON SCHEMA public TO tracker_runtime,tracker_auth,tracker_release_operator,tracker_release_approver;\nRESET ROLE;',
 b,'RESET ROLE;',c['v074-review/database/pg18-integrated-schema.sql'],c['v074-review/database/pg18-enrollment-schema.sql'],
 'REVOKE tracker_auditor FROM neondb_owner GRANTED BY neondb_owner;',
 // Intentionally stricter than V071: this release has no business edit permission.
 'REVOKE UPDATE(field_values,revision,updated_at) ON public.transaction_records FROM tracker_runtime;',
 post,'REVOKE review074_owner FROM neondb_owner GRANTED BY neondb_owner;',
 "DO $$ BEGIN IF pg_has_role(current_user,'review074_owner','SET') OR pg_has_role(current_user,'review074_owner','USAGE') OR pg_has_role(current_user,'tracker_auditor','SET') OR pg_has_role(current_user,'tracker_auditor','USAGE') THEN RAISE EXCEPTION 'temporary role membership retained'; END IF; END $$;", 'ROLLBACK;',''].join('\n');
 assert.equal((sql.match(/^ROLLBACK;$/gm)||[]).length,1);
 assert.equal((sql.match(/^BEGIN;$/gm)||[]).length,1);
 assert.equal(/^COMMIT;/im.test(sql),false);
 assert.equal(/CREATE ROLE[^;]*\bLOGIN\b/i.test(sql),false);
 return {sql,hash:hash(sql),sourceCount:manifest.length,target};
}
if(require.main===module){
 const root=process.argv[2];assert.ok(root&&process.argv.length===3);
 const out=build(p=>fs.readFileSync(path.join(root,p),'utf8'));process.stdout.write(out.sql);
}
module.exports={build,manifest,target};
