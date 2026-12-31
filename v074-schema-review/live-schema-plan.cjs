'use strict';
// Pure, fixed-source plan; no credentials and no database connection.
const a=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto');
const {build}=require('./build.cjs'),B=require('./mac-live-baseline.cjs');
const review=Object.freeze({scope:'v074-live-empty-schema-no-login-only',target:{...B.target,host:'ep-square-unit-bmznodlw.c-18.us-east-1.aws.neon.tech'},baseline_commit:'54d4e1f450abdcde230e1c5c9b0d041135ee114a',baseline_fingerprint:'baaa355abfcdf6be265c3cea4a5329e3e5f3ea3dc0e3635abde626fb3ecf291a',database_local_fingerprint:'26ca38c5160521e4ef27ab5294ae6cd2a16d4f6ad44504147e4a71fdeb532911',archive_name:'baseline-v074-live-2026-12-31T17-42-54-992Z-1d4b8d6cbb.tracker',body_sha:'23baafb8505b7722688b8a0984dce845d8a85b18d9e295c3cec39ef28d53d35b',post_sha:'9d17534437dbe86dcb130e2e1be30340d98d078d2ba310de9010bb9188916366',rollback_sha:'d5a11cf0ebf655319a5973ca20e2f2946549380cd180d3f2c3d441b103c7c1fe',review_not_after:'2027-01-07T17:42:54.992Z',approval_phrase:'INITIALIZE LIVE EMPTY SCHEMA'});
const hash=x=>crypto.createHash('sha256').update(x).digest('hex');
function plan(root=path.resolve(__dirname,'..')){
 const old=build(p=>fs.readFileSync(path.join(root,p),'utf8'));a.equal(old.sourceCount,15);a.equal(old.hash,review.rollback_sha);a.deepEqual(old.target,{project:review.target.project,branch:review.target.branch,endpoint:review.target.endpoint,database:review.target.db,owner:review.target.owner,version:review.target.version});
 const prefix=['-- REVIEW ONLY. ROLLBACK REQUIRED. DO NOT RUN ON NEON OR OTHER LIVE DATABASE.','BEGIN;',fs.readFileSync(path.join(__dirname,'precondition.sql'),'utf8'),''].join('\n');
 const suffix='\nROLLBACK;\n';a.ok(old.sql.startsWith(prefix)&&old.sql.endsWith(suffix));let ddl=old.sql.slice(prefix.length,-suffix.length);
 const marker="SELECT 'V074_EMPTY_SCHEMA_REHEARSAL_PRE_ROLLBACK_PASS';";a.equal(ddl.split(marker).length,2);ddl=ddl.replace(marker,'');
 // One deliberately additional safeguard inherited from the prior V073 control-role
 // review: PUBLIC must not implicitly grant the future restricted logins TEMP.
 // Only the approved new empty database; no role logins or passwords are created.
 ddl='REVOKE TEMPORARY ON DATABASE neondb FROM PUBLIC;\n'+ddl+'\n';
 a.equal(/^(?:BEGIN|COMMIT|ROLLBACK|END|ABORT|PREPARE TRANSACTION|START TRANSACTION)\s*;/im.test(ddl),false);a.equal(/CREATE ROLE[^;]*\bLOGIN\b/i.test(ddl),false);
 const post=fs.readFileSync(path.join(__dirname,'postcondition.sql'),'utf8').replace(marker,'');
 a.equal(hash(ddl),review.body_sha);a.equal(hash(post),review.post_sha);
 return {review,ddl,body_sha:hash(ddl),post,post_sha:hash(post),attempt_id:hash(JSON.stringify([review.scope,review.target,review.baseline_fingerprint,hash(ddl)]))};
}
if(require.main===module){const p=plan();console.log(JSON.stringify({scope:review.scope,body_sha:p.body_sha,post_sha:p.post_sha,attempt_id:p.attempt_id,source_count:15},null,2))}
module.exports={plan,review,hash};
