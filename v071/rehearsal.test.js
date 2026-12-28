'use strict';
const {test}=require('node:test');
const assert=require('node:assert/strict');
const {readFileSync}=require('node:fs');
const {join}=require('node:path');
const {prepare,pristine,rehearsal}=require('./rehearsal');
const host='ep-polished-forest-bmt7a13f.c-18.us-east-1.aws.neon.tech';
const options={host,database:'neondb',user:'neondb_owner'};
const baseline={relations:[],functions:[],types:[],roles:[],schemas:['neon_auth:neon_auth'],public_acl:'unchanged',auth_catalog:'unchanged'};
test('pins exactly twelve migrations; strips only outer transaction wrappers',()=>{
 const run=prepare();assert.equal(run.length,12);
 for(const x of run)assert.doesNotMatch(x.sql,/^(?:COMMIT|ROLLBACK|START TRANSACTION|BEGIN)\s*;/im);
 assert.match(run[2].sql,/GRANT tracker_auditor TO neondb_owner WITH SET TRUE, INHERIT TRUE/);
 assert.match(run[2].sql,/REVOKE CREATE ON SCHEMA public FROM tracker_auditor/);
 assert.match(run[11].sql,/draining boolean NOT NULL DEFAULT true/);
});
test('source modification fails closed before connection',()=>{
 assert.throws(()=>prepare(p=>readFileSync(join(__dirname,'..',p),'utf8')+'\nCOMMIT;'));
});
test('inventory rejects any prior application objects, roles, or unexpected managed schema',()=>{
 pristine(baseline);pristine({...baseline,schemas:[]});
 for(const k of ['relations','functions','types','roles'])assert.throws(()=>pristine({...baseline,[k]:['unexpected']}));
 assert.throws(()=>pristine({...baseline,schemas:['neon_auth:other']}));
 assert.throws(()=>pristine({...baseline,schemas:['neon_auth:neon_auth','extra:owner']}));
});
function fake({dirty=false,rollbackFails=false,cleanupDirty=false}={}){
 let clients=[];class Client{
  constructor(){this.index=clients.length;clients.push(this);this.log=[];this.connection={stream:{encrypted:true,authorized:true,getProtocol:()=> 'TLSv1.3',getPeerCertificate:()=>({subjectaltname:'DNS:'+host})}}}
  async connect(){}
  async end(){this.ended=true}
  async query(sql){
   this.log.push(sql);
   if(sql.includes('current_database()'))return {rows:[{db:'neondb',login:'neondb_owner',session:'neondb_owner',version_num:180007,rolsuper:false,rolcreaterole:true,rolbypassrls:true,public_create:true,neon_superuser:true}]};
   if(sql.includes('AS relations'))return {rows:[(dirty||this.index>0&&cleanupDirty)?{...baseline,roles:['tracker_leftover']}:baseline]};
   if(sql==='SELECT pg_try_advisory_xact_lock(490049) AS locked')return {rows:[{locked:true}]};
   if(sql.includes('pg_current_xact_id'))return {rows:[{id:'123'}]};
   if(sql.startsWith('REVOKE CREATE'))throw Error('intentional internal failure');
   if(sql==='ROLLBACK'&&rollbackFails)throw Error('connection gone');
   return {rows:[]};
  }
 }
 return {Client,clients};
}
test('wrong host rejects before connecting',async()=>{
 const {Client,clients}=fake();
 await assert.rejects(rehearsal(Client,{...options,host:'example.com'}));
 assert.equal(clients.length,0);
});
test('dirty baseline never begins a transaction',async()=>{
 const {Client,clients}=fake({dirty:true});
 const r=await rehearsal(Client,options);
 assert.equal(r.result,'HOLD');assert.equal(r.transaction_attempted,false);
 assert.equal(clients.length,1);assert.equal(clients[0].log.includes('BEGIN'),false);
 assert.equal(clients[0].ended,true);
});
test('migration failure rolls back, closes, verifies independent cleanup',async()=>{
 const {Client,clients}=fake();
 const r=await rehearsal(Client,options);
 assert.deepEqual(r,{result:'HOLD',failed_stage:'restricted runtime role',sqlstate:null,transaction_attempted:true,explicit_rollback:true,independent_cleanup_verified:true,migrations_rehearsed:null,permanent_initialization_authorized:false});
 assert.equal(clients.length,2);assert.equal(clients[0].log.at(-1),'ROLLBACK');assert.ok(clients.every(c=>c.ended));
 assert.ok(clients[1].log.includes('SET default_transaction_read_only=on'));
 assert.ok(!clients.flatMap(c=>c.log).includes('COMMIT'));
});
test('rollback failure and unexpected remaining objects cannot pass',async()=>{
 const {Client}=fake({rollbackFails:true,cleanupDirty:true});
 const r=await rehearsal(Client,options);
 assert.equal(r.result,'HOLD');assert.equal(r.explicit_rollback,false);assert.equal(r.independent_cleanup_verified,false);
});

test('catalog inventory uses text arrays; unparsed name arrays cannot pass',async()=>{
 const {Client,clients}=fake();await rehearsal(Client,options);
 const sql=clients[0].log.find(q=>q.includes('AS relations'));
 for(const expr of ['c.relname::text','t.typname::text','rolname::text'])assert.ok(sql.includes('ARRAY(SELECT '+expr));
 assert.throws(()=>pristine({...baseline,relations:'{}'}));
});

test('private URI diagnostics report fixed labels and accept only approved connection',()=>{
 const {inputProblem}=require('./rehearsal');
 const good='postgresql://neondb_owner:fictional-test-password@'+host+'/neondb?sslmode=require&channel_binding=require';
 assert.equal(inputProblem(good),null);
 assert.equal(inputProblem("psql '"+good+"'"),'clipboard is not a bare PostgreSQL connection string');
 assert.equal(inputProblem(good.replace(host,host.replace('.c-','-pooler.c-'))),'direct endpoint mismatch (check pooling and project)');
 assert.equal(inputProblem(good.replace('neondb_owner','different')),'database or role mismatch');
 assert.equal(inputProblem(good.replace('fictional-test-password','********')),'missing or masked password');
 assert.equal(inputProblem(good+'&unknown=fictional-private-value'),'unsupported or duplicate connection options');
});
