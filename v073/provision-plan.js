'use strict';
// Candidate only: this module has no live CLI or automatic network connection.
// The caller must verify and pin the testing endpoint, acquire a single
// transaction, and perform independent verification. Never import in API routes.
const a=require('node:assert/strict'),crypto=require('node:crypto');
const {fields}=require('../demo-data.json'),{valid}=require('../v04/store');
const {ROLES}=require('../v072/neon-runtime');
const {ROLE_LIMITS,MIN_BUDGET}=require('./preview');
const {TARGET}=require('../v071/neon-approval');
const {fingerprint}=require('../v071/schema-recovery');
const EXPECTED='3a29a893b46ee08cd488095e12cb3da5e962655513712ce03db2c0cdd944de43';
const PILOT=Object.freeze({accountId:1578419160,dealId:115,userId:2,personId:911});
const NAMES=Object.freeze({gate:'TRACKER_DB_GATE_URL',auth:'TRACKER_AUTH_DATABASE_URL',runtime:'TRACKER_RUNTIME_DATABASE_URL'});
function fixture(){
 const specified={f01:'101 Example Street — TEST',f02:'Deal Tracker TEST',f03:'Pending',f04:'Buyer',f05:null,purchase_price:500000};
 const values=Object.fromEntries(fields.map(f=>{
  a.ok(Object.hasOwn(specified,f.id)||['task','condition','date'].includes(f.kind));
  const value=Object.hasOwn(specified,f.id)?specified[f.id]:f.kind==='task'?false:f.kind==='condition'?'TBD':null;
  a.ok(valid(f,value));return [f.id,value];
 }));
 a.equal(Object.keys(values).length,64);return values;
}
function generatePasswords(){return Object.fromEntries(Object.keys(ROLES).map(k=>[k,crypto.randomBytes(32).toString('base64url')]))}
function scram(password){
 a.match(password,/^[A-Za-z0-9_-]{43}$/);
 const salt=crypto.randomBytes(16),key=crypto.pbkdf2Sync(password,salt,4096,32,'sha256');
 const h=k=>crypto.createHmac('sha256',key).update(k).digest();
 try{return 'SCRAM-SHA-256$4096:'+salt.toString('base64')+'$'+crypto.createHash('sha256').update(h('Client Key')).digest('base64')+':'+h('Server Key').toString('base64')}finally{key.fill(0)}
}
function validatePasswords(passwords){
 a.deepEqual(Object.keys(passwords).sort(),Object.keys(ROLES).sort());
 a.equal(new Set(Object.values(passwords)).size,3);
 for(const p of Object.values(passwords))a.match(p,/^[A-Za-z0-9_-]{43}$/);
}
function credentials(passwords){
 validatePasswords(passwords);
 return Object.fromEntries(Object.keys(ROLES).map(k=>[NAMES[k],'postgresql://'+ROLES[k]+':'+passwords[k]+'@'+TARGET.host+'/'+TARGET.database+'?sslmode=verify-full&channel_binding=require']));
}
function changes(passwords){
 validatePasswords(passwords);
 const queries=Object.keys(ROLES).map(k=>({text:'CREATE ROLE '+ROLES[k]+' LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT '+ROLE_LIMITS[k]+" PASSWORD '"+scram(passwords[k])+"'"}));
 queries.push({text:'GRANT USAGE ON SCHEMA public TO tracker_staging_gate'},
 {text:'GRANT SELECT ON public.tracker_release_gate TO tracker_staging_gate'},
 {text:'GRANT tracker_auth TO tracker_staging_auth WITH ADMIN FALSE, INHERIT TRUE, SET FALSE'},
 {text:'GRANT tracker_runtime TO tracker_staging_runtime WITH ADMIN FALSE, INHERIT TRUE, SET FALSE'},
 {text:'INSERT INTO public.transaction_records(account_id,deal_id,field_values) VALUES($1,$2,$3)',values:[PILOT.accountId,PILOT.dealId,JSON.stringify(fixture())]},
 {text:'INSERT INTO public.transaction_access(account_id,deal_id,user_id,person_id,can_edit) VALUES($1,$2,$3,$4,true)',values:[PILOT.accountId,PILOT.dealId,PILOT.userId,PILOT.personId]});
 return queries;
}
function verifyBaseline(snapshot){
 a.equal(fingerprint(snapshot),EXPECTED);
 a.deepEqual(snapshot.gate.map(({enabled,draining})=>({enabled,draining})),[{enabled:false,draining:true}]);
 a.equal(Object.keys(snapshot.counts).length,16);
 for(const [k,n] of Object.entries(snapshot.counts))a.equal(n,k==='tracker_release_gate'?1:0);
}
function checkBudget({max,super_reserved,reserved}){
 a.ok([max,super_reserved,reserved].every(Number.isSafeInteger));
 a.ok(max-super_reserved-reserved>=MIN_BUDGET);
}
module.exports={EXPECTED,PILOT,NAMES,fixture,generatePasswords,credentials,changes,verifyBaseline,checkBudget};
