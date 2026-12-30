'use strict';
const test=require('node:test'),a=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path');
const {validateExactReview,mountReview}=require('../v073-passkey/review-pin.cjs');
const now=1798641000000,branch='v0.7.3-passkey-preparation';
const original='single-fictional-hosted-passkey-preview',scope='single-fictional-hosted-passkey-enrollment-only';
const record={schema:1,branch,scope,origin:'https://tracker.example.invalid',frameOrigin:'https://pilot.followupboss.com',pilot:{accountId:1,userId:2,personId:3,dealId:4},issuedAt:now-1000,expiresAt:now-1000+21600000,evidence:Object.fromEntries(['credentialRotation','recovery','ingress','databaseRoles','schema','pilot','passkey','providerIdentity','providerBudget','functionFingerprint'].map(k=>[k,'a'.repeat(64)])),connectionBudget:30,enrollmentAllowed:true};
const bytes=x=>Buffer.from(JSON.stringify(x,null,2)+'\n');
test('held review stays null and does not require a live authorization',()=>{a.equal(validateExactReview(Buffer.from('null\n'),undefined,now),null);a.equal(mountReview(null,branch,now),null)});
test('structurally valid but unpinned enrollment-only review denies CI and mounted entry',()=>{
 for(const r of [record,{...record,enrollmentAllowed:false},{...record,connectionBudget:31},{...record,expiresAt:now-1}]){
  a.throws(()=>validateExactReview(bytes(r),branch,now));
  a.equal(mountReview(r,branch,now),null);
 }
});
test('old runtime review behavior unchanged; arbitrary old-scope fingerprint still rejected by CI',()=>{
 const r={...record,scope:original};
 a.equal(mountReview(r,branch,now),r);
 a.throws(()=>validateExactReview(bytes(r),branch,now));
});
test('the two existing exact pins remain in the policy source',()=>{
 const s=fs.readFileSync(path.join(__dirname,'../v073-passkey/review-pin.cjs'),'utf8');
 a.ok(s.includes('9fa08840fe0b37ac7856148f91bcebcecb464a94f32ee43b191e8639abbeec84'));
 a.ok(s.includes('856abf6fcce65df363b703db29206e579e12ef5b40ab05b6c187ebfef5bcfc8b'));
});
test('synthetic future exact pin exercises both CI and runtime without authorizing any real record',()=>{
 const crypto=require('node:crypto'),vm=require('node:vm');
 const source=fs.readFileSync(path.join(__dirname,'../v073-passkey/review-pin.cjs'),'utf8');
 const digest=crypto.createHash('sha256').update(bytes(record)).digest('hex');
 const marker='const approved=new Map([';
 a.equal(source.split(marker).length,2);
 const fixture=source.replace(marker,marker+'\n ['+JSON.stringify(digest)+',[ENROLLMENT,true,21600000]],');
 const module={exports:{}};
 vm.runInNewContext(fixture,{module,require,Buffer});
 const pin=module.exports;
 a.equal(JSON.stringify(pin.validateExactReview(bytes(record),branch,now)),JSON.stringify(record));
 a.equal(JSON.stringify(pin.mountReview(record,branch,now)),JSON.stringify(record));
 a.throws(()=>pin.validateExactReview(Buffer.concat([bytes(record),Buffer.from(' ')]),branch,now));
 for(const [r,b,t] of [[record,'wrong-branch',now],[record,branch,record.expiresAt],[{...record,connectionBudget:31},branch,now],[{...record,enrollmentAllowed:false},branch,now]]) {
  a.equal(pin.mountReview(r,b,t),null);
 }
 a.equal(mountReview(record,branch,now),null);
 a.ok(!source.includes(digest));
});
