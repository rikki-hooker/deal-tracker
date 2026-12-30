'use strict';
const a=require('node:assert/strict'),test=require('node:test'),fs=require('node:fs');
const P=require('../v073-passkey/presentation-admission'),{sessionHandler,SESSION}=require('../v073-passkey/http'),{mountReview}=require('../v073-passkey/review-pin.cjs'),{reviewOK}=require('../v073-passkey/preview');
const fixtures=require('../demo-data.json'),origin='https://tracker.example.invalid',pilot={accountId:1,userId:2,personId:3,dealId:4};
const token=Buffer.alloc(32,7).toString('base64url');
function req(path,method='GET',body={}){return new Request(origin+path,{method,headers:{origin,'sec-fetch-site':'same-origin','content-type':'application/json','x-tracker-request':'1',cookie:SESSION+'='+token},...(method==='GET'?{}:{body:JSON.stringify(body)})})}
const fields=fixtures.fields;
test('presentation admits only read-only fixture and authentication routes',()=>{
 for(const p of ['/embedded?context=a&signature=b','/launch','/launch.js','/embed.js','/pilot.css','/workspace','/pilot.js','/session/ready','/records'])a.equal(P.permits(req(p)),true,p);
 for(const p of ['/logout','/passkey/start','/passkey/complete'])a.equal(P.permits(req(p,'POST')),true,p);
 for(const [p,m] of [['/records/4','PATCH'],['/records/4','GET'],['/records/4/history','GET'],['/records','POST'],['/passkey/enroll/start','POST'],['/passkey/enroll/register','POST'],['/passkey/enroll/possession','POST'],['/passkey/activate','POST'],['/session/resume','POST'],['/oauth/start','POST'],['/launch?x=1','GET'],['/embedded?context=a&signature=b&path=embedded','GET']])a.equal(P.permits(req(p,m)),false,p);
});
test('fixture requires authenticated exact pilot and returns only previously fictional record',async()=>{
 let called=0;const r=P.route({authenticate:async t=>{called++;return t===token?pilot:null}},pilot,fixtures);
 a.equal((await r({method:'PATCH',path:'/records/4',headers:{}})).status,403);a.equal(called,0);
 a.equal((await r({method:'GET',path:'/records',headers:{}})).status,401);a.equal(called,0);
 const good=await r({method:'GET',path:'/records',headers:{authorization:'Bearer '+token}});
 a.equal(good.status,200);a.equal(good.data.presentationOnly,true);a.equal(good.data.records.length,1);a.equal(good.data.records[0].id,pilot.dealId);a.deepEqual(good.data.records[0].values,fixtures.records.find(x=>x.key==='demo-1').values);
 const other=P.route({authenticate:async()=>({...pilot,personId:99})},pilot,fixtures);a.equal((await other({method:'GET',path:'/records',headers:{authorization:'Bearer '+token}})).status,401);
});
test('independent session boundary denies enrollment and writes even when misrouted',async()=>{
 let calls=0;const h=sessionHandler({origin,auth:{authenticate:async()=>{calls++;return pilot}},route:async()=>{calls++;return {status:200,data:{presentationOnly:true,records:[]}}},limit:async()=>{calls++;return true},fields,presentationOnly:true,enrollmentAllowed:false});
 for(const [p,m] of [['/records/4','PATCH'],['/passkey/enroll/start','POST'],['/session/resume','POST'],['/records/4/history','GET']])a.equal((await h(req(p,m),'a'.repeat(64))).status,403);
 a.equal(calls,0);
 const out=await h(req('/records'),'a'.repeat(64));a.equal(out.status,200);const d=await out.json();a.equal(d.presentationOnly,true);a.deepEqual(d.fields,fields);
});
test('unapproved presentation review cannot mount',()=>{
 const now=1798656000000,record={schema:1,scope:P.SCOPE,branch:'v0.7.3-passkey-preparation',origin,frameOrigin:'https://pilot.followupboss.com',pilot,issuedAt:now-1000,expiresAt:now+3600000,evidence:Object.fromEntries(['credentialRotation','recovery','ingress','databaseRoles','schema','pilot','passkey','providerIdentity','providerBudget','functionFingerprint'].map(k=>[k,'a'.repeat(64)])),connectionBudget:30,enrollmentAllowed:false};
 a.equal(reviewOK(record,now),record);a.equal(mountReview(record,record.branch,now),null);a.throws(()=>reviewOK({...record,enrollmentAllowed:true},now));a.throws(()=>reviewOK({...record,expiresAt:now},now));
});
test('presentation UI contains no mutation or enrollment paths, and clear fixture labeling',()=>{
 const s=fs.readFileSync(require.resolve('../v073-passkey/presentation-interface.js'),'utf8'),l=fs.readFileSync(require.resolve('../v073-passkey/presentation-launch.js'),'utf8'),html=fs.readFileSync(require.resolve('../v073-passkey/presentation-workspace.html'),'utf8');
 a.ok(!s.includes("'PATCH'"));a.ok(!s.includes('input.onchange'));a.ok(!s.includes('/history'));a.ok(s.includes('input.disabled=true'));a.ok(s.includes('data.presentationOnly!==true'));a.ok(!l.includes('/passkey/enroll/'));a.ok(!l.includes('credentials.create'));a.ok(html.includes('Fictional example checklist'));a.ok(html.includes('No changes are saved'));
});
test('Vercel includeFiles remains bounded and contains both reviewed presentation asset globs',()=>{
 const p=require('../vercel.json').functions['api/tracker.mjs'].includeFiles;
 a.ok(p.length<=256);a.ok(p.includes('v073-passkey/presentation-*.html'));a.ok(p.includes('v073-passkey/presentation-*.js'));
});
