const assert=require('node:assert/strict');
const {boundedScope,compose}=require('./pilot');
(async()=>{
 const pilot={accountId:1,userId:2,personId:3,dealId:4},c={accountId:1,userId:2,personId:3};let result={deals:[{id:4},{id:5}]},reads=0,valid=true,apiOk=true;
 const scope=boundedScope({pilot,credentials:{access:async(a,u)=>{assert.deepEqual([a,u],[1,2]);return valid?'fixture':null}},system:'fictional',systemKey:'fictional',transport:async(url,req)=>{assert.equal(url,'https://api.followupboss.com/v1/deals?personId=3');assert.equal(req.method,'GET');assert.equal(req.redirect,'error');reads++;return {ok:apiOk,json:async()=>result}}});
 assert.deepEqual(await scope.ids(c),[4]);await scope.permit(c,4);
 const n=reads;await assert.rejects(scope.permit(c,5),/Denied/);await assert.rejects(scope.ids({...c,userId:99}),/Denied/);assert.equal(reads,n);
 for(const fixture of [{deals:[{id:5}]},{deals:[{id:4},{id:4}]},{deals:[{id:'4'}]}]){result=fixture;assert.deepEqual(await scope.ids(c),[]);await assert.rejects(scope.permit(c,4),/Denied/)}
 for(const fixture of [{deals:[{id:4}],_metadata:{next:'next'}},{deals:Array.from({length:101},()=>({id:4}))},{deals:null}]){result=fixture;await assert.rejects(scope.ids(c),/Unavailable/)}
 apiOk=false;await assert.rejects(scope.ids(c),/Unavailable/);
 valid=false;const before=reads;await assert.rejects(scope.ids(c),/Denied/);assert.equal(reads,before);
 assert.throws(()=>compose({mode:'production',origin:'https://example.com'}),/Fixture only/);
 assert.throws(()=>compose({mode:'isolated-fixture',origin:'https://example.com'}),/Fixture only/);
 assert.throws(()=>boundedScope({pilot:{...pilot,dealId:0}}),/Configuration/);
 console.log('V0.7.0 scope unit acceptance: bounded GET only, duplicate/foreign/missing links, malformed/partial result, credential failure and production refusal passed');
})().catch(e=>{console.error(e.name+': '+e.message);process.exitCode=1});
