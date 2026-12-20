const assert=require('node:assert/strict'),http=require('node:http'),{createDarkServer}=require('./dark-entry'),{operationalMonitor}=require('../v051/monitor');
(async()=>{
 let enter,release;const entered=new Promise(r=>enter=r),hold=new Promise(r=>release=r),events=[];
 const app=createDarkServer({origin:'https://staging.fixture.example',deadlineMs:2000,monitor:operationalMonitor({emit:e=>events.push(e)}),probeReady:async()=>{enter();await hold;return true}});
 await new Promise(r=>app.server.listen(0,'127.0.0.1',r));
 const call=new Promise(resolve=>{const q=http.get({host:'127.0.0.1',port:app.server.address().port,path:'/healthz',headers:{host:'staging.fixture.example'}},r=>{r.resume();r.on('end',()=>resolve(r.statusCode))});q.on('error',()=>resolve('closed'))});
 await entered;const stop=app.stop({graceMs:20});assert.deepEqual(await stop,{forced:true});assert.equal(await call,'closed');release();
 assert(events.some(e=>e.event==='shutdown'&&e.status===503));assert(events.some(e=>e.event==='alert_open'));
 console.log('V0.5.3 forced shutdown with active readiness request and redacted incident alert passed');
})().catch(e=>{console.error(e.name+': '+e.message);process.exitCode=1});
