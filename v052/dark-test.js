const assert=require('node:assert/strict'),http=require('node:http'),{createDarkServer}=require('./dark-entry'),{operationalMonitor}=require('../v051/monitor');
(async()=>{
 let ready=true,hold=false,release,entered;const events=[],monitor=operationalMonitor({emit:e=>events.push(e)});
 const app=createDarkServer({origin:'https://staging.fixture.example',monitor,deadlineMs:80,probeReady:async()=>{if(hold){entered?.();await new Promise(r=>release=r)}return ready}});
 await new Promise(r=>app.server.listen(0,'127.0.0.1',r));const port=app.server.address().port;
 const call=(path='/healthz',extra={})=>new Promise((resolve,reject)=>{const q=http.request({host:'127.0.0.1',port,path,headers:{host:'staging.fixture.example',...extra}},r=>{r.resume();r.on('end',()=>resolve(r.statusCode))});q.on('error',reject);q.end()});
 try{
 assert.equal(await call(),200);assert.equal(await call('/records'),503);assert.equal(await call('/oauth/callback?code=fictional'),503);assert.equal(await call('/healthz',{host:'bad.fixture.example'}),403);
 ready=false;assert.equal(await call(),503);ready=true;
 hold=true;const started=new Promise(r=>entered=r);const first=call();await started;const other=await Promise.all(Array.from({length:6},()=>call()));assert(other.every(s=>s===503));assert.equal(await first,503);release();hold=false;await new Promise(r=>setTimeout(r,10));assert.equal(await call(),200);
 const result=await app.stop();assert.equal(result.forced,false);assert.equal(await app.stop(),result);
 assert(events.some(e=>e.event==='alert_open'));assert(!JSON.stringify(events).includes('fictional'));
 console.log('V0.5.2 dark route isolation, bounded probe waiters, failure and shutdown passed');
 }finally{await app.stop()}
})().catch(e=>{console.error(e.name+': '+e.message);process.exitCode=1});
