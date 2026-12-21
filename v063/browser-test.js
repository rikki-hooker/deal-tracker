const assert=require('node:assert/strict'),crypto=require('node:crypto'),{chromium}=require('playwright'),{startStandalone}=require('./server'),{Pool}=require('pg'),{localConfig}=require('../v061/local-config');
async function runLifecycle(localEnv,admin){
 const key=crypto.randomBytes(32).toString('hex'),env={...localEnv,TRACKER_MODE:'standalone-fictional',TRACKER_LOCAL_ACCESS_KEY:key};let app,browser;
 const runtime=new Pool(localConfig(localEnv).pools.runtime);
 try{
 app=await startStandalone(env);const origin=app.origin;browser=await chromium.launch();const page=await browser.newPage({viewport:{width:400,height:850}});const errors=[];page.on('pageerror',e=>errors.push(e.message));
 const sign=async()=>{await page.goto(origin);await page.getByLabel('Local access key').fill(key);await page.getByRole('button',{name:'Sign in locally'}).click();await page.getByText('Authenticated local session',{exact:true}).waitFor()};
 const api=(path,method='GET',body)=>page.evaluate(async({path,method,body})=>{const r=await fetch(path,{method,headers:method==='GET'?{}:{'content-type':'application/json','x-tracker-request':'1'},body:method==='GET'?undefined:JSON.stringify(body)});return {status:r.status,data:await r.json()}},{path,method,body});
 await sign();
 assert.equal((await api('/records','POST',{address:'real address',client:'TEST Person',side:'Buyer',fictional:true})).status,400);
 await page.getByRole('button',{name:'New fictional deal'}).click();await page.getByLabel('Fictional property (start with TEST)').fill('TEST 300 Example Street');await page.getByLabel('Fictional client (start with TEST)').fill('TEST Fictional Client');await page.getByLabel('Fictional data only').check();await page.getByRole('button',{name:'Create deal',exact:true}).click();await page.getByText('Fictional deal created',{exact:true}).waitFor();
 let r=(await api('/records')).data.records.find(x=>x.id===630);assert.equal(r.values.length,64);assert.equal(r.values[0],'TEST 300 Example Street');assert.equal(r.serial,1);
 await page.getByLabel('Show all 64 fields').check();assert.equal(await page.locator('#detail [id^="field-"]').count(),64);
 await page.getByLabel('Purchase Price',{exact:true}).fill('400000');await page.getByLabel('Purchase Price',{exact:true}).press('Tab');await page.getByText('Saved locally',{exact:true}).waitFor();
 assert.equal((await api('/records/630/archive','POST',{revision:0,serial:1,archived:true})).status,409);
 page.once('dialog',d=>d.accept());await page.getByRole('button',{name:'Archive deal',exact:true}).click();await page.getByText('Archived locally',{exact:true}).waitFor();
 assert.equal(await page.locator('#list').getByText('TEST 300 Example Street').count(),0);
 assert.equal((await api('/records/630','PATCH',{revision:1,fieldId:'purchase_price',value:410000})).status,409);
 assert.equal((await api('/records/630/archive','POST',{revision:1,serial:1,archived:false})).status,409);
 await page.getByLabel('Show archived deals').check();await page.getByRole('button',{name:'Open checklist'}).click();assert.equal(await page.getByLabel('Purchase Price',{exact:true}).isDisabled(),true);
 await page.getByRole('button',{name:'View audit history'}).click();await page.getByText(/User 622 · archived/).waitFor();
 page.once('dialog',d=>d.accept());await page.getByRole('button',{name:'Restore deal',exact:true}).click();await page.getByText('Restored locally',{exact:true}).waitFor();
 await page.getByLabel('Show archived deals').uncheck();
 r=(await api('/records')).data.records.find(x=>x.id===630);assert.equal(r.archived,false);assert.equal(r.serial,3);assert.equal(r.values[5],400000);
 assert.equal((await api('/records/729/archive','POST',{revision:0,serial:0,archived:true})).status,403);
 await assert.rejects(runtime.query("INSERT INTO tracker_local_events VALUES(621,630,4,'archived',622,now())"),e=>e.code==='42501');
 await assert.rejects(runtime.query("INSERT INTO transaction_records(account_id,deal_id,field_values) VALUES(621,631,'{}')"),e=>e.code==='42501');
 await admin.query('GRANT UPDATE ON tracker_local_events TO tracker_staging_runtime');assert.equal((await api('/records')).status,503);await admin.query('REVOKE UPDATE ON tracker_local_events FROM tracker_staging_runtime');
 await app.stop();app=await startStandalone(env);await sign();r=(await api('/records')).data.records.find(x=>x.id===630);assert.equal(r.serial,3);assert.equal(r.values[5],400000);
 assert.equal(errors.length,0);console.log('V0.6.3 Chromium fictional create, 64 fields, stale/archive rejection, read-only archived detail, restoration, durable lifecycle history, role drift denial and restart persistence passed');
 }finally{if(browser)await browser.close();if(app)await app.stop();await runtime.end()}
}
module.exports={runLifecycle};
