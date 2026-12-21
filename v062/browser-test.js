const assert=require('node:assert/strict'),crypto=require('node:crypto'),{chromium}=require('playwright'),{startStandalone}=require('./server'),{seedFictional}=require('./seed'),{fields}=require('../demo-data.json'),{progress}=require('../engine');
async function runStandalone(localEnv,admin){
 await seedFictional(admin);await assert.rejects(seedFictional(admin),/Fixture already exists/);
 const key=crypto.randomBytes(32).toString('hex'),env={...localEnv,TRACKER_MODE:'standalone-fictional',TRACKER_LOCAL_ACCESS_KEY:key};
 for(const v of [{TRACKER_MODE:'production'},{TRACKER_LOCAL_ACCESS_KEY:'weak'},{TRACKER_LIVE_OAUTH:'true'},{TRACKER_DB_RUNTIME_URL:env.TRACKER_DB_RUNTIME_URL.replace('127.0.0.1','remote.fixture.example')}])await assert.rejects(startStandalone({...env,...v}));
 let app,browser;try{
 app=await startStandalone(env);assert.equal(app.server.address().address,'127.0.0.1');const origin=app.origin;
 assert.equal((await fetch(origin+'/records')).status,401);
 assert.equal((await fetch(origin+'/records',{headers:{'x-forwarded-for':'192.0.2.1'}})).status,403);
 assert.equal((await fetch(origin+'/login',{method:'POST',headers:{origin:'https://untrusted.example','content-type':'application/json','x-tracker-request':'1'},body:JSON.stringify({key})})).status,403);
 browser=await chromium.launch();const context=await browser.newContext({viewport:{width:400,height:850}}),page=await context.newPage(),errors=[];page.on('pageerror',e=>errors.push(e.message));
 const sign=async p=>{await p.getByLabel('Local access key').fill(key);await p.getByRole('button',{name:'Sign in locally'}).click();await p.getByText('Authenticated local session',{exact:true}).waitFor()};
 const open=async p=>{await p.getByRole('button',{name:'Open checklist'}).click();await p.getByText(/Progress:/).waitFor()};
 const edit=async(p,label,value,select=false,expected=200)=>{const f=p.getByLabel(label,{exact:true});const response=p.waitForResponse(r=>r.request().method()==='PATCH');if(select)await f.selectOption(value);else{await f.fill(value);await f.press('Tab')}assert.equal((await response).status(),expected);await p.getByText(expected===409?/Another user changed/:/Saved locally/).waitFor()};
 await page.goto(origin);await sign(page);assert.equal((await context.cookies()).find(c=>c.name==='tracker_local').httpOnly,true);await open(page);
 assert.equal(await page.getByLabel('Sign + Lockbox Removal Scheduled',{exact:true}).count(),0);await page.getByLabel('Show all 64 fields').check();assert.equal(await page.locator('#detail [id^="field-"]').count(),64);
 assert.equal(await page.getByLabel('Sign + Lockbox Removal Scheduled',{exact:true}).isDisabled(),true);
 await page.getByLabel('Show all 64 fields').uncheck();
 await edit(page,'Closing Date','03/17/27');await edit(page,'Purchase Price','525000');
 await page.locator('#detail details').evaluateAll(ds=>ds.forEach(d=>d.open=true));await edit(page,'Post Card Mailed','Completed',true);
 const records=await page.evaluate(async()=>await (await fetch('/records')).json());assert.equal(records.fields.length,64);assert.equal(records.records[0].values.length,64);assert.equal(records.records[0].values[5],525000);assert.equal(records.records[0].values[63],'Completed');assert.deepEqual(records.records[0].progress,progress(fields,records.records[0].values));
 const second=await context.newPage();await second.goto(origin);await second.getByText('Authenticated local session',{exact:true}).waitFor();await open(second);
 await edit(page,'Purchase Price','530000');await edit(second,'Purchase Price','540000',false,409);
 await page.getByRole('button',{name:'View audit history'}).click();await page.getByText(/Purchase Price.*530000/).waitFor();
 await page.getByRole('button',{name:'Closed Deals'}).click();await page.getByText('102 Example Street (fictional)').waitFor();await open(page);assert.equal(await page.getByLabel('Sign + Lockbox Removal Scheduled',{exact:true}).count(),1);
 assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth),true);
 await page.reload();await page.getByText('Authenticated local session',{exact:true}).waitFor();await open(page);assert.match(await page.getByLabel('Purchase Price',{exact:true}).inputValue(),/530,000/);
 assert.equal(await page.evaluate(async()=> (await fetch('/records/4')).status),404);
 assert.equal(await page.evaluate(async()=> (await fetch('/records/624',{method:'PATCH',headers:{'Content-Type':'application/json'},body:'{}'})).status),403);
 await admin.query('UPDATE tracker_release_gate SET enabled=true,draining=false');assert.equal(await page.evaluate(async()=> (await fetch('/records')).status),503);await admin.query('UPDATE tracker_release_gate SET enabled=false,draining=true');
 await page.getByRole('button',{name:'Sign out'}).click();await page.getByText('Signed out').waitFor();assert.equal(await page.evaluate(async()=> (await fetch('/records')).status),401);
 await app.stop();app=await startStandalone(env);await page.goto(origin);await sign(page);await open(page);assert.match(await page.getByLabel('Purchase Price',{exact:true}).inputValue(),/530,000/);
 assert.equal(errors.length,0);
 console.log('V0.6.2 standalone Chromium: authentication, 64-field view, applicability, active/closed tabs, dates/currency/tasks, progress, audit, stale edit, mobile, logout, restart persistence and security boundaries passed');
 }finally{if(browser)await browser.close();if(app)await app.stop()}
}
module.exports={runStandalone};
