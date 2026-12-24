// Actual isolated CI only; never run on operator data.
const assert=require('node:assert/strict'),fs=require('node:fs'),os=require('node:os'),path=require('node:path'),net=require('node:net'),{spawn,spawnSync}=require('node:child_process');
const {load,withCluster,pool,stopped}=require('../v064/local'),{writeNew}=require('../v063/backup'),{markerPath,lockPath}=require('./guard');
const local=path.join(__dirname,'../v064/local.js'),manage=path.join(__dirname,'manage.js'),backup=path.join(__dirname,'../v063/backup-cli.js'),node=process.execPath,sleep=ms=>new Promise(r=>setTimeout(r,ms));
function run(script,args,ok=true){const p=spawnSync(node,[script,...args],{encoding:'utf8',timeout:230000,env:process.env});assert.ok((p.status===0)===ok,'Unexpected isolated command outcome: '+args[0]);return p.stdout||''}
const free=()=>new Promise((resolve,reject)=>{const s=net.createServer();s.on('error',reject);s.listen(0,'127.0.0.1',()=>{const p=s.address().port;s.close(()=>resolve(p))})});
async function waitExit(c){for(let i=0;i<180&&c.exitCode===null&&c.signalCode===null;i++)await sleep(100);assert.ok(c.exitCode!==null||c.signalCode!==null,'Child shutdown not confirmed')}
async function snapshot(root,mode){return withCluster(root,mode,async(r,m,s)=>{const p=pool(r,m,s);try{const tables=(await p.query("SELECT tablename FROM pg_tables WHERE schemaname='public' ORDER BY tablename")).rows.map(x=>x.tablename);const data={};for(const t of tables){assert.match(t,/^[a-z_]+$/);data[t]=(await p.query('SELECT coalesce(jsonb_agg(to_jsonb(x) ORDER BY to_jsonb(x)::text),\'[]\'::jsonb) AS data FROM '+t+' x')).rows[0].data}return data}finally{await p.end()}})}
(async()=>{
 assert.equal(process.env.GITHUB_ACTIONS,'true');const base=fs.mkdtempSync(path.join(os.tmpdir(),'tracker069-')),src=path.join(base,'source'),dst=path.join(base,'restore'),keys=path.join(base,'keys'),archives=path.join(base,'archives'),keyfile=path.join(keys,'key');fs.mkdirSync(keys,{mode:0o700});fs.mkdirSync(archives,{mode:0o700});let child,complete=false;
 try{
  const ps=new Set();while(ps.size<4)ps.add(await free());const [db,app,rd,ra]=[...ps].map(String),origin='http://127.0.0.1:'+app;
  run(local,['init',src,db,app,'source','--confirm-new-fictional-cluster']);run(local,['init',dst,rd,ra,'restore','--confirm-new-fictional-cluster']);
  const act=(cmd,args=[],ok=true)=>run(manage,[cmd,src,...args],ok);
  const launch=async(script,args,readyText)=>{child=spawn(node,[script,...args],{stdio:['ignore','pipe','pipe']});let out='';child.stdout.on('data',b=>out+=b);child.stderr.resume();for(let i=0;i<200;i++){if(child.exitCode!==null)throw Error('Launcher exited');if(out.includes(readyText))return;await sleep(100)}throw Error('Launcher not ready')};
  const request=async(url,method='GET',body,cookie)=>{const headers={};if(cookie)headers.Cookie=cookie;if(method!=='GET'){headers.Origin=origin;headers['Content-Type']='application/json';headers['X-Tracker-Request']='1'}return fetch(origin+url,{method,headers,body:method==='GET'?undefined:JSON.stringify(body)})};
  const login=async(k,expected=200)=>{const r=await request('/login','POST',{key:k});assert.equal(r.status,expected);return r.headers.get('set-cookie')?.split(';')[0]};
  assert.match(act('status'),/STOPPED/);assert.match(act('stop'),/already stopped/);
  run(manage,['start',dst],false);run(manage,['rotate-key',dst,'--confirm-revoke-current-key'],false);
  const initial=load(src);const old=initial.s.access;
  await launch(manage,['start',src],'RUNNING — Open');assert.match(act('status'),/RUNNING/);
  assert.equal(fs.statSync(path.join(src,'manager.sock')).mode&0o777,0o600);
  const malformed=await new Promise((resolve,reject)=>{const c=net.createConnection(path.join(src,'manager.sock'));let out='';c.on('connect',()=>c.write('stop extra\n'));c.on('data',b=>out+=b.toString());c.on('error',reject);c.on('end',()=>resolve(out))});assert.equal(malformed,'Invalid command\n');assert.match(act('status'),/RUNNING/);
  act('start',[],false);act('rotate-key',['--confirm-revoke-current-key'],false);act('backup',[archives,keyfile],false);
  const cookie=await login(old);assert.ok(cookie);
  const create=await request('/records','POST',{address:'TEST 609 Example Street',client:'TEST Example',side:'Buyer',fictional:true},cookie);assert.equal(create.status,201);
  assert.equal((await request('/stop','POST',{},cookie)).status,404);
  assert.match(act('stop'),/STOPPED/);await waitExit(child);child=null;assert.ok(stopped(src));assert.ok(!fs.existsSync(path.join(src,'manager.sock')));assert.ok(!fs.existsSync(lockPath(src)));
  act('rotate-key',[],false);act('rotate-key',['--confirm-revoke-current-key']);const rotated=load(src);assert.ok(rotated.s.access!==old);assert.ok(rotated.m.id===initial.m.id);for(const name of Object.keys(initial.s).filter(x=>x!=='access'))assert.ok(initial.s[name]===rotated.s[name]);
  await launch(manage,['start',src],'RUNNING — Open');await login(old,403);assert.equal((await request('/records','GET',undefined,cookie)).status,401);const newer=await login(rotated.s.access);const persisted=await request('/records','GET',undefined,newer);assert.equal(persisted.status,200);assert.equal((await persisted.json()).records.length,3);act('stop');await waitExit(child);child=null;
  // Simulate a crash after canonical publication; both launch paths fail closed.
  writeNew(markerPath(src),Buffer.from('rotation pending\n'));fs.writeFileSync(path.join(src,'access-key.txt'),'0'.repeat(64)+'\n');
  act('start',[],false);run(local,['launch',src],false);act('rotate-key',['--confirm-revoke-current-key'],false);act('recover-key',['--confirm-recover-and-revoke']);
  const recovered=load(src);assert.ok(recovered.s.access!==rotated.s.access);assert.ok(!fs.existsSync(markerPath(src)));
  await launch(manage,['start',src],'RUNNING — Open');await login(rotated.s.access,403);await login(recovered.s.access);act('stop');await waitExit(child);child=null;
  // Refuse stale lock and unmanaged legacy process; fixture owns the test lock/child.
  fs.mkdirSync(lockPath(src),{mode:0o700});act('status',[],false);act('stop',[],false);act('start',[],false);fs.rmdirSync(lockPath(src));
  await launch(local,['launch',src],'Open http');act('status',[],false);act('stop',[],false);child.kill('SIGTERM');await waitExit(child);child=null;assert.ok(stopped(src));
  run(backup,['keygen',keyfile]);act('backup',[keys,keyfile],false);const result=act('backup',[archives,keyfile]);assert.match(result,/Verified encrypted backup saved:/);
  const files=fs.readdirSync(archives);assert.equal(files.length,1);assert.match(act('status'),/Last managed backup verified/);
  run(local,['restore',dst,path.join(archives,files[0]),keyfile]);const expected=await snapshot(src,'source'),actual=await snapshot(dst,'restore');assert.equal(Object.keys(expected).length,17);for(const t of Object.keys(expected))if(t!=='tracker_release_gate')assert.deepEqual(actual[t],expected[t],t);assert.equal(actual.tracker_release_gate[0].enabled,false);assert.equal(actual.tracker_release_gate[0].draining,true);assert.equal(Number(actual.tracker_release_gate[0].generation),Number(expected.tracker_release_gate[0].generation)+1);
  complete=true;console.log('V0.6.9 actual managed startup/status/IPC shutdown, duplicate/unmanaged/stale guard rejection, key revocation and interrupted publication recovery, session invalidation, persisted fictional deal, recorded encrypted backup and independent 17-table recovery passed');
 }finally{if(child){child.kill('SIGTERM');await waitExit(child).catch(()=>{})}if(complete)fs.rmSync(base,{recursive:true,force:true});else console.error('Failed disposable fixture retained for runner cleanup.')}
})().catch(e=>{console.error(e.name+': '+e.message);process.exitCode=1});
