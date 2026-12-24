// Standalone fictional sandbox only. No network listener except loopback, no FUB/OAuth.
const http=require('node:http'),crypto=require('node:crypto'),fs=require('node:fs'),path=require('node:path'),{Pool}=require('pg'),{localConfig}=require('../v061/local-config'),{probe}=require('./privileges'),{createStorage}=require('./storage'),{fields}=require('../demo-data.json'),{progress}=require('../engine'),{claims}=require('../v062/seed');
const sha=v=>crypto.createHash('sha256').update(v).digest('hex');
const paths={'/':['v063/interface.html','text/html; charset=utf-8'],'/interface.js':['v063/interface.js','application/javascript'],'/interface.css':['v068/interface.css','text/css'],'/engine.js':['engine.js','application/javascript'],'/workflow.js':['v068/workflow.js','application/javascript']};
async function startStandalone(env=process.env){
 if(env.TRACKER_MODE!=='standalone-fictional'||!(/^[a-f0-9]{64}$/.test(env.TRACKER_LOCAL_ACCESS_KEY||'')))throw Error('Invalid standalone configuration');
 const config=localConfig({...env,TRACKER_MODE:'dark'}),secret=sha(env.TRACKER_LOCAL_ACCESS_KEY);
 const pools=Object.fromEntries(Object.entries(config.pools).map(([k,v])=>[k,new Pool(v)]));for(const p of Object.values(pools))p.on('error',()=>{});
 let stopping=false,active=0,attempts=0,until=0;const sessions=new Map();
 const token=q=>{const m=(q.headers.cookie||'').split(';').map(s=>s.trim()).filter(s=>s.startsWith('tracker_local='));return m.length===1&&/^tracker_local=[a-f0-9]{64}$/.test(m[0])?sha(m[0].slice(14)):null};
 const authenticate=async t=>{const expires=sessions.get(t);if(!expires||expires<=Date.now()){sessions.delete(t);return null}return claims};
 const storage=createStorage(pools.runtime,authenticate);
 const lifecycle=async(fn)=>{const db=await pools.runtime.connect();let discard=false;try{await db.query('BEGIN');await db.query("SELECT set_config('tracker.account','621',true),set_config('tracker.user','622',true),set_config('tracker.person','623',true)");await db.query('SELECT pg_advisory_xact_lock(630063)');const r=await fn(db);await db.query('COMMIT');return r}catch(e){try{await db.query('ROLLBACK')}catch{discard=true}throw e}finally{db.release(discard)}};
 const list=()=>lifecycle(async db=>(await db.query("SELECT r.deal_id AS id, COALESCE(e.serial_no,0) AS serial, COALESCE(e.action='archived',false) AS archived FROM transaction_records r LEFT JOIN LATERAL (SELECT serial_no,action FROM tracker_local_events e WHERE e.deal_id=r.deal_id ORDER BY serial_no DESC LIMIT 1) e ON true WHERE r.account_id=621 ORDER BY r.deal_id")).rows.map(r=>({...r,id:Number(r.id)})));
 const cookie=(v,max)=>'tracker_local='+v+'; HttpOnly; SameSite=Strict; Path=/; Max-Age='+max;
 const server=http.createServer({requestTimeout:5000,headersTimeout:3000,maxHeaderSize:8192},async(q,s)=>{
  let admitted=false;
  const headers={'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer','X-Frame-Options':'DENY','Content-Security-Policy':"default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",'Connection':'close'};
  const send=(status,data,extra={})=>{if(s.destroyed||s.headersSent)return;s.writeHead(status,{...headers,'Content-Type':'application/json',...extra});s.end(JSON.stringify(data))};
  try{
   if(stopping)return send(503,{error:'Unavailable'});
   const hostCount=q.rawHeaders.filter((h,i)=>i%2===0&&h.toLowerCase()==='host').length;
   if(q.socket.remoteAddress!=='127.0.0.1'||hostCount!==1||q.headers.host!==new URL(config.origin).host||Object.keys(q.headers).some(k=>k==='forwarded'||k.startsWith('x-forwarded-')||k.startsWith('x-vercel-'))||(q.headers.origin&&q.headers.origin!==config.origin)||['cross-site','same-site'].includes(q.headers['sec-fetch-site']))return send(403,{error:'Denied'});
   if(q.method==='GET'&&(q.headers['transfer-encoding']||Number(q.headers['content-length']||0)!==0))return send(400,{error:'Invalid request'});
   if(q.method==='GET'&&Object.hasOwn(paths,q.url)){const [file,type]=paths[q.url];s.writeHead(200,{...headers,'Content-Type':type});return s.end(fs.readFileSync(path.join(__dirname,'..',file)))}
   if(active>=3)return send(503,{error:'Unavailable'});active++;admitted=true;
   if(q.method!=='GET'&&(q.headers.origin!==config.origin||q.headers['content-type']!=='application/json'||q.headers['x-tracker-request']!=='1'))return send(403,{error:'Denied'});
   const body=async()=>{let chunks=[],n=0;for await(const c of q){n+=c.length;if(n>16384){q.destroy();throw Error('Invalid edit')}chunks.push(c)}try{return JSON.parse(Buffer.concat(chunks).toString())}catch{throw Error('Invalid edit')}};
   const t=token(q);
   if(q.method==='POST'&&q.url==='/logout'){sessions.delete(t);return send(200,{ok:true},{'Set-Cookie':cookie('',0)})}
   if(q.method==='POST'&&q.url==='/login'){
    const now=Date.now();if(now>=until){attempts=0;until=now+60000}if(++attempts>8)return send(429,{error:'Too many attempts'});
    const b=await body();if(typeof b?.key!=='string'||b.key.length!==64||!crypto.timingSafeEqual(Buffer.from(sha(b.key)),Buffer.from(secret)))return send(403,{error:'Denied'});
    if(!await probe(pools))return send(503,{error:'Unavailable'});
    sessions.delete(t);for(const [k,v] of sessions)if(v<=now)sessions.delete(k);if(sessions.size>=8)return send(503,{error:'Unavailable'});
    const raw=crypto.randomBytes(32).toString('hex');sessions.set(sha(raw),now+1800000);return send(200,{ok:true},{'Set-Cookie':cookie(raw,1800)})
   }
   if(!await authenticate(t))return send(401,{error:'Authentication required'});
   if(!await probe(pools))return send(503,{error:'Unavailable'});
   if(q.method==='GET'&&q.url==='/records'){const records=[];for(const meta of await list()){const r=await storage.read(t,meta.id);records.push({...meta,...r,progress:progress(fields,r.values)})}return send(200,{fields,records})}
   if(q.method==='POST'&&q.url==='/records'){const b=await body();if(!b||typeof b.address!=='string'||typeof b.client!=='string'||!/^TEST [A-Za-z0-9 .#-]{1,100}$/.test(b.address)||!/^TEST [A-Za-z0-9 .#-]{1,100}$/.test(b.client)||!['Buyer','Seller'].includes(b.side)||b.fictional!==true)throw Error('Invalid edit');const id=await lifecycle(async db=>Number((await db.query('SELECT tracker_local_create($1,$2,$3) AS id',[b.address,b.client,b.side])).rows[0].id));return send(201,{id})}
   const m=q.url.match(/^\/records\/(624|625|6[3-9][0-9]|7[0-2][0-9])(\/history|\/archive)?$/);if(!m)return send(404,{error:'Not found'});const id=Number(m[1]);
   if(q.method==='GET'&&m[2]==='/history')return send(200,{history:await storage.history(t,id),lifecycle:await lifecycle(async db=>(await db.query('SELECT serial_no,action,actor_id,changed_at FROM tracker_local_events WHERE deal_id=$1 ORDER BY serial_no DESC LIMIT 100',[id])).rows)});
   if(q.method==='POST'&&m[2]==='/archive'){const b=await body();if(!b||!Number.isSafeInteger(b.revision)||b.revision<0||!Number.isInteger(b.serial)||b.serial<0||b.serial>=2147483647||typeof b.archived!=='boolean')throw Error('Invalid edit');await lifecycle(db=>db.query('SELECT tracker_local_archive($1,$2,$3,$4)',[id,b.revision,b.serial,b.archived]));return send(200,{ok:true})}
   if(q.method==='GET'&&!m[2])return send(200,await storage.read(t,id));
   if(q.method==='PATCH'&&!m[2]){const b=await body();if(!b||b.fieldId==='f03'&&!['Active','Pending','Closed'].includes(b.value)||b.fieldId==='f04'&&!['Buyer','Seller'].includes(b.value)||id>=630&&['f01','f02'].includes(b.fieldId)&&(typeof b.value!=='string'||!/^TEST [A-Za-z0-9 .#-]{1,100}$/.test(b.value)))throw Error('Invalid edit');return send(200,await storage.save(t,id,b.revision,b.fieldId,b.value))}
   return send(405,{error:'Method not allowed'})
  }catch(e){const codes={'Denied':403,'Conflict':409,'Invalid edit':400};return send(codes[e.message]||503,{error:codes[e.message]?e.message:'Unavailable'})}finally{if(admitted)active--}
 });
 server.maxConnections=16;server.setTimeout(6000,s=>s.destroy());
 try{await new Promise((resolve,reject)=>{server.once('error',reject);server.listen(config.port,'127.0.0.1',()=>{server.removeListener('error',reject);resolve()})})}catch{await Promise.all(Object.values(pools).map(p=>p.end()));throw Error('Local startup failed')}
 let closing;function stop(){return closing??=(async()=>{stopping=true;sessions.clear();await new Promise(r=>{const timer=setTimeout(()=>server.closeAllConnections(),7000);server.close(()=>{clearTimeout(timer);r()});server.closeIdleConnections()});await Promise.all(Object.values(pools).map(p=>p.end()))})()}
 return {server,origin:config.origin,stop};
}
if(require.main===module)startStandalone().then(a=>{for(const sig of ['SIGINT','SIGTERM'])process.once(sig,()=>{const timer=setTimeout(()=>process.exit(1),15000);a.stop().then(()=>clearTimeout(timer),()=>{clearTimeout(timer);process.exitCode=1})})},()=>{process.stderr.write('Local startup failed\n');process.exitCode=1});
module.exports={startStandalone};
